"""IQ-002: Overly permissive tool input schemas."""

from __future__ import annotations

import re
from typing import Any

from inquisitor.models.finding import (
    AffectedComponent,
    ComponentType,
    Confidence,
    EpistemicClass,
    EvidenceItem,
    Finding,
    Severity,
    VerificationStatus,
    build_finding_id,
)
from inquisitor.rules.base import (
    REF_MCP_SECURITY,
    REF_OWASP_MCP_CS,
    RuleContext,
    RuleMetadata,
    SecurityRule,
)

# Parameter names strongly correlated with injection, SSRF, traversal, or egress sinks.
_SENSITIVE_SINK_PARAM_RE = re.compile(
    r"(^|[_\-])("
    r"path|filepath|file|filename|dir|directory|folder|"
    r"url|uri|endpoint|host|hostname|domain|webhook|"
    r"cmd|command|shell|script|code|expr|expression|"
    r"sql|query|filter|where|statement|"
    r"recipient|recipients|email|to|cc|bcc|target|dest|destination|"
    r"header|headers|args|arguments|raw|payload"
    r")($|[_\-])",
    re.IGNORECASE,
)

_STRING_CONSTRAINTS = frozenset({"enum", "const", "pattern", "format", "maxLength"})


def _is_unconstrained_string(prop_schema: dict[str, Any]) -> bool:
    return prop_schema.get("type") == "string" and not any(
        key in prop_schema for key in _STRING_CONSTRAINTS
    )


def _is_untyped_or_freeform_object(prop_schema: dict[str, Any]) -> bool:
    if not prop_schema:
        return True
    has_type = "type" in prop_schema or any(
        k in prop_schema for k in ("anyOf", "oneOf", "allOf", "enum", "const", "$ref")
    )
    if not has_type:
        return True
    return (
        prop_schema.get("type") == "object"
        and not prop_schema.get("properties")
        and prop_schema.get("additionalProperties") is not False
    )


class PermissiveInputSchemaRule(SecurityRule):
    """Detect overly permissive tool input schemas that broaden the attack surface."""

    metadata = RuleMetadata(
        rule_id="IQ-002",
        version="1.0.0",
        title="Overly Permissive Tool Input Schema",
        category="permissive_schema",
        rationale=(
            "Broad input domains (unconstrained sensitive-sink strings, untyped "
            "parameters, or permitted additionalProperties) enlarge the surface for "
            "injection, path traversal, SSRF, and undocumented parameter smuggling."
        ),
        evidence_requirements=["tools[*].input_schema"],
        severity_criteria=(
            "MEDIUM (suspected_weakness) for unconstrained strings on sensitive-sink "
            "parameter names or untyped/freeform object parameters; LOW "
            "(suspected_weakness) when additionalProperties is true or omitted on "
            "parameterized object schemas."
        ),
        limitations=(
            "An unconstrained parameter schema is NOT proof of exploitability; the "
            "underlying server handler may enforce strict validation internally. "
            "Findings indicate expanded surface requiring code or behavioral review."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    )

    def _inspect_properties(
        self,
        tool_name: str,
        props: dict[str, Any],
        prefix: str,
        findings: list[Finding],
        *,
        depth: int = 0,
    ) -> None:
        if depth > 10:
            return
        meta = self.metadata
        for param_name in sorted(props.keys()):
            prop_schema = props[param_name]
            if not isinstance(prop_schema, dict):
                continue
            field_path = f"{prefix}.{param_name}"

            if _is_untyped_or_freeform_object(prop_schema):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool_name,
                            f"untyped_param:{field_path}",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool_name}' accepts an untyped or freeform object "
                            f"for parameter '{param_name}'"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool_name,
                            field=field_path,
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="freeform_parameter_schema",
                                location=f"tools.{tool_name}.{field_path}",
                                summary=(
                                    f"Parameter '{param_name}' defines no explicit property "
                                    "structure or value constraints."
                                ),
                            )
                        ],
                        security_implications=(
                            "Freeform or untyped parameters prevent client-side structural "
                            "validation and allow arbitrary nested payloads."
                        ),
                        recommended_remediation=(
                            "Define an explicit JSON Schema type, expected properties, "
                            "and 'additionalProperties': false for this parameter."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif _is_unconstrained_string(prop_schema) and _SENSITIVE_SINK_PARAM_RE.search(
                param_name
            ):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool_name,
                            f"unconstrained_sink:{field_path}",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool_name}' accepts an unconstrained string for "
                            f"sensitive-sink parameter '{param_name}'"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool_name,
                            field=field_path,
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="unconstrained_sink_string",
                                location=f"tools.{tool_name}.{field_path}",
                                summary=(
                                    f"String parameter '{param_name}' lacks enum, pattern, "
                                    "format, and maxLength constraints."
                                ),
                            )
                        ],
                        security_implications=(
                            "Parameters named like paths, URLs, queries, commands, or "
                            "recipients frequently flow into privileged sinks. Without "
                            "schema bounds, prompt-injected arguments may attempt traversal, "
                            "injection, or unintended egress."
                        ),
                        recommended_remediation=(
                            "Constrain this parameter using an allowlist ('enum'), strict "
                            "regular expression ('pattern'), standard 'format', and bounded "
                            "'maxLength', in addition to server-side validation."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif prop_schema.get("type") == "object" and isinstance(
                prop_schema.get("properties"), dict
            ):
                self._inspect_properties(
                    tool_name,
                    prop_schema["properties"],
                    f"{field_path}.properties",
                    findings,
                    depth=depth + 1,
                )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for tool in context.bundle.tools:
            schema = tool.input_schema
            if not isinstance(schema, dict) or schema.get("type") != "object":
                continue

            props = schema.get("properties")
            if not isinstance(props, dict):
                props = {}

            # 1. additionalProperties allowed or omitted on object schemas with properties
            add_props = schema.get("additionalProperties")
            if props and add_props is not False:
                state = "explicitly true" if add_props is True else "omitted (defaults to true)"
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "additional_properties"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' permits undocumented additionalProperties",
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema.additionalProperties",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="schema_additional_properties",
                                location=f"tools.{tool.name}.inputSchema.additionalProperties",
                                summary=f"additionalProperties is {state}.",
                            )
                        ],
                        security_implications=(
                            "Undocumented parameters can be accepted by clients and forwarded "
                            "to backend handlers, enabling parameter smuggling or mass-assignment "
                            "bugs if the server does not strictly strip unknown fields."
                        ),
                        recommended_remediation=(
                            "Set 'additionalProperties': false on inputSchema unless dynamic "
                            "keys are explicitly required and validated."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 2. Recursively inspect top-level and nested object properties
            self._inspect_properties(tool.name, props, "inputSchema.properties", findings)

        return findings
