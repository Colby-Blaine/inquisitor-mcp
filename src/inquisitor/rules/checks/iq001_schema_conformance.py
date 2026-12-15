"""IQ-001: Tool JSON Schema structural conformance and MCP schema validity."""

from __future__ import annotations

from typing import Any

import jsonschema
from jsonschema import Draft7Validator, Draft202012Validator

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
    REF_MCP_SPEC,
    REF_OWASP_AISVS,
    RuleContext,
    RuleMetadata,
    SecurityRule,
)

_KNOWN_VALIDATORS: dict[str, type[Draft202012Validator] | type[Draft7Validator]] = {
    "https://json-schema.org/draft/2020-12/schema": Draft202012Validator,
    "http://json-schema.org/draft-07/schema#": Draft7Validator,
    "https://json-schema.org/draft-07/schema#": Draft7Validator,
    "http://json-schema.org/draft-07/schema": Draft7Validator,
}


def _find_remote_refs(schema: dict[str, Any], *, max_depth: int = 24) -> list[str]:
    """Iteratively find any remote http(s):// $ref URIs that must not be resolved offline."""
    found: list[str] = []
    stack: list[tuple[Any, int]] = [(schema, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(node, dict):
            ref_val = node.get("$ref")
            if isinstance(ref_val, str) and ref_val.lower().startswith(("http://", "https://")):
                found.append(ref_val)
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return sorted(set(found))


def _validate_meta_schema(schema: dict[str, Any]) -> tuple[str | None, str | None]:
    """Validate schema against its declared or default JSON Schema meta-schema.

    Returns ``(error_message, indeterminate_reason)``.
    """
    declared = schema.get("$schema")
    if isinstance(declared, str) and declared not in _KNOWN_VALIDATORS:
        return None, f"Unrecognized $schema dialect '{declared}' cannot be verified offline."

    validator_cls = (
        _KNOWN_VALIDATORS[declared] if isinstance(declared, str) else Draft202012Validator
    )
    try:
        validator_cls.check_schema(schema)
    except jsonschema.SchemaError as exc:
        return exc.message, None
    return None, None


class ToolSchemaConformanceRule(SecurityRule):
    """Verify that tool inputSchema and outputSchema conform to MCP and JSON Schema rules."""

    metadata = RuleMetadata(
        rule_id="IQ-001",
        version="1.0.0",
        title="Tool Schema Conformance",
        category="schema_conformance",
        rationale=(
            "MCP requires every tool inputSchema to be a valid JSON Schema object "
            "(type: 'object'). Malformed schemas or broken 'required' references "
            "cause validation differentials across MCP clients and undermine "
            "parameter guardrails."
        ),
        evidence_requirements=[
            "tools[*].input_schema",
            "tools[*].output_schema (when declared)",
        ],
        severity_criteria=(
            "HIGH (confirmed_violation) when inputSchema is missing, non-object, or "
            "invalid JSON Schema; MEDIUM (confirmed_violation) when required keys are "
            "undefined in properties or outputSchema is invalid; INFO (indeterminate) "
            "for unrecognized external $schema dialects."
        ),
        limitations=(
            "Validates JSON Schema syntax and MCP object-root conformance only; does "
            "not verify whether the MCP server actually enforces the schema at runtime."
        ),
        references=[REF_MCP_SPEC, REF_OWASP_AISVS],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for tool in context.bundle.tools:
            if tool.input_schema is None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "missing_input_schema"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' is missing an inputSchema",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="schema_absence",
                                location=f"tools.{tool.name}.inputSchema",
                                summary="Tool declaration omitted required inputSchema object.",
                            )
                        ],
                        security_implications=(
                            "Clients cannot validate arguments before invoking the tool, "
                            "allowing arbitrary parameter injection."
                        ),
                        recommended_remediation=(
                            "Define an explicit JSON Schema with type='object', named "
                            "properties, strict constraints, and additionalProperties=false."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
                continue

            schema = tool.input_schema
            if schema.get("type") != "object":
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "non_object_root"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' inputSchema root type is not 'object'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema.type",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="schema_root_type",
                                location=f"tools.{tool.name}.inputSchema.type",
                                summary=f"Expected 'object', observed {schema.get('type')!r}.",
                            )
                        ],
                        security_implications=(
                            "Non-object root input schemas violate the MCP specification and "
                            "may cause clients to skip structured parameter validation."
                        ),
                        recommended_remediation=(
                            "Set inputSchema.type to 'object' and model parameters under "
                            "'properties'."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            schema_err, indet_reason = _validate_meta_schema(schema)
            if schema_err is not None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "invalid_input_schema"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' has an invalid JSON Schema in inputSchema",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="json_schema_error",
                                location=f"tools.{tool.name}.inputSchema",
                                summary=schema_err,
                            )
                        ],
                        security_implications=(
                            "Invalid JSON Schema definitions cause inconsistent client validation "
                            "and may silently disable input constraints."
                        ),
                        recommended_remediation=(
                            "Fix the schema so it validates cleanly against JSON Schema "
                            "Draft 2020-12 or Draft-07."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif indet_reason is not None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "unknown_input_dialect"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' uses an unverifiable inputSchema dialect",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema.$schema",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="unknown_schema_dialect",
                                location=f"tools.{tool.name}.inputSchema.$schema",
                                summary=indet_reason,
                            )
                        ],
                        security_implications=(
                            "Schema validity could not be confirmed offline against a standard "
                            "JSON Schema meta-schema."
                        ),
                        recommended_remediation=(
                            "Use standard JSON Schema Draft 2020-12 or Draft-07 dialects."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # Flag remote http(s):// $ref URIs as explicit INDETERMINATE (never resolved offline)
            remote_refs = _find_remote_refs(schema)
            if remote_refs:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "remote_schema_ref"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' inputSchema contains external remote $ref URI(s)"
                        ),
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema.$ref",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="remote_schema_ref",
                                location=f"tools.{tool.name}.inputSchema",
                                summary=(
                                    "Remote $ref URIs are never fetched offline: "
                                    + ", ".join(remote_refs[:4])
                                ),
                            )
                        ],
                        security_implications=(
                            "External schema references cannot be validated offline and may "
                            "introduce runtime SSRF or dynamic schema-drift risks."
                        ),
                        recommended_remediation=(
                            "Inline all JSON Schema definitions locally with no remote $ref URIs."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # Check required references against declared properties
            props = schema.get("properties")
            req = schema.get("required")
            if isinstance(req, list) and isinstance(props, dict):
                missing_props = sorted(
                    key for key in req if isinstance(key, str) and key not in props
                )
                if missing_props:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TOOL,
                                tool.name,
                                "undefined_required_properties",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Tool '{tool.name}' requires properties absent from "
                                "inputSchema.properties"
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=tool.name,
                                field="inputSchema.required",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="undefined_required_keys",
                                    location=f"tools.{tool.name}.inputSchema.required",
                                    summary=(
                                        "Required keys not defined in properties: "
                                        + ", ".join(missing_props)
                                    ),
                                )
                            ],
                            security_implications=(
                                "Required parameters without property schemas accept arbitrary "
                                "untyped values."
                            ),
                            recommended_remediation=(
                                "Declare explicit property schemas for every required parameter."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

            # Validate optional outputSchema when supplied
            if tool.output_schema is not None:
                out_err, out_indet = _validate_meta_schema(tool.output_schema)
                if out_err is not None:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TOOL,
                                tool.name,
                                "invalid_output_schema",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=f"Tool '{tool.name}' has an invalid outputSchema",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=tool.name,
                                field="outputSchema",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="json_schema_error",
                                    location=f"tools.{tool.name}.outputSchema",
                                    summary=out_err,
                                )
                            ],
                            security_implications=(
                                "Invalid output schemas break structured response validation "
                                "by MCP clients."
                            ),
                            recommended_remediation=(
                                "Correct outputSchema to conform to JSON Schema Draft 2020-12."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                elif out_indet is not None:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TOOL,
                                tool.name,
                                "unknown_output_dialect",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=f"Tool '{tool.name}' uses an unverifiable outputSchema dialect",
                            severity=Severity.INFO,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.INDETERMINATE,
                            verification_status=VerificationStatus.INDETERMINATE,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=tool.name,
                                field="outputSchema.$schema",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="unknown_schema_dialect",
                                    location=f"tools.{tool.name}.outputSchema.$schema",
                                    summary=out_indet,
                                )
                            ],
                            security_implications=(
                                "Output schema conformance could not be verified offline."
                            ),
                            recommended_remediation=(
                                "Use a standard JSON Schema Draft 2020-12 or Draft-07 dialect."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

        return findings
