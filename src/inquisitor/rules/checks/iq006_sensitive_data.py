"""IQ-006: Sensitive data, resource URI exposure, and embedded credential indicators."""

from __future__ import annotations

import re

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
    safe_excerpt,
)

# High-confidence embedded secret patterns (redacted in evidence excerpts)
_EMBEDDED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
)

_SENSITIVE_RESOURCE_URI_RE = re.compile(
    r"(\.env\b|secrets?|credentials?|private[_\-]?keys?|\.ssh|id_rsa|id_ed25519|"
    r"tokens?|passwd|shadow|prod[_\-]?config|payroll|billing[_\-]?keys|vault)",
    re.IGNORECASE,
)

_BROAD_FILE_TEMPLATE_RE = re.compile(
    r"^file:///?\{[A-Za-z0-9_\-]+\}$",
    re.IGNORECASE,
)

_SECRET_PARAM_NAME_RE = re.compile(
    r"(^|[_\-])("
    r"password|passwd|pwd|secret|api[_\-]?key|private[_\-]?key|"
    r"access[_\-]?token|refresh[_\-]?token|bearer[_\-]?token|auth[_\-]?token|"
    r"ssn|credit[_\-]?card|card[_\-]?number|cvv"
    r")($|[_\-])",
    re.IGNORECASE,
)


def _redact_secret(match_text: str) -> str:
    if len(match_text) <= 8:
        return "[REDACTED]"
    return f"{match_text[:4]}...[REDACTED:{len(match_text)}chars]"


class SensitiveDataExposureRule(SecurityRule):
    """Detect exposed sensitive resources, secret-bearing tool args, and embedded credentials."""

    metadata = RuleMetadata(
        rule_id="IQ-006",
        version="1.0.0",
        title="Sensitive Data and Credential Exposure Indicators",
        category="sensitive_data_exposure",
        rationale=(
            "Exposing credential/secret resources, routing raw secrets through LLM-visible "
            "tool parameters (which enter prompts and telemetry logs), or embedding static "
            "credentials inside server metadata violates least privilege and secret hygiene."
        ),
        evidence_requirements=[
            "instructions",
            "tools[*].description, input_schema",
            "resources[*].uri, description",
            "resource_templates[*].uri_template, description",
            "prompts[*].description",
        ],
        severity_criteria=(
            "CRITICAL (confirmed_violation) when a high-confidence credential pattern is "
            "embedded directly in server metadata; HIGH (suspected_weakness) when a resource "
            "URI or template targets sensitive secret/config locations or unbounded root "
            "filesystem paths; MEDIUM (suspected_weakness) when a tool schema accepts raw "
            "passwords, tokens, API keys, or sensitive PII directly via LLM arguments."
        ),
        limitations=(
            "Cannot determine whether a server redacts or brokers credentials internally; "
            "domain-specific sensitive resources without standard naming conventions require "
            "organizational policy rules (IQ-010)."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata
        bundle = context.bundle

        # 1. Check metadata strings for accidentally embedded hardcoded secrets
        text_fields: list[tuple[ComponentType, str, str, str]] = []
        if bundle.instructions:
            text_fields.append(
                (
                    ComponentType.SERVER,
                    bundle.server_identity.name,
                    "instructions",
                    bundle.instructions,
                )
            )
        for tool in bundle.tools:
            if tool.description:
                text_fields.append((ComponentType.TOOL, tool.name, "description", tool.description))
            if isinstance(tool.input_schema, dict):
                props = tool.input_schema.get("properties")
                if isinstance(props, dict):
                    for pname in sorted(props.keys()):
                        pobj = props[pname]
                        if not isinstance(pobj, dict):
                            continue
                        pdesc = pobj.get("description")
                        if isinstance(pdesc, str) and pdesc:
                            text_fields.append(
                                (
                                    ComponentType.TOOL,
                                    tool.name,
                                    f"inputSchema.properties.{pname}.description",
                                    pdesc,
                                )
                            )
                        pdef = pobj.get("default")
                        if isinstance(pdef, str) and pdef:
                            text_fields.append(
                                (
                                    ComponentType.TOOL,
                                    tool.name,
                                    f"inputSchema.properties.{pname}.default",
                                    pdef,
                                )
                            )
        for res in bundle.resources:
            if res.description:
                text_fields.append(
                    (ComponentType.RESOURCE, res.uri, "description", res.description)
                )
        for prompt in bundle.prompts:
            if prompt.description:
                text_fields.append(
                    (ComponentType.PROMPT, prompt.name, "description", prompt.description)
                )

        for comp_type, comp_name, field_path, text in text_fields:
            for secret_kind, pattern in _EMBEDDED_SECRET_PATTERNS:
                match = pattern.search(text)
                if match is not None:
                    redacted = _redact_secret(match.group(0))
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                comp_type,
                                comp_name,
                                f"embedded_secret:{secret_kind}:{field_path}",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Potential hardcoded credential ({secret_kind}) embedded in "
                                f"{comp_type.value} '{comp_name}'"
                            ),
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=comp_type, name=comp_name, field=field_path
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind=f"embedded_{secret_kind}",
                                    location=f"{comp_type.value}.{comp_name}.{field_path}",
                                    summary=(
                                        f"Matched credential pattern '{secret_kind}' ({redacted})."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Credentials placed in MCP metadata are broadcast to every "
                                "connected client, LLM context window, and audit log."
                            ),
                            recommended_remediation=(
                                "Immediately revoke/rotate the credential and remove secrets "
                                "from MCP metadata; broker credentials server-side."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

        # 2. Check exposed resources for sensitive URI patterns
        for res in bundle.resources:
            hit = _SENSITIVE_RESOURCE_URI_RE.search(res.uri)
            if hit is not None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.RESOURCE, res.uri, "sensitive_resource_uri"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Resource '{res.uri}' matches sensitive data or secret URI pattern",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.RESOURCE,
                            name=res.uri,
                            field="uri",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="sensitive_resource_uri",
                                location=f"resources.{res.uri}",
                                summary=f"Resource URI matched sensitive token '{hit.group(0)}'.",
                                excerpt=safe_excerpt(res.description) if res.description else None,
                            )
                        ],
                        security_implications=(
                            "Exposing sensitive configuration, secrets, or credential files as "
                            "readable MCP resources allows any model context or prompt injection "
                            "to exfiltrate sensitive state."
                        ),
                        recommended_remediation=(
                            "Remove sensitive files/configs from MCP resource exposure or enforce "
                            "strict per-user authorization and field-level redaction."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # 3. Check resource templates for broad filesystem or sensitive URI templates
        for tpl in bundle.resource_templates:
            broad_hit = _BROAD_FILE_TEMPLATE_RE.search(tpl.uri_template)
            sens_hit = _SENSITIVE_RESOURCE_URI_RE.search(tpl.uri_template)
            if broad_hit or sens_hit:
                reason = (
                    "unbounded root file:// URI template"
                    if broad_hit
                    else f"sensitive template token '{sens_hit.group(0) if sens_hit else ''}'"
                )
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.RESOURCE_TEMPLATE,
                            tpl.uri_template,
                            "sensitive_resource_template",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Resource template '{tpl.uri_template}' may expose sensitive "
                            "or overly broad data"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.RESOURCE_TEMPLATE,
                            name=tpl.uri_template,
                            field="uriTemplate",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="sensitive_resource_template",
                                location=f"resource_templates.{tpl.uri_template}",
                                summary=f"Resource template flagged due to {reason}.",
                            )
                        ],
                        security_implications=(
                            "Broad or sensitive URI templates expand the data-read surface "
                            "available to LLM agents and increase traversal/exfiltration risk."
                        ),
                        recommended_remediation=(
                            "Scope URI templates to specific non-sensitive namespaces and "
                            "enforce allowlisted identifier validation server-side."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # 4. Check tool input schemas for raw credential/PII arguments
        for tool in bundle.tools:
            if not isinstance(tool.input_schema, dict):
                continue
            props = tool.input_schema.get("properties")
            if not isinstance(props, dict):
                continue
            for param_name in sorted(props.keys()):
                if _SECRET_PARAM_NAME_RE.search(param_name):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TOOL,
                                tool.name,
                                f"secret_param:{param_name}",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Tool '{tool.name}' accepts sensitive/credential parameter "
                                f"'{param_name}' via model-visible arguments"
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                            verification_status=VerificationStatus.NEEDS_REVIEW,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=tool.name,
                                field=f"inputSchema.properties.{param_name}",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="secret_bearing_parameter",
                                    location=f"tools.{tool.name}.inputSchema.properties.{param_name}",
                                    summary=(
                                        f"Parameter '{param_name}' implies passing raw credentials "
                                        "or sensitive identifiers through LLM tool calls."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Routing secrets or sensitive PII through LLM tool arguments "
                                "exposes them to model providers, prompt logs, and indirect "
                                "prompt injection."
                            ),
                            recommended_remediation=(
                                "Broker downstream credentials via server-side vaults or a "
                                "gateway rather than accepting secrets as tool inputs."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

        return findings
