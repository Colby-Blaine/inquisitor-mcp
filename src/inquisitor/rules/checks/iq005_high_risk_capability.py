"""IQ-005: High-risk capability surface indicators."""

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

_EXECUTION_SURFACE_RE = re.compile(
    r"(^|[_\-\s])("
    r"shell|bash|powershell|cmd|exec|execute[_\-\s]command|run[_\-\s]command|run[_\-\s]shell|"
    r"eval|run[_\-\s]code|execute[_\-\s]code|raw[_\-\s]sql|execute[_\-\s]sql|"
    r"run[_\-\s][a-z0-9_\-\s]{0,20}sql|sql[_\-\s]query|system[_\-\s]exec"
    r")($|[_\-\s])",
    re.IGNORECASE,
)

_EGRESS_OR_FS_WRITE_RE = re.compile(
    r"(^|[_\-\s])("
    r"send_email|send_mail|webhook|http_request|fetch_url|upload|export_data|"
    r"write_file|delete_file|modify_file|overwrite_file|sync_external"
    r")($|[_\-\s])",
    re.IGNORECASE,
)


def _has_enum_constrained_primary_param(input_schema: dict[str, Any] | None) -> bool:
    """Return True if all string properties in inputSchema are enum/const allowlisted."""
    if not isinstance(input_schema, dict):
        return False
    props = input_schema.get("properties")
    if not isinstance(props, dict) or not props:
        return False
    string_props = [p for p in props.values() if isinstance(p, dict) and p.get("type") == "string"]
    if not string_props:
        return False
    return all("enum" in p or "const" in p for p in string_props)


class HighRiskCapabilityRule(SecurityRule):
    """Surface tools exposing high-impact execution, SQL, filesystem write, or egress sinks."""

    metadata = RuleMetadata(
        rule_id="IQ-005",
        version="1.0.0",
        title="High-Risk Capability Surface Indicator",
        category="high_risk_capability",
        rationale=(
            "Tools capable of arbitrary command/code/SQL execution, filesystem "
            "modification, or external data dispatch create severe confused-deputy "
            "and exfiltration blast radius when exposed to LLM agents without tight "
            "parameter allowlists."
        ),
        evidence_requirements=[
            "tools[*].name",
            "tools[*].description",
            "tools[*].input_schema",
            "tools[*].annotations",
        ],
        severity_criteria=(
            "HIGH (suspected_weakness) for unconstrained command/shell/code/raw-SQL "
            "execution tools; MEDIUM (suspected_weakness) for outbound network/email "
            "dispatch or filesystem write/delete tools without enum allowlisting."
        ),
        limitations=(
            "Assesses declared capability surface only; cannot verify backend "
            "sandboxing, parameterized query libraries, or egress firewall rules."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for tool in context.bundle.tools:
            if _has_enum_constrained_primary_param(tool.input_schema):
                continue

            exec_match = _EXECUTION_SURFACE_RE.search(tool.name) or _EXECUTION_SURFACE_RE.search(
                tool.description or ""
            )
            if exec_match is not None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "arbitrary_execution"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' exposes a high-risk execution surface",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="name",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="high_risk_execution_indicator",
                                location=f"tools.{tool.name}",
                                summary=(
                                    f"Matched execution surface indicator '{exec_match.group(2)}' "
                                    "without enum-restricted string arguments."
                                ),
                            )
                        ],
                        security_implications=(
                            "Arbitrary command, code, or raw SQL execution tools dramatically "
                            "amplify prompt-injection impact, turning indirect injection into "
                            "remote code execution or unauthorized data extraction."
                        ),
                        recommended_remediation=(
                            "Replace general-purpose execution tools with narrow, task-specific "
                            "operations using enum allowlists and server-side authorization."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
                continue

            egress_match = _EGRESS_OR_FS_WRITE_RE.search(tool.name)
            if egress_match is not None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "egress_or_fs_write"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' exposes an external egress or filesystem "
                            "write capability"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="name",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="high_risk_egress_indicator",
                                location=f"tools.{tool.name}",
                                summary=(
                                    f"Matched egress/write indicator '{egress_match.group(2)}' "
                                    "without enum-restricted string arguments."
                                ),
                            )
                        ],
                        security_implications=(
                            "Unrestricted outbound dispatch or filesystem write capabilities "
                            "can be abused as data exfiltration or persistence channels under "
                            "indirect prompt injection."
                        ),
                        recommended_remediation=(
                            "Restrict destinations/paths with strict allowlists, enforce "
                            "human-in-the-loop approval, and apply least-privilege scopes."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
