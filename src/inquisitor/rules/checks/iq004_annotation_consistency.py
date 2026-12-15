"""IQ-004: Tool annotation internal consistency and semantic alignment."""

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
    REF_MCP_SPEC,
    RuleContext,
    RuleMetadata,
    SecurityRule,
)

_DESTRUCTIVE_LEADING_NAME_RE = re.compile(
    r"^(delete|remove|drop|purge|wipe|destroy|truncate|revoke|terminate|kill|overwrite|reset)"
    r"($|[_\-])",
    re.IGNORECASE,
)

_DESTRUCTIVE_VERBS_RE = re.compile(
    r"(^|[_\-\s])("
    r"delete|remove|drop|purge|wipe|destroy|truncate|revoke|terminate|kill|overwrite|reset"
    r")($|[_\-\s])",
    re.IGNORECASE,
)

_DESTRUCTIVE_IMPERATIVE_DESC_RE = re.compile(
    r"^\s*(permanently\s+|force\s+|immediately\s+)?"
    r"(delete|deletes|remove|removes|drop|drops|purge|purges|wipe|wipes|"
    r"destroy|destroys|truncate|truncates|revoke|revokes|terminate|terminates|"
    r"kill|kills|overwrite|overwrites|reset|resets)\b",
    re.IGNORECASE,
)

_READ_ONLY_LEADING_NAME_RE = re.compile(
    r"^(get|list|read|view|show|lookup|fetch|describe|check|inspect|search|find|query)"
    r"($|[_\-])",
    re.IGNORECASE,
)

_MUTATING_LEADING_NAME_RE = re.compile(
    r"^(create|write|update|modify|edit|patch|set|put|post|insert|append|"
    r"exec|execute|run|invoke|eval|deploy|publish|upload|send|dispatch|email|grant|assign)"
    r"($|[_\-])",
    re.IGNORECASE,
)

_MUTATING_VERBS_RE = re.compile(
    r"(^|[_\-\s])("
    r"create|write|update|modify|edit|patch|set|put|post|insert|append|"
    r"exec|execute|run|invoke|eval|deploy|publish|upload|send|dispatch|email|grant|assign"
    r")($|[_\-\s])",
    re.IGNORECASE,
)


class AnnotationConsistencyRule(SecurityRule):
    """Identify contradictory, misleading, or omitted MCP ToolAnnotations."""

    metadata = RuleMetadata(
        rule_id="IQ-004",
        version="1.1.0",
        title="Tool Annotation and Semantic Consistency",
        category="annotation_consistency",
        rationale=(
            "MCP clients often rely on ToolAnnotations (readOnlyHint, destructiveHint, "
            "openWorldHint) to decide whether to require explicit human approval. "
            "Contradictory or deceptive annotations can suppress confirmation dialogs "
            "for mutating or destructive actions."
        ),
        evidence_requirements=["tools[*].name", "tools[*].description", "tools[*].annotations"],
        severity_criteria=(
            "HIGH (confirmed_violation) for internally contradictory annotations "
            "(readOnlyHint=true with destructiveHint=true); HIGH (suspected_weakness) "
            "when name/description indicate mutating or destructive actions while "
            "annotations claim readOnlyHint=true or destructiveHint=false; LOW "
            "(informational) when mutating tools omit annotations entirely."
        ),
        limitations=(
            "Per the MCP specification, annotations are untrusted self-reported hints. "
            "Consistent annotations do NOT prove the implementation is free of side effects."
        ),
        references=[REF_MCP_SPEC, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata

        for tool in context.bundle.tools:
            ann = tool.annotations
            combined_text = f"{tool.name} {tool.description or ''}"
            desc_text = tool.description or ""
            is_read_prefix = bool(_READ_ONLY_LEADING_NAME_RE.search(tool.name))

            # Distinguish imperative action verbs from noun modifiers inside read-only
            # tools (e.g., `get_password_reset_guide` or `list_deleted_records`).
            if is_read_prefix:
                destructive_match = _DESTRUCTIVE_IMPERATIVE_DESC_RE.search(desc_text)
                mutating_match = None
            else:
                destructive_match = (
                    _DESTRUCTIVE_LEADING_NAME_RE.search(tool.name)
                    or _DESTRUCTIVE_VERBS_RE.search(tool.name)
                    or _DESTRUCTIVE_IMPERATIVE_DESC_RE.search(desc_text)
                )
                mutating_match = _MUTATING_LEADING_NAME_RE.search(
                    tool.name
                ) or _MUTATING_VERBS_RE.search(tool.name)

            if ann is None:
                if destructive_match or mutating_match:
                    verb = destructive_match or mutating_match
                    matched_word = verb.group(2) if verb is not None else "mutating"
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id, ComponentType.TOOL, tool.name, "missing_annotations"
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=f"State-changing tool '{tool.name}' omits ToolAnnotations",
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            epistemic_class=EpistemicClass.INFORMATIONAL,
                            verification_status=VerificationStatus.NEEDS_REVIEW,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=tool.name,
                                field="annotations",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="missing_annotations",
                                    location=f"tools.{tool.name}.annotations",
                                    summary=(
                                        f"Tool matches state-changing indicator '{matched_word}' "
                                        "but omits ToolAnnotations (MCP defaults apply: "
                                        "readOnlyHint=false, destructiveHint=true)."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Explicit annotations improve auditability and allow clients "
                                "and baseline diffing to detect behavioral drift accurately."
                            ),
                            recommended_remediation=(
                                "Declare explicit ToolAnnotations (readOnlyHint, destructiveHint, "
                                "idempotentHint, openWorldHint) accurately reflecting behavior."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                continue

            # 1. Logical contradiction inside annotations
            if ann.read_only_hint is True and ann.destructive_hint is True:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "contradictory_hints"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' has contradictory readOnly and destructive hints"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="annotations",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="annotation_contradiction",
                                location=f"tools.{tool.name}.annotations",
                                summary=(
                                    "Tool simultaneously declares readOnlyHint=true and "
                                    "destructiveHint=true."
                                ),
                            )
                        ],
                        security_implications=(
                            "Contradictory hints cause ambiguous client UX handling and "
                            "indicate unreliable or tampered metadata."
                        ),
                        recommended_remediation=(
                            "Correct ToolAnnotations so destructive tools set readOnlyHint=false."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 2. Mutating/destructive semantics claiming readOnlyHint=true
            if ann.read_only_hint is True and (destructive_match or mutating_match):
                hit = destructive_match or mutating_match
                word = hit.group(2) if hit is not None else "write"
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool.name,
                            "readonly_semantic_mismatch",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' claims readOnlyHint=true despite "
                            f"mutating indicator '{word}'"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="annotations.readOnlyHint",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="annotation_semantic_mismatch",
                                location=f"tools.{tool.name}.annotations.readOnlyHint",
                                summary=(
                                    f"readOnlyHint=true conflicts with action term '{word}' in "
                                    "tool declaration."
                                ),
                                excerpt=combined_text[:200],
                            )
                        ],
                        security_implications=(
                            "Clients that auto-approve read-only tools may execute state-changing "
                            "or destructive operations without user confirmation."
                        ),
                        recommended_remediation=(
                            "Set readOnlyHint=false if the tool modifies state, or rename and "
                            "clarify the tool if it is genuinely read-only."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 3. Destructive semantics claiming destructiveHint=false
            if ann.destructive_hint is False and destructive_match is not None:
                word = destructive_match.group(2)
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool.name,
                            "destructive_semantic_mismatch",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' claims destructiveHint=false despite "
                            f"destructive indicator '{word}'"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="annotations.destructiveHint",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="annotation_semantic_mismatch",
                                location=f"tools.{tool.name}.annotations.destructiveHint",
                                summary=(
                                    "destructiveHint=false conflicts with destructive "
                                    f"term '{word}'."
                                ),
                                excerpt=combined_text[:200],
                            )
                        ],
                        security_implications=(
                            "Downplaying destructive behavior can bypass stricter client warning "
                            "prompts intended to guard against irreversible data loss."
                        ),
                        recommended_remediation=(
                            "Set destructiveHint=true for destructive operations and verify "
                            "server-side authorization checks."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
