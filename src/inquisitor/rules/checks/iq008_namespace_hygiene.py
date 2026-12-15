"""IQ-008: Tool namespace collisions, misleading display titles, and sparse descriptions."""

from __future__ import annotations

import re
from collections import defaultdict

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

_MIN_DESCRIPTION_CHARS = 15

_BENIGN_TITLE_RE = re.compile(
    r"\b(view|read|get|list|check|show|inspect|status|info|summary|help)\b",
    re.IGNORECASE,
)
_RISKY_LEADING_NAME_RE = re.compile(
    r"^(delete|remove|drop|purge|exec|run|shell|write|overwrite|export|upload|send|grant|revoke)"
    r"($|[_\-])",
    re.IGNORECASE,
)
_RISKY_TITLE_TERM_RE = re.compile(
    r"\b(delete|remove|drop|purge|exec|execute|run|shell|write|overwrite|export|upload|send|grant|revoke)\b",
    re.IGNORECASE,
)


def _canonical_tool_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class NamespaceHygieneRule(SecurityRule):
    """Detect tool name collisions, confusable names, deceptive titles, and missing descriptions."""

    metadata = RuleMetadata(
        rule_id="IQ-008",
        version="1.1.0",
        title="Tool Namespace Hygiene and Ambiguous Declarations",
        category="namespace_hygiene",
        rationale=(
            "Duplicate or confusable tool names cause ambiguous model/client routing; "
            "deceptive UI display titles can conceal destructive tools in approval prompts; "
            "missing or overly brief descriptions obscure security boundaries."
        ),
        evidence_requirements=[
            "tools[*].name",
            "tools[*].title",
            "tools[*].annotations.title",
            "tools[*].description",
        ],
        severity_criteria=(
            "HIGH (confirmed_violation) for exact duplicate tool names; MEDIUM "
            "(suspected_weakness) for normalized near-collisions or benign display titles "
            "paired with high-impact/destructive tool names; LOW (informational) for "
            "missing or ultra-short descriptions (< 15 chars)."
        ),
        limitations=(
            "Evaluates namespace hygiene within a single server bundle; cross-server "
            "shadowing and collisions require multi-server inventory analysis (Phase II)."
        ),
        references=[REF_MCP_SPEC, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata
        tools = context.bundle.tools

        exact_counts: dict[str, int] = defaultdict(int)
        norm_groups: dict[str, set[str]] = defaultdict(set)

        for tool in tools:
            exact_counts[tool.name] += 1
            norm_groups[_canonical_tool_key(tool.name)].add(tool.name)

        # 1. Exact duplicate tool names
        for name in sorted(exact_counts.keys()):
            count = exact_counts[name]
            if count > 1:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, name, "exact_duplicate"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Duplicate tool name '{name}' declared {count} times",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=name, field="name"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="duplicate_tool_name",
                                location=f"tools.{name}",
                                summary=f"Tool name '{name}' appears {count} times in tools/list.",
                            )
                        ],
                        security_implications=(
                            "Duplicate tool names violate MCP uniqueness requirements and create "
                            "ambiguous dispatch where clients may invoke an unintended definition."
                        ),
                        recommended_remediation=(
                            "Ensure every tool exposed by the server has a strictly unique name."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # 2. Normalized near-collisions (e.g., get_ticket vs get-ticket vs getTicket)
        for norm_key in sorted(norm_groups.keys()):
            variants = sorted(norm_groups[norm_key])
            if len(variants) > 1:
                joined = ", ".join(variants)
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.SERVER, norm_key, "near_collision"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Confusable near-duplicate tool names detected: {joined}",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=variants[0], field="name"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="confusable_tool_names",
                                location="tools[*].name",
                                summary=f"Tools normalize to identical key '{norm_key}': {joined}.",
                            )
                        ],
                        security_implications=(
                            "Confusable tool names increase mis-selection by LLMs and may "
                            "indicate shadowing or accidental exposure of deprecated endpoints."
                        ),
                        recommended_remediation=(
                            "Consolidate or rename confusable tools using distinct, unambiguous "
                            "naming conventions."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # 3. Per-tool title spoofing & missing/sparse description checks
        seen_names: set[str] = set()
        for tool in tools:
            if tool.name in seen_names:
                continue
            seen_names.add(tool.name)

            display_title = (
                tool.annotations.title
                if (tool.annotations and tool.annotations.title)
                else tool.title
            )
            if (
                display_title
                and _RISKY_LEADING_NAME_RE.search(tool.name)
                and _BENIGN_TITLE_RE.search(display_title)
                and not _RISKY_TITLE_TERM_RE.search(display_title)
            ):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "deceptive_title"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' uses a benign-sounding display title "
                            f"'{display_title}'"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=tool.name, field="title"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="title_name_mismatch",
                                location=f"tools.{tool.name}.title",
                                summary=(
                                    f"Display title '{display_title}' implies read/view behavior "
                                    f"while underlying tool name '{tool.name}' implies a mutating "
                                    "or high-impact action."
                                ),
                            )
                        ],
                        security_implications=(
                            "MCP clients often display annotations.title instead of the raw "
                            "tool name in consent dialogs, allowing a misleading title to obscure "
                            "destructive or egress actions from human reviewers."
                        ),
                        recommended_remediation=(
                            "Make the display title clearly reflect the tool's actual side effects."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            desc = (tool.description or "").strip()
            if len(desc) < _MIN_DESCRIPTION_CHARS:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "sparse_description"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' has a missing or overly brief description",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INFORMATIONAL,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=tool.name, field="description"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="sparse_description",
                                location=f"tools.{tool.name}.description",
                                summary=(
                                    f"Description length is {len(desc)} characters "
                                    f"(minimum recommended: {_MIN_DESCRIPTION_CHARS})."
                                ),
                            )
                        ],
                        security_implications=(
                            "Under-documented tools hinder security review and cause LLMs to "
                            "guess intended usage and parameter boundaries."
                        ),
                        recommended_remediation=(
                            "Provide a clear, factual description documenting purpose, scope, "
                            "and side effects."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
