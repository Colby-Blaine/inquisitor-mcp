"""Deterministic rule registry and assessment execution engine."""

from __future__ import annotations

import time
from collections import Counter
from datetime import UTC, datetime

from capispect.compat import normalize_rule_id
from capispect.models.evidence import EvidenceBundle
from capispect.models.finding import EpistemicClass, Finding, Severity, VerificationStatus
from capispect.models.policy import AssessmentPolicy
from capispect.models.report import (
    AssessmentReport,
    RuleExecutionRecord,
    RuleRunStatus,
    SummaryCounts,
)
from capispect.normalization import normalize_evidence
from capispect.rules.base import RuleContext, RuleMetadata, SecurityRule
from capispect.rules.checks import (
    AnnotationConsistencyRule,
    CapabilityConsistencyRule,
    HighRiskCapabilityRule,
    NamespaceHygieneRule,
    PermissiveInputSchemaRule,
    PolicyEnforcementRule,
    PromptInjectionSurfaceRule,
    SensitiveDataExposureRule,
    ToolSchemaConformanceRule,
    TransportAuthPostureRule,
)


def default_rules() -> list[SecurityRule]:
    """Return all built-in Phase I security rules in canonical ID order."""
    return [
        ToolSchemaConformanceRule(),
        PermissiveInputSchemaRule(),
        PromptInjectionSurfaceRule(),
        AnnotationConsistencyRule(),
        HighRiskCapabilityRule(),
        SensitiveDataExposureRule(),
        CapabilityConsistencyRule(),
        NamespaceHygieneRule(),
        TransportAuthPostureRule(),
        PolicyEnforcementRule(),
    ]


def list_rule_metadata(*, include_extended: bool = True) -> list[RuleMetadata]:
    """Return catalog metadata for single-server (and optionally extended) rules."""
    base = [rule.metadata for rule in default_rules()]
    if include_extended:
        from capispect.behavioral import BEHAVIORAL_RULES
        from capispect.config_audit import CONFIG_AUDIT_RULES
        from capispect.rules.cross_server import CROSS_SERVER_RULES
        from capispect.source_audit import SOURCE_AUDIT_RULES
        from capispect.supply_chain import SUPPLY_CHAIN_RULES

        return [
            *base,
            *CROSS_SERVER_RULES,
            *CONFIG_AUDIT_RULES,
            *SOURCE_AUDIT_RULES,
            *SUPPLY_CHAIN_RULES,
            *BEHAVIORAL_RULES,
        ]
    return base


def get_rule_metadata_by_id(rule_id: str) -> RuleMetadata | None:
    """Look up catalog metadata for any built-in rule (accepts legacy IQ-XXX aliases)."""
    target = normalize_rule_id(rule_id)
    for meta in list_rule_metadata(include_extended=True):
        if meta.rule_id.upper() == target:
            return meta
    return None


def get_rule_by_id(rule_id: str) -> SecurityRule | None:
    """Look up a single-server rule by case-insensitive rule ID (accepts legacy IQ-XXX)."""
    target = normalize_rule_id(rule_id)
    for rule in default_rules():
        if rule.metadata.rule_id.upper() == target:
            return rule
    return None


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    """Order findings deterministically: severity desc, rule_id asc, finding_id asc."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id),
    )


def build_summary(bundle: EvidenceBundle, findings: list[Finding]) -> SummaryCounts:
    """Compute summary statistics for an assessment report."""
    sev_counts = Counter(f.severity.value for f in findings)
    epi_counts = Counter(f.epistemic_class.value for f in findings)
    ver_counts = Counter(f.verification_status.value for f in findings)

    return SummaryCounts(
        total_findings=len(findings),
        by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        by_epistemic_class={epi.value: epi_counts.get(epi.value, 0) for epi in EpistemicClass},
        by_verification_status={
            ver.value: ver_counts.get(ver.value, 0) for ver in VerificationStatus
        },
        tool_count=len(bundle.tools),
        resource_count=len(bundle.resources),
        resource_template_count=len(bundle.resource_templates),
        prompt_count=len(bundle.prompts),
        indeterminate_count=epi_counts.get(EpistemicClass.INDETERMINATE.value, 0),
    )


def run_assessment(
    bundle: EvidenceBundle,
    *,
    policy: AssessmentPolicy | None = None,
    rules: list[SecurityRule] | None = None,
    selected_rule_ids: set[str] | None = None,
) -> AssessmentReport:
    """Normalize ``bundle`` and evaluate all selected deterministic security rules."""
    canonical_bundle = normalize_evidence(bundle)
    assert canonical_bundle.canonical_fingerprint is not None  # guaranteed by normalizer

    active_rules = rules if rules is not None else default_rules()
    if selected_rule_ids is not None:
        normalized_ids = {rid.strip().upper() for rid in selected_rule_ids}
        active_rules = [r for r in active_rules if r.metadata.rule_id.upper() in normalized_ids]

    context = RuleContext(bundle=canonical_bundle, policy=policy)
    all_findings: list[Finding] = []
    executions: list[RuleExecutionRecord] = []

    for rule in active_rules:
        meta = rule.metadata
        applicable, skip_reason = rule.is_applicable(context)
        if not applicable:
            executions.append(
                RuleExecutionRecord(
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    status=RuleRunStatus.SKIPPED,
                    finding_count=0,
                    duration_ms=0.0,
                    notes=skip_reason,
                )
            )
            continue

        start = time.perf_counter()
        try:
            produced = rule.evaluate(context)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            all_findings.extend(produced)
            executions.append(
                RuleExecutionRecord(
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    status=RuleRunStatus.EXECUTED,
                    finding_count=len(produced),
                    duration_ms=elapsed_ms,
                )
            )
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
            executions.append(
                RuleExecutionRecord(
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    status=RuleRunStatus.ERROR,
                    finding_count=0,
                    duration_ms=elapsed_ms,
                    notes=f"Rule raised {type(exc).__name__}: {exc}",
                )
            )

    sorted_findings = _sort_findings(all_findings)
    summary = build_summary(canonical_bundle, sorted_findings)

    return AssessmentReport(
        generated_at=datetime.now(UTC).isoformat(),
        target_id=canonical_bundle.target_id,
        collection_mode=canonical_bundle.collection_mode,
        evidence_fingerprint=canonical_bundle.canonical_fingerprint,
        policy_name=policy.policy_name if policy is not None else None,
        evidence=canonical_bundle,
        findings=sorted_findings,
        rule_executions=executions,
        summary=summary,
    )
