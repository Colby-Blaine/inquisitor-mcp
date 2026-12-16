"""Coverage-aware continuous security gate evaluator.

Schema contract: ``capispect.gate_result/v1``

Security invariant:
Distinguishes five explicit structured gate outcomes so missing evidence or
untrusted baselines can NEVER be mistaken for a passing security assessment:
- ``passed`` (exit 0)
- ``failed`` (exit 1) — actionable findings, regressions, or expired suppressions
- ``invalid`` (exit 2) — baseline integrity/authenticity/approval/rollback/freshness failure
- ``operational_error`` (exit 3)
- ``incomplete`` (exit 4) — required coverage evidence missing or uncollected
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from capispect import ASSURANCE_DISCLAIMER, GATE_RESULT_SCHEMA_VERSION, __version__
from capispect.baselines.governance import (
    BaselineAuthenticityResult,
    verify_baseline_authenticity,
)
from capispect.baselines.regression import compare_against_baseline
from capispect.baselines.signing import TrustedBaselineState, TrustRootConfig
from capispect.external import (
    CorrelationSummary,
    ExternalEvidenceBundle,
    correlate_evidence,
)
from capispect.models.baseline import SecurityBaseline
from capispect.models.evidence import EvidenceBundle, SurfaceStatus
from capispect.models.finding import EpistemicClass, Severity
from capispect.models.policy import AssessmentPolicy, RegressionPolicy
from capispect.models.report import RuleRunStatus
from capispect.policies.suppressions import (
    SuppressedFindingRecord,
    SuppressionManifest,
    evaluate_suppressions,
)
from capispect.rules import run_assessment


class GateState(StrEnum):
    """Structured continuous assurance gate outcome."""

    PASSED = "passed"
    FAILED = "failed"
    INCOMPLETE = "incomplete"
    INVALID = "invalid"
    OPERATIONAL_ERROR = "operational_error"


GATE_EXIT_CODES: dict[GateState, int] = {
    GateState.PASSED: 0,
    GateState.FAILED: 1,
    GateState.INVALID: 2,
    GateState.OPERATIONAL_ERROR: 3,
    GateState.INCOMPLETE: 4,
}


class GatePolicy(BaseModel):
    """Configurable coverage, authenticity, severity, and suppression gate policy."""

    model_config = ConfigDict(extra="forbid")

    fail_on_severity: Severity = Severity.HIGH
    require_tools_collected: bool = True
    require_resources_collected: bool = False
    require_protocol_version: bool = True
    require_transport_metadata: bool = True
    require_zero_indeterminate: bool = False
    required_rules_executed: list[str] = Field(default_factory=list)
    require_approved_baseline: bool = False
    require_external_baseline_digest: bool = False
    require_baseline_signature: bool = False
    require_trusted_state: bool = False
    min_baseline_sequence: int = Field(default=1, ge=1)
    max_baseline_age_days: int | None = Field(default=None, ge=1)
    fail_on_regression: bool = True
    fail_on_expired_suppressions: bool = True


class CoverageCheckItem(BaseModel):
    """Single assessment coverage requirement evaluation."""

    model_config = ConfigDict(extra="forbid")

    requirement: str
    satisfied: bool
    detail: str


class GateEvaluationResult(BaseModel):
    """Versioned continuous assurance gate decision artifact."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = GATE_RESULT_SCHEMA_VERSION
    inquisitor_version: str = __version__
    evaluated_at: str
    target_id: str
    state: GateState
    exit_code: int
    evidence_fingerprint: str
    coverage_checks: list[CoverageCheckItem] = Field(default_factory=list)
    baseline_authenticity: BaselineAuthenticityResult | None = None
    active_findings_count: int = 0
    actionable_findings_exceeding_threshold: int = 0
    indeterminate_findings_count: int = 0
    suppressed_findings: list[SuppressedFindingRecord] = Field(default_factory=list)
    expired_suppression_ids: list[str] = Field(default_factory=list)
    regression_policy_passed: bool | None = None
    external_evidence_summary: CorrelationSummary | None = None
    reasons: list[str] = Field(default_factory=list)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def evaluate_security_gate(
    bundle: EvidenceBundle,
    *,
    gate_policy: GatePolicy | None = None,
    assessment_policy: AssessmentPolicy | None = None,
    regression_policy: RegressionPolicy | None = None,
    baseline: SecurityBaseline | None = None,
    expected_baseline_digest: str | None = None,
    trust_root: TrustRootConfig | None = None,
    trusted_state: TrustedBaselineState | None = None,
    external_bundles: list[ExternalEvidenceBundle] | None = None,
    suppressions: SuppressionManifest | None = None,
    now: datetime | None = None,
) -> GateEvaluationResult:
    """Evaluate an MCP snapshot against coverage, authenticity, suppression, and severity gates."""
    gp = gate_policy or GatePolicy()
    report = run_assessment(bundle, policy=assessment_policy)
    ev = report.evidence
    reasons: list[str] = []

    # 1. Coverage verification
    cov_checks: list[CoverageCheckItem] = []
    if gp.require_tools_collected:
        ok = ev.collection_status.tools == SurfaceStatus.COLLECTED
        cov_checks.append(
            CoverageCheckItem(
                requirement="tools_surface_collected",
                satisfied=ok,
                detail=f"tools status={ev.collection_status.tools.value}",
            )
        )
    if gp.require_resources_collected:
        ok = ev.collection_status.resources in {
            SurfaceStatus.COLLECTED,
            SurfaceStatus.UNSUPPORTED,
        }
        cov_checks.append(
            CoverageCheckItem(
                requirement="resources_surface_checked",
                satisfied=ok,
                detail=f"resources status={ev.collection_status.resources.value}",
            )
        )
    if gp.require_protocol_version:
        ok = bool(ev.protocol_version and ev.protocol_version.strip())
        cov_checks.append(
            CoverageCheckItem(
                requirement="protocol_version_negotiated",
                satisfied=ok,
                detail=f"protocol_version={ev.protocol_version!r}",
            )
        )
    if gp.require_transport_metadata:
        ok = ev.transport is not None and ev.transport.transport_type.value != "unknown"
        cov_checks.append(
            CoverageCheckItem(
                requirement="transport_metadata_observed",
                satisfied=ok,
                detail=f"transport_type={ev.transport.transport_type.value}",
            )
        )
    executed_ids = {
        r.rule_id for r in report.rule_executions if r.status == RuleRunStatus.EXECUTED
    }
    for req_rule in gp.required_rules_executed:
        ok = req_rule in executed_ids
        cov_checks.append(
            CoverageCheckItem(
                requirement=f"rule_executed:{req_rule}",
                satisfied=ok,
                detail="executed" if ok else f"required rule {req_rule} did not execute",
            )
        )

    indet_count = sum(
        1 for f in report.findings if f.epistemic_class == EpistemicClass.INDETERMINATE
    )
    if gp.require_zero_indeterminate:
        ok = indet_count == 0
        cov_checks.append(
            CoverageCheckItem(
                requirement="zero_indeterminate_findings",
                satisfied=ok,
                detail=f"indeterminate_count={indet_count}",
            )
        )

    # 2. Baseline authenticity verification (when baseline provided or required)
    auth_res: BaselineAuthenticityResult | None = None
    invalid_gate = False
    if baseline is None and gp.require_approved_baseline:
        invalid_gate = True
        reasons.append("GatePolicy requires an approved baseline, but none was provided.")
    elif baseline is not None:
        if gp.require_external_baseline_digest and not expected_baseline_digest:
            invalid_gate = True
            reasons.append(
                "GatePolicy requires an externally supplied expected_baseline_digest "
                "for baseline authenticity verification."
            )
        auth_res = verify_baseline_authenticity(
            baseline,
            expected_digest=expected_baseline_digest,
            expected_policy=assessment_policy if baseline.policy_digest else None,
            trust_root=trust_root,
            trusted_state=trusted_state,
            require_signature=gp.require_baseline_signature,
            require_trusted_state=gp.require_trusted_state,
            min_sequence=gp.min_baseline_sequence,
            max_age_days=gp.max_baseline_age_days,
            require_approved=gp.require_approved_baseline,
            now=now,
        )
        if not auth_res.valid:
            invalid_gate = True
            reasons.extend(auth_res.reasons)

    # 3. Suppression governance
    sup_eval = evaluate_suppressions(
        report.findings,
        suppressions,
        target_id=ev.target_id,
        baseline_fingerprint=baseline.baseline_fingerprint if baseline else None,
        now=now,
    )
    if sup_eval.invalid_suppression_reasons:
        invalid_gate = True
        reasons.extend(sup_eval.invalid_suppression_reasons)

    # 4. Findings threshold check (strictly on active, non-indeterminate findings)
    exceeding = [
        f
        for f in sup_eval.active_findings
        if f.epistemic_class != EpistemicClass.INDETERMINATE
        and f.severity.rank >= gp.fail_on_severity.rank
    ]

    # 5. Baseline regression evaluation
    reg_passed: bool | None = None
    if baseline is not None and not invalid_gate:
        comp = compare_against_baseline(
            baseline,
            ev,
            regression_policy=regression_policy,
            assessment_policy=assessment_policy,
        )
        reg_passed = comp.summary.policy_passed
        if gp.fail_on_regression and not reg_passed:
            for v in comp.policy_violations:
                reasons.append(f"Regression violation ({v.policy_rule}): {v.message}")

    # 5b. External evidence correlation (informational/corroborative only;
    #     imported data never controls policies, approvals, or suppressions)
    ext_summary: CorrelationSummary | None = None
    if external_bundles:
        corr = correlate_evidence([report], external_bundles)
        ext_summary = corr.summary

    # 6. Determine final structured GateState (priority: INVALID > INCOMPLETE > FAILED > PASSED)
    coverage_failed = [c for c in cov_checks if not c.satisfied]
    for c in coverage_failed:
        reasons.append(f"Coverage gap ({c.requirement}): {c.detail}")

    failed_gate = False
    if exceeding:
        failed_gate = True
        reasons.append(
            f"{len(exceeding)} active finding(s) met or exceeded fail_on_severity "
            f"'{gp.fail_on_severity.value}'."
        )
    if gp.fail_on_expired_suppressions and sup_eval.expired_suppression_ids:
        failed_gate = True
        reasons.append(
            f"Expired suppression(s) detected: {', '.join(sup_eval.expired_suppression_ids)}."
        )
    if gp.fail_on_regression and reg_passed is False:
        failed_gate = True

    if invalid_gate:
        state = GateState.INVALID
    elif coverage_failed:
        state = GateState.INCOMPLETE
    elif failed_gate:
        state = GateState.FAILED
    else:
        state = GateState.PASSED

    return GateEvaluationResult(
        evaluated_at=(now or datetime.now(UTC)).isoformat(),
        target_id=ev.target_id,
        state=state,
        exit_code=GATE_EXIT_CODES[state],
        evidence_fingerprint=report.evidence_fingerprint,
        coverage_checks=cov_checks,
        baseline_authenticity=auth_res,
        active_findings_count=len(sup_eval.active_findings),
        actionable_findings_exceeding_threshold=len(exceeding),
        indeterminate_findings_count=indet_count,
        suppressed_findings=sup_eval.suppressed_findings,
        expired_suppression_ids=sup_eval.expired_suppression_ids,
        regression_policy_passed=reg_passed,
        external_evidence_summary=ext_summary,
        reasons=reasons,
    )
