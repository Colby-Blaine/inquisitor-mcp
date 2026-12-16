"""Baseline lifecycle governance, approval binding, and authenticity verification.

Security distinctions explicitly enforced here:
- **Representation integrity:** Whether ``surface_fingerprint`` and
  ``baseline_fingerprint`` match the embedded evidence and findings.
- **Approval binding:** Whether ``lifecycle_status == approved`` and
  ``approval_digest`` matches the bound approver, timestamp, policy digest,
  and monotonic sequence number.
- **Authenticity / trust anchor:** A repository PR can freely edit a JSON file
  and recompute its own hashes; therefore, **authenticity** requires comparing
  the baseline against an independently retained ``expected_digest`` (for
  example from a protected Git reference, release manifest, or CI variable).
- **Rollback resistance & freshness:** Enforced via ``min_sequence`` and
  ``max_age_days``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, ConfigDict, Field

from capispect.baselines.manager import verify_baseline_integrity
from capispect.baselines.signing import (
    MAX_FUTURE_CLOCK_SKEW_SECONDS,
    TrustedBaselineState,
    TrustRootConfig,
    verify_baseline_signature,
    verify_trusted_state,
)
from capispect.models.baseline import BaselineStatus, SecurityBaseline
from capispect.models.policy import AssessmentPolicy
from capispect.normalization import compute_sha256


def compute_policy_digest(policy: AssessmentPolicy) -> str:
    """Compute canonical SHA-256 digest of an AssessmentPolicy."""
    return compute_sha256(policy.model_dump(mode="json"))


def compute_approval_digest(baseline: SecurityBaseline) -> str:
    """Compute canonical SHA-256 binding approval metadata to baseline identity."""
    return compute_sha256(
        {
            "baseline_id": baseline.baseline_id,
            "baseline_fingerprint": baseline.baseline_fingerprint,
            "baseline_sequence": baseline.baseline_sequence,
            "lifecycle_status": baseline.lifecycle_status.value,
            "approved_by": baseline.approved_by,
            "approved_at": baseline.approved_at,
            "policy_digest": baseline.policy_digest,
            "supersedes_baseline_fingerprint": baseline.supersedes_baseline_fingerprint,
        }
    )


def approve_baseline(
    baseline: SecurityBaseline,
    *,
    approved_by: str,
    policy: AssessmentPolicy | None = None,
    previous_baseline: SecurityBaseline | None = None,
    notes: str | None = None,
    approved_at: str | None = None,
) -> SecurityBaseline:
    """Transition a candidate baseline into an approved, monotonically sequenced baseline."""
    if not approved_by.strip():
        raise ValueError("approved_by must be a non-empty approver identifier.")
    if not verify_baseline_integrity(baseline):
        raise ValueError(
            "Cannot approve a baseline that fails representation integrity verification."
        )

    next_seq = 1
    supersedes_fp: str | None = baseline.supersedes_baseline_fingerprint
    if previous_baseline is not None:
        next_seq = previous_baseline.baseline_sequence + 1
        supersedes_fp = previous_baseline.baseline_fingerprint
    elif baseline.baseline_sequence > 1:
        next_seq = baseline.baseline_sequence

    policy_digest = (
        compute_policy_digest(policy) if policy is not None else baseline.policy_digest
    )
    updated = baseline.model_copy(
        update={
            "lifecycle_status": BaselineStatus.APPROVED,
            "baseline_sequence": next_seq,
            "approved_by": approved_by.strip(),
            "approved_at": approved_at or datetime.now(UTC).isoformat(),
            "policy_digest": policy_digest,
            "supersedes_baseline_fingerprint": supersedes_fp,
            "notes": notes if notes is not None else baseline.notes,
        }
    )
    return updated.model_copy(update={"approval_digest": compute_approval_digest(updated)})


def supersede_baseline(baseline: SecurityBaseline) -> SecurityBaseline:
    """Mark an existing baseline as superseded."""
    updated = baseline.model_copy(update={"lifecycle_status": BaselineStatus.SUPERSEDED})
    return updated.model_copy(update={"approval_digest": compute_approval_digest(updated)})


class BaselineAuthenticityResult(BaseModel):
    """Structured result separating integrity, approval, authenticity, and freshness checks."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    integrity_ok: bool
    approval_binding_ok: bool
    external_digest_checked: bool = False
    external_digest_ok: bool | None = None
    signature_checked: bool = False
    signature_ok: bool | None = None
    trusted_state_checked: bool = False
    policy_binding_ok: bool = True
    rollback_check_ok: bool = True
    freshness_ok: bool = True
    lifecycle_status: BaselineStatus
    baseline_sequence: int
    reasons: list[str] = Field(default_factory=list)


def _parse_iso(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def verify_baseline_authenticity(
    baseline: SecurityBaseline,
    *,
    expected_digest: str | None = None,
    expected_policy: AssessmentPolicy | None = None,
    trust_root: TrustRootConfig | None = None,
    trusted_state: TrustedBaselineState | None = None,
    require_signature: bool = False,
    require_trusted_state: bool = False,
    min_sequence: int = 1,
    max_age_days: int | None = None,
    require_approved: bool = True,
    now: datetime | None = None,
) -> BaselineAuthenticityResult:
    """Verify integrity, approval binding, Ed25519 signature, digest, and rollback state."""
    reasons: list[str] = []
    integrity_ok = verify_baseline_integrity(baseline)
    if not integrity_ok:
        reasons.append(
            "Representation integrity failed: embedded evidence/findings do not match fingerprints."
        )

    approval_ok = True
    if require_approved:
        if baseline.lifecycle_status != BaselineStatus.APPROVED:
            approval_ok = False
            reasons.append(
                f"Baseline lifecycle_status is '{baseline.lifecycle_status.value}', "
                "expected 'approved'."
            )
        if not baseline.approved_by:
            approval_ok = False
            reasons.append("Approved baseline is missing approved_by identity.")
        if baseline.approval_digest is None:
            approval_ok = False
            reasons.append("Approved baseline is missing approval_digest binding.")
        elif baseline.approval_digest != compute_approval_digest(baseline):
            approval_ok = False
            reasons.append(
                "Approval digest mismatch: approval metadata was modified after approval."
            )

    ext_checked = expected_digest is not None
    ext_ok: bool | None = None
    if expected_digest is not None:
        pin = expected_digest.strip().lower()
        matches_fp = baseline.baseline_fingerprint.lower() == pin
        matches_approval = (
            baseline.approval_digest is not None
            and baseline.approval_digest.lower() == pin
        )
        ext_ok = matches_fp or matches_approval
        if not ext_ok:
            reasons.append(
                "External authenticity pin mismatch: baseline does not match independently "
                "retained expected_digest (possible untrusted baseline modification)."
            )

    policy_ok = True
    if expected_policy is not None:
        exp_pol_digest = compute_policy_digest(expected_policy)
        if baseline.policy_digest != exp_pol_digest:
            policy_ok = False
            reasons.append(
                "Policy association mismatch: baseline was not approved under the active policy."
            )

    rollback_ok = baseline.baseline_sequence >= min_sequence
    if not rollback_ok:
        reasons.append(
            f"Potential baseline rollback detected: sequence {baseline.baseline_sequence} "
            f"< minimum required {min_sequence}."
        )

    freshness_ok = True
    ref_now = now or datetime.now(UTC)
    ref_ts = _parse_iso(baseline.approved_at or baseline.created_at)
    if ref_ts is not None and ref_ts - ref_now > timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        freshness_ok = False
        reasons.append(
            "Baseline timestamp is in the future beyond allowed clock skew."
        )
    if max_age_days is not None:
        if ref_ts is None:
            freshness_ok = False
            reasons.append("Unable to parse baseline timestamp for freshness verification.")
        elif ref_now - ref_ts > timedelta(days=max_age_days):
            freshness_ok = False
            reasons.append(
                f"Baseline is stale: older than maximum allowed {max_age_days} day(s)."
            )

    sig_checked = False
    sig_ok: bool | None = None
    must_verify_sig = require_signature or (
        trust_root is not None and (trust_root.require_signature or baseline.signature is not None)
    )
    if must_verify_sig:
        sig_checked = True
        if trust_root is None:
            sig_ok = False
            reasons.append("Signature verification required, but no TrustRootConfig was provided.")
        else:
            ok, sig_reasons = verify_baseline_signature(baseline, trust_root, now=ref_now)
            sig_ok = ok
            reasons.extend(sig_reasons)

    ts_checked = False
    if trusted_state is not None:
        ts_checked = True
        ts_rollback_ok, ts_fresh_ok, ts_reasons = verify_trusted_state(
            baseline, trusted_state, now=ref_now
        )
        rollback_ok = rollback_ok and ts_rollback_ok
        freshness_ok = freshness_ok and ts_fresh_ok
        reasons.extend(ts_reasons)
    elif require_trusted_state:
        ts_checked = True
        rollback_ok = False
        reasons.append(
            "Trusted external baseline state required for rollback resistance, but none provided."
        )

    all_ok = (
        integrity_ok
        and approval_ok
        and (ext_ok is not False)
        and (sig_ok is not False)
        and policy_ok
        and rollback_ok
        and freshness_ok
    )
    return BaselineAuthenticityResult(
        valid=all_ok,
        integrity_ok=integrity_ok,
        approval_binding_ok=approval_ok,
        external_digest_checked=ext_checked,
        external_digest_ok=ext_ok,
        signature_checked=sig_checked,
        signature_ok=sig_ok,
        trusted_state_checked=ts_checked,
        policy_binding_ok=policy_ok,
        rollback_check_ok=rollback_ok,
        freshness_ok=freshness_ok,
        lifecycle_status=baseline.lifecycle_status,
        baseline_sequence=baseline.baseline_sequence,
        reasons=reasons,
    )
