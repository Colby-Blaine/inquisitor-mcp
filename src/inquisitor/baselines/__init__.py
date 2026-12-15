"""Security baseline management, lifecycle governance, and regression detection."""

from inquisitor.baselines.governance import (
    BaselineAuthenticityResult,
    approve_baseline,
    compute_approval_digest,
    compute_policy_digest,
    supersede_baseline,
    verify_baseline_authenticity,
)
from inquisitor.baselines.manager import (
    BaselineIntegrityError,
    compute_baseline_fingerprint,
    create_baseline,
    load_baseline_or_snapshot,
    save_baseline,
    verify_baseline_integrity,
)
from inquisitor.baselines.regression import compare_against_baseline

__all__ = [
    "BaselineAuthenticityResult",
    "BaselineIntegrityError",
    "approve_baseline",
    "compare_against_baseline",
    "compute_approval_digest",
    "compute_baseline_fingerprint",
    "compute_policy_digest",
    "create_baseline",
    "load_baseline_or_snapshot",
    "save_baseline",
    "supersede_baseline",
    "verify_baseline_authenticity",
    "verify_baseline_integrity",
]
