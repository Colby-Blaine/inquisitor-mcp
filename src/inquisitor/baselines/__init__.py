"""Security baseline management and regression detection."""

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
    "BaselineIntegrityError",
    "compare_against_baseline",
    "compute_baseline_fingerprint",
    "create_baseline",
    "load_baseline_or_snapshot",
    "save_baseline",
    "verify_baseline_integrity",
]
