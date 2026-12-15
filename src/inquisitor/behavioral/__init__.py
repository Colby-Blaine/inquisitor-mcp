"""Controlled, explicitly opt-in behavioral verification for isolated MCP test targets."""

from inquisitor.behavioral.verifier import (
    BEHAVIORAL_RULES,
    BehavioralAuthorizationError,
    BehavioralVerificationReport,
    BehavioralVerificationSummary,
    ProbeOutcome,
    run_behavioral_verification,
)

__all__ = [
    "BEHAVIORAL_RULES",
    "BehavioralAuthorizationError",
    "BehavioralVerificationReport",
    "BehavioralVerificationSummary",
    "ProbeOutcome",
    "run_behavioral_verification",
]
