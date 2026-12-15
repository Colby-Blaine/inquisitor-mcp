"""Optional pluggable triage interfaces (zero-LLM default)."""

from inquisitor.triage.interface import (
    DeterministicNullTriageProvider,
    FindingTriageProvider,
    TriageAnnotation,
)

__all__ = [
    "DeterministicNullTriageProvider",
    "FindingTriageProvider",
    "TriageAnnotation",
]
