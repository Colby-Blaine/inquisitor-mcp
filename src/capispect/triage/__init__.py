"""Optional pluggable triage interfaces (zero-LLM default)."""

from capispect.triage.interface import (
    DeterministicNullTriageProvider,
    FindingTriageProvider,
    TriageAnnotation,
)

__all__ = [
    "DeterministicNullTriageProvider",
    "FindingTriageProvider",
    "TriageAnnotation",
]
