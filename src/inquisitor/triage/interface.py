"""Optional, strictly decoupled finding triage extension interface.

Architectural invariant:
Core INQUISITOR NEVER requires an LLM, GPU, or hosted API. This module defines
a read-only advisory protocol so future opt-in plugins can attach supplemental
triage notes to deterministic findings without ever mutating or suppressing
core findings.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict

from inquisitor.models.finding import Finding
from inquisitor.models.report import AssessmentReport


class TriageAnnotation(BaseModel):
    """Non-authoritative supplemental note produced by an optional triage plugin."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    provider_name: str
    advisory_summary: str
    suggested_priority: str | None = None
    disclaimer: str = (
        "Advisory triage annotation only; deterministic INQUISITOR findings remain "
        "the authoritative source of record."
    )


@runtime_checkable
class FindingTriageProvider(Protocol):
    """Protocol implemented by optional third-party or model-assisted triage plugins."""

    provider_name: str

    def annotate(
        self, report: AssessmentReport, findings: list[Finding]
    ) -> list[TriageAnnotation]:
        """Return supplemental annotations without mutating ``report`` or ``findings``."""
        ...


class DeterministicNullTriageProvider:
    """Default zero-LLM, zero-network no-op triage provider."""

    provider_name: str = "deterministic-null"

    def annotate(
        self, report: AssessmentReport, findings: list[Finding]
    ) -> list[TriageAnnotation]:
        del report, findings
        return []
