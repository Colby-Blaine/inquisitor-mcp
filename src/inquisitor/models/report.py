"""Assessment report and rule execution telemetry models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import (
    ASSESSMENT_SCHEMA_VERSION,
    ASSURANCE_DISCLAIMER,
    FINGERPRINT_ALGORITHM,
    __version__,
)
from inquisitor.models.evidence import CollectionMode, EvidenceBundle
from inquisitor.models.finding import Finding


class RuleRunStatus(StrEnum):
    """Execution outcome of an individual security rule."""

    EXECUTED = "executed"
    SKIPPED = "skipped"
    ERROR = "error"


class RuleExecutionRecord(BaseModel):
    """Per-rule execution telemetry for auditability and benchmarking."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    rule_version: str
    status: RuleRunStatus
    finding_count: int = 0
    duration_ms: float = 0.0
    notes: str | None = None


class SummaryCounts(BaseModel):
    """Aggregated inventory and finding counts."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_epistemic_class: dict[str, int] = Field(default_factory=dict)
    by_verification_status: dict[str, int] = Field(default_factory=dict)
    tool_count: int = 0
    resource_count: int = 0
    resource_template_count: int = 0
    prompt_count: int = 0
    indeterminate_count: int = 0


class AssessmentReport(BaseModel):
    """Top-level, versioned assessment artifact produced by INQUISITOR."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = ASSESSMENT_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    target_id: str
    collection_mode: CollectionMode
    evidence_fingerprint: str
    fingerprint_algorithm: str = FINGERPRINT_ALGORITHM
    policy_name: str | None = None
    evidence: EvidenceBundle
    findings: list[Finding] = Field(default_factory=list)
    rule_executions: list[RuleExecutionRecord] = Field(default_factory=list)
    summary: SummaryCounts = Field(default_factory=SummaryCounts)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER
