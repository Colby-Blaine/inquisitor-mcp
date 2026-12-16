"""External security evidence ingestion and correlation contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from capispect import (
    ASSURANCE_DISCLAIMER,
    CORRELATION_REPORT_SCHEMA_VERSION,
    EXTERNAL_EVIDENCE_SCHEMA_VERSION,
    __version__,
)
from capispect.models.finding import EpistemicClass, Severity, VerificationStatus


class ExternalSourceFormat(StrEnum):
    """Supported external scanner or testing output formats."""

    SARIF_2_1_0 = "sarif_2_1_0"
    MCPRADAR_JSON = "mcpradar_json"
    CISCO_MCP_SCANNER_JSON = "cisco_mcp_scanner_json"
    MCP_AEGIS_JSON = "mcp_aegis_json"


class ExternalObservation(BaseModel):
    """Single normalized external observation preserving full source provenance.

    Epistemic invariant: imported observations are NEVER automatically promoted
    to ``confirmed_violation``; they remain externally reported observations
    (``suspected_weakness``, ``informational``, or ``indeterminate``) with
    ``verification_status = unverified`` until independently confirmed.
    """

    model_config = ConfigDict(extra="forbid")

    observation_id: str
    source_tool: str
    source_tool_version: str | None = None
    source_format: ExternalSourceFormat
    original_finding_id: str | None = None
    original_rule_id: str
    original_severity: str
    original_classification: str | None = None
    normalized_severity: Severity
    epistemic_class: EpistemicClass = EpistemicClass.SUSPECTED_WEAKNESS
    verification_status: VerificationStatus = VerificationStatus.NEEDS_REVIEW
    assessed_at: str | None = None
    assessment_scope: str
    target_id: str
    component_name: str
    component_type: str = "tool"
    title: str
    message: str
    evidence_refs: list[str] = Field(default_factory=list)
    normalization_notes: list[str] = Field(default_factory=list)


class ExternalEvidenceBundle(BaseModel):
    """Versioned container for ingested external scanner or test observations."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = EXTERNAL_EVIDENCE_SCHEMA_VERSION
    capispect_version: str = __version__
    ingested_at: str
    source_tool: str
    source_tool_version: str | None = None
    source_format: ExternalSourceFormat
    source_content_sha256: str
    assessment_scope: str
    coverage_limitations: list[str] = Field(default_factory=list)
    observations: list[ExternalObservation] = Field(default_factory=list)
    unsupported_fields_ignored: list[str] = Field(default_factory=list)
    duplicate_count: int = 0
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


class CorrelationRelation(StrEnum):
    """Explicit epistemic relation between native and external evidence."""

    CORROBORATING = "corroborating"
    CONTRADICTORY = "contradictory"
    DUPLICATE = "duplicate"
    INDEPENDENT = "independent"
    UNRESOLVED_IDENTITY = "unresolved_identity"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class CorrelatedEvidenceGroup(BaseModel):
    """Single correlated evidence group preserving original findings separately."""

    model_config = ConfigDict(extra="forbid")

    group_id: str
    relation: CorrelationRelation
    target_id: str
    component_name: str
    agent_roles: list[str] = Field(default_factory=list)
    trust_domain: str = "unspecified"
    graph_node_ids: list[str] = Field(default_factory=list)
    native_finding_ids: list[str] = Field(default_factory=list)
    external_observation_ids: list[str] = Field(default_factory=list)
    preserved_native_severities: list[str] = Field(default_factory=list)
    preserved_external_severities: list[str] = Field(default_factory=list)
    rationale: str


class CorrelationSummary(BaseModel):
    """Aggregate counts for an evidence correlation report."""

    model_config = ConfigDict(extra="forbid")

    total_native_findings: int = 0
    total_external_observations: int = 0
    by_relation: dict[str, int] = Field(default_factory=dict)


class EvidenceCorrelationReport(BaseModel):
    """Versioned multi-scanner evidence correlation artifact."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CORRELATION_REPORT_SCHEMA_VERSION
    capispect_version: str = __version__
    generated_at: str
    native_target_ids: list[str] = Field(default_factory=list)
    external_sources: list[str] = Field(default_factory=list)
    groups: list[CorrelatedEvidenceGroup] = Field(default_factory=list)
    summary: CorrelationSummary = Field(default_factory=CorrelationSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER
