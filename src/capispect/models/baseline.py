"""Security baseline and regression comparison models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from capispect import (
    ASSURANCE_DISCLAIMER,
    BASELINE_SCHEMA_VERSION,
    COMPARISON_SCHEMA_VERSION,
    FINGERPRINT_ALGORITHM,
)
from capispect.models.evidence import EvidenceBundle
from capispect.models.finding import Finding, Severity


class ChangeCategory(StrEnum):
    """Classification of security-relevant changes between a baseline and current capture."""

    SERVER_IDENTITY = "server_identity"
    PROTOCOL_VERSION = "protocol_version"
    SERVER_INSTRUCTIONS = "server_instructions"
    CAPABILITY_CHANGE = "capability_change"
    TOOL_ADDED = "tool_added"
    TOOL_REMOVED = "tool_removed"
    TOOL_DESCRIPTION_CHANGED = "tool_description_changed"
    TOOL_SCHEMA_EXPANDED = "tool_schema_expanded"
    TOOL_SCHEMA_CHANGED = "tool_schema_changed"
    TOOL_SCHEMA_TIGHTENED = "tool_schema_tightened"
    TOOL_ANNOTATION_WEAKENED = "tool_annotation_weakened"
    TOOL_ANNOTATION_CHANGED = "tool_annotation_changed"
    RESOURCE_ADDED = "resource_added"
    RESOURCE_REMOVED = "resource_removed"
    RESOURCE_MODIFIED = "resource_modified"
    RESOURCE_TEMPLATE_ADDED = "resource_template_added"
    RESOURCE_TEMPLATE_REMOVED = "resource_template_removed"
    RESOURCE_TEMPLATE_MODIFIED = "resource_template_modified"
    PROMPT_ADDED = "prompt_added"
    PROMPT_REMOVED = "prompt_removed"
    PROMPT_MODIFIED = "prompt_modified"
    FINDING_INTRODUCED = "finding_introduced"
    FINDING_RESOLVED = "finding_resolved"
    FINDING_ESCALATED = "finding_escalated"


class BaselineStatus(StrEnum):
    """Governance lifecycle state of a SecurityBaseline artifact."""

    CANDIDATE = "candidate"
    APPROVED = "approved"
    SUPERSEDED = "superseded"
    INVALID = "invalid"


class SignatureEnvelope(BaseModel):
    """Optional domain-separated Ed25519 signature binding a SecurityBaseline."""

    model_config = ConfigDict(extra="forbid")

    version: str = "ed25519-v1"
    domain: str = "capispect.signature.ed25519.v1"
    artifact_type: str = "security_baseline"
    schema_version: str = BASELINE_SCHEMA_VERSION
    key_id: str
    signer_identity: str
    signed_at: str
    expires_at: str | None = None
    payload_sha256: str
    signature_b64: str


class SecurityBaseline(BaseModel):
    """Versioned, deterministically fingerprinted security baseline for an MCP server."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = BASELINE_SCHEMA_VERSION
    baseline_id: str
    created_at: str
    lifecycle_status: BaselineStatus = BaselineStatus.CANDIDATE
    baseline_sequence: int = Field(default=1, ge=1)
    approved_by: str | None = None
    approved_at: str | None = None
    policy_digest: str | None = None
    supersedes_baseline_fingerprint: str | None = None
    approval_digest: str | None = None
    notes: str | None = None
    fingerprint_algorithm: str = FINGERPRINT_ALGORITHM
    surface_fingerprint: str
    baseline_fingerprint: str
    evidence: EvidenceBundle
    findings: list[Finding] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    signature: SignatureEnvelope | None = None
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


class ChangeItem(BaseModel):
    """Single structured difference detected during baseline comparison."""

    model_config = ConfigDict(extra="forbid")

    change_id: str
    category: ChangeCategory
    significance: Severity
    component_type: str
    component_name: str
    summary: str
    before: Any = None
    after: Any = None
    security_rationale: str
    indeterminate_details: str | None = None


class RegressionPolicyViolation(BaseModel):
    """Violation of a configured RegressionPolicy rule."""

    model_config = ConfigDict(extra="forbid")

    policy_rule: str
    message: str
    related_change_ids: list[str] = Field(default_factory=list)


class ComparisonSummary(BaseModel):
    """Aggregate statistics for a baseline comparison."""

    model_config = ConfigDict(extra="forbid")

    total_changes: int = 0
    by_significance: dict[str, int] = Field(default_factory=dict)
    tools_added: int = 0
    tools_removed: int = 0
    tools_modified: int = 0
    resources_added: int = 0
    resources_removed: int = 0
    new_findings_count: int = 0
    resolved_findings_count: int = 0
    persistent_findings_count: int = 0
    fingerprint_matched: bool = False
    policy_passed: bool = True


class BaselineComparison(BaseModel):
    """Complete result of comparing an approved baseline against a current assessment."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = COMPARISON_SCHEMA_VERSION
    compared_at: str
    baseline_id: str
    baseline_fingerprint: str
    current_target_id: str
    current_fingerprint: str
    fingerprint_matched: bool
    policy_name: str
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER
    changes: list[ChangeItem] = Field(default_factory=list)
    new_findings: list[Finding] = Field(default_factory=list)
    resolved_findings: list[Finding] = Field(default_factory=list)
    persistent_finding_ids: list[str] = Field(default_factory=list)
    policy_violations: list[RegressionPolicyViolation] = Field(default_factory=list)
    summary: ComparisonSummary = Field(default_factory=ComparisonSummary)
