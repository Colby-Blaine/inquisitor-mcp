"""Counterfactual deployment change proposal and security impact models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from capispect import (
    ASSURANCE_DISCLAIMER,
    COUNTERFACTUAL_PROPOSAL_SCHEMA_VERSION,
    SIMULATION_RESULT_SCHEMA_VERSION,
    __version__,
)
from capispect.graph.models import CapabilityGraphDiff, GraphRegressionFinding, PotentialFlowPath
from capispect.models.evidence import EvidenceBundle, ToolAnnotations


class ChangeOperationType(StrEnum):
    """Supported hypothetical deployment mutations for counterfactual analysis."""

    ADD_SERVER = "add_server"
    REMOVE_SERVER = "remove_server"
    GRANT_TOOL_ACCESS = "grant_tool_access"
    REVOKE_TOOL_ACCESS = "revoke_tool_access"
    CHANGE_ROLE_BINDINGS = "change_role_bindings"
    SPLIT_ROLE = "split_role"
    MOVE_TRUST_DOMAIN = "move_trust_domain"
    CHANGE_DESTINATION_POLICY = "change_destination_policy"
    MODIFY_CAPABILITY_DECLARATION = "modify_capability_declaration"
    MODIFY_TOOL_SCHEMA = "modify_tool_schema"


class HypotheticalChange(BaseModel):
    """Single declarative hypothetical change to an MCP deployment."""

    model_config = ConfigDict(extra="forbid")

    operation: ChangeOperationType
    target_id: str | None = None
    role: str | None = None
    new_role: str | None = None
    tool_name: str | None = None
    grants: list[str] | None = None
    trust_domain: str | None = None
    destination: str | None = None
    policy_posture: str | None = None
    description: str | None = None
    annotations: ToolAnnotations | None = None
    input_schema: dict[str, Any] | None = None
    server_bundle: EvidenceBundle | None = None
    rationale: str | None = None


class CounterfactualProposal(BaseModel):
    """Versioned proposal describing one or more hypothetical deployment changes."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = COUNTERFACTUAL_PROPOSAL_SCHEMA_VERSION
    proposal_id: str
    title: str
    author: str | None = None
    description: str | None = None
    changes: list[HypotheticalChange] = Field(min_length=1)


class ReviewRecommendation(StrEnum):
    """Recommended review disposition for a proposed deployment change."""

    APPROVE_LOW_IMPACT = "approve_low_impact"
    REVIEW_REQUIRED = "review_required"
    BLOCK_RECOMMENDED = "block_recommended"
    INSUFFICIENT_COVERAGE = "insufficient_coverage"


class CounterfactualImpactReport(BaseModel):
    """Versioned counterfactual security impact assessment artifact.

    Explicitly separates modeled potential capability consequences from verified
    runtime behavior.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SIMULATION_RESULT_SCHEMA_VERSION
    capispect_version: str = __version__
    simulated_at: str
    proposal_id: str
    proposal_title: str
    applied_changes: list[str] = Field(default_factory=list)
    affected_servers: list[str] = Field(default_factory=list)
    affected_roles: list[str] = Field(default_factory=list)
    affected_trust_domains: list[str] = Field(default_factory=list)
    baseline_graph_fingerprint: str
    proposed_graph_fingerprint: str
    graph_diff: CapabilityGraphDiff
    newly_introduced_risks: list[GraphRegressionFinding] = Field(default_factory=list)
    removed_risks: list[PotentialFlowPath] = Field(default_factory=list)
    policy_violations: list[str] = Field(default_factory=list)
    remaining_uncertainties: list[str] = Field(default_factory=list)
    required_assessment_coverage: list[str] = Field(default_factory=list)
    multi_change_interaction_detected: bool = False
    review_recommendation: ReviewRecommendation
    exit_code: int
    assurance_disclaimer: str = (
        ASSURANCE_DISCLAIMER
        + " Counterfactual simulation models potential authority reachability under explicit "
        "assumptions and does not establish future runtime attack execution."
    )
