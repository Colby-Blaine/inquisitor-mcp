"""Versioned capability graph and composite regression data models.

Schema contracts:
- ``capispect.capability_graph/v1``
- ``capispect.graph_diff/v1``

Epistemic invariant:
An inferred path in a capability graph establishes *potential capability
reachability* under explicitly documented assumptions. It NEVER establishes
observed data disclosure, runtime exploitability, or active exfiltration.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from capispect import (
    ASSURANCE_DISCLAIMER,
    CAPABILITY_GRAPH_SCHEMA_VERSION,
    GRAPH_DIFF_SCHEMA_VERSION,
    __version__,
)
from capispect.models.finding import Confidence, EpistemicClass, Severity

REACHABILITY_DISCLAIMER = (
    "This finding establishes potential capability reachability under the graph's "
    "explicit deployment assumptions. It does NOT prove that restricted data was "
    "retrieved, that an agent attempted disclosure, that the destination is "
    "network-reachable, or that runtime authorization policies would permit transfer."
)


class NodeKind(StrEnum):
    """Entity kinds represented in an Capispect composite capability graph."""

    AGENT_ROLE = "agent_role"
    SERVER = "server"
    TOOL = "tool"
    RESOURCE = "resource"
    RESOURCE_TEMPLATE = "resource_template"
    DATA_SOURCE = "data_source"
    DESTINATION = "destination"
    EXECUTION_SURFACE = "execution_surface"
    TRUST_DOMAIN = "trust_domain"
    POLICY_BOUNDARY = "policy_boundary"


class EdgeKind(StrEnum):
    """Directed relationship kinds connecting capability graph entities."""

    EXPOSES_CAPABILITY = "exposes_capability"
    ACCESSIBLE_TO_ROLE = "accessible_to_role"
    ACCESSES_RESOURCE = "accesses_resource"
    RETRIEVES_DATA = "retrieves_data"
    TRANSFORMS_DATA = "transforms_data"
    STORES_DATA = "stores_data"
    TRANSMITS_TO_DESTINATION = "transmits_to_destination"
    INVOKES_EXECUTION = "invokes_execution"
    BELONGS_TO_TRUST_DOMAIN = "belongs_to_trust_domain"
    CROSSES_TRUST_DOMAIN = "crosses_trust_domain"
    GOVERNED_BY_POLICY = "governed_by_policy"


class DataClassification(StrEnum):
    """Sensitivity tier for data sources or resources (never assumed silently)."""

    RESTRICTED = "restricted"
    CONFIDENTIAL = "confidential"
    INTERNAL = "internal"
    PUBLIC = "public"
    UNKNOWN = "unknown"


class InferenceBasis(StrEnum):
    """Provenance of a node classification or inferred relationship."""

    EXPLICIT_DEPLOYMENT_METADATA = "explicit_deployment_metadata"
    PROTOCOL_SCHEMA = "protocol_schema"
    ANNOTATION_ASSERTION = "annotation_assertion"
    LEXICAL_HEURISTIC = "lexical_heuristic"
    UNVERIFIED_DEFAULT = "unverified_default"


class GraphEvidenceRef(BaseModel):
    """Supporting evidence snippet justifying a graph node, edge, or path."""

    model_config = ConfigDict(extra="forbid")

    source_server: str
    source_component: str
    basis: InferenceBasis
    excerpt: str


class GraphNode(BaseModel):
    """Deterministic entity node inside a composite capability graph."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    kind: NodeKind
    label: str
    trust_domain: str = "unspecified"
    classification: DataClassification = DataClassification.UNKNOWN
    confidence: Confidence = Confidence.MEDIUM
    assumptions: list[str] = Field(default_factory=list)
    evidence: list[GraphEvidenceRef] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed, evidence-backed relationship between two capability nodes."""

    model_config = ConfigDict(extra="forbid")

    edge_id: str
    source_id: str
    target_id: str
    kind: EdgeKind
    confidence: Confidence = Confidence.MEDIUM
    is_uncertain: bool = False
    assumptions: list[str] = Field(default_factory=list)
    evidence: list[GraphEvidenceRef] = Field(default_factory=list)


class DeploymentContext(BaseModel):
    """Optional organizational deployment context supplementing MCP metadata.

    Prevents naive assumptions that every MCP tool is accessible to every agent
    or that data classifications can be inferred from tool names alone.
    """

    model_config = ConfigDict(extra="forbid")

    agent_roles: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Mapping of agent role name to list of authorized target_ids or "
            "'target_id:tool_name' identifiers."
        ),
    )
    server_trust_domains: dict[str, str] = Field(
        default_factory=dict,
        description="Explicit trust domain per target_id (e.g. 'internal_hr', 'external_saas').",
    )
    resource_classifications: dict[str, DataClassification] = Field(
        default_factory=dict,
        description="Explicit sensitivity classification keyed by resource URI or 'target:tool'.",
    )
    destination_policies: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Organizational policy posture per destination key "
            "('allow', 'deny', 'require_mediation')."
        ),
    )
    required_workflows: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Optional declared required workflows mapping agent role name to list of "
            "required target_ids or 'target_id:tool_name' capabilities that policy "
            "synthesis must preserve."
        ),
    )


class FlowPathType(StrEnum):
    """Security-relevant composite capability path categories."""

    SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS = "sensitive_source_to_external_egress"
    CREDENTIAL_TO_EXECUTION_SURFACE = "credential_to_execution_surface"
    TRUST_DOMAIN_CROSSING = "trust_domain_crossing"
    CROSS_SERVER_RESOURCE_OVERLAP = "cross_server_resource_overlap"


class PotentialFlowPath(BaseModel):
    """Evidence-backed potential capability composition path."""

    model_config = ConfigDict(extra="forbid")

    path_id: str
    flow_type: FlowPathType
    title: str
    agent_role: str
    node_ids: list[str]
    edge_ids: list[str]
    participating_servers: list[str]
    trust_domains_crossed: list[str] = Field(default_factory=list)
    severity: Severity
    confidence: Confidence
    epistemic_class: EpistemicClass = EpistemicClass.SUSPECTED_WEAKNESS
    policy_status: str = "unconstrained"
    supporting_evidence: list[GraphEvidenceRef] = Field(default_factory=list)
    required_assumptions: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    remediation: str
    reachability_disclaimer: str = REACHABILITY_DISCLAIMER


class CapabilityGraphSummary(BaseModel):
    """Aggregated counts and coverage statistics for a capability graph."""

    model_config = ConfigDict(extra="forbid")

    server_count: int = 0
    role_count: int = 0
    node_count: int = 0
    edge_count: int = 0
    uncertain_edge_count: int = 0
    potential_path_count: int = 0
    unconstrained_high_or_critical_paths: int = 0
    unknown_relationship_count: int = 0


class CapabilityGraph(BaseModel):
    """Versioned, deterministic composite capability graph for an MCP fleet."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CAPABILITY_GRAPH_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    graph_fingerprint: str
    deployment_context_supplied: bool = False
    limits_applied: dict[str, int] = Field(default_factory=dict)
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    potential_paths: list[PotentialFlowPath] = Field(default_factory=list)
    unknown_relationships: list[str] = Field(default_factory=list)
    summary: CapabilityGraphSummary = Field(default_factory=CapabilityGraphSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


class GraphChangeSignificance(StrEnum):
    """Security significance of a composite capability graph change."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class GraphRegressionFinding(BaseModel):
    """Explanation of a newly introduced or modified composite capability risk."""

    model_config = ConfigDict(extra="forbid")

    change_type: str
    significance: GraphChangeSignificance
    agent_role: str
    path_id: str | None = None
    participating_servers: list[str] = Field(default_factory=list)
    explanation: str
    causing_nodes: list[str] = Field(default_factory=list)


class CapabilityGraphDiff(BaseModel):
    """Versioned composite capability regression comparison between two graphs."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = GRAPH_DIFF_SCHEMA_VERSION
    inquisitor_version: str = __version__
    compared_at: str
    baseline_fingerprint: str
    current_fingerprint: str
    highest_significance: GraphChangeSignificance = GraphChangeSignificance.NONE
    new_risky_paths: list[PotentialFlowPath] = Field(default_factory=list)
    resolved_risky_paths: list[PotentialFlowPath] = Field(default_factory=list)
    newly_reachable_destinations: list[str] = Field(default_factory=list)
    newly_exposed_sensitive_sources: list[str] = Field(default_factory=list)
    new_execution_surfaces: list[str] = Field(default_factory=list)
    new_trust_domain_crossings: list[str] = Field(default_factory=list)
    assumption_changes: list[str] = Field(default_factory=list)
    regressions: list[GraphRegressionFinding] = Field(default_factory=list)
    summary: str
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER
