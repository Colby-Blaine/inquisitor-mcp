"""Versioned policy recommendation export for external runtime governance engines.

Architectural invariant (runtime enforcer isolation):
This module exports purely declarative, versioned JSON recommendations
(``inquisitor.policy_recommendation/v1``) derived deterministically from
INQUISITOR assessment artifacts. It has ZERO imports from external runtime
external runtime enforcer and makes zero assumptions about external APIs.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import (
    ASSURANCE_DISCLAIMER,
    POLICY_RECOMMENDATION_SCHEMA_VERSION,
    __version__,
)
from inquisitor.graph.models import CapabilityGraph, FlowPathType
from inquisitor.models.finding import EpistemicClass, Finding, Severity
from inquisitor.models.report import AssessmentReport


class RecommendedToolPosture(StrEnum):
    """Advisory least-privilege runtime posture for a single MCP tool."""

    ALLOW_READ_ONLY = "allow_read_only"
    REQUIRE_HUMAN_APPROVAL = "require_human_approval"
    RESTRICT_PARAMETERS = "restrict_parameters"
    DENY_UNTIL_REMEDIATED = "deny_until_remediated"


class ToolPolicyRecommendation(BaseModel):
    """Evidence-linked runtime governance recommendation for a single tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    recommended_posture: RecommendedToolPosture
    require_explicit_approval: bool
    disallow_additional_properties: bool
    risk_flags: list[str] = Field(default_factory=list)
    supporting_finding_ids: list[str] = Field(default_factory=list)
    rationale: str


class ServerGovernanceControls(BaseModel):
    """Server-level runtime governance recommendations."""

    model_config = ConfigDict(extra="forbid")

    pin_surface_fingerprint: str
    disallow_dynamic_list_changes: bool = False
    isolate_from_external_egress: bool = False
    require_oauth2_1_pkce_s256: bool = False
    denied_resource_uris: list[str] = Field(default_factory=list)


class GraphPolicyRecommendation(BaseModel):
    """Advisory composite-capability restriction derived from a CapabilityGraph.

    Strictly advisory: external enforcers must independently approve and enforce
    controls; inferred risks never automatically grant or alter runtime authority.
    """

    model_config = ConfigDict(extra="forbid")

    path_id: str
    agent_role: str
    recommended_action: str
    participating_servers: list[str] = Field(default_factory=list)
    trust_domains_crossed: list[str] = Field(default_factory=list)
    rationale: str


class PolicyRecommendationBundle(BaseModel):
    """Versioned, self-contained policy recommendation contract."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = POLICY_RECOMMENDATION_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    target_id: str
    server_name: str
    server_version: str | None = None
    source_evidence_fingerprint: str
    source_graph_fingerprint: str | None = None
    server_controls: ServerGovernanceControls
    tool_recommendations: list[ToolPolicyRecommendation] = Field(default_factory=list)
    graph_flow_recommendations: list[GraphPolicyRecommendation] = Field(default_factory=list)
    advisory_notice: str = (
        "These recommendations are deterministic advisory outputs derived from static "
        "MCP assessment findings. External authorization engines must independently "
        "validate and enforce runtime controls. " + ASSURANCE_DISCLAIMER
    )


def derive_graph_policy_recommendations(
    graph: CapabilityGraph,
) -> list[GraphPolicyRecommendation]:
    """Derive advisory least-privilege role & mediation controls from graph paths."""
    recs: list[GraphPolicyRecommendation] = []
    for path in graph.potential_paths:
        if path.policy_status.startswith("mitigated_by_policy"):
            continue
        if path.flow_type == FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS:
            action = "separate_role_contexts_or_mediate_egress"
        elif path.flow_type == FlowPathType.CREDENTIAL_TO_EXECUTION_SURFACE:
            action = "isolate_execution_role_and_require_approval"
        else:
            action = "disambiguate_resource_ownership_by_role"
        recs.append(
            GraphPolicyRecommendation(
                path_id=path.path_id,
                agent_role=path.agent_role,
                recommended_action=action,
                participating_servers=path.participating_servers,
                trust_domains_crossed=path.trust_domains_crossed,
                rationale=path.remediation,
            )
        )
    return recs


def export_policy_recommendations(
    report: AssessmentReport,
    *,
    capability_graph: CapabilityGraph | None = None,
) -> PolicyRecommendationBundle:
    """Derive deterministic, versioned least-privilege recommendations from an AssessmentReport."""
    ev = report.evidence
    findings_by_tool: dict[str, list[Finding]] = {}
    for f in report.findings:
        if f.affected_component.component_type.value == "tool":
            findings_by_tool.setdefault(f.affected_component.name, []).append(f)

    tool_recs: list[ToolPolicyRecommendation] = []
    for tool in ev.tools:
        t_findings = findings_by_tool.get(tool.name, [])
        f_ids = sorted({f.finding_id for f in t_findings})
        rules_hit = {f.rule_id for f in t_findings}
        flags = sorted({f.category for f in t_findings})

        has_critical_or_poison = any(
            f.severity == Severity.CRITICAL
            or (f.rule_id in {"IQ-003", "IQ-004"} and f.severity.rank >= Severity.HIGH.rank)
            or (f.rule_id == "IQ-001" and f.epistemic_class == EpistemicClass.CONFIRMED_VIOLATION)
            for f in t_findings
        )
        has_high_risk_sink = any(
            f.rule_id in {"IQ-005", "IQ-006", "IQ-010"} and f.severity.rank >= Severity.MEDIUM.rank
            for f in t_findings
        )
        has_permissive_schema = "IQ-002" in rules_hit
        is_declared_ro = tool.annotations is not None and tool.annotations.read_only_hint is True
        is_closed_world = tool.annotations is not None and tool.annotations.open_world_hint is False

        if has_critical_or_poison:
            posture = RecommendedToolPosture.DENY_UNTIL_REMEDIATED
            req_approval = True
            rationale = (
                "Blocked pending remediation due to prompt-injection indicators, "
                "annotation contradictions, or critical schema violations."
            )
        elif has_high_risk_sink or not is_declared_ro or not is_closed_world:
            posture = RecommendedToolPosture.REQUIRE_HUMAN_APPROVAL
            req_approval = True
            rationale = (
                "Tool exposes mutating, open-world, or high-impact capabilities; require "
                "explicit human approval and parameter validation."
            )
        elif has_permissive_schema:
            posture = RecommendedToolPosture.RESTRICT_PARAMETERS
            req_approval = True
            rationale = (
                "Tighten JSON Schema bounds and enforce additionalProperties=false before "
                "permitting unattended execution."
            )
        else:
            posture = RecommendedToolPosture.ALLOW_READ_ONLY
            req_approval = False
            rationale = (
                "Constrained, explicitly annotated read-only closed-world tool with zero "
                "metadata findings (verify implementation independently)."
            )

        tool_recs.append(
            ToolPolicyRecommendation(
                tool_name=tool.name,
                recommended_posture=posture,
                require_explicit_approval=req_approval,
                disallow_additional_properties=True,
                risk_flags=flags,
                supporting_finding_ids=f_ids,
                rationale=rationale,
            )
        )

    denied_resources = sorted(
        {
            f.affected_component.name
            for f in report.findings
            if f.affected_component.component_type.value in {"resource", "resource_template"}
            and f.severity.rank >= Severity.MEDIUM.rank
        }
    )
    list_changed = any(
        isinstance(cap, dict) and cap.get("listChanged") is True
        for cap in (ev.capabilities.tools, ev.capabilities.resources, ev.capabilities.prompts)
    )
    needs_oauth = ev.transport.transport_type.value in {"streamable_http", "sse"}

    server_controls = ServerGovernanceControls(
        pin_surface_fingerprint=report.evidence_fingerprint,
        disallow_dynamic_list_changes=list_changed,
        isolate_from_external_egress=bool(denied_resources) or len(ev.resources) > 0,
        require_oauth2_1_pkce_s256=needs_oauth,
        denied_resource_uris=denied_resources,
    )

    graph_recs = (
        derive_graph_policy_recommendations(capability_graph)
        if capability_graph is not None
        else []
    )
    return PolicyRecommendationBundle(
        generated_at=datetime.now(UTC).isoformat(),
        target_id=report.target_id,
        server_name=ev.server_identity.name,
        server_version=ev.server_identity.version,
        source_evidence_fingerprint=report.evidence_fingerprint,
        source_graph_fingerprint=(
            capability_graph.graph_fingerprint if capability_graph is not None else None
        ),
        server_controls=server_controls,
        tool_recommendations=tool_recs,
        graph_flow_recommendations=graph_recs,
    )
