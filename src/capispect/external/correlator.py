"""Evidence correlation engine associating external observations with Capispect models."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import UTC, datetime

from capispect.external.models import (
    CorrelatedEvidenceGroup,
    CorrelationRelation,
    CorrelationSummary,
    EvidenceCorrelationReport,
    ExternalEvidenceBundle,
    ExternalObservation,
    ExternalSourceFormat,
)
from capispect.graph.models import CapabilityGraph, DeploymentContext
from capispect.models.finding import EpistemicClass, Finding
from capispect.models.report import AssessmentReport


def _group_id(relation: CorrelationRelation, target_id: str, component: str, key: str) -> str:
    raw = f"{relation.value}|{target_id}|{component}|{key}"
    return f"CORR-{hashlib.sha256(raw.encode()).hexdigest()[:14]}"


def correlate_evidence(
    native_reports: list[AssessmentReport],
    external_bundles: list[ExternalEvidenceBundle],
    *,
    capability_graph: CapabilityGraph | None = None,
    deployment_context: DeploymentContext | None = None,
    generated_at: str | None = None,
) -> EvidenceCorrelationReport:
    """Correlate native Capispect assessments and capability graph with external evidence.

    Preserves all original native findings and external observations separately without
    blindly merging severities or confidence scores.
    """
    known_targets: set[str] = {r.target_id for r in native_reports}
    known_components: dict[str, set[str]] = defaultdict(set)
    native_by_comp: dict[tuple[str, str], list[Finding]] = defaultdict(list)

    for rep in native_reports:
        tid = rep.target_id
        for t in rep.evidence.tools:
            known_components[tid].add(t.name)
        for res in rep.evidence.resources:
            known_components[tid].add(res.name)
        for pr in rep.evidence.prompts:
            known_components[tid].add(pr.name)
        for f in rep.findings:
            cname = f.affected_component.name
            known_components[tid].add(cname)
            native_by_comp[(tid, cname)].append(f)

    # Map (target_id, component) -> graph node IDs, roles, trust domain
    comp_graph_nodes: dict[tuple[str, str], list[str]] = defaultdict(list)
    server_trust_domains: dict[str, str] = {}
    if deployment_context is not None:
        server_trust_domains.update(deployment_context.server_trust_domains)
    if capability_graph is not None:
        for node in capability_graph.nodes:
            srv = str(node.metadata.get("target_id") or node.metadata.get("server_id") or "")
            if srv:
                known_targets.add(srv)
                if node.trust_domain != "unspecified":
                    server_trust_domains.setdefault(srv, node.trust_domain)
                if node.node_id.startswith(f"tool:{srv}:"):
                    tname = node.node_id.removeprefix(f"tool:{srv}:")
                    known_components[srv].add(tname)
                    comp_graph_nodes[(srv, tname)].append(node.node_id)

    def _roles_for(tid: str, comp: str) -> list[str]:
        if deployment_context is None or not deployment_context.agent_roles:
            return []
        qualified = f"{tid}:{comp}"
        return sorted(
            role
            for role, grants in deployment_context.agent_roles.items()
            if tid in grants or qualified in grants or "*" in grants
        )

    groups: list[CorrelatedEvidenceGroup] = []
    seen_ext_sig: set[tuple[str, str, str, str]] = set()
    total_ext = 0

    for bundle in external_bundles:
        for obs in bundle.observations:
            total_ext += 1
            sig = (obs.source_tool, obs.original_rule_id, obs.target_id, obs.component_name)
            native_matches = native_by_comp.get((obs.target_id, obs.component_name), [])
            roles = _roles_for(obs.target_id, obs.component_name)
            domain = server_trust_domains.get(obs.target_id, "unspecified")
            gnodes = sorted(set(comp_graph_nodes.get((obs.target_id, obs.component_name), [])))

            relation, rationale = _classify_observation(
                obs,
                seen_before=(sig in seen_ext_sig),
                target_known=(obs.target_id in known_targets),
                component_known=(obs.component_name in known_components.get(obs.target_id, set())),
                native_matches=native_matches,
            )
            seen_ext_sig.add(sig)

            groups.append(
                CorrelatedEvidenceGroup(
                    group_id=_group_id(
                        relation, obs.target_id, obs.component_name, obs.observation_id
                    ),
                    relation=relation,
                    target_id=obs.target_id,
                    component_name=obs.component_name,
                    agent_roles=roles,
                    trust_domain=domain,
                    graph_node_ids=gnodes,
                    native_finding_ids=sorted(f.finding_id for f in native_matches),
                    external_observation_ids=[obs.observation_id],
                    preserved_native_severities=sorted({f.severity.value for f in native_matches}),
                    preserved_external_severities=[obs.original_severity],
                    rationale=rationale,
                )
            )

    rel_counts = Counter(g.relation.value for g in groups)
    total_native = sum(len(r.findings) for r in native_reports)
    return EvidenceCorrelationReport(
        generated_at=generated_at or datetime.now(UTC).isoformat(),
        native_target_ids=sorted({r.target_id for r in native_reports}),
        external_sources=sorted({b.source_tool for b in external_bundles}),
        groups=groups,
        summary=CorrelationSummary(
            total_native_findings=total_native,
            total_external_observations=total_ext,
            by_relation=dict(sorted(rel_counts.items())),
        ),
    )


def _classify_observation(
    obs: ExternalObservation,
    *,
    seen_before: bool,
    target_known: bool,
    component_known: bool,
    native_matches: list[Finding],
) -> tuple[CorrelationRelation, str]:
    if seen_before:
        return (
            CorrelationRelation.DUPLICATE,
            f"Duplicate observation from '{obs.source_tool}' ({obs.original_rule_id}) on "
            f"{obs.target_id}:{obs.component_name}.",
        )
    if obs.epistemic_class == EpistemicClass.INDETERMINATE:
        return (
            CorrelationRelation.INSUFFICIENT_EVIDENCE,
            f"External tool '{obs.source_tool}' reported indeterminate/incomplete evidence for "
            f"{obs.target_id}:{obs.component_name}.",
        )
    if not target_known or not component_known:
        return (
            CorrelationRelation.UNRESOLVED_IDENTITY,
            f"External target/component '{obs.target_id}:{obs.component_name}' could not be "
            "resolved to a known MCP server or capability in the deployment.",
        )

    is_ext_positive = obs.epistemic_class == EpistemicClass.SUSPECTED_WEAKNESS
    has_native_risk = any(
        f.epistemic_class in {EpistemicClass.CONFIRMED_VIOLATION, EpistemicClass.SUSPECTED_WEAKNESS}
        for f in native_matches
    )

    if is_ext_positive and has_native_risk:
        return (
            CorrelationRelation.CORROBORATING,
            f"External '{obs.source_tool}' ({obs.original_rule_id}) corroborates "
            f"{len(native_matches)} native finding(s) on {obs.target_id}:{obs.component_name}.",
        )
    if (not is_ext_positive) and has_native_risk:
        return (
            CorrelationRelation.CONTRADICTORY,
            f"External '{obs.source_tool}' reported benign/passing status "
            f"({obs.original_classification}) while native Capispect flagged "
            f"{len(native_matches)} finding(s) on {obs.target_id}:{obs.component_name}.",
        )
    if obs.source_format == ExternalSourceFormat.MCP_AEGIS_JSON:
        return (
            CorrelationRelation.INDEPENDENT,
            f"Functional QA observation from '{obs.source_tool}' ({obs.original_rule_id}) "
            f"complements static/metadata assessment on {obs.target_id}:{obs.component_name}.",
        )
    return (
        CorrelationRelation.INDEPENDENT,
        f"External '{obs.source_tool}' ({obs.original_rule_id}) surfaced an independent "
        f"observation not flagged by native rules on {obs.target_id}:{obs.component_name}.",
    )
