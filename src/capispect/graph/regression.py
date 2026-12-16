"""Graph-based composite capability regression detection.

Supplements structural single-server baseline diffing by detecting changes in
composite agent authority:
- Newly introduced potential sensitive-to-external or execution paths
- Resolved risky paths
- Newly reachable external destinations
- Newly exposed sensitive data sources or execution surfaces
- Newly introduced trust-domain crossings
- Modified deployment assumptions affecting previous conclusions
"""

from __future__ import annotations

from datetime import UTC, datetime

from capispect.graph.models import (
    CapabilityGraph,
    CapabilityGraphDiff,
    DataClassification,
    GraphChangeSignificance,
    GraphNode,
    GraphRegressionFinding,
    NodeKind,
)
from capispect.models.finding import Severity

_SIG_RANK: dict[GraphChangeSignificance, int] = {
    GraphChangeSignificance.NONE: 0,
    GraphChangeSignificance.LOW: 1,
    GraphChangeSignificance.MEDIUM: 2,
    GraphChangeSignificance.HIGH: 3,
    GraphChangeSignificance.CRITICAL: 4,
}


def _severity_to_significance(sev: Severity) -> GraphChangeSignificance:
    if sev == Severity.CRITICAL:
        return GraphChangeSignificance.CRITICAL
    if sev == Severity.HIGH:
        return GraphChangeSignificance.HIGH
    if sev == Severity.MEDIUM:
        return GraphChangeSignificance.MEDIUM
    return GraphChangeSignificance.LOW


def _max_sig(a: GraphChangeSignificance, b: GraphChangeSignificance) -> GraphChangeSignificance:
    return a if _SIG_RANK[a] >= _SIG_RANK[b] else b


def _sensitive_sources(graph: CapabilityGraph) -> set[str]:
    return {
        n.node_id
        for n in graph.nodes
        if n.kind in {NodeKind.DATA_SOURCE, NodeKind.RESOURCE}
        and n.classification in {DataClassification.RESTRICTED, DataClassification.CONFIDENTIAL}
    }


def _destinations(graph: CapabilityGraph) -> set[str]:
    return {n.node_id for n in graph.nodes if n.kind == NodeKind.DESTINATION}


def _execution_surfaces(graph: CapabilityGraph) -> set[str]:
    return {n.node_id for n in graph.nodes if n.kind == NodeKind.EXECUTION_SURFACE}


def _trust_crossings(graph: CapabilityGraph) -> set[str]:
    return {
        f"{p.agent_role}:{'->'.join(p.trust_domains_crossed)}"
        for p in graph.potential_paths
        if len(p.trust_domains_crossed) > 1
    }


def _all_assumptions(graph: CapabilityGraph) -> set[str]:
    items: set[str] = set()
    for n in graph.nodes:
        items.update(n.assumptions)
    for e in graph.edges:
        items.update(e.assumptions)
    return items


def compare_capability_graphs(
    baseline: CapabilityGraph,
    current: CapabilityGraph,
    *,
    compared_at: str | None = None,
) -> CapabilityGraphDiff:
    """Compare a baseline capability graph against a newly observed graph."""
    base_paths = {p.path_id: p for p in baseline.potential_paths}
    curr_paths = {p.path_id: p for p in current.potential_paths}
    base_nodes: dict[str, GraphNode] = {n.node_id: n for n in baseline.nodes}
    curr_nodes: dict[str, GraphNode] = {n.node_id: n for n in current.nodes}

    new_paths = [curr_paths[pid] for pid in sorted(curr_paths.keys() - base_paths.keys())]
    resolved_paths = [base_paths[pid] for pid in sorted(base_paths.keys() - curr_paths.keys())]

    new_dests = sorted(_destinations(current) - _destinations(baseline))
    new_sources = sorted(_sensitive_sources(current) - _sensitive_sources(baseline))
    new_exec = sorted(_execution_surfaces(current) - _execution_surfaces(baseline))
    new_crossings = sorted(_trust_crossings(current) - _trust_crossings(baseline))

    base_assumptions = _all_assumptions(baseline)
    curr_assumptions = _all_assumptions(current)
    assumption_changes = sorted(
        [f"+ {a}" for a in (curr_assumptions - base_assumptions)]
        + [f"- {a}" for a in (base_assumptions - curr_assumptions)]
    )

    regressions: list[GraphRegressionFinding] = []
    highest = GraphChangeSignificance.NONE

    for path in new_paths:
        sig = _severity_to_significance(path.severity)
        highest = _max_sig(highest, sig)
        added_nodes = sorted({nid for nid in path.node_ids if nid not in base_nodes})
        causing_desc = (
            ", ".join(
                sorted({curr_nodes[nid].label for nid in added_nodes if nid in curr_nodes})
            )
            or "role/policy change"
        )
        regressions.append(
            GraphRegressionFinding(
                change_type=f"new_{path.flow_type.value}",
                significance=sig,
                agent_role=path.agent_role,
                path_id=path.path_id,
                participating_servers=path.participating_servers,
                causing_nodes=added_nodes,
                explanation=(
                    f"Newly introduced graph change ({causing_desc}) creates potential path "
                    f"'{path.title}' across servers {path.participating_servers} "
                    f"for agent role '{path.agent_role}' (policy_status={path.policy_status})."
                ),
            )
        )

    # Detect policy-status or severity escalations on existing unchanged path IDs
    for pid in sorted(base_paths.keys() & curr_paths.keys()):
        bp = base_paths[pid]
        cp = curr_paths[pid]
        base_sig = _severity_to_significance(bp.severity)
        curr_sig = _severity_to_significance(cp.severity)
        policy_weakened = (
            bp.policy_status.startswith("mitigated_by_policy:")
            and cp.policy_status == "unconstrained"
        )
        severity_increased = _SIG_RANK[curr_sig] > _SIG_RANK[base_sig]
        if policy_weakened or severity_increased:
            highest = _max_sig(highest, curr_sig)
            regressions.append(
                GraphRegressionFinding(
                    change_type="policy_weakening_escalation",
                    significance=curr_sig,
                    agent_role=cp.agent_role,
                    path_id=cp.path_id,
                    participating_servers=cp.participating_servers,
                    causing_nodes=[],
                    explanation=(
                        f"Existing composite path '{cp.title}' escalated from "
                        f"severity={bp.severity.value} ({bp.policy_status}) to "
                        f"severity={cp.severity.value} ({cp.policy_status})."
                    ),
                )
            )

    for ex_id in new_exec:
        ex_node = curr_nodes[ex_id]
        if not any(ex_id in r.causing_nodes for r in regressions):
            sig = GraphChangeSignificance.MEDIUM
            highest = _max_sig(highest, sig)
            regressions.append(
                GraphRegressionFinding(
                    change_type="new_execution_surface",
                    significance=sig,
                    agent_role="*",
                    participating_servers=[str(ex_node.metadata.get("server_id", "unknown"))],
                    causing_nodes=[ex_id],
                    explanation=(
                        f"New execution surface '{ex_node.label}' introduced in trust domain "
                        f"'{ex_node.trust_domain}'."
                    ),
                )
            )

    if baseline.graph_fingerprint == current.graph_fingerprint:
        summary = "Capability graph is identical to baseline (0 composite regressions)."
    elif regressions:
        summary = (
            f"Detected {len(regressions)} composite capability regression(s) "
            f"(new_paths={len(new_paths)}, resolved_paths={len(resolved_paths)}, "
            f"highest significance: {highest.value})."
        )
    elif resolved_paths:
        summary = (
            f"Security posture improved: {len(resolved_paths)} previously modeled risky "
            f"composite path(s) were eliminated (0 new risky paths)."
        )
    else:
        summary = (
            f"Graph topology changed (new_sources={len(new_sources)}, "
            f"new_destinations={len(new_dests)}, new_exec={len(new_exec)}, "
            f"assumption_changes={len(assumption_changes)}) with 0 new risky paths."
        )

    return CapabilityGraphDiff(
        compared_at=compared_at or datetime.now(UTC).isoformat(),
        baseline_fingerprint=baseline.graph_fingerprint,
        current_fingerprint=current.graph_fingerprint,
        highest_significance=highest,
        new_risky_paths=new_paths,
        resolved_risky_paths=resolved_paths,
        newly_reachable_destinations=new_dests,
        newly_exposed_sensitive_sources=new_sources,
        new_execution_surfaces=new_exec,
        new_trust_domain_crossings=new_crossings,
        assumption_changes=assumption_changes,
        regressions=regressions,
        summary=summary,
    )
