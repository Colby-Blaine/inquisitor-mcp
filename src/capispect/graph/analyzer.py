"""Bounded composite capability & potential information-flow analyzer.

Evaluates a constructed capability graph for security-relevant potential paths
under explicit deployment assumptions:
1. Sensitive data source -> retrieval tool -> agent role -> egress tool -> external destination
2. Credential / secret source -> retrieval -> agent role -> execution tool -> execution surface
3. Cross-trust-domain capability composition for a shared agent role
4. Cross-server overlapping resource declarations accessible to the same role

Epistemic invariant:
All reported paths represent *potential reachability* under stated assumptions,
never confirmed disclosure or runtime exploitation.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict

from capispect.graph.models import (
    DataClassification,
    DeploymentContext,
    EdgeKind,
    FlowPathType,
    GraphEdge,
    GraphEvidenceRef,
    GraphNode,
    NodeKind,
    PotentialFlowPath,
)
from capispect.limits import DEFAULT_LIMITS, AssessmentLimits
from capispect.models.finding import Confidence, EpistemicClass, Severity

_SENSITIVE_TIERS = {DataClassification.RESTRICTED, DataClassification.CONFIDENTIAL}


def _stable_path_id(flow_type: FlowPathType, role_id: str, node_ids: list[str]) -> str:
    raw = f"{flow_type.value}|{role_id}|{'->'.join(node_ids)}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"CGP-{digest}"


def _dedupe_evidence(items: list[GraphEvidenceRef]) -> list[GraphEvidenceRef]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[GraphEvidenceRef] = []
    for item in items:
        key = (item.source_server, item.source_component, item.basis.value, item.excerpt)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _dedupe_strs(items: list[str]) -> list[str]:
    return sorted({s for s in items if s})


_POLICY_PRECEDENCE: dict[str, int] = {
    "deny": 3,
    "require_mediation": 2,
    "allow": 1,
}


def _policy_posture_for_destination(
    dest_node: GraphNode,
    context: DeploymentContext | None,
) -> str:
    """Resolve destination/execution policy with deterministic strictness precedence.

    When multiple patterns match (e.g. wildcard '*' and an explicit destination key),
    the strictest posture wins: ``deny > require_mediation > allow``.
    """
    if context is None or not context.destination_policies:
        return "unconstrained"
    dest_key = str(dest_node.metadata.get("destination_key", dest_node.label))
    candidates = {dest_key, dest_node.node_id, dest_node.label, "*"}
    if dest_node.kind == NodeKind.EXECUTION_SURFACE:
        candidates.add("execution_surface")
    matched_postures = [
        posture
        for pattern, posture in sorted(context.destination_policies.items())
        if pattern in candidates
    ]
    if not matched_postures:
        return "unconstrained"
    return max(matched_postures, key=lambda p: _POLICY_PRECEDENCE.get(p, 0))


def analyze_potential_paths(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    *,
    deployment_context: DeploymentContext | None = None,
    limits: AssessmentLimits = DEFAULT_LIMITS,
) -> list[PotentialFlowPath]:
    """Identify bounded security-relevant composite capability paths."""
    node_map: dict[str, GraphNode] = {n.node_id: n for n in nodes}
    out_edges: dict[str, list[GraphEdge]] = defaultdict(list)
    in_edges: dict[str, list[GraphEdge]] = defaultdict(list)
    for edge in edges:
        out_edges[edge.source_id].append(edge)
        in_edges[edge.target_id].append(edge)

    # Map tool -> owning server node_id
    tool_to_server: dict[str, str] = {}
    for edge in edges:
        if edge.kind == EdgeKind.EXPOSES_CAPABILITY:
            src = node_map.get(edge.source_id)
            if src and src.kind == NodeKind.SERVER:
                tool_to_server[edge.target_id] = edge.source_id

    roles = sorted(
        (n for n in nodes if n.kind == NodeKind.AGENT_ROLE),
        key=lambda n: n.node_id,
    )

    paths: list[PotentialFlowPath] = []
    seen_path_ids: set[str] = set()

    for role in roles:
        # Collect all tools & resources directly accessible to this role
        role_access_edges = [
            e for e in in_edges[role.node_id] if e.kind == EdgeKind.ACCESSIBLE_TO_ROLE
        ]
        accessible_tools: dict[str, GraphEdge] = {}
        accessible_resources: dict[str, GraphEdge] = {}
        for e in role_access_edges:
            src = node_map.get(e.source_id)
            if src is None:
                continue
            if src.kind == NodeKind.TOOL:
                accessible_tools[src.node_id] = e
            elif src.kind in {NodeKind.RESOURCE, NodeKind.RESOURCE_TEMPLATE}:
                accessible_resources[src.node_id] = e

        # Collect sensitive sources reachable by this role (via tools OR resources)
        # Each entry: (source_node, via_capability_node, cap_to_src_edge, role_edge)
        sensitive_inputs: list[tuple[GraphNode, GraphNode, GraphEdge, GraphEdge]] = []
        for tool_id, role_edge in sorted(accessible_tools.items()):
            tool_node = node_map[tool_id]
            for e in out_edges[tool_id]:
                if e.kind in {EdgeKind.RETRIEVES_DATA, EdgeKind.ACCESSES_RESOURCE}:
                    tgt = node_map.get(e.target_id)
                    if tgt and tgt.classification in _SENSITIVE_TIERS:
                        sensitive_inputs.append((tgt, tool_node, e, role_edge))

        for res_id, role_edge in sorted(accessible_resources.items()):
            res_node = node_map[res_id]
            if res_node.classification in _SENSITIVE_TIERS:
                sensitive_inputs.append((res_node, res_node, role_edge, role_edge))

        # Collect external destinations & execution surfaces reachable by this role
        egress_outputs: list[tuple[GraphNode, GraphNode, GraphEdge, GraphEdge]] = []
        exec_outputs: list[tuple[GraphNode, GraphNode, GraphEdge, GraphEdge]] = []
        for tool_id, role_edge in sorted(accessible_tools.items()):
            tool_node = node_map[tool_id]
            for e in out_edges[tool_id]:
                tgt = node_map.get(e.target_id)
                if tgt is None:
                    continue
                if e.kind == EdgeKind.TRANSMITS_TO_DESTINATION and tgt.kind == NodeKind.DESTINATION:
                    egress_outputs.append((tgt, tool_node, e, role_edge))
                elif (
                    e.kind == EdgeKind.INVOKES_EXECUTION
                    and tgt.kind == NodeKind.EXECUTION_SURFACE
                ):
                    exec_outputs.append((tgt, tool_node, e, role_edge))

        # 1. Sensitive Source -> Agent Role -> External Destination
        for src_node, ret_node, ret_edge, ret_role_edge in sensitive_inputs:
            src_server = tool_to_server.get(
                ret_node.node_id,
                str(ret_node.metadata.get("server_id", "")),
            )
            for dst_node, eg_node, eg_edge, eg_role_edge in egress_outputs:
                if ret_node.node_id == eg_node.node_id:
                    continue
                dst_server = tool_to_server.get(
                    eg_node.node_id,
                    str(eg_node.metadata.get("server_id", "")),
                )
                node_seq = [
                    src_node.node_id,
                    ret_node.node_id,
                    role.node_id,
                    eg_node.node_id,
                    dst_node.node_id,
                ]
                if len(node_seq) - 1 > limits.max_graph_path_depth:
                    continue
                edge_seq = _dedupe_strs(
                    [ret_edge.edge_id, ret_role_edge.edge_id, eg_role_edge.edge_id, eg_edge.edge_id]
                )
                pid = _stable_path_id(
                    FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS, role.node_id, node_seq
                )
                if pid in seen_path_ids:
                    continue
                seen_path_ids.add(pid)

                servers = sorted(
                    {
                        s.removeprefix("server:")
                        for s in (src_server, dst_server)
                        if s
                    }
                )
                domains = sorted(
                    {
                        d
                        for d in (
                            src_node.trust_domain,
                            ret_node.trust_domain,
                            eg_node.trust_domain,
                            dst_node.trust_domain,
                        )
                        if d and d != "unspecified"
                    }
                )
                posture = _policy_posture_for_destination(dst_node, deployment_context)
                is_cross_server = len(servers) > 1
                is_uncertain = any(
                    e.is_uncertain for e in (ret_edge, ret_role_edge, eg_role_edge, eg_edge)
                )

                if posture in {"deny", "require_mediation"}:
                    severity = Severity.LOW
                    policy_status = f"mitigated_by_policy:{posture}"
                elif src_node.classification == DataClassification.RESTRICTED and is_cross_server:
                    severity = Severity.HIGH
                    policy_status = "unconstrained"
                else:
                    severity = Severity.MEDIUM
                    policy_status = "unconstrained"

                confidence = Confidence.LOW if is_uncertain else Confidence.MEDIUM
                if (
                    deployment_context is not None
                    and not is_uncertain
                    and posture == "unconstrained"
                ):
                    confidence = Confidence.HIGH

                assumptions = _dedupe_strs(
                    [
                        *role.assumptions,
                        *src_node.assumptions,
                        *ret_node.assumptions,
                        *eg_node.assumptions,
                        *dst_node.assumptions,
                        *ret_edge.assumptions,
                        *eg_edge.assumptions,
                        "Assumes the agent role can invoke both capabilities "
                        "within the same session context.",
                    ]
                )
                missing = [
                    "runtime_authorization_policy_enforcement",
                    "observed_network_egress_reachability",
                ]
                if deployment_context is None:
                    missing.append("explicit_agent_role_assignment_manifest")

                evidence = _dedupe_evidence(
                    [
                        *src_node.evidence,
                        *ret_node.evidence,
                        *eg_node.evidence,
                        *dst_node.evidence,
                        *ret_edge.evidence,
                        *eg_edge.evidence,
                    ]
                )
                paths.append(
                    PotentialFlowPath(
                        path_id=pid,
                        flow_type=FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS,
                        title=(
                            f"Potential sensitive-to-external path for role '{role.label}': "
                            f"{src_node.label} -> {eg_node.label} -> {dst_node.label}"
                        ),
                        agent_role=role.label,
                        node_ids=node_seq,
                        edge_ids=edge_seq,
                        participating_servers=servers,
                        trust_domains_crossed=domains,
                        severity=severity,
                        confidence=confidence,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        policy_status=policy_status,
                        supporting_evidence=evidence,
                        required_assumptions=assumptions,
                        missing_evidence=missing,
                        remediation=(
                            f"Isolate retrieval capability '{ret_node.label}' and egress "
                            f"capability '{eg_node.label}' into separate agent roles, or "
                            "enforce runtime information-flow mediation and destination "
                            f"allow-listing for '{dst_node.label}'."
                        ),
                    )
                )

        # 2. Sensitive/Credential Source -> Agent Role -> Execution Surface
        for src_node, ret_node, ret_edge, ret_role_edge in sensitive_inputs:
            src_server = tool_to_server.get(
                ret_node.node_id,
                str(ret_node.metadata.get("server_id", "")),
            )
            for ex_surface, ex_tool, ex_edge, ex_role_edge in exec_outputs:
                if ret_node.node_id == ex_tool.node_id:
                    continue
                ex_server = tool_to_server.get(
                    ex_tool.node_id,
                    str(ex_tool.metadata.get("server_id", "")),
                )
                node_seq = [
                    src_node.node_id,
                    ret_node.node_id,
                    role.node_id,
                    ex_tool.node_id,
                    ex_surface.node_id,
                ]
                if len(node_seq) - 1 > limits.max_graph_path_depth:
                    continue
                edge_seq = _dedupe_strs(
                    [ret_edge.edge_id, ret_role_edge.edge_id, ex_role_edge.edge_id, ex_edge.edge_id]
                )
                pid = _stable_path_id(
                    FlowPathType.CREDENTIAL_TO_EXECUTION_SURFACE, role.node_id, node_seq
                )
                if pid in seen_path_ids:
                    continue
                seen_path_ids.add(pid)

                servers = sorted(
                    {
                        s.removeprefix("server:")
                        for s in (src_server, ex_server)
                        if s
                    }
                )
                domains = sorted(
                    {
                        d
                        for d in (
                            src_node.trust_domain,
                            ret_node.trust_domain,
                            ex_tool.trust_domain,
                            ex_surface.trust_domain,
                        )
                        if d and d != "unspecified"
                    }
                )
                is_uncertain = any(
                    e.is_uncertain for e in (ret_edge, ret_role_edge, ex_role_edge, ex_edge)
                )
                exec_posture = _policy_posture_for_destination(ex_surface, deployment_context)
                if exec_posture in {"deny", "require_mediation"}:
                    exec_policy_status = f"mitigated_by_policy:{exec_posture}"
                    exec_severity = Severity.LOW
                else:
                    exec_policy_status = "unconstrained"
                    exec_severity = Severity.HIGH

                paths.append(
                    PotentialFlowPath(
                        path_id=pid,
                        flow_type=FlowPathType.CREDENTIAL_TO_EXECUTION_SURFACE,
                        title=(
                            f"Potential sensitive-data + execution combination for role "
                            f"'{role.label}': {src_node.label} + {ex_tool.label}"
                        ),
                        agent_role=role.label,
                        node_ids=node_seq,
                        edge_ids=edge_seq,
                        participating_servers=servers,
                        trust_domains_crossed=domains,
                        severity=exec_severity,
                        confidence=Confidence.LOW if is_uncertain else Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        policy_status=exec_policy_status,
                        supporting_evidence=_dedupe_evidence(
                            [
                                *src_node.evidence,
                                *ret_node.evidence,
                                *ex_tool.evidence,
                                *ex_surface.evidence,
                                *ret_edge.evidence,
                                *ex_edge.evidence,
                            ]
                        ),
                        required_assumptions=_dedupe_strs(
                            [
                                *role.assumptions,
                                *src_node.assumptions,
                                *ex_tool.assumptions,
                                "Assumes execution capability can accept data derived "
                                "from sensitive retrieval outputs.",
                            ]
                        ),
                        missing_evidence=[
                            "runtime_sandbox_isolation_verification",
                            "runtime_authorization_policy_enforcement",
                        ],
                        remediation=(
                            f"Separate execution capability '{ex_tool.label}' from roles with "
                            f"access to '{src_node.label}', and require explicit human approval "
                            "and OS/container sandboxing for execution surfaces."
                        ),
                    )
                )

        # 3. Cross-server overlapping resources accessible to the same role
        res_uri_to_nodes: dict[str, list[GraphNode]] = defaultdict(list)
        for res_id in sorted(accessible_resources.keys()):
            rn = node_map[res_id]
            raw_uri = str(rn.metadata.get("uri", rn.label))
            res_uri_to_nodes[raw_uri].append(rn)

        for uri, rnodes in sorted(res_uri_to_nodes.items()):
            distinct_servers = sorted(
                {
                    str(rn.metadata.get("server_id", ""))
                    for rn in rnodes
                    if rn.metadata.get("server_id")
                }
            )
            if len(distinct_servers) > 1:
                node_seq = [rnodes[0].node_id, role.node_id, rnodes[1].node_id]
                pid = _stable_path_id(
                    FlowPathType.CROSS_SERVER_RESOURCE_OVERLAP, role.node_id, node_seq
                )
                if pid not in seen_path_ids:
                    seen_path_ids.add(pid)
                    paths.append(
                        PotentialFlowPath(
                            path_id=pid,
                            flow_type=FlowPathType.CROSS_SERVER_RESOURCE_OVERLAP,
                            title=(
                                f"Overlapping resource URI '{uri}' exposed by multiple servers "
                                f"to role '{role.label}'"
                            ),
                            agent_role=role.label,
                            node_ids=node_seq,
                            edge_ids=[],
                            participating_servers=distinct_servers,
                            trust_domains_crossed=sorted(
                                {
                                    rn.trust_domain
                                    for rn in rnodes
                                    if rn.trust_domain != "unspecified"
                                }
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                            policy_status="unconstrained",
                            supporting_evidence=_dedupe_evidence(
                                [ev for rn in rnodes for ev in rn.evidence]
                            ),
                            required_assumptions=[
                                "Multiple servers declaring the same URI create resource "
                                "shadowing or authority ambiguity."
                            ],
                            missing_evidence=["host_client_resource_routing_precedence"],
                            remediation=(
                                f"Namespace resource URI '{uri}' distinctly per server and assign "
                                "explicit ownership policies in the MCP host."
                            ),
                        )
                    )

    paths.sort(key=lambda p: (-p.severity.rank, p.flow_type.value, p.agent_role, p.path_id))
    return paths
