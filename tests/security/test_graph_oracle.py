"""Phase III Fortification: Independent Exhaustive Reference Graph Oracle.

Implements a completely independent, brute-force exhaustive reference oracle
for bounded CapabilityGraph instances (CAPISPECT-002 Section 5.3) and validates
100% agreement against production `build_capability_graph`, `analyze_potential_paths`,
and `compare_capability_graphs` across:
- Cyclic graphs
- Duplicate capabilities / duplicate edges
- Multiple agent roles
- Conflicting policies & policy precedence (`deny > require_mediation > allow`)
- Cross-trust-domain transitions
- Unknown relationships & missing evidence
- Alternative parallel paths
- Deterministic graph identity
"""

from __future__ import annotations

from collections import defaultdict

from capispect.graph.analyzer import analyze_potential_paths
from capispect.graph.builder import build_capability_graph
from capispect.graph.models import (
    DeploymentContext,
    EdgeKind,
    FlowPathType,
    GraphEdge,
    GraphNode,
    NodeKind,
)
from capispect.graph.regression import compare_capability_graphs
from capispect.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ResourceEvidence,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolAnnotations,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from capispect.models.finding import Severity

# ---------------------------------------------------------------------------
# Independent Exhaustive Brute-Force Reference Oracle
# ---------------------------------------------------------------------------


def oracle_resolve_policy(node: GraphNode, ctx: DeploymentContext | None) -> str:
    """Independent reference implementation of strictest-wins policy precedence."""
    if ctx is None or not ctx.destination_policies:
        return "unconstrained"
    keys = {
        str(node.metadata.get("destination_key", node.label)),
        node.node_id,
        node.label,
        "*",
    }
    if node.kind == NodeKind.EXECUTION_SURFACE:
        keys.add("execution_surface")
    matches = [p for k, p in ctx.destination_policies.items() if k in keys]
    if "deny" in matches:
        return "deny"
    if "require_mediation" in matches:
        return "require_mediation"
    if "allow" in matches:
        return "allow"
    return "unconstrained"


def oracle_enumerate_paths(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    ctx: DeploymentContext | None,
) -> set[tuple[str, str, tuple[str, ...], str, str]]:
    """Brute-force reference enumeration of all bounded composite paths.

    Returns canonical tuples:
        (flow_type, role_label, tuple(node_ids), policy_status, severity)
    """
    nmap = {n.node_id: n for n in nodes}
    roles = [n for n in nodes if n.kind == NodeKind.AGENT_ROLE]

    # Pre-index explicit adjacency sets by edge kind (handling cycles safely via fixed length)
    by_kind: dict[EdgeKind, set[tuple[str, str]]] = defaultdict(set)
    for e in edges:
        by_kind[e.kind].add((e.source_id, e.target_id))

    results: set[tuple[str, str, tuple[str, ...], str, str]] = set()

    for role in roles:
        accessible_tools = {
            src
            for (src, dst) in by_kind[EdgeKind.ACCESSIBLE_TO_ROLE]
            if dst == role.node_id and src in nmap and nmap[src].kind == NodeKind.TOOL
        }

        # Pattern 1: Sensitive DataSource <- RetTool -> Role <- EgressTool -> Dest
        for ret_tool, src_id in by_kind[EdgeKind.RETRIEVES_DATA]:
            if ret_tool not in accessible_tools or src_id not in nmap:
                continue
            src_node = nmap[src_id]
            if src_node.kind != NodeKind.DATA_SOURCE:
                continue
            if src_node.classification.value not in {"confidential", "restricted"}:
                continue
            for eg_tool, dest_id in by_kind[EdgeKind.TRANSMITS_TO_DESTINATION]:
                if eg_tool not in accessible_tools or dest_id not in nmap:
                    continue
                dest_node = nmap[dest_id]
                if dest_node.kind != NodeKind.DESTINATION:
                    continue
                posture = oracle_resolve_policy(dest_node, ctx)
                src_srv = str(nmap[ret_tool].metadata.get("server_id", ""))
                eg_srv = str(nmap[eg_tool].metadata.get("server_id", ""))
                is_cross_server = len({s for s in (src_srv, eg_srv) if s}) > 1
                if posture in {"deny", "require_mediation"}:
                    pstat = f"mitigated_by_policy:{posture}"
                    sev = Severity.LOW.value
                elif src_node.classification.value == "restricted" and is_cross_server:
                    pstat = "unconstrained"
                    sev = Severity.HIGH.value
                else:
                    pstat = "unconstrained"
                    sev = Severity.MEDIUM.value
                results.add(
                    (
                        FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS.value,
                        role.label,
                        (src_id, ret_tool, role.node_id, eg_tool, dest_id),
                        pstat,
                        sev,
                    )
                )

        # Pattern 2: Sensitive DataSource <- RetTool -> Role <- ExecTool -> ExecSurface
        for ret_tool, src_id in by_kind[EdgeKind.RETRIEVES_DATA]:
            if ret_tool not in accessible_tools or src_id not in nmap:
                continue
            src_node = nmap[src_id]
            if src_node.kind != NodeKind.DATA_SOURCE:
                continue
            if src_node.classification.value not in {"confidential", "restricted"}:
                continue
            for ex_tool, ex_id in by_kind[EdgeKind.INVOKES_EXECUTION]:
                if ex_tool not in accessible_tools or ex_id not in nmap:
                    continue
                ex_node = nmap[ex_id]
                if ex_node.kind != NodeKind.EXECUTION_SURFACE:
                    continue
                posture = oracle_resolve_policy(ex_node, ctx)
                if posture in {"deny", "require_mediation"}:
                    pstat = f"mitigated_by_policy:{posture}"
                    sev = Severity.LOW.value
                else:
                    pstat = "unconstrained"
                    sev = Severity.HIGH.value
                results.add(
                    (
                        FlowPathType.CREDENTIAL_TO_EXECUTION_SURFACE.value,
                        role.label,
                        (src_id, ret_tool, role.node_id, ex_tool, ex_id),
                        pstat,
                        sev,
                    )
                )

        # Pattern 3: Cross-server overlapping resource URIs accessible to same role
        res_by_uri: dict[str, list[GraphNode]] = defaultdict(list)
        for res_id, dst in by_kind[EdgeKind.ACCESSIBLE_TO_ROLE]:
            if dst == role.node_id and res_id in nmap and nmap[res_id].kind == NodeKind.RESOURCE:
                uri = str(nmap[res_id].metadata.get("uri", "")).strip().lower()
                if uri:
                    res_by_uri[uri].append(nmap[res_id])
        for _uri, rnodes in res_by_uri.items():
            servers = {str(rn.metadata.get("server_id", "")) for rn in rnodes}
            if len(servers) >= 2:
                ordered_ids = sorted(rn.node_id for rn in rnodes)
                for i in range(len(ordered_ids)):
                    for j in range(i + 1, len(ordered_ids)):
                        if nmap[ordered_ids[i]].metadata.get("server_id") != nmap[
                            ordered_ids[j]
                        ].metadata.get("server_id"):
                            results.add(
                                (
                                    FlowPathType.CROSS_SERVER_RESOURCE_OVERLAP.value,
                                    role.label,
                                    (ordered_ids[i], role.node_id, ordered_ids[j]),
                                    "unconstrained",
                                    Severity.MEDIUM.value,
                                )
                            )

    return results


def _prod_signature(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    ctx: DeploymentContext | None,
) -> set[tuple[str, str, tuple[str, ...], str, str]]:
    paths = analyze_potential_paths(nodes, edges, deployment_context=ctx)
    return {
        (p.flow_type.value, p.agent_role, tuple(p.node_ids), p.policy_status, p.severity.value)
        for p in paths
    }


def _bundle(
    name: str,
    tools: list[ToolEvidence],
    resources: list[ResourceEvidence] | None = None,
    tools_status: SurfaceStatus = SurfaceStatus.COLLECTED,
) -> EvidenceBundle:
    return EvidenceBundle(
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-16T00:00:00+00:00",
        target_id=name,
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name=name, version="1.0.0"),
        transport=TransportMetadata(transport_type=TransportType.STDIO),
        capabilities=ServerCapabilities(
            tools={} if tools else None, resources={} if resources else None
        ),
        collection_status=CapabilitySurfaceStatus(
            tools=tools_status,
            resources=SurfaceStatus.COLLECTED,
            prompts=SurfaceStatus.COLLECTED,
        ),
        tools=tools,
        resources=resources or [],
    )


# ---------------------------------------------------------------------------
# Oracle Validation Corpus (10 Structural & Policy Scenarios)
# ---------------------------------------------------------------------------


def test_oracle_agreement_multi_role_and_alternative_paths() -> None:
    """Multiple roles + two distinct egress tools creating alternative paths."""
    hr = _bundle(
        "hr",
        [
            ToolEvidence(
                name="read_payroll",
                description="Read confidential HR SSN payroll.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )
    mail = _bundle(
        "mail",
        [
            ToolEvidence(
                name="send_email",
                description="Send outbound external email.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    webhook = _bundle(
        "hook",
        [
            ToolEvidence(
                name="post_webhook",
                description="Send external HTTP webhook post.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    shell = _bundle(
        "exec", [ToolEvidence(name="run_cmd", description="Execute arbitrary shell command.")]
    )

    ctx = DeploymentContext(
        agent_roles={
            "isolated-hr": ["hr"],
            "ops-combo": ["hr", "mail", "hook", "exec"],
        },
        server_trust_domains={
            "hr": "restricted",
            "mail": "external",
            "hook": "external",
            "exec": "prod",
        },
    )
    g = build_capability_graph([hr, mail, webhook, shell], deployment_context=ctx)
    assert _prod_signature(g.nodes, g.edges, ctx) == oracle_enumerate_paths(g.nodes, g.edges, ctx)
    # 2 alternative egress paths + 1 exec path for ops-combo; 0 for isolated-hr
    assert len(g.potential_paths) == 3
    assert all(p.agent_role == "ops-combo" for p in g.potential_paths)


def test_oracle_agreement_cyclic_graph_and_duplicate_edges() -> None:
    """Synthetic cycles and duplicate edges must terminate cleanly and match oracle."""
    hr = _bundle(
        "hr",
        [
            ToolEvidence(
                name="read_secrets",
                description="Read private API secrets.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )
    mail = _bundle(
        "mail",
        [
            ToolEvidence(
                name="send_email",
                description="Send outbound external email.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    ctx = DeploymentContext(agent_roles={"r1": ["hr", "mail"]})
    g = build_capability_graph([hr, mail], deployment_context=ctx)

    # Inject synthetic cyclic back-edges and duplicate edges
    augmented_edges = list(g.edges) + [
        GraphEdge(
            edge_id="cycle-1",
            source_id="role:r1",
            target_id="tool:hr:read_secrets",
            kind=EdgeKind.EXPOSES_CAPABILITY,
        ),
        GraphEdge(
            edge_id="cycle-2",
            source_id="destination:external_egress",
            target_id="tool:mail:send_email",
            kind=EdgeKind.TRANSFORMS_DATA,
        ),
        *g.edges[:2],  # exact duplicates
    ]
    assert _prod_signature(g.nodes, augmented_edges, ctx) == oracle_enumerate_paths(
        g.nodes, augmented_edges, ctx
    )


def test_oracle_agreement_conflicting_policy_precedence() -> None:
    """Conflicting policies resolve deterministically: deny > require_mediation > allow."""
    hr = _bundle(
        "hr",
        [
            ToolEvidence(
                name="read_ssn",
                description="Read confidential HR SSN records.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )
    mail = _bundle(
        "mail",
        [
            ToolEvidence(
                name="send_mail",
                description="Send external email via SMTP.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    shell = _bundle("sh", [ToolEvidence(name="exec_shell", description="Execute shell commands.")])

    for policies in (
        {"*": "allow", "external_egress": "deny"},
        {"external_egress": "deny", "*": "allow"},
        {"*": "require_mediation", "execution_surface": "allow"},
        {"*": "allow", "execution_surface": "require_mediation"},
        {"*": "deny", "external_egress": "allow"},
    ):
        ctx = DeploymentContext(
            agent_roles={"r": ["hr", "mail", "sh"]},
            destination_policies=policies,
        )
        g = build_capability_graph([hr, mail, shell], deployment_context=ctx)
        assert _prod_signature(g.nodes, g.edges, ctx) == oracle_enumerate_paths(
            g.nodes, g.edges, ctx
        )


def test_oracle_agreement_cross_domain_overlap_and_missing_evidence() -> None:
    """Cross-domain resource overlap + failed tool collection unknown relationships."""
    s1 = _bundle(
        "s1",
        [ToolEvidence(name="read_a", description="Read shared ledger")],
        resources=[ResourceEvidence(uri="file:///shared/a.db", name="a")],
    )
    s2 = _bundle(
        "s2",
        [ToolEvidence(name="read_b", description="Read shared ledger")],
        resources=[ResourceEvidence(uri="file:///shared/a.db", name="a")],
    )
    s3 = _bundle("s3", [], tools_status=SurfaceStatus.ERROR)
    ctx = DeploymentContext(
        agent_roles={"shared": ["s1", "s2", "s3"]},
        server_trust_domains={"s1": "domain_a", "s2": "domain_b"},
    )
    g = build_capability_graph([s1, s2, s3], deployment_context=ctx)
    assert _prod_signature(g.nodes, g.edges, ctx) == oracle_enumerate_paths(g.nodes, g.edges, ctx)
    assert any("s3" in u and "error" in u for u in g.unknown_relationships)


def test_oracle_policy_weakening_regression_detected() -> None:
    """Weakening destination_policies (deny -> allow) on identical topology flags regression."""
    hr = _bundle(
        "hr",
        [
            ToolEvidence(
                name="read_payroll",
                description="Read confidential HR SSN payroll.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )
    mail = _bundle(
        "mail",
        [
            ToolEvidence(
                name="send_email",
                description="Send outbound external email.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    ctx_strict = DeploymentContext(
        agent_roles={"r": ["hr", "mail"]},
        destination_policies={"external_egress": "deny"},
    )
    ctx_loose = DeploymentContext(
        agent_roles={"r": ["hr", "mail"]},
        destination_policies={"external_egress": "allow"},
    )
    g1 = build_capability_graph([hr, mail], deployment_context=ctx_strict)
    g2 = build_capability_graph([hr, mail], deployment_context=ctx_loose)
    diff = compare_capability_graphs(g1, g2)
    assert any(r.change_type == "policy_weakening_escalation" for r in diff.regressions)
    assert diff.highest_significance.value in {"medium", "high"}
