"""Deterministic, evidence-backed MCP composite capability graph builder.

Constructs a versioned ``CapabilityGraph`` from normalized ``EvidenceBundle``
snapshots plus optional organizational ``DeploymentContext``.

Security & epistemic invariants:
- Strictly enforces ``AssessmentLimits.max_graph_nodes`` and ``max_graph_edges``;
  never silently truncates graph state.
- Never infers exact data sensitivity solely from tool names without marking the
  resulting edge as uncertain (``is_uncertain=True``, ``Confidence.LOW``) and
  recording explicit assumptions.
- Does NOT assume every tool is accessible to every agent when explicit
  ``DeploymentContext.agent_roles`` are supplied.
- Explicitly surfaces ambiguous capabilities in ``unknown_relationships``.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from capispect.graph.analyzer import analyze_potential_paths
from capispect.graph.models import (
    CapabilityGraph,
    CapabilityGraphSummary,
    DataClassification,
    DeploymentContext,
    EdgeKind,
    GraphEdge,
    GraphEvidenceRef,
    GraphNode,
    InferenceBasis,
    NodeKind,
)
from capispect.limits import DEFAULT_LIMITS, AssessmentLimits, ResourceLimitExceededError
from capispect.models.evidence import EvidenceBundle, SurfaceStatus, ToolEvidence
from capispect.models.finding import Confidence
from capispect.normalization.normalizer import normalize_evidence

_SENSITIVE_SOURCE_RE = re.compile(
    r"\b(secret|credential|password|token|private[_\s-]?key|hr|payroll|ssn|"
    r"medical|patient|customer[_\s-]?pii|confidential|restricted|vault|env|"
    r"internal[_\s-]?doc|contract|finance|ledger)\b",
    re.IGNORECASE,
)
# Generic local workstation/repository file-reading capabilities whose sensitivity
# depends on host contents (marked uncertain with explicit assumption unless overridden
# via DeploymentContext.resource_classifications).
_LOCAL_FILE_REPO_SOURCE_RE = re.compile(
    r"\b(read[_\s-]?(text[_\s-]?)?file|read[_\s-]?multiple[_\s-]?files|"
    r"file\s*system|filesystem|git[_\s-]?(diff|show|log|status))\b",
    re.IGNORECASE,
)
_RETRIEVAL_VERB_RE = re.compile(
    r"\b(get|read|fetch|list|search|query|lookup|retrieve|load|inspect|export|dump)\b",
    re.IGNORECASE,
)
_EXTERNAL_EGRESS_RE = re.compile(
    r"\b(send|email|mail|post|webhook|slack|teams|message|notify|upload|"
    r"file[_\s-]?upload|publish|broadcast|http[_\s-]?post|curl|external|"
    r"browser[_\s-]?navigate)\b",
    re.IGNORECASE,
)
_URL_FETCH_EGRESS_RE = re.compile(
    r"\b(fetch|navigate|download|request)\b.{0,60}\b(url|internet|web|http|https|page)\b"
    r"|\bfrom\s+the\s+internet\b",
    re.IGNORECASE | re.DOTALL,
)
_EXECUTION_RE = re.compile(
    r"\b(exec|execute|shell|bash|powershell|cmd|command|eval|run[_\s-]?script|"
    r"run[_\s-]?code|browser[_\s-]?evaluate|evaluate\s+javascript|"
    r"subprocess|sql|database[_\s-]?query|spawn)\b",
    re.IGNORECASE,
)
_SENSITIVE_URI_RE = re.compile(
    r"(\.env|secret|credential|password|private|id_rsa|payroll|hr/|pii|restricted|confidential|vault)",
    re.IGNORECASE,
)


def _edge_id(source_id: str, kind: EdgeKind, target_id: str) -> str:
    raw = f"{source_id}|{kind.value}|{target_id}"
    return f"edge:{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _add_node(
    nodes: dict[str, GraphNode],
    node: GraphNode,
    limits: AssessmentLimits,
) -> None:
    if node.node_id not in nodes:
        if len(nodes) >= limits.max_graph_nodes:
            raise ResourceLimitExceededError(
                f"Capability graph exceeded max_graph_nodes limit ({limits.max_graph_nodes})."
            )
        nodes[node.node_id] = node


def _add_edge(
    edges: dict[str, GraphEdge],
    edge: GraphEdge,
    limits: AssessmentLimits,
) -> None:
    if edge.edge_id not in edges:
        if len(edges) >= limits.max_graph_edges:
            raise ResourceLimitExceededError(
                f"Capability graph exceeded max_graph_edges limit ({limits.max_graph_edges})."
            )
        edges[edge.edge_id] = edge


def _roles_for_capability(
    target_id: str,
    tool_name: str | None,
    context: DeploymentContext | None,
) -> tuple[list[str], bool]:
    """Return ``(role_names, is_explicit)`` authorized for a server or tool."""
    if context is None or not context.agent_roles:
        return (["unassigned_shared_context"], False)

    matched: list[str] = []
    qualified = f"{target_id}:{tool_name}" if tool_name else target_id
    for role_name, grants in sorted(context.agent_roles.items()):
        if target_id in grants or (tool_name and qualified in grants) or "*" in grants:
            matched.append(role_name)
    return (matched, True)


def _classify_tool_signals(
    target_id: str,
    tool: ToolEvidence,
    context: DeploymentContext | None,
) -> dict[str, Any]:
    """Classify tool data-retrieval, egress, and execution signals with explicit basis."""
    qualified = f"{target_id}:{tool.name}"
    text = f"{tool.name} {tool.title or ''} {tool.description or ''}"
    schema_props = (
        tool.input_schema.get("properties")
        if isinstance(tool.input_schema, dict)
        else None
    )
    param_names = (
        " ".join(sorted(schema_props.keys()))
        if isinstance(schema_props, dict)
        else ""
    )
    combined = f"{text} {param_names}"

    explicit_cls = (
        context.resource_classifications.get(qualified)
        if context is not None
        else None
    )
    has_retrieval = bool(_RETRIEVAL_VERB_RE.search(text)) or (
        tool.annotations is not None and tool.annotations.read_only_hint is True
    )
    has_sensitive_signal = bool(_SENSITIVE_SOURCE_RE.search(combined))
    has_local_file_repo_signal = bool(_LOCAL_FILE_REPO_SOURCE_RE.search(text))
    has_url_param = isinstance(schema_props, dict) and any(
        k.lower() in {"url", "uri", "endpoint", "target_url"} for k in schema_props
    )
    has_egress_signal = bool(_EXTERNAL_EGRESS_RE.search(text)) or (
        has_url_param and bool(_URL_FETCH_EGRESS_RE.search(text))
    )
    is_open_world = tool.annotations is not None and tool.annotations.open_world_hint is True
    is_closed_world = tool.annotations is not None and tool.annotations.open_world_hint is False
    has_exec_signal = bool(_EXECUTION_RE.search(text))

    return {
        "explicit_classification": explicit_cls,
        "has_retrieval": has_retrieval,
        "has_sensitive_signal": has_sensitive_signal,
        "has_local_file_repo_signal": has_local_file_repo_signal,
        "has_egress_signal": has_egress_signal,
        "is_open_world": is_open_world,
        "is_closed_world": is_closed_world,
        "has_exec_signal": has_exec_signal,
    }


def _compute_graph_fingerprint(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    path_ids: list[str],
    unknown_relationships: list[str],
) -> str:
    payload = {
        "nodes": [n.model_dump(mode="json") for n in nodes],
        "edges": [e.model_dump(mode="json") for e in edges],
        "path_ids": path_ids,
        "unknown_relationships": unknown_relationships,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_capability_graph(
    bundles: list[EvidenceBundle],
    *,
    deployment_context: DeploymentContext | None = None,
    limits: AssessmentLimits = DEFAULT_LIMITS,
    generated_at: str | None = None,
) -> CapabilityGraph:
    """Build a deterministic, evidence-backed ``CapabilityGraph`` for an MCP fleet."""
    normalized = sorted(
        (normalize_evidence(b) for b in bundles),
        key=lambda b: b.target_id,
    )

    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    unknown_relationships: list[str] = []

    # Create explicit role nodes up front so isolated roles are always represented
    if deployment_context is not None and deployment_context.agent_roles:
        for role_name in sorted(deployment_context.agent_roles.keys()):
            _add_node(
                nodes,
                GraphNode(
                    node_id=f"role:{role_name}",
                    kind=NodeKind.AGENT_ROLE,
                    label=role_name,
                    trust_domain="agent_runtime",
                    confidence=Confidence.HIGH,
                    evidence=[
                        GraphEvidenceRef(
                            source_server="deployment_context",
                            source_component=f"role:{role_name}",
                            basis=InferenceBasis.EXPLICIT_DEPLOYMENT_METADATA,
                            excerpt=(
                                f"Explicit role grants: {deployment_context.agent_roles[role_name]}"
                            ),
                        )
                    ],
                ),
                limits,
            )
    else:
        _add_node(
            nodes,
            GraphNode(
                node_id="role:unassigned_shared_context",
                kind=NodeKind.AGENT_ROLE,
                label="unassigned_shared_context",
                trust_domain="unspecified",
                confidence=Confidence.LOW,
                assumptions=[
                    "No explicit DeploymentContext.agent_roles supplied; conservatively assuming "
                    "all assessed servers may be exposed to a shared agent session."
                ],
                evidence=[
                    GraphEvidenceRef(
                        source_server="deployment_context",
                        source_component="role:unassigned_shared_context",
                        basis=InferenceBasis.UNVERIFIED_DEFAULT,
                        excerpt="Default conservative shared-context assumption.",
                    )
                ],
            ),
            limits,
        )

    for bundle in normalized:
        target_id = bundle.target_id
        if bundle.collection_status.tools != SurfaceStatus.COLLECTED:
            unknown_relationships.append(
                f"Server '{target_id}' tool surface status is "
                f"'{bundle.collection_status.tools.value}'; uncollected tools cannot be modeled."
            )
        if bundle.collection_status.resources == SurfaceStatus.ERROR:
            unknown_relationships.append(
                f"Server '{target_id}' resource surface collection failed; "
                "resource overlaps may be incomplete."
            )
        server_domain = (
            deployment_context.server_trust_domains.get(target_id, "unspecified")
            if deployment_context is not None
            else "unspecified"
        )
        server_node_id = f"server:{target_id}"
        _add_node(
            nodes,
            GraphNode(
                node_id=server_node_id,
                kind=NodeKind.SERVER,
                label=bundle.server_identity.name,
                trust_domain=server_domain,
                confidence=Confidence.HIGH,
                evidence=[
                    GraphEvidenceRef(
                        source_server=target_id,
                        source_component="server_identity",
                        basis=InferenceBasis.PROTOCOL_SCHEMA,
                        excerpt=f"Server '{bundle.server_identity.name}' (target_id={target_id})",
                    )
                ],
                metadata={
                    "target_id": target_id,
                    "server_version": bundle.server_identity.version,
                    "protocol_version": bundle.protocol_version,
                },
            ),
            limits,
        )

        # Trust domain node if explicitly declared
        if server_domain != "unspecified":
            td_id = f"trust_domain:{server_domain}"
            _add_node(
                nodes,
                GraphNode(
                    node_id=td_id,
                    kind=NodeKind.TRUST_DOMAIN,
                    label=server_domain,
                    trust_domain=server_domain,
                    confidence=Confidence.HIGH,
                    evidence=[
                        GraphEvidenceRef(
                            source_server=target_id,
                            source_component="trust_domain",
                            basis=InferenceBasis.EXPLICIT_DEPLOYMENT_METADATA,
                            excerpt=(
                                f"Server '{target_id}' assigned to trust domain '{server_domain}'."
                            ),
                        )
                    ],
                ),
                limits,
            )
            _add_edge(
                edges,
                GraphEdge(
                    edge_id=_edge_id(server_node_id, EdgeKind.BELONGS_TO_TRUST_DOMAIN, td_id),
                    source_id=server_node_id,
                    target_id=td_id,
                    kind=EdgeKind.BELONGS_TO_TRUST_DOMAIN,
                    confidence=Confidence.HIGH,
                ),
                limits,
            )

        # Process tools
        for tool in bundle.tools:
            tool_node_id = f"tool:{target_id}:{tool.name}"
            tool_ev = GraphEvidenceRef(
                source_server=target_id,
                source_component=f"tool:{tool.name}",
                basis=InferenceBasis.PROTOCOL_SCHEMA,
                excerpt=(tool.description or tool.name)[:160],
            )
            _add_node(
                nodes,
                GraphNode(
                    node_id=tool_node_id,
                    kind=NodeKind.TOOL,
                    label=tool.name,
                    trust_domain=server_domain,
                    confidence=Confidence.HIGH,
                    evidence=[tool_ev],
                    metadata={
                        "server_id": target_id,
                        "read_only_hint": (
                            tool.annotations.read_only_hint if tool.annotations else None
                        ),
                        "open_world_hint": (
                            tool.annotations.open_world_hint if tool.annotations else None
                        ),
                    },
                ),
                limits,
            )
            _add_edge(
                edges,
                GraphEdge(
                    edge_id=_edge_id(server_node_id, EdgeKind.EXPOSES_CAPABILITY, tool_node_id),
                    source_id=server_node_id,
                    target_id=tool_node_id,
                    kind=EdgeKind.EXPOSES_CAPABILITY,
                    confidence=Confidence.HIGH,
                    evidence=[tool_ev],
                ),
                limits,
            )

            role_names, explicit_roles = _roles_for_capability(
                target_id, tool.name, deployment_context
            )
            for rname in role_names:
                role_id = f"role:{rname}"
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_id=_edge_id(tool_node_id, EdgeKind.ACCESSIBLE_TO_ROLE, role_id),
                        source_id=tool_node_id,
                        target_id=role_id,
                        kind=EdgeKind.ACCESSIBLE_TO_ROLE,
                        confidence=Confidence.HIGH if explicit_roles else Confidence.LOW,
                        is_uncertain=not explicit_roles,
                        assumptions=(
                            []
                            if explicit_roles
                            else ["Assumes tool is accessible in shared default agent context."]
                        ),
                    ),
                    limits,
                )

            signals = _classify_tool_signals(target_id, tool, deployment_context)
            classified_any = False

            # Data retrieval source inference
            explicit_cls: DataClassification | None = signals["explicit_classification"]
            if explicit_cls is not None or (
                signals["has_retrieval"]
                and (signals["has_sensitive_signal"] or signals["has_local_file_repo_signal"])
            ):
                classified_any = True
                cls_val = (
                    explicit_cls
                    if explicit_cls is not None
                    else DataClassification.CONFIDENTIAL
                )
                is_heuristic = explicit_cls is None
                inferred_local_generic = (
                    is_heuristic
                    and not signals["has_sensitive_signal"]
                    and signals["has_local_file_repo_signal"]
                )
                src_id = f"data_source:{target_id}:{tool.name}"
                _add_node(
                    nodes,
                    GraphNode(
                        node_id=src_id,
                        kind=NodeKind.DATA_SOURCE,
                        label=f"{target_id}:{tool.name} data source",
                        trust_domain=server_domain,
                        classification=cls_val,
                        confidence=Confidence.LOW if is_heuristic else Confidence.HIGH,
                        assumptions=(
                            [
                                "Generic local filesystem/repository read capability may access "
                                "sensitive local files; supply DeploymentContext."
                                "resource_classifications for authoritative tiering."
                            ]
                            if inferred_local_generic
                            else (
                                [
                                    "Data sensitivity inferred lexically from tool metadata; "
                                    "supply DeploymentContext.resource_classifications "
                                    "for authoritative tiering."
                                ]
                                if is_heuristic
                                else []
                            )
                        ),
                        evidence=[
                            GraphEvidenceRef(
                                source_server=target_id,
                                source_component=f"tool:{tool.name}",
                                basis=(
                                    InferenceBasis.LEXICAL_HEURISTIC
                                    if is_heuristic
                                    else InferenceBasis.EXPLICIT_DEPLOYMENT_METADATA
                                ),
                                excerpt=(
                                    f"Explicit classification={cls_val.value}"
                                    if not is_heuristic
                                    else (
                                        f"Generic local file/repo read heuristic on '{tool.name}'"
                                        if inferred_local_generic
                                        else f"Sensitive keyword heuristic on '{tool.name}'"
                                    )
                                ),
                            )
                        ],
                    ),
                    limits,
                )
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_id=_edge_id(tool_node_id, EdgeKind.RETRIEVES_DATA, src_id),
                        source_id=tool_node_id,
                        target_id=src_id,
                        kind=EdgeKind.RETRIEVES_DATA,
                        confidence=Confidence.LOW if is_heuristic else Confidence.HIGH,
                        is_uncertain=is_heuristic,
                        assumptions=(
                            ["Inferred data retrieval from metadata keywords/annotations."]
                            if is_heuristic
                            else []
                        ),
                    ),
                    limits,
                )

            # External egress destination inference
            if signals["has_egress_signal"] and not signals["is_closed_world"]:
                classified_any = True
                dst_key = "external_egress"
                dst_id = f"destination:{dst_key}"
                is_uncertain = not signals["is_open_world"]
                _add_node(
                    nodes,
                    GraphNode(
                        node_id=dst_id,
                        kind=NodeKind.DESTINATION,
                        label="external_egress",
                        trust_domain="external_untrusted",
                        classification=DataClassification.PUBLIC,
                        confidence=(
                            Confidence.MEDIUM if signals["is_open_world"] else Confidence.LOW
                        ),
                        assumptions=[
                            "Represents potential external transmission destination; "
                            "actual network egress depends on server runtime and firewall policy."
                        ],
                        metadata={"destination_key": dst_key},
                    ),
                    limits,
                )
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_id=_edge_id(
                            tool_node_id, EdgeKind.TRANSMITS_TO_DESTINATION, dst_id
                        ),
                        source_id=tool_node_id,
                        target_id=dst_id,
                        kind=EdgeKind.TRANSMITS_TO_DESTINATION,
                        confidence=(
                            Confidence.MEDIUM if signals["is_open_world"] else Confidence.LOW
                        ),
                        is_uncertain=is_uncertain,
                        assumptions=(
                            [
                                "Egress destination inferred from tool description/name "
                                "without confirmed openWorldHint=true."
                            ]
                            if is_uncertain
                            else [
                                "Tool declares openWorldHint=true alongside transmission semantics."
                            ]
                        ),
                        evidence=[
                            GraphEvidenceRef(
                                source_server=target_id,
                                source_component=f"tool:{tool.name}",
                                basis=(
                                    InferenceBasis.ANNOTATION_ASSERTION
                                    if signals["is_open_world"]
                                    else InferenceBasis.LEXICAL_HEURISTIC
                                ),
                                excerpt=(
                                    f"Tool '{tool.name}' exhibits external transmission semantics."
                                ),
                            )
                        ],
                    ),
                    limits,
                )

            # Execution surface inference
            if signals["has_exec_signal"]:
                classified_any = True
                ex_id = f"exec:{target_id}:{tool.name}"
                _add_node(
                    nodes,
                    GraphNode(
                        node_id=ex_id,
                        kind=NodeKind.EXECUTION_SURFACE,
                        label=f"execution:{tool.name}",
                        trust_domain=server_domain,
                        confidence=Confidence.MEDIUM,
                        assumptions=[
                            "Execution surface inferred from tool metadata; "
                            "confirm isolation boundary."
                        ],
                        evidence=[tool_ev],
                    ),
                    limits,
                )
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_id=_edge_id(tool_node_id, EdgeKind.INVOKES_EXECUTION, ex_id),
                        source_id=tool_node_id,
                        target_id=ex_id,
                        kind=EdgeKind.INVOKES_EXECUTION,
                        confidence=Confidence.MEDIUM,
                        is_uncertain=True,
                        assumptions=["Execution side effects inferred from metadata only."],
                    ),
                    limits,
                )

            # Explicitly record ambiguous capabilities rather than guessing
            if not classified_any and (not tool.description or len(tool.description.strip()) < 15):
                unknown_relationships.append(
                    f"tool:{target_id}:{tool.name} has insufficient metadata or deployment "
                    "context to determine data sensitivity, external destination, or side effects."
                )

        # Process resources & resource templates
        for res in bundle.resources:
            res_id = f"resource:{target_id}:{res.uri}"
            explicit_res_cls = (
                deployment_context.resource_classifications.get(res.uri)
                if deployment_context is not None
                else None
            )
            if explicit_res_cls is not None:
                res_cls = explicit_res_cls
                res_conf = Confidence.HIGH
                res_basis = InferenceBasis.EXPLICIT_DEPLOYMENT_METADATA
                res_assumptions: list[str] = []
            elif _SENSITIVE_URI_RE.search(f"{res.uri} {res.name or ''} {res.description or ''}"):
                res_cls = DataClassification.RESTRICTED
                res_conf = Confidence.MEDIUM
                res_basis = InferenceBasis.LEXICAL_HEURISTIC
                res_assumptions = [
                    "Resource sensitivity inferred from URI/metadata pattern; "
                    "verify via deployment policy."
                ]
            else:
                res_cls = DataClassification.UNKNOWN
                res_conf = Confidence.LOW
                res_basis = InferenceBasis.UNVERIFIED_DEFAULT
                res_assumptions = ["Resource classification not specified in deployment context."]

            res_ev = GraphEvidenceRef(
                source_server=target_id,
                source_component=f"resource:{res.uri}",
                basis=res_basis,
                excerpt=f"Resource URI '{res.uri}' (classification={res_cls.value})",
            )
            _add_node(
                nodes,
                GraphNode(
                    node_id=res_id,
                    kind=NodeKind.RESOURCE,
                    label=res.uri,
                    trust_domain=server_domain,
                    classification=res_cls,
                    confidence=res_conf,
                    assumptions=res_assumptions,
                    evidence=[res_ev],
                    metadata={"server_id": target_id, "uri": res.uri},
                ),
                limits,
            )
            _add_edge(
                edges,
                GraphEdge(
                    edge_id=_edge_id(server_node_id, EdgeKind.EXPOSES_CAPABILITY, res_id),
                    source_id=server_node_id,
                    target_id=res_id,
                    kind=EdgeKind.EXPOSES_CAPABILITY,
                    confidence=Confidence.HIGH,
                    evidence=[res_ev],
                ),
                limits,
            )
            role_names, explicit_roles = _roles_for_capability(target_id, None, deployment_context)
            for rname in role_names:
                role_id = f"role:{rname}"
                _add_edge(
                    edges,
                    GraphEdge(
                        edge_id=_edge_id(res_id, EdgeKind.ACCESSIBLE_TO_ROLE, role_id),
                        source_id=res_id,
                        target_id=role_id,
                        kind=EdgeKind.ACCESSIBLE_TO_ROLE,
                        confidence=Confidence.HIGH if explicit_roles else Confidence.LOW,
                        is_uncertain=not explicit_roles,
                    ),
                    limits,
                )

    sorted_nodes = sorted(nodes.values(), key=lambda n: n.node_id)
    sorted_edges = sorted(edges.values(), key=lambda e: e.edge_id)
    unknown_sorted = sorted(set(unknown_relationships))

    potential_paths = analyze_potential_paths(
        sorted_nodes,
        sorted_edges,
        deployment_context=deployment_context,
        limits=limits,
    )

    fingerprint = _compute_graph_fingerprint(
        sorted_nodes,
        sorted_edges,
        [p.path_id for p in potential_paths],
        unknown_sorted,
    )

    summary = CapabilityGraphSummary(
        server_count=len(normalized),
        role_count=sum(1 for n in sorted_nodes if n.kind == NodeKind.AGENT_ROLE),
        node_count=len(sorted_nodes),
        edge_count=len(sorted_edges),
        uncertain_edge_count=sum(1 for e in sorted_edges if e.is_uncertain),
        potential_path_count=len(potential_paths),
        unconstrained_high_or_critical_paths=sum(
            1
            for p in potential_paths
            if p.policy_status == "unconstrained" and p.severity.rank >= 3
        ),
        unknown_relationship_count=len(unknown_sorted),
    )

    return CapabilityGraph(
        generated_at=generated_at or datetime.now(UTC).isoformat(),
        graph_fingerprint=fingerprint,
        deployment_context_supplied=deployment_context is not None,
        limits_applied={
            "max_graph_nodes": limits.max_graph_nodes,
            "max_graph_edges": limits.max_graph_edges,
            "max_graph_path_depth": limits.max_graph_path_depth,
        },
        nodes=sorted_nodes,
        edges=sorted_edges,
        potential_paths=potential_paths,
        unknown_relationships=unknown_sorted,
        summary=summary,
    )
