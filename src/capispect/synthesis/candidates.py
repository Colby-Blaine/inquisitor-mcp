"""Deterministic enumeration of atomic remediation candidates for policy synthesis."""

from __future__ import annotations

import hashlib
from typing import Any

from capispect.graph.models import (
    CapabilityGraph,
    DeploymentContext,
    FlowPathType,
    PotentialFlowPath,
)
from capispect.models.finding import Severity
from capispect.simulation.models import ChangeOperationType, HypotheticalChange
from capispect.synthesis.models import (
    DEFAULT_COST_WEIGHTS,
    DEFAULT_FRICTION_WEIGHTS,
    CandidateMitigation,
    SynthesisConstraints,
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_meets_threshold(sev: Severity, minimum: Severity) -> bool:
    """Return True if ``sev`` is at or above ``minimum``."""
    return _SEVERITY_ORDER[sev] >= _SEVERITY_ORDER[minimum]


def extract_prohibited_paths(
    graph: CapabilityGraph,
    *,
    min_severity: Severity = Severity.MEDIUM,
) -> list[PotentialFlowPath]:
    """Return unconstrained modeled paths at or above ``min_severity``."""
    return sorted(
        (
            p
            for p in graph.potential_paths
            if p.policy_status == "unconstrained"
            and severity_meets_threshold(p.severity, min_severity)
        ),
        key=lambda p: p.path_id,
    )


def merge_required_workflows(
    context: DeploymentContext | None,
    constraints: SynthesisConstraints,
) -> dict[str, set[str]]:
    """Combine required workflows declared on ``DeploymentContext`` and ``SynthesisConstraints``."""
    merged: dict[str, set[str]] = {}
    if context is not None:
        for role, items in context.required_workflows.items():
            merged.setdefault(role, set()).update(items)
    for role, items in constraints.required_workflows.items():
        merged.setdefault(role, set()).update(items)
    return merged


def _mitigation_id(kind: str, key: str) -> str:
    digest = hashlib.sha256(f"{kind}|{key}".encode()).hexdigest()[:10]
    return f"mit:{kind}:{digest}"


def _parse_tool_node(node_id: str) -> tuple[str, str] | None:
    """Parse ``tool:<target_id>:<tool_name>`` -> ``(target_id, tool_name)``."""
    if not node_id.startswith("tool:"):
        return None
    rest = node_id[len("tool:") :]
    if ":" not in rest:
        return None
    srv, tool = rest.split(":", 1)
    return srv, tool


def _parse_data_source_node(node_id: str) -> tuple[str, str] | None:
    """Parse ``data_source:<target_id>:<tool_name>`` -> ``(target_id, tool_name)``."""
    if not node_id.startswith("data_source:"):
        return None
    rest = node_id[len("data_source:") :]
    if ":" not in rest:
        return None
    srv, tool = rest.split(":", 1)
    return srv, tool


def _is_tool_protected(role: str, server_id: str, tool_name: str, req: dict[str, set[str]]) -> bool:
    role_req = req.get(role, set())
    return server_id in role_req or f"{server_id}:{tool_name}" in role_req


def _is_server_protected_in_role(
    role: str, server_id: str, req: dict[str, set[str]]
) -> bool:
    role_req = req.get(role, set())
    return server_id in role_req or any(item.startswith(f"{server_id}:") for item in role_req)


def _is_server_protected_anywhere(server_id: str, req: dict[str, set[str]]) -> bool:
    return any(
        _is_server_protected_in_role(role, server_id, req)
        for role in req
    )


def _destination_key_for_path(path: PotentialFlowPath) -> str | None:
    if path.flow_type == FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS:
        return "external_egress"
    if path.flow_type == FlowPathType.CREDENTIAL_TO_EXECUTION_SURFACE:
        return "execution_surface"
    return None


def enumerate_candidate_mitigations(
    graph: CapabilityGraph,
    prohibited_paths: list[PotentialFlowPath],
    constraints: SynthesisConstraints,
    *,
    deployment_context: DeploymentContext | None = None,
) -> tuple[list[CandidateMitigation], dict[str, list[str]]]:
    """Enumerate valid atomic mitigations covering ``prohibited_paths``.

    Returns ``(candidates, blocked_reasons_by_path_id)`` where ``blocked_reasons``
    records workflow or constraint reasons why particular mitigations were excluded
    (used for precise UNSAT-core diagnostics).
    """
    req_workflows = merge_required_workflows(deployment_context, constraints)
    costs = {**DEFAULT_COST_WEIGHTS, **constraints.cost_weights}
    frictions = dict(DEFAULT_FRICTION_WEIGHTS)

    # Deduplicate atomic mitigations by mitigation_id while aggregating covered path_ids
    by_id: dict[str, dict[str, Any]] = {}
    blocked_reasons: dict[str, list[str]] = {p.path_id: [] for p in prohibited_paths}

    def _register(
        *,
        action_kind: str,
        key: str,
        path_id: str,
        conflict_group: str | None,
        change: HypotheticalChange,
        rationale: str,
    ) -> None:
        mid = _mitigation_id(action_kind, key)
        if mid not in by_id:
            by_id[mid] = {
                "mitigation_id": mid,
                "action_kind": action_kind,
                "cost": float(costs.get(action_kind, 2.0)),
                "human_friction": float(frictions.get(action_kind, 0.5)),
                "covers": {path_id},
                "conflict_group": conflict_group,
                "change": change,
                "rationale": rationale,
            }
        else:
            by_id[mid]["covers"].add(path_id)

    for path in prohibited_paths:
        pid = path.path_id
        role = path.agent_role
        dest_key = _destination_key_for_path(path)

        # 1. Policy mediation / deny on destination or execution surface
        if dest_key is not None:
            if constraints.allow_policy_mediation:
                _register(
                    action_kind="policy_require_mediation",
                    key=f"{dest_key}:require_mediation",
                    path_id=pid,
                    conflict_group=f"dest_policy:{dest_key}",
                    change=HypotheticalChange(
                        operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                        destination=dest_key,
                        policy_posture="require_mediation",
                        rationale=(
                            f"Require human/gateway approval on '{dest_key}' to mediate "
                            "unconstrained composite flow."
                        ),
                    ),
                    rationale=(
                        f"Set destination_policies['{dest_key}'] = 'require_mediation' "
                        "(preserves workflow with mediation)."
                    ),
                )
            else:
                blocked_reasons[pid].append(
                    f"policy_require_mediation disabled by constraints for '{dest_key}'"
                )

            if constraints.allow_policy_deny:
                _register(
                    action_kind="policy_deny",
                    key=f"{dest_key}:deny",
                    path_id=pid,
                    conflict_group=f"dest_policy:{dest_key}",
                    change=HypotheticalChange(
                        operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                        destination=dest_key,
                        policy_posture="deny",
                        rationale=f"Deny unconstrained '{dest_key}' transitions by policy.",
                    ),
                    rationale=f"Set destination_policies['{dest_key}'] = 'deny'.",
                )
            else:
                blocked_reasons[pid].append(
                    f"policy_deny disabled by constraints for '{dest_key}'"
                )

        # Extract participating servers and tools along this path
        path_tools: list[tuple[str, str]] = []
        for nid in path.node_ids:
            parsed_t = _parse_tool_node(nid)
            if parsed_t is not None and parsed_t not in path_tools:
                path_tools.append(parsed_t)
            parsed_d = _parse_data_source_node(nid)
            if parsed_d is not None and parsed_d not in path_tools:
                path_tools.append(parsed_d)

        # 2. Role splitting (only separates cross-server paths with >=2 distinct servers)
        distinct_servers = sorted(set(path.participating_servers))
        if len(distinct_servers) >= 2:
            if constraints.allow_role_split:
                for srv_id in distinct_servers:
                    if _is_server_protected_in_role(role, srv_id, req_workflows):
                        blocked_reasons[pid].append(
                            f"required_workflows['{role}'] locks '{srv_id}' to role '{role}'"
                        )
                        continue
                    new_role = f"{role}__isolated_{srv_id}"
                    _register(
                        action_kind="split_role",
                        key=f"{role}->{new_role}:{srv_id}",
                        path_id=pid,
                        conflict_group=f"server_role:{role}:{srv_id}",
                        change=HypotheticalChange(
                            operation=ChangeOperationType.SPLIT_ROLE,
                            role=role,
                            new_role=new_role,
                            grants=[srv_id],
                            rationale=(
                                f"Isolate server '{srv_id}' into dedicated role '{new_role}' "
                                f"to eliminate shared-role composition in '{role}'."
                            ),
                        ),
                        rationale=(
                            f"Split '{srv_id}' out of role '{role}' into isolated role "
                            f"'{new_role}'."
                        ),
                    )
            else:
                blocked_reasons[pid].append("allow_role_split disabled by constraints")

        # 3. Tool revocation (requires explicit role binding in DeploymentContext)
        if deployment_context is not None and deployment_context.agent_roles:
            if constraints.allow_tool_revocation:
                for srv_id, tool_name in path_tools:
                    if _is_tool_protected(role, srv_id, tool_name, req_workflows):
                        blocked_reasons[pid].append(
                            f"required_workflows['{role}'] preserves '{srv_id}:{tool_name}'"
                        )
                        continue
                    _register(
                        action_kind="revoke_tool_access",
                        key=f"{role}:{srv_id}:{tool_name}",
                        path_id=pid,
                        conflict_group=None,
                        change=HypotheticalChange(
                            operation=ChangeOperationType.REVOKE_TOOL_ACCESS,
                            role=role,
                            target_id=srv_id,
                            tool_name=tool_name,
                            rationale=(
                                f"Revoke '{srv_id}:{tool_name}' from role '{role}' to break "
                                "prohibited path."
                            ),
                        ),
                        rationale=f"Revoke tool '{srv_id}:{tool_name}' from role '{role}'.",
                    )
            else:
                blocked_reasons[pid].append("allow_tool_revocation disabled by constraints")

        # 4. Server removal (opt-in high-disruption fallback)
        if constraints.allow_server_removal:
            for srv_id in distinct_servers:
                if _is_server_protected_anywhere(srv_id, req_workflows):
                    blocked_reasons[pid].append(
                        f"required_workflows protects server '{srv_id}' from removal"
                    )
                    continue
                _register(
                    action_kind="remove_server",
                    key=srv_id,
                    path_id=pid,
                    conflict_group=f"server_remove:{srv_id}",
                    change=HypotheticalChange(
                        operation=ChangeOperationType.REMOVE_SERVER,
                        target_id=srv_id,
                        rationale=f"Remove server '{srv_id}' from deployment.",
                    ),
                    rationale=f"Remove server '{srv_id}' from the deployment.",
                )

    candidates = [
        CandidateMitigation(
            mitigation_id=rec["mitigation_id"],
            action_kind=rec["action_kind"],
            cost=rec["cost"],
            human_friction=rec["human_friction"],
            covers_path_ids=sorted(rec["covers"]),
            conflict_group=rec["conflict_group"],
            change=rec["change"],
            rationale=rec["rationale"],
        )
        for rec in by_id.values()
    ]
    # Deterministic ordering: highest path coverage, lowest cost, stable ID
    candidates.sort(key=lambda c: (-len(c.covers_path_ids), c.cost, c.mitigation_id))
    return candidates, blocked_reasons
