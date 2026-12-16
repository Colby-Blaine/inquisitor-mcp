"""Counterfactual security impact simulation engine.

Reuses Capispect's production ``build_capability_graph`` and
``compare_capability_graphs`` on isolated deep copies of observed evidence and
deployment context—never mutating live or observed state.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime

from capispect.graph.builder import build_capability_graph
from capispect.graph.models import DeploymentContext, GraphChangeSignificance
from capispect.graph.regression import compare_capability_graphs
from capispect.models.evidence import EvidenceBundle, SurfaceStatus
from capispect.normalization.normalizer import normalize_evidence
from capispect.reporting.terminal import sanitize_terminal_text
from capispect.simulation.models import (
    ChangeOperationType,
    CounterfactualImpactReport,
    CounterfactualProposal,
    HypotheticalChange,
    ReviewRecommendation,
)


class CounterfactualError(ValueError):
    """Raised when a counterfactual change proposal is invalid or inapplicable."""


def _apply_change(
    bundles_by_id: dict[str, EvidenceBundle],
    ctx: DeploymentContext,
    change: HypotheticalChange,
) -> tuple[str, set[str], set[str], set[str]]:
    """Apply a single hypothetical change to isolated copies in memory."""
    op = change.operation
    servers: set[str] = set()
    roles: set[str] = set()
    domains: set[str] = set()

    if op == ChangeOperationType.ADD_SERVER:
        if change.server_bundle is None:
            raise CounterfactualError("ADD_SERVER requires 'server_bundle'.")
        b = normalize_evidence(copy.deepcopy(change.server_bundle))
        bundles_by_id[b.target_id] = b
        servers.add(b.target_id)
        if change.trust_domain:
            ctx.server_trust_domains[b.target_id] = change.trust_domain
            domains.add(change.trust_domain)
        if change.role:
            ctx.agent_roles.setdefault(change.role, [])
            if b.target_id not in ctx.agent_roles[change.role]:
                ctx.agent_roles[change.role].append(b.target_id)
            roles.add(change.role)
        return (f"add_server:{b.target_id}", servers, roles, domains)

    if op == ChangeOperationType.REMOVE_SERVER:
        if not change.target_id:
            raise CounterfactualError("REMOVE_SERVER requires 'target_id'.")
        tid = change.target_id
        bundles_by_id.pop(tid, None)
        if tid in ctx.server_trust_domains:
            domains.add(ctx.server_trust_domains.pop(tid))
        for rname, grants in ctx.agent_roles.items():
            filtered = [g for g in grants if g != tid and not g.startswith(f"{tid}:")]
            if len(filtered) != len(grants):
                ctx.agent_roles[rname] = filtered
                roles.add(rname)
        servers.add(tid)
        return (f"remove_server:{tid}", servers, roles, domains)

    if op == ChangeOperationType.GRANT_TOOL_ACCESS:
        if not change.role or not change.target_id:
            raise CounterfactualError("GRANT_TOOL_ACCESS requires 'role' and 'target_id'.")
        grant = f"{change.target_id}:{change.tool_name}" if change.tool_name else change.target_id
        ctx.agent_roles.setdefault(change.role, [])
        if grant not in ctx.agent_roles[change.role]:
            ctx.agent_roles[change.role].append(grant)
        servers.add(change.target_id)
        roles.add(change.role)
        return (f"grant_tool_access:{change.role}<-{grant}", servers, roles, domains)

    if op == ChangeOperationType.REVOKE_TOOL_ACCESS:
        if not change.role or not change.target_id:
            raise CounterfactualError("REVOKE_TOOL_ACCESS requires 'role' and 'target_id'.")
        grant = f"{change.target_id}:{change.tool_name}" if change.tool_name else change.target_id
        existing = ctx.agent_roles.get(change.role, [])
        if change.tool_name:
            # If role had whole-server grant, expand to remaining tools on that server
            if change.target_id in existing and change.target_id in bundles_by_id:
                rem = [
                    f"{change.target_id}:{t.name}"
                    for t in bundles_by_id[change.target_id].tools
                    if t.name != change.tool_name
                ]
                existing = [g for g in existing if g != change.target_id] + rem
            ctx.agent_roles[change.role] = [g for g in existing if g != grant]
        else:
            ctx.agent_roles[change.role] = [
                g
                for g in existing
                if g != change.target_id and not g.startswith(f"{change.target_id}:")
            ]
        servers.add(change.target_id)
        roles.add(change.role)
        return (f"revoke_tool_access:{change.role}-x-{grant}", servers, roles, domains)

    if op == ChangeOperationType.CHANGE_ROLE_BINDINGS:
        if not change.role or change.grants is None:
            raise CounterfactualError("CHANGE_ROLE_BINDINGS requires 'role' and 'grants'.")
        ctx.agent_roles[change.role] = list(change.grants)
        roles.add(change.role)
        for g in change.grants:
            servers.add(g.split(":", 1)[0])
        return (f"change_role_bindings:{change.role}={change.grants}", servers, roles, domains)

    if op == ChangeOperationType.SPLIT_ROLE:
        if not change.role or not change.new_role or not change.grants:
            raise CounterfactualError(
                "SPLIT_ROLE requires 'role', 'new_role', and non-empty 'grants'."
            )
        if change.role == change.new_role:
            raise CounterfactualError("SPLIT_ROLE requires distinct 'role' and 'new_role'.")
        existing = list(
            ctx.agent_roles.get(change.role, sorted(bundles_by_id.keys()))
        )
        moved_grants = list(change.grants)
        for g in moved_grants:
            if ":" in g:
                srv_id, t_name = g.split(":", 1)
                if srv_id in existing and srv_id in bundles_by_id:
                    rem = [
                        f"{srv_id}:{t.name}"
                        for t in bundles_by_id[srv_id].tools
                        if t.name != t_name
                    ]
                    existing = [item for item in existing if item != srv_id] + rem
                existing = [item for item in existing if item != g]
            else:
                existing = [
                    item
                    for item in existing
                    if item != g and not item.startswith(f"{g}:")
                ]
        ctx.agent_roles[change.role] = existing
        target_role_grants = list(ctx.agent_roles.get(change.new_role, []))
        for g in moved_grants:
            if g not in target_role_grants:
                target_role_grants.append(g)
            servers.add(g.split(":", 1)[0])
        ctx.agent_roles[change.new_role] = target_role_grants
        roles.add(change.role)
        roles.add(change.new_role)
        return (
            f"split_role:{change.role}->{change.new_role}({moved_grants})",
            servers,
            roles,
            domains,
        )

    if op == ChangeOperationType.MOVE_TRUST_DOMAIN:
        if not change.target_id or not change.trust_domain:
            raise CounterfactualError("MOVE_TRUST_DOMAIN requires 'target_id' and 'trust_domain'.")
        old = ctx.server_trust_domains.get(change.target_id)
        if old:
            domains.add(old)
        ctx.server_trust_domains[change.target_id] = change.trust_domain
        servers.add(change.target_id)
        domains.add(change.trust_domain)
        return (
            f"move_trust_domain:{change.target_id}->{change.trust_domain}",
            servers,
            roles,
            domains,
        )

    if op == ChangeOperationType.CHANGE_DESTINATION_POLICY:
        if not change.destination or not change.policy_posture:
            raise CounterfactualError(
                "CHANGE_DESTINATION_POLICY requires 'destination' and 'policy_posture'."
            )
        if change.policy_posture not in {"allow", "deny", "require_mediation"}:
            raise CounterfactualError(
                f"Invalid policy_posture '{change.policy_posture}' "
                "(expected allow | deny | require_mediation)."
            )
        ctx.destination_policies[change.destination] = change.policy_posture
        return (
            f"change_destination_policy:{change.destination}={change.policy_posture}",
            servers,
            roles,
            domains,
        )

    if op in {
        ChangeOperationType.MODIFY_CAPABILITY_DECLARATION,
        ChangeOperationType.MODIFY_TOOL_SCHEMA,
    }:
        if not change.target_id or not change.tool_name:
            raise CounterfactualError(f"{op.value} requires 'target_id' and 'tool_name'.")
        bundle = bundles_by_id.get(change.target_id)
        if bundle is None:
            raise CounterfactualError(f"Unknown target_id '{change.target_id}' in deployment.")
        updated_tools = []
        matched = False
        for t in bundle.tools:
            if t.name == change.tool_name:
                matched = True
                updates: dict[str, object] = {}
                if change.description is not None:
                    updates["description"] = change.description
                if change.annotations is not None:
                    updates["annotations"] = change.annotations
                if change.input_schema is not None:
                    updates["input_schema"] = copy.deepcopy(change.input_schema)
                updated_tools.append(t.model_copy(update=updates))
            else:
                updated_tools.append(t)
        if not matched:
            raise CounterfactualError(
                f"Tool '{change.tool_name}' not found on server '{change.target_id}'."
            )
        bundles_by_id[change.target_id] = normalize_evidence(
            bundle.model_copy(update={"tools": updated_tools})
        )
        servers.add(change.target_id)
        return (f"{op.value}:{change.target_id}:{change.tool_name}", servers, roles, domains)

    raise CounterfactualError(f"Unsupported operation: {op}")


def simulate_counterfactual(
    observed_bundles: list[EvidenceBundle],
    proposal: CounterfactualProposal,
    *,
    deployment_context: DeploymentContext | None = None,
    simulated_at: str | None = None,
) -> CounterfactualImpactReport:
    """Simulate a hypothetical deployment proposal against an approved deployment state.

    Guarantees zero mutation of ``observed_bundles`` or ``deployment_context``.
    """
    ts = simulated_at or datetime.now(UTC).isoformat()

    # Isolated deep copies of observed baseline state
    base_bundles = [normalize_evidence(copy.deepcopy(b)) for b in observed_bundles]
    base_ctx = (
        copy.deepcopy(deployment_context) if deployment_context is not None else DeploymentContext()
    )

    baseline_graph = build_capability_graph(
        base_bundles,
        deployment_context=deployment_context,
        generated_at=ts,
    )

    # Apply proposal to isolated proposed copies
    prop_map: dict[str, EvidenceBundle] = {b.target_id: copy.deepcopy(b) for b in base_bundles}
    prop_ctx = copy.deepcopy(base_ctx)
    applied: list[str] = []
    aff_servers: set[str] = set()
    aff_roles: set[str] = set()
    aff_domains: set[str] = set()

    for ch in proposal.changes:
        desc, srvs, rls, doms = _apply_change(prop_map, prop_ctx, ch)
        applied.append(desc)
        aff_servers.update(srvs)
        aff_roles.update(rls)
        aff_domains.update(doms)

    proposed_bundles = [prop_map[k] for k in sorted(prop_map.keys())]
    effective_prop_ctx = (
        prop_ctx
        if (
            deployment_context is not None
            or prop_ctx.agent_roles
            or prop_ctx.server_trust_domains
            or prop_ctx.destination_policies
        )
        else None
    )
    proposed_graph = build_capability_graph(
        proposed_bundles,
        deployment_context=effective_prop_ctx,
        generated_at=ts,
    )
    diff = compare_capability_graphs(baseline_graph, proposed_graph, compared_at=ts)

    # Detect emergent multi-change interaction (multiple individually benign changes combining)
    interaction = False
    if len(proposal.changes) >= 2 and diff.regressions:
        indiv_regs = 0
        for ch in proposal.changes:
            solo_map = {b.target_id: copy.deepcopy(b) for b in base_bundles}
            solo_ctx = copy.deepcopy(base_ctx)
            try:
                _apply_change(solo_map, solo_ctx, ch)
            except CounterfactualError:
                continue
            solo_graph = build_capability_graph(
                [solo_map[k] for k in sorted(solo_map.keys())],
                deployment_context=solo_ctx
                if (
                    deployment_context is not None
                    or solo_ctx.agent_roles
                    or solo_ctx.destination_policies
                    or solo_ctx.server_trust_domains
                )
                else None,
                generated_at=ts,
            )
            solo_diff = compare_capability_graphs(baseline_graph, solo_graph, compared_at=ts)
            if solo_diff.regressions:
                indiv_regs += 1
        if indiv_regs == 0:
            interaction = True

    # Identify affected roles & policy violations & uncertainties & missing coverage
    for p in diff.new_risky_paths:
        aff_roles.add(p.agent_role)
    for r in diff.regressions:
        if r.agent_role != "*":
            aff_roles.add(r.agent_role)

    policy_violations = [
        f"{r.change_type} ({r.significance.value}): {r.explanation}"
        for r in diff.regressions
        if r.significance in {GraphChangeSignificance.HIGH, GraphChangeSignificance.CRITICAL}
    ]
    uncertainties = sorted(set(proposed_graph.unknown_relationships))
    req_coverage: list[str] = []
    for b in proposed_bundles:
        if b.collection_status.tools != SurfaceStatus.COLLECTED:
            req_coverage.append(
                f"Collect complete tool surface for '{b.target_id}' "
                f"(status='{b.collection_status.tools.value}')."
            )
    if effective_prop_ctx is None:
        req_coverage.append(
            "Supply explicit DeploymentContext (agent_roles, trust domains, policies)."
        )

    if req_coverage and any(
        b.collection_status.tools != SurfaceStatus.COLLECTED for b in proposed_bundles
    ):
        rec = ReviewRecommendation.INSUFFICIENT_COVERAGE
        exit_code = 4
    elif diff.highest_significance in {
        GraphChangeSignificance.HIGH,
        GraphChangeSignificance.CRITICAL,
    }:
        rec = ReviewRecommendation.BLOCK_RECOMMENDED
        exit_code = 1
    elif diff.regressions or diff.new_trust_domain_crossings:
        rec = ReviewRecommendation.REVIEW_REQUIRED
        exit_code = 1
    else:
        rec = ReviewRecommendation.APPROVE_LOW_IMPACT
        exit_code = 0

    return CounterfactualImpactReport(
        simulated_at=ts,
        proposal_id=proposal.proposal_id,
        proposal_title=proposal.title,
        applied_changes=applied,
        affected_servers=sorted(aff_servers),
        affected_roles=sorted(aff_roles),
        affected_trust_domains=sorted(aff_domains),
        baseline_graph_fingerprint=baseline_graph.graph_fingerprint,
        proposed_graph_fingerprint=proposed_graph.graph_fingerprint,
        graph_diff=diff,
        newly_introduced_risks=diff.regressions,
        removed_risks=diff.resolved_risky_paths,
        policy_violations=policy_violations,
        remaining_uncertainties=uncertainties,
        required_assessment_coverage=req_coverage,
        multi_change_interaction_detected=interaction,
        review_recommendation=rec,
        exit_code=exit_code,
    )


def render_simulation_terminal(report: CounterfactualImpactReport) -> str:
    """Render a sanitized terminal summary for a CounterfactualImpactReport."""
    lines = [
        "=" * 78,
        f"Capispect Counterfactual Simulation: {sanitize_terminal_text(report.proposal_title)} "
        f"[{report.proposal_id}]",
        f"Recommendation: {report.review_recommendation.value.upper()} (exit={report.exit_code})",
        f"Applied changes: {len(report.applied_changes)} | "
        f"New risks: {len(report.newly_introduced_risks)} | "
        f"Removed risks: {len(report.removed_risks)} | "
        f"Multi-change interaction: {report.multi_change_interaction_detected}",
        f"Affected servers: {', '.join(report.affected_servers) or 'none'}",
        f"Affected roles:   {', '.join(report.affected_roles) or 'none'}",
    ]
    for r in report.newly_introduced_risks:
        lines.append(
            f"  [RISK:{r.significance.value.upper()}] {sanitize_terminal_text(r.explanation)}"
        )
    for u in report.remaining_uncertainties:
        lines.append(f"  [UNCERTAINTY] {sanitize_terminal_text(u)}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"
