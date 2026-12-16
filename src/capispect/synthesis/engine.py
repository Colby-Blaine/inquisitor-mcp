"""Closed-loop advisory policy synthesis orchestrator (CAPISPECT-003).

Workflow:
1. Validate mandatory evidence completeness across all participating servers
   (refuses to certify completeness if any server has uncollected tools/error resources).
2. Build baseline ``CapabilityGraph`` and extract prohibited unconstrained paths.
3. Enumerate atomic remediation candidates respecting ``required_workflows`` and
   operational constraints.
4. Solve for minimal-cost + Pareto-optimal candidate sets via Tier 1 (built-in exact
   weighted hitting set) or Tier 2 (optional Z3 MaxSAT with native UNSAT core).
5. Independently verify EVERY synthesized candidate proposal in closed loop via
   ``simulate_counterfactual()`` before returning it to human reviewers.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from capispect.graph.builder import build_capability_graph
from capispect.graph.models import DeploymentContext
from capispect.models.evidence import EvidenceBundle, SurfaceStatus
from capispect.normalization.normalizer import normalize_evidence
from capispect.reporting.terminal import sanitize_terminal_text
from capispect.simulation.engine import simulate_counterfactual
from capispect.simulation.models import ChangeOperationType, CounterfactualProposal
from capispect.synthesis.candidates import (
    enumerate_candidate_mitigations,
    extract_prohibited_paths,
)
from capispect.synthesis.models import (
    SolverBackend,
    SynthesisConstraints,
    SynthesisReport,
    SynthesisStatus,
    SynthesizedPlan,
)
from capispect.synthesis.solvers import (
    RawSolution,
    resolve_solver_backend,
    solve_builtin_hitting_set,
    solve_z3_maxsat,
)

EXIT_SYNTHESIS_OK = 0
EXIT_SYNTHESIS_UNSAT = 1
EXIT_SYNTHESIS_INCOMPLETE = 4


def _collect_graph_assumptions(graph: Any) -> list[str]:
    collected: set[str] = set()
    for node in graph.nodes:
        collected.update(node.assumptions)
    for edge in graph.edges:
        collected.update(edge.assumptions)
    for path in graph.potential_paths:
        collected.update(path.required_assumptions)
    return sorted(collected)


def _collect_coverage_gaps(bundles: list[EvidenceBundle]) -> list[str]:
    gaps: list[str] = []
    for bundle in bundles:
        if bundle.collection_status.tools != SurfaceStatus.COLLECTED:
            gaps.append(
                f"Server '{bundle.target_id}' has tools surface status "
                f"'{bundle.collection_status.tools.value}' (mandatory for synthesis)."
            )
        if bundle.collection_status.resources == SurfaceStatus.ERROR:
            gaps.append(
                f"Server '{bundle.target_id}' has resources surface status 'error'."
            )
    return gaps


def _build_tradeoff_summary(sol: RawSolution, role_splits: int) -> str:
    kinds = sorted({m.action_kind for m in sol.mitigations})
    parts = [
        f"cost={sol.total_cost:.2f}",
        f"friction={sol.human_friction:.2f}",
        f"changes={sol.mitigation_count}",
        f"actions={','.join(kinds)}",
    ]
    if role_splits > 0:
        parts.append(f"role_splits={role_splits}")
    if sol.pareto_optimal:
        parts.append("pareto_optimal")
    return " | ".join(parts)


def synthesize_policies(
    bundles: list[EvidenceBundle],
    *,
    deployment_context: DeploymentContext | None = None,
    constraints: SynthesisConstraints | None = None,
    synthesized_at: str | None = None,
) -> SynthesisReport:
    """Synthesize ranked, closed-loop verified advisory policy candidates."""
    ts = synthesized_at or datetime.now(UTC).isoformat()
    eff_constraints = constraints or SynthesisConstraints()
    normalized = sorted(
        (normalize_evidence(b) for b in bundles),
        key=lambda b: b.target_id,
    )

    backend = resolve_solver_backend(eff_constraints.solver_backend)

    # 1. Fail closed on incomplete mandatory evidence (never certify over blind spots)
    coverage_gaps = _collect_coverage_gaps(normalized)
    baseline_graph = build_capability_graph(
        normalized,
        deployment_context=deployment_context,
        generated_at=ts,
    )
    if coverage_gaps:
        return SynthesisReport(
            synthesized_at=ts,
            status=SynthesisStatus.INSUFFICIENT_COVERAGE,
            solver_used=backend.value,
            baseline_graph_fingerprint=baseline_graph.graph_fingerprint or "",
            prohibited_path_ids=[],
            candidate_mitigations_evaluated=0,
            plans=[],
            unsat_explanation=None,
            coverage_gaps=coverage_gaps,
            assumptions=_collect_graph_assumptions(baseline_graph),
            exit_code=EXIT_SYNTHESIS_INCOMPLETE,
        )

    # 2. Extract prohibited unconstrained paths
    prohibited_paths = extract_prohibited_paths(
        baseline_graph,
        min_severity=eff_constraints.min_path_severity,
    )
    prohibited_ids = [p.path_id for p in prohibited_paths]
    if not prohibited_ids:
        return SynthesisReport(
            synthesized_at=ts,
            status=SynthesisStatus.ALREADY_CLEAN,
            solver_used=backend.value,
            baseline_graph_fingerprint=baseline_graph.graph_fingerprint or "",
            prohibited_path_ids=[],
            candidate_mitigations_evaluated=0,
            plans=[],
            unsat_explanation=None,
            coverage_gaps=[],
            assumptions=_collect_graph_assumptions(baseline_graph),
            exit_code=EXIT_SYNTHESIS_OK,
        )

    # 3. Enumerate candidate atomic mitigations
    candidates, blocked_reasons = enumerate_candidate_mitigations(
        baseline_graph,
        prohibited_paths,
        eff_constraints,
        deployment_context=deployment_context,
    )
    if len(candidates) > eff_constraints.max_atomic_mitigations:
        return SynthesisReport(
            synthesized_at=ts,
            status=SynthesisStatus.LIMIT_EXCEEDED,
            solver_used=backend.value,
            baseline_graph_fingerprint=baseline_graph.graph_fingerprint or "",
            prohibited_path_ids=prohibited_ids,
            candidate_mitigations_evaluated=len(candidates),
            plans=[],
            unsat_explanation=None,
            coverage_gaps=[
                f"Enumerated {len(candidates)} atomic candidate mitigations, exceeding "
                f"max_atomic_mitigations={eff_constraints.max_atomic_mitigations}."
            ],
            assumptions=_collect_graph_assumptions(baseline_graph),
            exit_code=EXIT_SYNTHESIS_UNSAT,
        )

    # 4. Run selected exact solver tier
    if backend == SolverBackend.Z3_MAXSAT:
        raw_solutions, unsat = solve_z3_maxsat(
            prohibited_ids, candidates, blocked_reasons, eff_constraints
        )
    else:
        raw_solutions, unsat = solve_builtin_hitting_set(
            prohibited_ids, candidates, blocked_reasons, eff_constraints
        )

    if unsat is not None or not raw_solutions:
        return SynthesisReport(
            synthesized_at=ts,
            status=SynthesisStatus.UNSATISFIABLE,
            solver_used=backend.value,
            baseline_graph_fingerprint=baseline_graph.graph_fingerprint or "",
            prohibited_path_ids=prohibited_ids,
            candidate_mitigations_evaluated=len(candidates),
            plans=[],
            unsat_explanation=unsat,
            coverage_gaps=[],
            assumptions=_collect_graph_assumptions(baseline_graph),
            exit_code=EXIT_SYNTHESIS_UNSAT,
        )

    # 5. Closed-loop verification of EVERY synthesized plan via simulate_counterfactual()
    verified_plans: list[SynthesizedPlan] = []
    prohibited_set = set(prohibited_ids)

    for rank_idx, sol in enumerate(raw_solutions, start=1):
        plan_id = f"synth-plan-{rank_idx:02d}"
        proposal = CounterfactualProposal(
            proposal_id=plan_id,
            title=f"Advisory Remediation Plan #{rank_idx} ({len(sol.mitigations)} change(s))",
            author=f"capispect.synthesis ({backend.value})",
            description="; ".join(m.rationale for m in sol.mitigations),
            changes=[m.change for m in sol.mitigations],
        )
        sim_report = simulate_counterfactual(
            normalized,
            proposal,
            deployment_context=deployment_context,
            simulated_at=ts,
        )

        # Independently verify the simulated deployment has zero remaining prohibited paths
        # by inspecting newly introduced regressions and remaining unconstrained paths.
        # Re-run the exact simulated context via graph diff + post-state check.
        # Compute eliminated vs remaining prohibited paths directly from simulation output:
        removed_ids = {p.path_id for p in sim_report.removed_risks}
        # Policy-mediated paths keep the same path_id with downgraded policy_status; inspect
        # them via re-evaluating the proposal's simulated graph cleanly.
        remaining_ids = _verify_remaining_prohibited_paths(
            normalized,
            deployment_context,
            proposal,
            eff_constraints,
            ts,
        )
        eliminated_ids = sorted(
            (prohibited_set - set(remaining_ids)) | (removed_ids & prohibited_set)
        )
        closed_loop_ok = (
            len(remaining_ids) == 0 and len(sim_report.newly_introduced_risks) == 0
        )
        if not closed_loop_ok:
            # Closed-loop simulation detected a multi-change interaction leaving a
            # prohibited path (e.g., split_role moving a same-server path into the
            # new role while revoke_tool_access targeted the original role); reject
            # unverified candidate rather than presenting an unsound plan.
            continue
        role_splits = sum(
            1
            for m in sol.mitigations
            if m.change.operation == ChangeOperationType.SPLIT_ROLE
        )
        final_rank = len(verified_plans) + 1
        final_plan_id = f"synth-plan-{final_rank:02d}"
        verified_plans.append(
            SynthesizedPlan(
                rank=final_rank,
                plan_id=final_plan_id,
                total_cost=sol.total_cost,
                mitigation_count=sol.mitigation_count,
                human_friction_score=sol.human_friction,
                role_splits=role_splits,
                proposal=proposal.model_copy(update={"proposal_id": final_plan_id}),
                eliminated_path_ids=eliminated_ids,
                remaining_prohibited_path_ids=remaining_ids,
                closed_loop_verified=True,
                simulation_recommendation=sim_report.review_recommendation,
                pareto_optimal=sol.pareto_optimal,
                tradeoff_summary=_build_tradeoff_summary(sol, role_splits),
            )
        )

    any_verified = len(verified_plans) > 0
    return SynthesisReport(
        synthesized_at=ts,
        status=SynthesisStatus.OPTIMAL_PLANS_FOUND
        if any_verified
        else SynthesisStatus.UNSATISFIABLE,
        solver_used=backend.value,
        baseline_graph_fingerprint=baseline_graph.graph_fingerprint or "",
        prohibited_path_ids=prohibited_ids,
        candidate_mitigations_evaluated=len(candidates),
        plans=verified_plans,
        unsat_explanation=None,
        coverage_gaps=[],
        assumptions=_collect_graph_assumptions(baseline_graph),
        exit_code=EXIT_SYNTHESIS_OK if any_verified else EXIT_SYNTHESIS_UNSAT,
    )


def _verify_remaining_prohibited_paths(
    bundles: list[EvidenceBundle],
    deployment_context: DeploymentContext | None,
    proposal: CounterfactualProposal,
    constraints: SynthesisConstraints,
    ts: str,
) -> list[str]:
    """Apply proposal to isolated copies and return any remaining unconstrained prohibited paths."""
    import copy

    from capispect.simulation.engine import _apply_change

    prop_map = {b.target_id: copy.deepcopy(b) for b in bundles}
    prop_ctx = (
        copy.deepcopy(deployment_context)
        if deployment_context is not None
        else DeploymentContext()
    )
    for ch in proposal.changes:
        _apply_change(prop_map, prop_ctx, ch)

    proposed_bundles = [prop_map[k] for k in sorted(prop_map.keys())]
    effective_ctx = (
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
        deployment_context=effective_ctx,
        generated_at=ts,
    )
    remaining = extract_prohibited_paths(
        proposed_graph, min_severity=constraints.min_path_severity
    )
    return [p.path_id for p in remaining]


def render_synthesis_terminal(report: SynthesisReport) -> str:
    """Render a sanitized, human-readable terminal summary of a SynthesisReport."""
    s = sanitize_terminal_text
    lines = [
        "=" * 78,
        "Capispect Advisory Policy Synthesis Report",
        f"Status               : {s(report.status.value.upper())}",
        f"Solver Backend       : {s(report.solver_used)}",
        f"Baseline Graph Hash  : {s(report.baseline_graph_fingerprint[:16])}...",
        f"Prohibited Paths     : {len(report.prohibited_path_ids)}",
        f"Atomic Candidates    : {report.candidate_mitigations_evaluated}",
        f"Synthesized Plans    : {len(report.plans)}",
        "=" * 78,
    ]
    if report.coverage_gaps:
        lines.append("\nCoverage Gaps (Refused to Certify Completeness):")
        for gap in report.coverage_gaps:
            lines.append(f"  - {s(gap)}")
    if report.plans:
        lines.append("\nRanked Advisory Plans (Closed-Loop Verified via `capispect simulate`):")
        for plan in report.plans:
            badge = "VERIFIED" if plan.closed_loop_verified else "UNVERIFIED"
            pareto = " [PARETO]" if plan.pareto_optimal else ""
            lines.append(
                f"  #{plan.rank} {s(plan.plan_id)} [{badge}]{pareto} — "
                f"{s(plan.tradeoff_summary)}"
            )
            lines.append(
                f"     Eliminated: {len(plan.eliminated_path_ids)} | "
                f"Remaining: {len(plan.remaining_prohibited_path_ids)} | "
                f"Sim Recommendation: {s(plan.simulation_recommendation.value)}"
            )
            for ch in plan.proposal.changes:
                lines.append(f"     * {s(ch.operation.value)}: {s(ch.rationale or '')}")
    if report.unsat_explanation is not None:
        u = report.unsat_explanation
        lines.append("\nUNSAT Explanation (Minimal Conflict Core):")
        lines.append(f"  Reason: {s(u.reason)}")
        for item in u.minimal_unsat_core:
            lines.append(f"  - Core: {s(item)}")
        for rel in u.suggested_relaxations:
            lines.append(f"  * Suggested Relaxation: {s(rel)}")
    lines.append(f"\nNote: {s(report.assurance_disclaimer)}")
    return "\n".join(lines) + "\n"
