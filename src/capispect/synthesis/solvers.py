"""Two-tier exact policy synthesis solvers (Built-in Weighted Hitting Set & Optional Z3 MaxSAT)."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

from capispect.synthesis.models import (
    CandidateMitigation,
    SolverBackend,
    SynthesisConstraints,
    UnsatExplanation,
)


class SolverUnavailableError(RuntimeError):
    """Raised when an explicitly requested optional solver backend is unavailable."""


@dataclass(frozen=True, slots=True)
class RawSolution:
    """Raw solver cover before closed-loop simulation verification."""

    mitigations: tuple[CandidateMitigation, ...]
    total_cost: float
    human_friction: float
    mitigation_count: int
    pareto_optimal: bool


def is_z3_available() -> bool:
    """Return True if optional ``z3-solver`` is importable."""
    try:
        importlib.import_module("z3")
        return True
    except ImportError:
        return False


def _is_dominated(a: tuple[float, float, int], b: tuple[float, float, int]) -> bool:
    """Return True if objective vector ``b`` dominates ``a`` (all <= and at least one <)."""
    return (
        b[0] <= a[0]
        and b[1] <= a[1]
        and b[2] <= a[2]
        and (b[0] < a[0] or b[1] < a[1] or b[2] < a[2])
    )


def _rank_and_mark_pareto(
    raw_sets: list[tuple[CandidateMitigation, ...]],
    *,
    max_candidates: int,
) -> list[RawSolution]:
    """Deduplicate, compute Pareto optimality, and return deterministic top-k solutions."""
    dedup: dict[tuple[str, ...], tuple[CandidateMitigation, ...]] = {}
    for combo in raw_sets:
        ordered = tuple(sorted(combo, key=lambda c: c.mitigation_id))
        key = tuple(c.mitigation_id for c in ordered)
        dedup[key] = ordered

    scored: list[tuple[tuple[float, float, int], tuple[CandidateMitigation, ...]]] = []
    for combo in dedup.values():
        cost = round(sum(c.cost for c in combo), 4)
        friction = round(sum(c.human_friction for c in combo), 4)
        count = len(combo)
        scored.append(((cost, friction, count), combo))

    pareto_flags: list[bool] = []
    for idx, (obj_a, _) in enumerate(scored):
        dominated = any(
            _is_dominated(obj_a, obj_b)
            for jdx, (obj_b, _) in enumerate(scored)
            if jdx != idx
        )
        pareto_flags.append(not dominated)

    solutions = [
        RawSolution(
            mitigations=combo,
            total_cost=obj[0],
            human_friction=obj[1],
            mitigation_count=obj[2],
            pareto_optimal=is_pareto,
        )
        for (obj, combo), is_pareto in zip(scored, pareto_flags, strict=True)
    ]
    # Rank Pareto-optimal plans first, then lowest cost, lowest friction, fewest changes, stable IDs
    solutions.sort(
        key=lambda s: (
            not s.pareto_optimal,
            s.total_cost,
            s.human_friction,
            s.mitigation_count,
            tuple(m.mitigation_id for m in s.mitigations),
        )
    )
    return solutions[:max_candidates]


def _build_unsat_explanation(
    prohibited_path_ids: list[str],
    candidates: list[CandidateMitigation],
    blocked_reasons: dict[str, list[str]],
    constraints: SynthesisConstraints,
    *,
    z3_core_labels: list[str] | None = None,
) -> UnsatExplanation:
    """Construct a precise minimal UNSAT core and actionable relaxation guidance."""
    covered_by_any: set[str] = set()
    for c in candidates:
        covered_by_any.update(c.covers_path_ids)

    uncoverable = [pid for pid in prohibited_path_ids if pid not in covered_by_any]
    conflicting_paths = (
        sorted(z3_core_labels)
        if z3_core_labels
        else (uncoverable if uncoverable else list(prohibited_path_ids))
    )

    workflows: set[str] = set()
    core: list[str] = []
    relaxations: list[str] = []

    for pid in conflicting_paths:
        reasons = sorted(set(blocked_reasons.get(pid, [])))
        if reasons:
            core.append(f"path {pid} uncoverable: {'; '.join(reasons)}")
            for r in reasons:
                if "required_workflows" in r:
                    workflows.add(r)
        else:
            core.append(
                f"path {pid} cannot be covered simultaneously within "
                f"max_mitigations_per_plan={constraints.max_mitigations_per_plan}"
            )

    if not constraints.allow_policy_mediation:
        relaxations.append(
            "Enable allow_policy_mediation=True to permit 'require_mediation' gates "
            "while preserving required workflows."
        )
    if not constraints.allow_role_split:
        relaxations.append(
            "Enable allow_role_split=True to isolate conflicting servers into separate roles."
        )
    if workflows:
        relaxations.append(
            "Split or relax conflicting required_workflows bindings so sensitive sources and "
            "unconstrained destinations/execution surfaces are not required in the same role."
        )
    if not uncoverable and prohibited_path_ids:
        relaxations.append(
            f"Increase max_mitigations_per_plan (currently {constraints.max_mitigations_per_plan}) "
            "to allow covering independent prohibited paths."
        )
    if not relaxations:
        relaxations.append(
            "Allow at least one remediation family (policy mediation, role splitting, or tool "
            "revocation) or declare explicit DeploymentContext.resource_classifications."
        )

    reason = (
        f"No feasible policy modification covers all {len(prohibited_path_ids)} prohibited "
        f"path(s) under the declared required_workflows and allowed mitigation constraints."
    )
    return UnsatExplanation(
        reason=reason,
        conflicting_path_ids=conflicting_paths,
        conflicting_workflows=sorted(workflows),
        minimal_unsat_core=core,
        suggested_relaxations=relaxations,
    )


def solve_builtin_hitting_set(
    prohibited_path_ids: list[str],
    candidates: list[CandidateMitigation],
    blocked_reasons: dict[str, list[str]],
    constraints: SynthesisConstraints,
    *,
    max_search_nodes: int = 50_000,
) -> tuple[list[RawSolution], UnsatExplanation | None]:
    """Tier 1: Exact bounded branch-and-bound Weighted Hitting Set solver (zero external deps)."""
    num_paths = len(prohibited_path_ids)
    if num_paths == 0:
        return [], None

    path_index = {pid: idx for idx, pid in enumerate(prohibited_path_ids)}
    all_mask = (1 << num_paths) - 1

    cand_masks: list[int] = []
    for c in candidates:
        mask = 0
        for pid in c.covers_path_ids:
            if pid in path_index:
                mask |= 1 << path_index[pid]
        cand_masks.append(mask)

    # Fast UNSAT check: any prohibited path with zero covering candidates
    path_coverers: list[list[int]] = [[] for _ in range(num_paths)]
    for c_idx, mask in enumerate(cand_masks):
        for p_idx in range(num_paths):
            if mask & (1 << p_idx):
                path_coverers[p_idx].append(c_idx)

    if any(not coverers for coverers in path_coverers):
        return [], _build_unsat_explanation(
            prohibited_path_ids, candidates, blocked_reasons, constraints
        )

    # Sort coverers per path by lowest cost then highest coverage for tight initial bounds
    for coverers in path_coverers:
        coverers.sort(
            key=lambda i: (
                candidates[i].cost,
                -cand_masks[i].bit_count(),
                candidates[i].mitigation_id,
            )
        )

    found_covers: list[tuple[CandidateMitigation, ...]] = []
    seen_keys: set[tuple[str, ...]] = set()
    max_pool = max(constraints.max_candidates * 8, 32)
    nodes_visited = 0

    def _is_redundant(chosen_idxs: list[int]) -> bool:
        for skip_pos in range(len(chosen_idxs)):
            union_without = 0
            for pos, c_idx in enumerate(chosen_idxs):
                if pos != skip_pos:
                    union_without |= cand_masks[c_idx]
            if union_without == all_mask:
                return True
        return False

    def _dfs(
        covered: int,
        chosen: list[int],
        used_groups: set[str],
        cur_cost: float,
    ) -> None:
        nonlocal nodes_visited
        if nodes_visited >= max_search_nodes or len(found_covers) >= max_pool:
            return
        nodes_visited += 1

        if covered == all_mask:
            if not _is_redundant(chosen):
                combo = tuple(candidates[i] for i in chosen)
                key = tuple(sorted(c.mitigation_id for c in combo))
                if key not in seen_keys:
                    seen_keys.add(key)
                    found_covers.append(combo)
            return

        if len(chosen) >= constraints.max_mitigations_per_plan:
            return

        # MRV: pick uncovered path with fewest valid remaining coverers
        best_p = -1
        best_options: list[int] | None = None
        for p_idx in range(num_paths):
            if covered & (1 << p_idx):
                continue
            opts = [
                c_idx
                for c_idx in path_coverers[p_idx]
                if (
                    candidates[c_idx].conflict_group is None
                    or candidates[c_idx].conflict_group not in used_groups
                )
            ]
            if not opts:
                return  # Dead end
            if best_options is None or len(opts) < len(best_options):
                best_p = p_idx
                best_options = opts
                if len(opts) == 1:
                    break

        if best_p < 0 or best_options is None:
            return

        for c_idx in best_options:
            cand = candidates[c_idx]
            grp = cand.conflict_group
            if grp is not None:
                used_groups.add(grp)
            chosen.append(c_idx)
            _dfs(covered | cand_masks[c_idx], chosen, used_groups, cur_cost + cand.cost)
            chosen.pop()
            if grp is not None:
                used_groups.discard(grp)

    _dfs(0, [], set(), 0.0)

    if not found_covers:
        return [], _build_unsat_explanation(
            prohibited_path_ids, candidates, blocked_reasons, constraints
        )

    ranked = _rank_and_mark_pareto(found_covers, max_candidates=constraints.max_candidates)
    return ranked, None


def solve_z3_maxsat(
    prohibited_path_ids: list[str],
    candidates: list[CandidateMitigation],
    blocked_reasons: dict[str, list[str]],
    constraints: SynthesisConstraints,
) -> tuple[list[RawSolution], UnsatExplanation | None]:
    """Tier 2: Optional Z3 Weighted Partial MaxSAT solver with native UNSAT core extraction."""
    try:
        z3: Any = importlib.import_module("z3")
    except ImportError as exc:
        raise SolverUnavailableError(
            "Solver backend 'z3_maxsat' requested, but optional dependency 'z3-solver' "
            "is not installed. Install with `pip install 'capispect[synthesis]'` or use "
            "`--solver builtin_hitting_set`."
        ) from exc

    if not prohibited_path_ids:
        return [], None

    # 1. Check satisfiability with tracked per-path assertions so UNSAT yields a native Z3 core
    sat_solver = z3.Solver()
    vars_by_idx = [z3.Bool(f"m_{i}") for i in range(len(candidates))]

    # Conflict-group mutual exclusion
    groups: dict[str, list[int]] = {}
    for idx, cand in enumerate(candidates):
        if cand.conflict_group is not None:
            groups.setdefault(cand.conflict_group, []).append(idx)
    for idxs in groups.values():
        if len(idxs) > 1:
            sat_solver.add(z3.AtMost(*[vars_by_idx[i] for i in idxs], 1))

    if vars_by_idx:
        sat_solver.add(z3.AtMost(*vars_by_idx, constraints.max_mitigations_per_plan))

    track_to_pid: dict[str, str] = {}
    for p_idx, pid in enumerate(prohibited_path_ids):
        cover_vars = [vars_by_idx[i] for i, c in enumerate(candidates) if pid in c.covers_path_ids]
        tracker = z3.Bool(f"cover_path_{p_idx}")
        track_to_pid[str(tracker)] = pid
        clause = z3.Or(*cover_vars) if cover_vars else z3.BoolVal(False)
        sat_solver.assert_and_track(clause, tracker)

    if sat_solver.check() != z3.sat:
        core_labels = [
            track_to_pid[str(lit)]
            for lit in sat_solver.unsat_core()
            if str(lit) in track_to_pid
        ]
        return [], _build_unsat_explanation(
            prohibited_path_ids,
            candidates,
            blocked_reasons,
            constraints,
            z3_core_labels=core_labels,
        )

    # 2. Enumerate top-k distinct optimal/diverse solutions via Z3 Optimize + blocking clauses
    opt = z3.Optimize()
    for idxs in groups.values():
        if len(idxs) > 1:
            opt.add(z3.AtMost(*[vars_by_idx[i] for i in idxs], 1))
    if vars_by_idx:
        opt.add(z3.AtMost(*vars_by_idx, constraints.max_mitigations_per_plan))
    for pid in prohibited_path_ids:
        cover_vars = [vars_by_idx[i] for i, c in enumerate(candidates) if pid in c.covers_path_ids]
        opt.add(z3.Or(*cover_vars))

    for idx, cand in enumerate(candidates):
        int_weight = max(1, round(cand.cost * 100))
        opt.add_soft(z3.Not(vars_by_idx[idx]), weight=int_weight)

    found_covers: list[tuple[CandidateMitigation, ...]] = []
    max_enum = max(constraints.max_candidates * 4, 16)
    for _ in range(max_enum):
        if opt.check() != z3.sat:
            break
        model = opt.model()
        chosen_idxs = [i for i, v in enumerate(vars_by_idx) if z3.is_true(model.evaluate(v))]
        if not chosen_idxs:
            break
        found_covers.append(tuple(candidates[i] for i in chosen_idxs))
        # Block exact subset or any superset of this chosen cover to discover diverse alternatives
        opt.add(z3.Or(*[z3.Not(vars_by_idx[i]) for i in chosen_idxs]))

    ranked = _rank_and_mark_pareto(found_covers, max_candidates=constraints.max_candidates)
    return ranked, None


def resolve_solver_backend(requested: SolverBackend) -> SolverBackend:
    """Resolve ``SolverBackend.AUTO`` into a concrete solver backend."""
    if requested == SolverBackend.AUTO:
        return SolverBackend.Z3_MAXSAT if is_z3_available() else SolverBackend.BUILTIN_HITTING_SET
    return requested
