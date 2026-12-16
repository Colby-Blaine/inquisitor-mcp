"""Versioned data contracts for two-tier advisory policy synthesis (CAPISPECT-003)."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from capispect import (
    ASSURANCE_DISCLAIMER,
    SYNTHESIS_CONSTRAINTS_SCHEMA_VERSION,
    SYNTHESIS_RESULT_SCHEMA_VERSION,
    __version__,
)
from capispect.models.finding import Severity
from capispect.simulation.models import (
    CounterfactualProposal,
    HypotheticalChange,
    ReviewRecommendation,
)

DEFAULT_COST_WEIGHTS: dict[str, float] = {
    "policy_require_mediation": 1.0,
    "split_role": 2.0,
    "policy_deny": 3.0,
    "revoke_tool_access": 4.0,
    "remove_server": 6.0,
}

DEFAULT_FRICTION_WEIGHTS: dict[str, float] = {
    "policy_require_mediation": 1.0,
    "split_role": 0.25,
    "policy_deny": 0.5,
    "revoke_tool_access": 0.75,
    "remove_server": 1.0,
}


class SolverBackend(StrEnum):
    """Selectable policy synthesis solver backends."""

    AUTO = "auto"
    BUILTIN_HITTING_SET = "builtin_hitting_set"
    Z3_MAXSAT = "z3_maxsat"


class SynthesisStatus(StrEnum):
    """Structured outcome classification for advisory policy synthesis."""

    OPTIMAL_PLANS_FOUND = "optimal_plans_found"
    ALREADY_CLEAN = "already_clean"
    UNSATISFIABLE = "unsatisfiable"
    INSUFFICIENT_COVERAGE = "insufficient_coverage"
    LIMIT_EXCEEDED = "limit_exceeded"


class SynthesisConstraints(BaseModel):
    """Explicit constraints, workflow preservation rules, and cost weights for synthesis."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SYNTHESIS_CONSTRAINTS_SCHEMA_VERSION
    required_workflows: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Hard workflow preservation constraints mapping agent role name to required "
            "server target_ids or 'target_id:tool_name' identifiers."
        ),
    )
    allow_policy_mediation: bool = True
    allow_policy_deny: bool = True
    allow_role_split: bool = True
    allow_tool_revocation: bool = True
    allow_server_removal: bool = False
    min_path_severity: Severity = Severity.MEDIUM
    max_candidates: int = Field(default=5, ge=1, le=20)
    max_mitigations_per_plan: int = Field(default=6, ge=1, le=20)
    max_atomic_mitigations: int = Field(default=50, ge=5, le=200)
    solver_backend: SolverBackend = SolverBackend.AUTO
    cost_weights: dict[str, float] = Field(
        default_factory=lambda: dict(DEFAULT_COST_WEIGHTS),
        description="Operational disruption cost weights by mitigation action kind.",
    )


class CandidateMitigation(BaseModel):
    """Single atomic remediation candidate with deterministic path coverage."""

    model_config = ConfigDict(extra="forbid")

    mitigation_id: str
    action_kind: str
    cost: float = Field(ge=0.0)
    human_friction: float = Field(ge=0.0)
    covers_path_ids: list[str] = Field(default_factory=list)
    conflict_group: str | None = None
    change: HypotheticalChange
    rationale: str


class SynthesizedPlan(BaseModel):
    """Ranked, closed-loop verified advisory remediation plan."""

    model_config = ConfigDict(extra="forbid")

    rank: int = Field(ge=1)
    plan_id: str
    total_cost: float = Field(ge=0.0)
    mitigation_count: int = Field(ge=1)
    human_friction_score: float = Field(ge=0.0)
    role_splits: int = Field(ge=0)
    proposal: CounterfactualProposal
    eliminated_path_ids: list[str] = Field(default_factory=list)
    remaining_prohibited_path_ids: list[str] = Field(default_factory=list)
    closed_loop_verified: bool = False
    simulation_recommendation: ReviewRecommendation
    pareto_optimal: bool = False
    tradeoff_summary: str


class UnsatExplanation(BaseModel):
    """Counterexample / minimal UNSAT core explaining why no feasible policy exists."""

    model_config = ConfigDict(extra="forbid")

    reason: str
    conflicting_path_ids: list[str] = Field(default_factory=list)
    conflicting_workflows: list[str] = Field(default_factory=list)
    minimal_unsat_core: list[str] = Field(default_factory=list)
    suggested_relaxations: list[str] = Field(default_factory=list)


class SynthesisReport(BaseModel):
    """Versioned advisory policy synthesis result artifact."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SYNTHESIS_RESULT_SCHEMA_VERSION
    capispect_version: str = __version__
    synthesized_at: str
    status: SynthesisStatus
    solver_used: str
    baseline_graph_fingerprint: str
    prohibited_path_ids: list[str] = Field(default_factory=list)
    candidate_mitigations_evaluated: int = Field(default=0, ge=0)
    plans: list[SynthesizedPlan] = Field(default_factory=list)
    unsat_explanation: UnsatExplanation | None = None
    coverage_gaps: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    exit_code: int
    assurance_disclaimer: str = (
        ASSURANCE_DISCLAIMER
        + " Synthesized candidate policies are advisory only: they remediate modeled "
        "potential capability paths under stated assumptions and require human review "
        "plus an external runtime enforcement layer to take effect."
    )
