"""Unit, closed-loop, CLI, and solver-parity tests for CAPISPECT-003 policy synthesis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from capispect.cli.main import EXIT_EXECUTION_ERROR, EXIT_OK
from capispect.cli.main import main as cli_main
from capispect.graph.models import DeploymentContext
from capispect.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolAnnotations,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from capispect.models.finding import Severity
from capispect.normalization.normalizer import normalize_evidence
from capispect.simulation.engine import simulate_counterfactual
from capispect.simulation.models import ChangeOperationType
from capispect.synthesis import (
    EXIT_SYNTHESIS_INCOMPLETE,
    EXIT_SYNTHESIS_OK,
    EXIT_SYNTHESIS_UNSAT,
    SolverBackend,
    SolverUnavailableError,
    SynthesisConstraints,
    SynthesisStatus,
    is_z3_available,
    render_synthesis_terminal,
    synthesize_policies,
)

SCHEMAS_DIR = Path(__file__).resolve().parent.parent.parent / "schemas"


def _make_bundle(
    name: str,
    tools: list[ToolEvidence],
    *,
    tools_status: SurfaceStatus = SurfaceStatus.COLLECTED,
) -> EvidenceBundle:
    raw = EvidenceBundle(
        target_id=name,
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-16T00:00:00+00:00",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name=name, version="1.0.0"),
        transport=TransportMetadata(transport_type=TransportType.STDIO),
        capabilities=ServerCapabilities(tools={} if tools else None),
        collection_status=CapabilitySurfaceStatus(
            tools=tools_status,
            resources=SurfaceStatus.COLLECTED,
            prompts=SurfaceStatus.COLLECTED,
        ),
        tools=tools,
    )
    return normalize_evidence(raw)


def _tool(
    name: str,
    desc: str,
    props: dict[str, Any] | None = None,
    *,
    read_only: bool | None = None,
    open_world: bool | None = None,
) -> ToolEvidence:
    return ToolEvidence(
        name=name,
        description=desc,
        input_schema={
            "type": "object",
            "properties": props or {"q": {"type": "string", "maxLength": 64}},
            "additionalProperties": False,
        },
        annotations=ToolAnnotations(read_only_hint=read_only, open_world_hint=open_world),
    )


def _hr_bundle() -> EvidenceBundle:
    return _make_bundle(
        "hr-records-mcp",
        [
            _tool(
                "read_employee_record",
                "Read confidential HR employee salary and SSN records from payroll vault.",
                {"employee_id": {"type": "string", "maxLength": 16}},
                read_only=True,
                open_world=False,
            )
        ],
    )


def _mailer_bundle() -> EvidenceBundle:
    return _make_bundle(
        "external-mailer-mcp",
        [
            _tool(
                "send_external_email",
                "Send outbound email messages to arbitrary external internet recipients.",
                {"to": {"type": "string"}, "body": {"type": "string"}},
                read_only=False,
                open_world=True,
            )
        ],
    )


def _secrets_bundle() -> EvidenceBundle:
    return _make_bundle(
        "secrets-vault-mcp",
        [
            _tool(
                "get_api_credentials",
                "Fetch production API tokens, database passwords, and private secret keys.",
                {"name": {"type": "string"}},
                read_only=True,
                open_world=False,
            )
        ],
    )


def _shell_bundle() -> EvidenceBundle:
    return _make_bundle(
        "ops-runner-mcp",
        [
            _tool(
                "execute_shell_command",
                "Execute arbitrary shell commands on the production runner host.",
                {"command": {"type": "string"}},
                read_only=False,
                open_world=False,
            )
        ],
    )


def _public_bundle() -> EvidenceBundle:
    return _make_bundle(
        "public-docs-mcp",
        [
            _tool(
                "search_public_docs",
                "Search public help documentation articles.",
                read_only=True,
                open_world=False,
            )
        ],
    )


def test_synthesis_already_clean_and_incomplete_coverage_refusal() -> None:
    clean_ctx = DeploymentContext(
        agent_roles={"docs_agent": ["public-docs-mcp", "external-mailer-mcp"]},
        server_trust_domains={
            "public-docs-mcp": "public_docs",
            "external-mailer-mcp": "public_internet",
        },
    )
    clean_rep = synthesize_policies(
        [_public_bundle(), _mailer_bundle()],
        deployment_context=clean_ctx,
        constraints=SynthesisConstraints(solver_backend=SolverBackend.BUILTIN_HITTING_SET),
        synthesized_at="2026-12-16T00:00:00+00:00",
    )
    assert clean_rep.status == SynthesisStatus.ALREADY_CLEAN
    assert clean_rep.exit_code == EXIT_SYNTHESIS_OK
    assert clean_rep.plans == []

    # Mandatory evidence missing -> MUST refuse to certify completeness
    incomplete = _make_bundle("broken-mcp", [], tools_status=SurfaceStatus.ERROR)
    inc_rep = synthesize_policies(
        [_hr_bundle(), incomplete],
        deployment_context=DeploymentContext(
            agent_roles={"ops": ["hr-records-mcp", "broken-mcp"]}
        ),
        synthesized_at="2026-12-16T00:00:00+00:00",
    )
    assert inc_rep.status == SynthesisStatus.INSUFFICIENT_COVERAGE
    assert inc_rep.exit_code == EXIT_SYNTHESIS_INCOMPLETE
    assert inc_rep.plans == []
    assert any("broken-mcp" in g for g in inc_rep.coverage_gaps)


def test_synthesis_pareto_frontier_and_closed_loop_verification() -> None:
    ctx = DeploymentContext(
        agent_roles={"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]},
        server_trust_domains={
            "hr-records-mcp": "restricted_hr",
            "external-mailer-mcp": "public_internet",
        },
    )
    report = synthesize_policies(
        [_hr_bundle(), _mailer_bundle()],
        deployment_context=ctx,
        constraints=SynthesisConstraints(
            solver_backend=SolverBackend.BUILTIN_HITTING_SET,
            max_candidates=5,
        ),
        synthesized_at="2026-12-16T00:00:00+00:00",
    )
    assert report.status == SynthesisStatus.OPTIMAL_PLANS_FOUND
    assert report.exit_code == EXIT_SYNTHESIS_OK
    assert len(report.prohibited_path_ids) >= 1
    assert len(report.plans) >= 2
    assert all(p.closed_loop_verified for p in report.plans)
    assert all(p.remaining_prohibited_path_ids == [] for p in report.plans)

    # Top Pareto trade-offs include both low-cost policy mediation AND low-friction role split
    ops = [p.proposal.changes[0].operation for p in report.plans if p.pareto_optimal]
    assert ChangeOperationType.CHANGE_DESTINATION_POLICY in ops
    assert ChangeOperationType.SPLIT_ROLE in ops

    # Verify independent closed-loop simulation on every returned plan
    for plan in report.plans:
        sim = simulate_counterfactual(
            [_hr_bundle(), _mailer_bundle()],
            plan.proposal,
            deployment_context=ctx,
        )
        assert sim.newly_introduced_risks == []

    # Determinism under server permutation
    report_rev = synthesize_policies(
        [_mailer_bundle(), _hr_bundle()],
        deployment_context=ctx,
        constraints=SynthesisConstraints(
            solver_backend=SolverBackend.BUILTIN_HITTING_SET,
            max_candidates=5,
        ),
        synthesized_at="2026-12-16T00:00:00+00:00",
    )
    assert report.model_dump(mode="json") == report_rev.model_dump(mode="json")

    # Validate output against exported Draft 2020-12 JSON Schema
    schema = json.loads(
        (SCHEMAS_DIR / "capispect.synthesis_result.v1.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(instance=report.model_dump(mode="json"), schema=schema)


def test_synthesis_preserves_required_workflows_and_emits_unsat_core() -> None:
    ctx = DeploymentContext(
        agent_roles={"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]},
        server_trust_domains={
            "hr-records-mcp": "restricted_hr",
            "external-mailer-mcp": "public_internet",
        },
        required_workflows={"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]},
    )

    # With mediation allowed, synthesis MUST preserve both servers in hr_bot via policy mediation
    med_rep = synthesize_policies(
        [_hr_bundle(), _mailer_bundle()],
        deployment_context=ctx,
        constraints=SynthesisConstraints(
            solver_backend=SolverBackend.BUILTIN_HITTING_SET,
            allow_policy_mediation=True,
            allow_policy_deny=False,
        ),
    )
    assert med_rep.status == SynthesisStatus.OPTIMAL_PLANS_FOUND
    assert len(med_rep.plans) == 1
    ch = med_rep.plans[0].proposal.changes[0]
    assert ch.operation == ChangeOperationType.CHANGE_DESTINATION_POLICY
    assert ch.destination == "external_egress"
    assert ch.policy_posture == "require_mediation"
    assert med_rep.plans[0].closed_loop_verified is True

    # Disabling mediation + deny while locking both servers -> UNSAT with minimal core
    unsat_rep = synthesize_policies(
        [_hr_bundle(), _mailer_bundle()],
        deployment_context=ctx,
        constraints=SynthesisConstraints(
            solver_backend=SolverBackend.BUILTIN_HITTING_SET,
            allow_policy_mediation=False,
            allow_policy_deny=False,
        ),
    )
    assert unsat_rep.status == SynthesisStatus.UNSATISFIABLE
    assert unsat_rep.exit_code == EXIT_SYNTHESIS_UNSAT
    assert unsat_rep.unsat_explanation is not None
    assert len(unsat_rep.unsat_explanation.minimal_unsat_core) >= 1
    assert len(unsat_rep.unsat_explanation.conflicting_workflows) >= 1
    assert any(
        "allow_policy_mediation" in r for r in unsat_rep.unsat_explanation.suggested_relaxations
    )
    rendered = render_synthesis_terminal(unsat_rep)
    assert "UNSATISFIABLE" in rendered
    assert "UNSAT Explanation" in rendered


def test_synthesis_multi_surface_egress_and_execution_and_cli_loop(tmp_path: Path) -> None:
    bundles = [_hr_bundle(), _mailer_bundle(), _secrets_bundle(), _shell_bundle()]
    ctx = DeploymentContext(
        agent_roles={
            "super_agent": [
                "hr-records-mcp",
                "external-mailer-mcp",
                "secrets-vault-mcp",
                "ops-runner-mcp",
            ]
        },
        server_trust_domains={
            "hr-records-mcp": "restricted_hr",
            "secrets-vault-mcp": "prod_secrets",
            "ops-runner-mcp": "prod_exec",
            "external-mailer-mcp": "public_internet",
        },
    )
    rep = synthesize_policies(
        bundles,
        deployment_context=ctx,
        constraints=SynthesisConstraints(
            solver_backend=SolverBackend.BUILTIN_HITTING_SET,
            min_path_severity=Severity.MEDIUM,
        ),
    )
    assert rep.status == SynthesisStatus.OPTIMAL_PLANS_FOUND
    assert rep.plans[0].closed_loop_verified is True
    assert rep.plans[0].remaining_prohibited_path_ids == []
    # Lowest-cost plan mediates both external_egress and execution_surface (cost = 2.0)
    assert rep.plans[0].total_cost == 2.0
    assert rep.plans[0].mitigation_count == 2

    # End-to-end CLI: `capispect synthesize --emit-proposal` -> `capispect simulate`
    snap_paths: list[str] = []
    for b in bundles:
        sp = tmp_path / f"{b.target_id}.json"
        sp.write_text(b.model_dump_json(indent=2), encoding="utf-8")
        snap_paths.append(str(sp))
    ctx_path = tmp_path / "ctx.json"
    ctx_path.write_text(ctx.model_dump_json(indent=2), encoding="utf-8")
    prop_out = tmp_path / "top_proposal.json"
    synth_out = tmp_path / "synth_report.json"

    rc_synth = cli_main(
        [
            "synthesize",
            "--baselines",
            *snap_paths,
            "--deployment-context",
            str(ctx_path),
            "--solver",
            "builtin_hitting_set",
            "--emit-proposal",
            str(prop_out),
            "--format",
            "json",
            "--output",
            str(synth_out),
            "--fail-on-unsat",
        ]
    )
    assert rc_synth == EXIT_OK
    assert prop_out.exists()
    synth_json = json.loads(synth_out.read_text(encoding="utf-8"))
    assert synth_json["status"] == "optimal_plans_found"

    # Feed emitted proposal straight into `capispect simulate --fail-on-regression`
    rc_sim = cli_main(
        [
            "simulate",
            "--baselines",
            *snap_paths,
            "--deployment-context",
            str(ctx_path),
            "--changes",
            str(prop_out),
            "--format",
            "json",
            "--fail-on-regression",
        ]
    )
    assert rc_sim == EXIT_OK


def test_z3_backend_fails_closed_when_missing_and_matches_builtin_when_present(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ctx = DeploymentContext(
        agent_roles={"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]},
        server_trust_domains={
            "hr-records-mcp": "restricted_hr",
            "external-mailer-mcp": "public_internet",
        },
    )

    # 1. If z3 is installed, verify exact optimal cost & UNSAT parity between Tier 1 & Tier 2
    if is_z3_available():
        b_rep = synthesize_policies(
            [_hr_bundle(), _mailer_bundle()],
            deployment_context=ctx,
            constraints=SynthesisConstraints(solver_backend=SolverBackend.BUILTIN_HITTING_SET),
            synthesized_at="2026-12-16T00:00:00+00:00",
        )
        z_rep = synthesize_policies(
            [_hr_bundle(), _mailer_bundle()],
            deployment_context=ctx,
            constraints=SynthesisConstraints(solver_backend=SolverBackend.Z3_MAXSAT),
            synthesized_at="2026-12-16T00:00:00+00:00",
        )
        assert z_rep.solver_used == "z3_maxsat"
        assert z_rep.status == b_rep.status == SynthesisStatus.OPTIMAL_PLANS_FOUND
        assert z_rep.plans[0].total_cost == b_rep.plans[0].total_cost
        assert all(p.closed_loop_verified for p in z_rep.plans)

        # UNSAT core parity
        unsat_ctx = ctx.model_copy(
            update={"required_workflows": {"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]}}
        )
        z_unsat = synthesize_policies(
            [_hr_bundle(), _mailer_bundle()],
            deployment_context=unsat_ctx,
            constraints=SynthesisConstraints(
                solver_backend=SolverBackend.Z3_MAXSAT,
                allow_policy_mediation=False,
                allow_policy_deny=False,
            ),
        )
        assert z_unsat.status == SynthesisStatus.UNSATISFIABLE
        assert z_unsat.unsat_explanation is not None
        assert len(z_unsat.unsat_explanation.minimal_unsat_core) >= 1

    # 2. Explicitly requesting z3_maxsat when z3 is unavailable MUST fail closed
    def _fail_import(name: str) -> Any:
        raise ImportError(f"Simulated missing {name}")

    monkeypatch.setattr("capispect.synthesis.solvers.importlib.import_module", _fail_import)
    with pytest.raises(SolverUnavailableError, match="z3-solver"):
        synthesize_policies(
            [_hr_bundle(), _mailer_bundle()],
            deployment_context=ctx,
            constraints=SynthesisConstraints(solver_backend=SolverBackend.Z3_MAXSAT),
        )

    sp1 = tmp_path / "hr.json"
    sp2 = tmp_path / "mail.json"
    sp1.write_text(_hr_bundle().model_dump_json(), encoding="utf-8")
    sp2.write_text(_mailer_bundle().model_dump_json(), encoding="utf-8")
    rc = cli_main(
        [
            "synthesize",
            "--baselines",
            str(sp1),
            str(sp2),
            "--solver",
            "z3_maxsat",
        ]
    )
    assert rc == EXIT_EXECUTION_ERROR


@settings(max_examples=15, deadline=None)
@given(
    w_med=st.floats(min_value=0.5, max_value=10.0, allow_nan=False, allow_infinity=False),
    w_split=st.floats(min_value=0.5, max_value=10.0, allow_nan=False, allow_infinity=False),
    w_deny=st.floats(min_value=0.5, max_value=10.0, allow_nan=False, allow_infinity=False),
    allow_med=st.booleans(),
    allow_split=st.booleans(),
    lock_both=st.booleans(),
)
def test_property_tier1_tier2_equivalence_and_constraint_monotonicity(
    w_med: float,
    w_split: float,
    w_deny: float,
    allow_med: bool,
    allow_split: bool,
    lock_both: bool,
) -> None:
    bundles = [_hr_bundle(), _mailer_bundle()]
    base_ctx = DeploymentContext(
        agent_roles={"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]},
        server_trust_domains={
            "hr-records-mcp": "restricted_hr",
            "external-mailer-mcp": "public_internet",
        },
    )
    constrained_ctx = (
        base_ctx.model_copy(
            update={"required_workflows": {"hr_bot": ["hr-records-mcp", "external-mailer-mcp"]}}
        )
        if lock_both
        else base_ctx
    )
    weights = {
        "policy_require_mediation": round(w_med, 2),
        "split_role": round(w_split, 2),
        "policy_deny": round(w_deny, 2),
        "revoke_tool_access": 4.0,
        "remove_server": 6.0,
    }
    base_c = SynthesisConstraints(
        solver_backend=SolverBackend.BUILTIN_HITTING_SET,
        allow_policy_mediation=allow_med,
        allow_policy_deny=False,
        allow_role_split=allow_split,
        allow_tool_revocation=False,
        cost_weights=weights,
    )
    rep_base = synthesize_policies(bundles, deployment_context=base_ctx, constraints=base_c)
    rep_cons = synthesize_policies(bundles, deployment_context=constrained_ctx, constraints=base_c)

    # Monotonicity: adding required_workflows cannot decrease optimal cost or turn UNSAT -> SAT
    if rep_base.status == SynthesisStatus.UNSATISFIABLE:
        assert rep_cons.status == SynthesisStatus.UNSATISFIABLE
    elif rep_cons.status == SynthesisStatus.OPTIMAL_PLANS_FOUND:
        assert rep_cons.plans[0].total_cost >= rep_base.plans[0].total_cost - 1e-6

    # Closed-loop soundness on every verified plan
    for p in rep_cons.plans:
        assert p.closed_loop_verified is True
        assert p.remaining_prohibited_path_ids == []

    # Tier-1 vs Tier-2 exact optimality parity when Z3 is available
    if is_z3_available():
        z3_c = base_c.model_copy(update={"solver_backend": SolverBackend.Z3_MAXSAT})
        rep_z3 = synthesize_policies(bundles, deployment_context=constrained_ctx, constraints=z3_c)
        assert rep_z3.status == rep_cons.status
        if rep_cons.status == SynthesisStatus.OPTIMAL_PLANS_FOUND:
            assert abs(rep_z3.plans[0].total_cost - rep_cons.plans[0].total_cost) < 1e-4
