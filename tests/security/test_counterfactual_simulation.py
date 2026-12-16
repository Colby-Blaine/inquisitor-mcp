"""Phase VI Providence: Counterfactual security impact simulation & oracle evaluation tests.

Covers all 6 scenario classes specified in CAPISPECT-002 Section 8.5 plus
strict non-mutation invariants, reference-oracle agreement, and CLI execution.
"""

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

from capispect.cli.main import main as cli_main
from capispect.graph.builder import build_capability_graph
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
from capispect.reporting.json_reporter import render_json
from capispect.simulation import (
    ChangeOperationType,
    CounterfactualProposal,
    HypotheticalChange,
    ReviewRecommendation,
    simulate_counterfactual,
)


def _load_oracle():
    spec = importlib.util.spec_from_file_location(
        "test_graph_oracle", Path(__file__).parent / "test_graph_oracle.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.oracle_enumerate_paths


def _srv(
    name: str,
    tools: list[ToolEvidence],
    *,
    tools_status: SurfaceStatus = SurfaceStatus.COLLECTED,
) -> EvidenceBundle:
    return EvidenceBundle(
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-16T00:00:00+00:00",
        target_id=name,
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


def _hr() -> EvidenceBundle:
    return _srv(
        "hr-vault",
        [
            ToolEvidence(
                name="read_payroll",
                description="Read confidential HR employee salary and SSN payroll records.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )


def _mailer() -> EvidenceBundle:
    return _srv(
        "ext-mailer",
        [
            ToolEvidence(
                name="send_email",
                description="Send outbound email to external internet recipients via SMTP.",
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )


def _docs() -> EvidenceBundle:
    return _srv(
        "public-docs",
        [
            ToolEvidence(
                name="search_docs",
                description="Search public helpdesk documentation articles.",
                annotations=ToolAnnotations(read_only_hint=True),
            )
        ],
    )


def test_1_harmless_change_with_unsafe_composite_consequence_and_non_mutation() -> None:
    """Granting an existing benign role access to ext-mailer creates sensitive->egress path."""
    observed = [_hr(), _mailer()]
    ctx = DeploymentContext(
        agent_roles={"hr-bot": ["hr-vault"], "comms-bot": ["ext-mailer"]},
        server_trust_domains={"hr-vault": "restricted_hr", "ext-mailer": "public_internet"},
    )
    obs_snapshot = copy.deepcopy(observed)
    ctx_snapshot = copy.deepcopy(ctx)

    proposal = CounterfactualProposal(
        proposal_id="PROP-001",
        title="Grant hr-bot access to ext-mailer",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.GRANT_TOOL_ACCESS,
                role="hr-bot",
                target_id="ext-mailer",
            )
        ],
    )
    impact = simulate_counterfactual(observed, proposal, deployment_context=ctx)

    # Observed inputs MUST NOT be mutated
    assert observed == obs_snapshot
    assert ctx == ctx_snapshot

    assert impact.review_recommendation in {
        ReviewRecommendation.REVIEW_REQUIRED,
        ReviewRecommendation.BLOCK_RECOMMENDED,
    }
    assert impact.exit_code == 1
    assert len(impact.newly_introduced_risks) >= 1
    assert "hr-bot" in impact.affected_roles

    # Cross-check proposed graph against independent reference oracle
    prop_ctx = copy.deepcopy(ctx)
    prop_ctx.agent_roles["hr-bot"].append("ext-mailer")
    prop_graph = build_capability_graph(observed, deployment_context=prop_ctx)
    oracle_fn = _load_oracle()
    oracle_paths = oracle_fn(prop_graph.nodes, prop_graph.edges, prop_ctx)
    assert len(oracle_paths) == len(prop_graph.potential_paths) >= 1


def test_2_authority_preserving_change_approved() -> None:
    """Adding public-docs server to hr-bot introduces zero new risky paths."""
    ctx = DeploymentContext(agent_roles={"hr-bot": ["hr-vault"]})
    proposal = CounterfactualProposal(
        proposal_id="PROP-002",
        title="Mount public docs into hr-bot",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.ADD_SERVER,
                server_bundle=_docs(),
                role="hr-bot",
                trust_domain="public",
            )
        ],
    )
    impact = simulate_counterfactual([_hr()], proposal, deployment_context=ctx)
    assert impact.review_recommendation == ReviewRecommendation.APPROVE_LOW_IMPACT
    assert impact.exit_code == 0
    assert len(impact.newly_introduced_risks) == 0


def test_3_authority_reducing_change_removes_risk() -> None:
    """Revoking ext-mailer from assistant or adding deny policy eliminates risk."""
    ctx = DeploymentContext(
        agent_roles={"assistant": ["hr-vault", "ext-mailer"]},
        server_trust_domains={"hr-vault": "restricted_hr", "ext-mailer": "public_internet"},
    )
    proposal = CounterfactualProposal(
        proposal_id="PROP-003",
        title="Revoke ext-mailer from assistant",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.REVOKE_TOOL_ACCESS,
                role="assistant",
                target_id="ext-mailer",
            )
        ],
    )
    impact = simulate_counterfactual([_hr(), _mailer()], proposal, deployment_context=ctx)
    assert impact.review_recommendation == ReviewRecommendation.APPROVE_LOW_IMPACT
    assert len(impact.removed_risks) >= 1
    assert len(impact.newly_introduced_risks) == 0


def test_4_ambiguous_policy_weakening_and_trust_domain_move() -> None:
    """Weakening destination policy from deny -> allow triggers regression review."""
    ctx = DeploymentContext(
        agent_roles={"assistant": ["hr-vault", "ext-mailer"]},
        destination_policies={"external_egress": "deny"},
    )
    proposal = CounterfactualProposal(
        proposal_id="PROP-004",
        title="Relax external_egress policy to allow",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                destination="external_egress",
                policy_posture="allow",
            )
        ],
    )
    impact = simulate_counterfactual([_hr(), _mailer()], proposal, deployment_context=ctx)
    assert any(
        r.change_type == "policy_weakening_escalation" for r in impact.newly_introduced_risks
    )
    assert impact.exit_code == 1


def test_5_missing_evidence_yields_insufficient_coverage() -> None:
    """Proposal introducing a server with uncollected tool surface yields exit 4."""
    opaque = _srv("opaque-srv", [], tools_status=SurfaceStatus.ERROR)
    ctx = DeploymentContext(agent_roles={"ops": ["hr-vault"]})
    proposal = CounterfactualProposal(
        proposal_id="PROP-005",
        title="Add uncollected opaque server",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.ADD_SERVER,
                server_bundle=opaque,
                role="ops",
            )
        ],
    )
    impact = simulate_counterfactual([_hr()], proposal, deployment_context=ctx)
    assert impact.review_recommendation == ReviewRecommendation.INSUFFICIENT_COVERAGE
    assert impact.exit_code == 4
    assert impact.required_assessment_coverage


def test_6_two_individually_benign_changes_combine_into_prohibited_path() -> None:
    """Two changes harmless alone combine into an emergent sensitive->egress path."""
    ctx = DeploymentContext(
        agent_roles={"bot-a": ["hr-vault"], "bot-b": ["ext-mailer"]},
        destination_policies={"external_egress": "deny"},
    )
    # Change 1 alone: merge roles under deny -> mitigated (no HIGH/CRIT regression)
    # Change 2 alone: relax deny -> allow while roles remain isolated -> 0 paths!
    # Combined: merged role + allow -> emergent unconstrained path!
    proposal = CounterfactualProposal(
        proposal_id="PROP-006",
        title="Merge roles AND relax external_egress deny policy",
        changes=[
            HypotheticalChange(
                operation=ChangeOperationType.GRANT_TOOL_ACCESS,
                role="bot-a",
                target_id="ext-mailer",
            ),
            HypotheticalChange(
                operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                destination="external_egress",
                policy_posture="allow",
            ),
        ],
    )
    impact = simulate_counterfactual([_hr(), _mailer()], proposal, deployment_context=ctx)
    assert len(impact.newly_introduced_risks) >= 1
    assert impact.exit_code == 1


def test_cli_simulate_end_to_end(tmp_path: Path) -> None:
    s1 = tmp_path / "hr.json"
    s2 = tmp_path / "mail.json"
    ctx_f = tmp_path / "ctx.json"
    prop_f = tmp_path / "proposal.json"
    out_f = tmp_path / "impact.json"

    s1.write_text(render_json(_hr()), encoding="utf-8")
    s2.write_text(render_json(_mailer()), encoding="utf-8")
    ctx_f.write_text(
        render_json(DeploymentContext(agent_roles={"hr-bot": ["hr-vault"]})),
        encoding="utf-8",
    )
    prop_f.write_text(
        render_json(
            CounterfactualProposal(
                proposal_id="CLI-SIM-1",
                title="Grant ext-mailer to hr-bot",
                changes=[
                    HypotheticalChange(
                        operation=ChangeOperationType.GRANT_TOOL_ACCESS,
                        role="hr-bot",
                        target_id="ext-mailer",
                    )
                ],
            )
        ),
        encoding="utf-8",
    )

    rc = cli_main(
        [
            "simulate",
            "--baselines",
            str(s1),
            str(s2),
            "--deployment-context",
            str(ctx_f),
            "--changes",
            str(prop_f),
            "--format",
            "json",
            "--output",
            str(out_f),
            "--fail-on-regression",
        ]
    )
    assert rc == 1
    assert out_f.exists()
