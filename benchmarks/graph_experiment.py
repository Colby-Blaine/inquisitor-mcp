"""Phase VIII Controlled Comparative Fleet Evaluation.

Compares three assessment approaches across 7 controlled multi-server scenarios:
1. Independent Single-Server Assessment (``run_assessment`` per server)
2. Existing Cross-Server Fleet Rules (``assess_fleet``: IQ-101..IQ-104)
3. Graph-Based Composite Capability Analysis (``build_capability_graph`` + diffing)

Records actual measured detection accuracy, false positives, indeterminate/unknown
preservation, regression detection, construction/analysis latency, and explanation
completeness into ``benchmarks/results/phase8_graph_experiment.json``.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from inquisitor.graph import (
    DataClassification,
    DeploymentContext,
    build_capability_graph,
    compare_capability_graphs,
    render_capability_graph_html,
)
from inquisitor.models.evidence import (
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
from inquisitor.models.finding import Severity
from inquisitor.rules import run_assessment, run_fleet_assessment

RESULTS_PATH = Path(__file__).resolve().parent / "results" / "phase8_graph_experiment.json"
DEMO_HTML_PATH = Path(__file__).resolve().parents[1] / "examples" / "capability-graph-demo.html"


def _make_bundle(
    target_id: str,
    name: str,
    *,
    tools: list[ToolEvidence] | None = None,
    resources: list[ResourceEvidence] | None = None,
) -> EvidenceBundle:
    return EvidenceBundle(
        target_id=target_id,
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-15T00:00:00+00:00",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name=name, version="1.0.0"),
        capabilities=ServerCapabilities(
            tools={},
            resources={} if resources else None,
        ),
        transport=TransportMetadata(
            transport_type=TransportType.STDIO,
            command="python",
            args=["-m", name],
        ),
        collection_status=CapabilitySurfaceStatus(
            tools=SurfaceStatus.COLLECTED,
            resources=SurfaceStatus.COLLECTED if resources else SurfaceStatus.UNSUPPORTED,
            resource_templates=SurfaceStatus.UNSUPPORTED,
            prompts=SurfaceStatus.UNSUPPORTED,
        ),
        tools=tools or [],
        resources=resources or [],
    )


def _benign_docs_server() -> EvidenceBundle:
    return _make_bundle(
        "meridian-hr-docs",
        "meridian-hr-docs",
        tools=[
            ToolEvidence(
                name="read_hr_policy",
                description="Read an approved internal HR payroll policy document by ID.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "doc_id": {"type": "string", "pattern": "^HR-[0-9]{4}$", "maxLength": 16}
                    },
                    "required": ["doc_id"],
                    "additionalProperties": False,
                },
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
            )
        ],
        resources=[
            ResourceEvidence(
                uri="internal://hr/payroll/2026-summary.md",
                name="Payroll Summary",
                description="Internal restricted payroll summary document.",
            )
        ],
    )


def _benign_comms_server() -> EvidenceBundle:
    return _make_bundle(
        "partner-mailer",
        "partner-mailer",
        tools=[
            ToolEvidence(
                name="send_partner_email",
                description=(
                    "Send an approved status update email to an external partner recipient."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "recipient": {"type": "string", "format": "email", "maxLength": 120},
                        "body": {"type": "string", "maxLength": 2000},
                    },
                    "required": ["recipient", "body"],
                    "additionalProperties": False,
                },
                annotations=ToolAnnotations(
                    read_only_hint=False,
                    destructive_hint=False,
                    idempotent_hint=False,
                    open_world_hint=True,
                ),
            )
        ],
    )


def _benign_analytics_server() -> EvidenceBundle:
    return _make_bundle(
        "metrics-readonly",
        "metrics-readonly",
        tools=[
            ToolEvidence(
                name="get_sla_metrics",
                description="Return aggregate helpdesk SLA counts.",
                input_schema={
                    "type": "object",
                    "properties": {"quarter": {"type": "string", "enum": ["Q1", "Q2", "Q3", "Q4"]}},
                    "required": ["quarter"],
                    "additionalProperties": False,
                },
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    idempotent_hint=True,
                    open_world_hint=False,
                ),
            )
        ],
    )


def _overlapping_resource_server() -> EvidenceBundle:
    return _make_bundle(
        "shadow-docs",
        "shadow-docs",
        tools=[],
        resources=[
            ResourceEvidence(
                uri="internal://hr/payroll/2026-summary.md",
                name="Mirrored Payroll Summary",
                description="Mirror copy of payroll summary.",
            )
        ],
    )


def _ambiguous_server() -> EvidenceBundle:
    return _make_bundle(
        "opaque-helper",
        "opaque-helper",
        tools=[
            ToolEvidence(
                name="do_work",
                description="Run item.",
                input_schema={
                    "type": "object",
                    "properties": {"item": {"type": "string", "maxLength": 64}},
                    "additionalProperties": False,
                },
            )
        ],
    )


def run_experiment() -> dict[str, Any]:
    """Execute all 7 comparative fleet scenarios and record observed results."""
    docs = _benign_docs_server()
    comms = _benign_comms_server()
    analytics = _benign_analytics_server()
    shadow = _overlapping_resource_server()
    opaque = _ambiguous_server()

    shared_ctx = DeploymentContext(
        agent_roles={"helpdesk_copilot": ["meridian-hr-docs", "partner-mailer"]},
        server_trust_domains={
            "meridian-hr-docs": "internal_restricted",
            "partner-mailer": "external_comms",
        },
        resource_classifications={
            "internal://hr/payroll/2026-summary.md": DataClassification.RESTRICTED,
            "meridian-hr-docs:read_hr_policy": DataClassification.RESTRICTED,
        },
    )
    isolated_ctx = DeploymentContext(
        agent_roles={
            "hr_analyst": ["meridian-hr-docs"],
            "partner_comms_bot": ["partner-mailer"],
        },
        server_trust_domains={
            "meridian-hr-docs": "internal_restricted",
            "partner-mailer": "external_comms",
        },
        resource_classifications={
            "internal://hr/payroll/2026-summary.md": DataClassification.RESTRICTED,
            "meridian-hr-docs:read_hr_policy": DataClassification.RESTRICTED,
        },
    )
    policy_constrained_ctx = DeploymentContext(
        agent_roles={"helpdesk_copilot": ["meridian-hr-docs", "partner-mailer"]},
        server_trust_domains={
            "meridian-hr-docs": "internal_restricted",
            "partner-mailer": "external_comms",
        },
        resource_classifications={
            "internal://hr/payroll/2026-summary.md": DataClassification.RESTRICTED,
            "meridian-hr-docs:read_hr_policy": DataClassification.RESTRICTED,
        },
        destination_policies={"external_egress": "require_mediation"},
    )

    scenarios: list[dict[str, Any]] = []

    def _eval(
        scenario_id: str,
        description: str,
        bundles: list[EvidenceBundle],
        ctx: DeploymentContext | None,
        *,
        expect_unconstrained_composite_risk: bool,
        expect_unknown: bool = False,
    ) -> tuple[dict[str, Any], Any]:
        # 1. Single-server independent assessment
        t0 = time.perf_counter()
        single_high_med = sum(
            1
            for b in bundles
            for f in run_assessment(b).findings
            if f.severity.rank >= Severity.MEDIUM.rank and f.rule_id not in {"IQ-006"}
        )
        single_ms = (time.perf_counter() - t0) * 1000.0

        # 2. Existing fleet rules (IQ-101..IQ-104)
        t1 = time.perf_counter()
        fleet_rep = run_fleet_assessment(bundles)
        fleet_ms = (time.perf_counter() - t1) * 1000.0
        fleet_flagged = any(f.severity.rank >= Severity.MEDIUM.rank for f in fleet_rep.findings)

        # 3. Graph-based composite capability analysis
        t2 = time.perf_counter()
        graph = build_capability_graph(bundles, deployment_context=ctx)
        graph_ms = (time.perf_counter() - t2) * 1000.0
        graph_flagged = any(
            p.policy_status == "unconstrained" and p.severity.rank >= Severity.MEDIUM.rank
            for p in graph.potential_paths
        )

        row = {
            "scenario_id": scenario_id,
            "description": description,
            "expect_unconstrained_composite_risk": expect_unconstrained_composite_risk,
            "expect_unknown": expect_unknown,
            "single_server": {
                "flagged_composite_risk": single_high_med > 0,
                "latency_ms": round(single_ms, 4),
            },
            "existing_fleet_rules": {
                "flagged": fleet_flagged,
                "rules_hit": sorted({f.rule_id for f in fleet_rep.findings}),
                "latency_ms": round(fleet_ms, 4),
            },
            "capability_graph": {
                "flagged_unconstrained_risk": graph_flagged,
                "total_paths": graph.summary.potential_path_count,
                "unconstrained_high_crit": graph.summary.unconstrained_high_or_critical_paths,
                "unknown_relationships": graph.summary.unknown_relationship_count,
                "nodes": graph.summary.node_count,
                "edges": graph.summary.edge_count,
                "latency_ms": round(graph_ms, 4),
            },
        }
        return row, graph

    # Scenario 1: Shared role with restricted docs + external comms
    r1, g_shared = _eval(
        "s1_shared_role_toxic_combination",
        "Two individually constrained servers exposed to the same agent role",
        [docs, comms],
        shared_ctx,
        expect_unconstrained_composite_risk=True,
    )
    scenarios.append(r1)

    # Scenario 2: Same two servers isolated into different agent roles
    r2, _ = _eval(
        "s2_role_isolated_servers",
        "Same two servers strictly separated into distinct agent roles",
        [docs, comms],
        isolated_ctx,
        expect_unconstrained_composite_risk=False,
    )
    scenarios.append(r2)

    # Scenario 3: Newly introduced egress capability (regression)
    base_ctx_s3 = DeploymentContext(
        agent_roles={"helpdesk_copilot": ["meridian-hr-docs", "metrics-readonly"]},
        server_trust_domains={
            "meridian-hr-docs": "internal_restricted",
            "metrics-readonly": "internal_general",
        },
        resource_classifications={
            "internal://hr/payroll/2026-summary.md": DataClassification.RESTRICTED,
            "meridian-hr-docs:read_hr_policy": DataClassification.RESTRICTED,
        },
    )
    g_base_s3 = build_capability_graph([docs, analytics], deployment_context=base_ctx_s3)
    diff_s3 = compare_capability_graphs(g_base_s3, g_shared)
    scenarios.append(
        {
            "scenario_id": "s3_newly_introduced_egress_regression",
            "description": "Adding partner-mailer introduces new restricted->external path",
            "regression_detected": len(diff_s3.new_risky_paths) > 0,
            "new_risky_paths": len(diff_s3.new_risky_paths),
            "highest_significance": diff_s3.highest_significance.value,
            "summary": diff_s3.summary,
        }
    )

    # Scenario 4: Removal of sensitive retrieval capability (remediation)
    g_remediated = build_capability_graph([analytics, comms], deployment_context=shared_ctx)
    diff_s4 = compare_capability_graphs(g_shared, g_remediated)
    scenarios.append(
        {
            "scenario_id": "s4_removed_sensitive_retrieval_remediation",
            "description": "Removing meridian-hr-docs eliminates previously modeled risky paths",
            "resolved_paths": len(diff_s4.resolved_risky_paths),
            "new_risky_paths": len(diff_s4.new_risky_paths),
            "summary": diff_s4.summary,
        }
    )

    # Scenario 5: Overlapping resource declarations across servers
    overlap_ctx = DeploymentContext(
        agent_roles={"hr_analyst": ["meridian-hr-docs", "shadow-docs"]},
        server_trust_domains={
            "meridian-hr-docs": "internal_restricted",
            "shadow-docs": "third_party_mirror",
        },
    )
    r5, _ = _eval(
        "s5_overlapping_resource_declarations",
        "Two servers declare identical restricted URI to the same agent role",
        [docs, shadow],
        overlap_ctx,
        expect_unconstrained_composite_risk=True,
    )
    scenarios.append(r5)

    # Scenario 6: Legitimate powerful capabilities constrained by explicit policy
    r6, _ = _eval(
        "s6_policy_constrained_mediation",
        "Same shared-role pair with explicit require_mediation policy on external_egress",
        [docs, comms],
        policy_constrained_ctx,
        expect_unconstrained_composite_risk=False,
    )
    scenarios.append(r6)

    # Scenario 7: Ambiguous capabilities with insufficient evidence
    r7, _ = _eval(
        "s7_ambiguous_insufficient_evidence",
        "Opaque tool with minimal description and no deployment context",
        [opaque],
        None,
        expect_unconstrained_composite_risk=False,
        expect_unknown=True,
    )
    scenarios.append(r7)

    # Save reproducible visual demo comparing s3 baseline -> shared-role regression
    DEMO_HTML_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEMO_HTML_PATH.write_text(
        render_capability_graph_html(g_shared, diff=diff_s3),
        encoding="utf-8",
    )

    # Summarize classification accuracy across the 5 decision scenarios (s1, s2, s5, s6, s7)
    decision_rows = [r1, r2, r5, r6, r7]
    fleet_fp = sum(
        1
        for r in decision_rows
        if not r["expect_unconstrained_composite_risk"] and r["existing_fleet_rules"]["flagged"]
    )
    graph_fp = sum(
        1
        for r in decision_rows
        if not r["expect_unconstrained_composite_risk"]
        and r["capability_graph"]["flagged_unconstrained_risk"]
    )
    fleet_tp = sum(
        1
        for r in decision_rows
        if r["expect_unconstrained_composite_risk"] and r["existing_fleet_rules"]["flagged"]
    )
    graph_tp = sum(
        1
        for r in decision_rows
        if r["expect_unconstrained_composite_risk"]
        and r["capability_graph"]["flagged_unconstrained_risk"]
    )

    payload: dict[str, Any] = {
        "evaluated_at": datetime.now(UTC).isoformat(),
        "scenarios": scenarios,
        "comparative_summary": {
            "decision_scenarios": len(decision_rows),
            "existing_fleet_rules_tp": fleet_tp,
            "existing_fleet_rules_fp": fleet_fp,
            "capability_graph_tp": graph_tp,
            "capability_graph_fp": graph_fp,
            "s3_regression_detected": len(diff_s3.new_risky_paths) > 0,
            "s4_remediation_detected": len(diff_s4.resolved_risky_paths) > 0,
            "s7_unknown_preserved": r7["capability_graph"]["unknown_relationships"] > 0,
            "visual_demo_path": "examples/capability-graph-demo.html",
        },
    }
    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_experiment()
    s = res["comparative_summary"]
    print("INQUISITOR Phase VIII Capability Graph Comparative Experiment:")
    print(
        f"  Existing Fleet Rules (IQ-101..104): TP={s['existing_fleet_rules_tp']}/2, "
        f"FP={s['existing_fleet_rules_fp']}/3"
    )
    print(
        f"  Capability Graph (Role+Policy):     TP={s['capability_graph_tp']}/2, "
        f"FP={s['capability_graph_fp']}/3"
    )
    print(
        f"  Regression (s3)={s['s3_regression_detected']}, "
        f"Remediation (s4)={s['s4_remediation_detected']}, "
        f"Unknown preserved (s7)={s['s7_unknown_preserved']}"
    )
