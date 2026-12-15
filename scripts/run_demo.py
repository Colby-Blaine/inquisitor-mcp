"""Reproducible Meridian Helpdesk flagship end-to-end demonstration generator.

Single-command reproducible narrative (Phase X — Ascension):
1. Approved MCP infrastructure (Reference A) discovered read-only & baseline approved.
2. Security gate verifies Reference A against the approved baseline (PASS, exit 0).
3. Infrastructure update (Reference B) introduces high-risk regressions.
4. Structural baseline diffing + SARIF 2.1.0 + HTML report explain the changes.
5. Composite capability graph models role-aware cross-server risk & regression.
6. Coverage-aware continuous security gate rejects Reference B (FAIL, exit 1).
7. Advisory policy recommendations (including graph flow controls) are exported.
8. Remediated Reference C eliminates regressions; assessment history SVG visualizes A -> B -> C.
"""

from __future__ import annotations

from pathlib import Path

from inquisitor.baselines import (
    approve_baseline,
    compare_against_baseline,
    create_baseline,
    save_baseline,
)
from inquisitor.collectors import discover_approved_target, load_offline_snapshot
from inquisitor.config_audit import audit_mcp_config
from inquisitor.gates import GatePolicy, evaluate_security_gate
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
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolAnnotations,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from inquisitor.models.finding import Severity
from inquisitor.policies import (
    export_policy_recommendations,
    load_regression_policy,
    resolve_approved_target,
)
from inquisitor.reporting import (
    build_assessment_history,
    render_assessment_html,
    render_assessment_sarif,
    render_comparison_html,
    render_comparison_sarif,
    render_config_audit_html,
    render_findings_html,
    render_history_html,
    render_json,
)
from inquisitor.rules import run_assessment
from inquisitor.source_audit import audit_python_source
from inquisitor.supply_chain import audit_supply_chain

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "fixtures" / "configurations" / "approved_targets.json"
REG_POLICY = REPO_ROOT / "fixtures" / "configurations" / "enterprise_regression_policy.json"
EXAMPLES_DIR = REPO_ROOT / "examples"


def _synthetic_partner_comms_server() -> EvidenceBundle:
    """Synthetic partner messaging server illustrating composite fleet risk with Reference B."""
    return EvidenceBundle(
        target_id="meridian-partner-mailer",
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-15T00:00:00+00:00",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name="meridian-partner-mailer", version="1.0.0"),
        capabilities=ServerCapabilities(tools={}),
        transport=TransportMetadata(
            transport_type=TransportType.STDIO,
            command="python",
            args=["-m", "meridian_partner_mailer"],
        ),
        collection_status=CapabilitySurfaceStatus(
            tools=SurfaceStatus.COLLECTED,
            resources=SurfaceStatus.UNSUPPORTED,
            resource_templates=SurfaceStatus.UNSUPPORTED,
            prompts=SurfaceStatus.UNSUPPORTED,
        ),
        tools=[
            ToolEvidence(
                name="send_partner_update",
                description="Send an external notification email to an external partner address.",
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
                    open_world_hint=True,
                ),
            )
        ],
    )


def run_demo() -> None:
    EXAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    reg_policy = load_regression_policy(REG_POLICY)

    # 1. Discover Reference A, B, C via read-only MCP stdio protocol
    bundle_a = discover_approved_target(
        resolve_approved_target(MANIFEST, "reference-a"), base_dir=REPO_ROOT
    )
    bundle_b = discover_approved_target(
        resolve_approved_target(MANIFEST, "reference-b"), base_dir=REPO_ROOT
    )
    bundle_c = discover_approved_target(
        resolve_approved_target(MANIFEST, "reference-c"), base_dir=REPO_ROOT
    )

    # 2. Assess Reference A & establish an approved trusted baseline
    report_a = run_assessment(bundle_a)
    candidate_a = create_baseline(
        bundle_a,
        baseline_id="meridian-helpdesk-v1.0.0",
        notes="Approved minimally privileged baseline for Meridian Helpdesk MCP.",
    )
    baseline_a = approve_baseline(
        candidate_a,
        approved_by="enterprise-security-review",
        notes="Approved minimally privileged baseline for Meridian Helpdesk MCP.",
    )
    save_baseline(baseline_a, EXAMPLES_DIR / "baseline-reference-a.json")
    (EXAMPLES_DIR / "assessment-reference-a.json").write_text(
        render_json(report_a), encoding="utf-8"
    )

    # 3. Evaluate continuous security gate on Reference A (PASS)
    gate_policy = GatePolicy(
        fail_on_severity=Severity.HIGH,
        require_tools_collected=True,
        require_protocol_version=True,
        require_transport_metadata=True,
        require_approved_baseline=True,
        require_external_baseline_digest=True,
    )
    gate_a = evaluate_security_gate(
        bundle_a,
        gate_policy=gate_policy,
        regression_policy=reg_policy,
        baseline=baseline_a,
        expected_baseline_digest=baseline_a.approval_digest,
    )
    (EXAMPLES_DIR / "gate-reference-a-pass.json").write_text(
        render_json(gate_a), encoding="utf-8"
    )

    # 4. Assess Reference B, compare against Baseline A, and run gate (FAIL)
    report_b = run_assessment(bundle_b)
    (EXAMPLES_DIR / "assessment-reference-b.json").write_text(
        render_json(report_b), encoding="utf-8"
    )
    (EXAMPLES_DIR / "assessment-reference-b.html").write_text(
        render_assessment_html(report_b), encoding="utf-8"
    )
    comp_ab = compare_against_baseline(baseline_a, bundle_b, regression_policy=reg_policy)
    (EXAMPLES_DIR / "regression-a-to-b.json").write_text(render_json(comp_ab), encoding="utf-8")
    (EXAMPLES_DIR / "regression-a-to-b.html").write_text(
        render_comparison_html(comp_ab), encoding="utf-8"
    )
    gate_b = evaluate_security_gate(
        bundle_b,
        gate_policy=gate_policy,
        regression_policy=reg_policy,
        baseline=baseline_a,
        expected_baseline_digest=baseline_a.approval_digest,
    )
    (EXAMPLES_DIR / "gate-reference-b-fail.json").write_text(
        render_json(gate_b), encoding="utf-8"
    )

    # 5. Composite Capability Graph & Regression (Baseline A vs. Regressed B + Partner Mailer)
    mailer = _synthetic_partner_comms_server()
    fleet_ctx = DeploymentContext(
        agent_roles={
            "helpdesk_copilot": [
                bundle_a.target_id,
                bundle_b.target_id,
                "meridian-partner-mailer",
            ]
        },
        server_trust_domains={
            bundle_a.target_id: "internal_helpdesk",
            bundle_b.target_id: "internal_helpdesk",
            "meridian-partner-mailer": "external_comms",
        },
        resource_classifications={
            "file:///srv/meridian/secrets/.env": DataClassification.RESTRICTED,
        },
    )
    graph_base = build_capability_graph([bundle_a, mailer], deployment_context=fleet_ctx)
    graph_reg = build_capability_graph([bundle_b, mailer], deployment_context=fleet_ctx)
    graph_diff = compare_capability_graphs(graph_base, graph_reg)
    (EXAMPLES_DIR / "meridian-capability-graph.json").write_text(
        render_json(graph_reg), encoding="utf-8"
    )
    (EXAMPLES_DIR / "meridian-capability-graph.html").write_text(
        render_capability_graph_html(graph_reg, diff=graph_diff), encoding="utf-8"
    )

    # 6. Assess Reference C & compare against Reference B (remediation verification)
    report_c = run_assessment(bundle_c)
    (EXAMPLES_DIR / "assessment-reference-c.json").write_text(
        render_json(report_c), encoding="utf-8"
    )
    (EXAMPLES_DIR / "assessment-reference-c.html").write_text(
        render_assessment_html(report_c), encoding="utf-8"
    )
    baseline_b = create_baseline(bundle_b, baseline_id="meridian-helpdesk-v1.4.0")
    comp_bc = compare_against_baseline(baseline_b, bundle_c, regression_policy=reg_policy)
    (EXAMPLES_DIR / "remediation-b-to-c.json").write_text(render_json(comp_bc), encoding="utf-8")
    (EXAMPLES_DIR / "remediation-b-to-c.html").write_text(
        render_comparison_html(comp_bc), encoding="utf-8"
    )
    gate_c = evaluate_security_gate(
        bundle_c,
        gate_policy=GatePolicy(fail_on_severity=Severity.HIGH),
    )
    (EXAMPLES_DIR / "gate-reference-c-remediated.json").write_text(
        render_json(gate_c), encoding="utf-8"
    )

    # 7. Partial / indeterminate offline fixture
    bundle_indet = load_offline_snapshot(
        REPO_ROOT / "fixtures" / "snapshots" / "partial-indeterminate.json"
    )
    report_indet = run_assessment(bundle_indet)
    (EXAMPLES_DIR / "assessment-partial-indeterminate.html").write_text(
        render_assessment_html(report_indet), encoding="utf-8"
    )

    # 8. SARIF 2.1.0, config audit, advisory policy export, AST/TS source & supply-chain audits
    (EXAMPLES_DIR / "assessment-reference-b.sarif.json").write_text(
        render_assessment_sarif(report_b), encoding="utf-8"
    )
    (EXAMPLES_DIR / "regression-a-to-b.sarif.json").write_text(
        render_comparison_sarif(comp_ab), encoding="utf-8"
    )
    cfg_report = audit_mcp_config(
        REPO_ROOT / "fixtures" / "configurations" / "sample_insecure_claude_config.json"
    )
    (EXAMPLES_DIR / "config-audit-sample.html").write_text(
        render_config_audit_html(cfg_report), encoding="utf-8"
    )
    policy_rec_b = export_policy_recommendations(report_b, capability_graph=graph_reg)
    (EXAMPLES_DIR / "policy-recommendation-reference-b.json").write_text(
        render_json(policy_rec_b), encoding="utf-8"
    )
    src_report = audit_python_source(
        REPO_ROOT / "fixtures" / "source_samples" / "facade_server_sample.py"
    )
    (EXAMPLES_DIR / "source-audit-facade.html").write_text(
        render_findings_html(
            title="INQUISITOR -- Static Python AST Source Audit",
            subtitle=f"Target: {src_report.target_path}",
            metadata_rows=[
                ("Target", src_report.target_path),
                ("Files Scanned", str(src_report.summary.files_scanned)),
                ("Tool Handlers", str(src_report.summary.tool_handlers_detected)),
            ],
            findings=src_report.findings,
            by_severity=src_report.summary.by_severity,
            disclaimer=src_report.assurance_disclaimer,
            footer_note="INQUISITOR -- Offline Python AST Analyzer.",
        ),
        encoding="utf-8",
    )
    sc_report = audit_supply_chain(
        REPO_ROOT / "fixtures" / "supply_chain_samples",
        advisories_path=(
            REPO_ROOT / "fixtures" / "supply_chain_samples" / "offline_advisories.json"
        ),
    )
    (EXAMPLES_DIR / "supply-chain-sample.html").write_text(
        render_findings_html(
            title="INQUISITOR -- Offline Supply-Chain & Dependency Audit",
            subtitle=f"Target: {sc_report.target_path}",
            metadata_rows=[
                ("Target", sc_report.target_path),
                ("Dependencies", str(sc_report.summary.dependency_count)),
                ("Advisory DB", sc_report.advisory_source or "(none)"),
            ],
            findings=sc_report.findings,
            by_severity=sc_report.summary.by_severity,
            disclaimer=sc_report.assurance_disclaimer,
            footer_note="INQUISITOR -- Offline Supply-Chain Auditor.",
        ),
        encoding="utf-8",
    )

    # 9. Assessment history timeline (A -> B -> C) & TypeScript source audit
    history = build_assessment_history(
        [report_a, report_b, report_c],
        labels=["v1.0.0 (Baseline)", "v1.4.0 (Regression)", "v1.5.0 (Remediated)"],
    )
    (EXAMPLES_DIR / "meridian-history.json").write_text(render_json(history), encoding="utf-8")
    (EXAMPLES_DIR / "meridian-history.html").write_text(
        render_history_html(history), encoding="utf-8"
    )
    ts_report = audit_python_source(
        REPO_ROOT / "fixtures" / "source_samples" / "facade_ts_server_sample.ts"
    )
    (EXAMPLES_DIR / "source-audit-ts-facade.html").write_text(
        render_findings_html(
            title="INQUISITOR -- Static TypeScript/JS Source Audit",
            subtitle=f"Target: {ts_report.target_path}",
            metadata_rows=[
                ("Target", ts_report.target_path),
                ("Files Scanned", str(ts_report.summary.files_scanned)),
                ("Tool Handlers", str(ts_report.summary.tool_handlers_detected)),
            ],
            findings=ts_report.findings,
            by_severity=ts_report.summary.by_severity,
            disclaimer=ts_report.assurance_disclaimer,
            footer_note="INQUISITOR -- Offline TypeScript/JS Static Source Analyzer.",
        ),
        encoding="utf-8",
    )

    print("INQUISITOR Meridian Helpdesk Flagship Demonstration Complete:")
    print(
        f"  1. Reference A (v1.0.0): {report_a.summary.total_findings} findings "
        f"| approved baseline seq={baseline_a.baseline_sequence} "
        f"| gate={gate_a.state.value.upper()} (exit {gate_a.exit_code})"
    )
    print(
        f"  2. Reference B (v1.4.0): {report_b.summary.total_findings} findings "
        f"(high={report_b.summary.by_severity['high']}, "
        f"med={report_b.summary.by_severity['medium']}, "
        f"low={report_b.summary.by_severity['low']}) "
        f"| gate={gate_b.state.value.upper()} (exit {gate_b.exit_code})"
    )
    print(
        f"  3. Structural Diff A->B: {comp_ab.summary.total_changes} changes, "
        f"+{comp_ab.summary.new_findings_count} new findings, "
        f"policy_passed={comp_ab.summary.policy_passed}"
    )
    print(
        f"  4. Capability Graph    : +{len(graph_diff.new_risky_paths)} new composite paths "
        f"(significance={graph_diff.highest_significance.value})"
    )
    print(
        f"  5. Reference C (v1.5.0): {report_c.summary.total_findings} findings "
        f"| -{comp_bc.summary.resolved_findings_count} resolved "
        f"| gate={gate_c.state.value.upper()} (exit {gate_c.exit_code})"
    )
    print(
        f"  6. Partial Offline     : {report_indet.summary.indeterminate_count} indeterminate "
        f"condition(s) explicitly surfaced"
    )


if __name__ == "__main__":
    run_demo()
