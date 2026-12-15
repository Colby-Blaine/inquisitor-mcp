"""Reproducible Meridian Helpdesk end-to-end demonstration generator.

Executes the full INQUISITOR Phase I lifecycle:
1. Live read-only discovery against Reference A, B, and C local MCP servers.
2. Assessment of Reference A and creation of an approved security baseline.
3. Assessment of Reference B and baseline regression comparison (A -> B).
4. Assessment of Reference C and remediation comparison (B -> C).
5. Assessment of the partial/indeterminate offline fixture.
6. Generation of representative JSON and self-contained HTML reports in ``examples/``.
"""

from __future__ import annotations

from pathlib import Path

from inquisitor.baselines import (
    compare_against_baseline,
    create_baseline,
    save_baseline,
)
from inquisitor.collectors import discover_approved_target, load_offline_snapshot
from inquisitor.config_audit import audit_mcp_config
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

    # 2. Assess Reference A & create approved baseline
    report_a = run_assessment(bundle_a)
    baseline_a = create_baseline(
        bundle_a,
        baseline_id="meridian-helpdesk-v1.0.0",
        approved_by="enterprise-security-review",
        notes="Approved minimally privileged baseline for Meridian Helpdesk MCP.",
    )
    save_baseline(baseline_a, EXAMPLES_DIR / "baseline-reference-a.json")
    (EXAMPLES_DIR / "assessment-reference-a.json").write_text(
        render_json(report_a), encoding="utf-8"
    )

    # 3. Assess Reference B & compare against Baseline A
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

    # 4. Assess Reference C & compare against Reference B (remediation verification)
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

    # 5. Demonstrate explicit indeterminate reporting on partial offline fixture
    bundle_indet = load_offline_snapshot(
        REPO_ROOT / "fixtures" / "snapshots" / "partial-indeterminate.json"
    )
    report_indet = run_assessment(bundle_indet)
    (EXAMPLES_DIR / "assessment-partial-indeterminate.html").write_text(
        render_assessment_html(report_indet), encoding="utf-8"
    )

    # 6. Phase II artifacts: SARIF 2.1.0 outputs & offline MCP config audit report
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

    # 7. Phase III artifacts: Policy recommendation export, AST source audit & supply-chain audit
    policy_rec_b = export_policy_recommendations(report_b)
    (EXAMPLES_DIR / "policy-recommendation-reference-b.json").write_text(
        render_json(policy_rec_b), encoding="utf-8"
    )
    src_report = audit_python_source(
        REPO_ROOT / "fixtures" / "source_samples" / "facade_server_sample.py"
    )
    (EXAMPLES_DIR / "source-audit-facade.html").write_text(
        render_findings_html(
            title="INQUISITOR — Static Python AST Source Audit",
            subtitle=f"Target: {src_report.target_path}",
            metadata_rows=[
                ("Target", src_report.target_path),
                ("Files Scanned", str(src_report.summary.files_scanned)),
                ("Tool Handlers", str(src_report.summary.tool_handlers_detected)),
            ],
            findings=src_report.findings,
            by_severity=src_report.summary.by_severity,
            disclaimer=src_report.assurance_disclaimer,
            footer_note="INQUISITOR — Offline Python AST Analyzer.",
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
            title="INQUISITOR — Offline Supply-Chain & Dependency Audit",
            subtitle=f"Target: {sc_report.target_path}",
            metadata_rows=[
                ("Target", sc_report.target_path),
                ("Dependencies", str(sc_report.summary.dependency_count)),
                ("Advisory DB", sc_report.advisory_source or "(none)"),
            ],
            findings=sc_report.findings,
            by_severity=sc_report.summary.by_severity,
            disclaimer=sc_report.assurance_disclaimer,
            footer_note="INQUISITOR — Offline Supply-Chain Auditor.",
        ),
        encoding="utf-8",
    )

    # 8. Phase IV artifacts: Meridian Helpdesk trend timeline & TypeScript source audit report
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
            title="INQUISITOR — Static TypeScript/JS Source Audit",
            subtitle=f"Target: {ts_report.target_path}",
            metadata_rows=[
                ("Target", ts_report.target_path),
                ("Files Scanned", str(ts_report.summary.files_scanned)),
                ("Tool Handlers", str(ts_report.summary.tool_handlers_detected)),
            ],
            findings=ts_report.findings,
            by_severity=ts_report.summary.by_severity,
            disclaimer=ts_report.assurance_disclaimer,
            footer_note="INQUISITOR — Offline TypeScript/JS Static Source Analyzer.",
        ),
        encoding="utf-8",
    )

    print("INQUISITOR Meridian Helpdesk Demonstration Complete:")
    print(
        f"  Reference A (v1.0.0): {report_a.summary.total_findings} findings "
        f"(fingerprint={report_a.evidence_fingerprint[:16]}...)"
    )
    print(
        f"  Reference B (v1.4.0): {report_b.summary.total_findings} findings "
        f"(high={report_b.summary.by_severity['high']}, "
        f"med={report_b.summary.by_severity['medium']}, "
        f"low={report_b.summary.by_severity['low']})"
    )
    print(
        f"  Regression A -> B   : {comp_ab.summary.total_changes} changes, "
        f"+{comp_ab.summary.new_findings_count} new findings, "
        f"policy_passed={comp_ab.summary.policy_passed}"
    )
    print(
        f"  Reference C (v1.5.0): {report_c.summary.total_findings} findings "
        f"(high={report_c.summary.by_severity['high']}, "
        f"low={report_c.summary.by_severity['low']})"
    )
    print(
        f"  Remediation B -> C  : -{comp_bc.summary.resolved_findings_count} resolved findings, "
        f"+{comp_bc.summary.new_findings_count} new findings"
    )
    print(
        f"  Partial Offline     : {report_indet.summary.indeterminate_count} indeterminate "
        f"condition(s) explicitly surfaced"
    )


if __name__ == "__main__":
    run_demo()
