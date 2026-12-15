"""Integration tests for live MCP discovery, reference fixtures ground truth, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from inquisitor.baselines import compare_against_baseline, create_baseline
from inquisitor.cli import (
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_THRESHOLD_OR_POLICY_FAIL,
    main,
)
from inquisitor.collectors import discover_approved_target, load_offline_snapshot
from inquisitor.policies import (
    load_assessment_policy,
    load_regression_policy,
    resolve_approved_target,
)
from inquisitor.rules import run_assessment

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "fixtures" / "configurations" / "approved_targets.json"
GROUND_TRUTH_PATH = REPO_ROOT / "fixtures" / "ground_truth.json"


def test_live_discovery_matches_ground_truth_and_is_reproducible() -> None:
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))["fixtures"]

    target_a = resolve_approved_target(MANIFEST_PATH, "reference-a")
    bundle_a1 = discover_approved_target(target_a, base_dir=REPO_ROOT)
    bundle_a2 = discover_approved_target(target_a, base_dir=REPO_ROOT)

    # Strict reproducibility across repeated live MCP discoveries
    assert bundle_a1.canonical_fingerprint == bundle_a2.canonical_fingerprint
    assert [t.name for t in bundle_a1.tools] == gt["reference-a"]["expected_tools"]
    assert [r.uri for r in bundle_a1.resources] == gt["reference-a"]["expected_resources"]

    report_a = run_assessment(bundle_a1)
    assert (
        sorted({f.rule_id for f in report_a.findings})
        == gt["reference-a"]["expected_rule_ids_without_policy"]
    )

    # Reference B — Security Regression
    target_b = resolve_approved_target(MANIFEST_PATH, "reference-b")
    bundle_b = discover_approved_target(target_b, base_dir=REPO_ROOT)
    assert [t.name for t in bundle_b.tools] == gt["reference-b"]["expected_tools"]
    report_b = run_assessment(bundle_b)
    observed_b_rules = sorted({f.rule_id for f in report_b.findings})
    assert observed_b_rules == gt["reference-b"]["expected_rule_ids_without_policy"]

    baseline_a = create_baseline(bundle_a1, baseline_id="meridian-v1.0.0")
    reg_policy = load_regression_policy(
        REPO_ROOT / "fixtures" / "configurations" / "enterprise_regression_policy.json"
    )
    comp_ab = compare_against_baseline(baseline_a, bundle_b, regression_policy=reg_policy)
    assert comp_ab.summary.policy_passed is gt["reference-b"]["regression_vs_a"]["policy_passed"]
    observed_cats = {c.category.value for c in comp_ab.changes}
    for expected_cat in gt["reference-b"]["regression_vs_a"]["expected_change_categories"]:
        assert expected_cat in observed_cats

    # Reference C — Remediated
    target_c = resolve_approved_target(MANIFEST_PATH, "reference-c")
    bundle_c = discover_approved_target(target_c, base_dir=REPO_ROOT)
    assert [t.name for t in bundle_c.tools] == gt["reference-c"]["expected_tools"]
    report_c = run_assessment(bundle_c)
    assert (
        sorted({f.rule_id for f in report_c.findings})
        == gt["reference-c"]["expected_rule_ids_without_policy"]
    )

    baseline_b = create_baseline(bundle_b, baseline_id="meridian-v1.4.0")
    comp_bc = compare_against_baseline(baseline_b, bundle_c, regression_policy=reg_policy)
    resolved_rules = sorted({f.rule_id for f in comp_bc.resolved_findings})
    for expected_resolved in gt["reference-c"]["regression_vs_b"]["expected_resolved_rule_ids"]:
        assert expected_resolved in resolved_rules


def test_offline_policy_scan_and_indeterminate_fixture() -> None:
    snap_a = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json")
    snap_b = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json")
    policy = load_assessment_policy(
        REPO_ROOT / "fixtures" / "configurations" / "enterprise_assessment_policy.json"
    )

    rep_a = run_assessment(snap_a, policy=policy)
    assert rep_a.findings == []

    rep_b = run_assessment(snap_b, policy=policy)
    assert any(f.rule_id == "IQ-010" for f in rep_b.findings)

    # Partial/indeterminate snapshot explicitly reports indeterminate findings
    snap_indet = load_offline_snapshot(
        REPO_ROOT / "fixtures" / "snapshots" / "partial-indeterminate.json"
    )
    rep_indet = run_assessment(snap_indet)
    assert rep_indet.summary.indeterminate_count >= 3


def test_cli_end_to_end_commands_and_exit_codes(tmp_path: Path) -> None:
    snap_a = str(REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json")
    snap_b = str(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json")
    base_a_path = tmp_path / "baseline-a.json"
    assess_b_json = tmp_path / "assessment-b.json"
    assess_b_html = tmp_path / "assessment-b.html"
    compare_html = tmp_path / "compare-ab.html"

    # rules list / describe
    assert main(["rules", "list"]) == EXIT_OK
    assert main(["rules", "describe", "IQ-001"]) == EXIT_OK
    assert main(["rules", "describe", "IQ-999"]) == EXIT_INVALID_INPUT

    # scan Reference A -> 0 findings, exit 0 even with --fail-on low
    assert main(["scan", "--snapshot", snap_a, "--fail-on", "low"]) == EXIT_OK

    # scan Reference B -> high findings, exit 1 with --fail-on high
    assert (
        main(
            [
                "scan",
                "--snapshot",
                snap_b,
                "--format",
                "json",
                "--output",
                str(assess_b_json),
                "--fail-on",
                "high",
            ]
        )
        == EXIT_THRESHOLD_OR_POLICY_FAIL
    )
    assert assess_b_json.exists()

    # render HTML report from saved assessment JSON
    assert (
        main(
            [
                "report",
                str(assess_b_json),
                "--format",
                "html",
                "--output",
                str(assess_b_html),
            ]
        )
        == EXIT_OK
    )
    assert "INQUISITOR — MCP Security Assessment Report" in assess_b_html.read_text(
        encoding="utf-8"
    )

    # baseline create + baseline compare
    assert (
        main(
            [
                "baseline",
                "create",
                "--snapshot",
                snap_a,
                "--output",
                str(base_a_path),
                "--approved-by",
                "sec-team",
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "baseline",
                "compare",
                str(base_a_path),
                snap_b,
                "--format",
                "html",
                "--output",
                str(compare_html),
            ]
        )
        == EXIT_THRESHOLD_OR_POLICY_FAIL
    )
    assert "POLICY FAIL" in compare_html.read_text(encoding="utf-8")
