"""Unit and security tests for SARIF 2.1.0 reporting and offline MCP config auditing."""

from __future__ import annotations

import json
from pathlib import Path

from inquisitor.baselines import compare_against_baseline, create_baseline
from inquisitor.cli import EXIT_OK, EXIT_THRESHOLD_OR_POLICY_FAIL, main
from inquisitor.collectors import load_offline_snapshot
from inquisitor.config_audit import audit_mcp_config
from inquisitor.models.finding import EpistemicClass, Severity
from inquisitor.reporting import (
    SARIF_VERSION,
    render_assessment_sarif,
    render_comparison_sarif,
    render_config_audit_html,
    render_config_audit_terminal,
    render_json,
)
from inquisitor.rules import run_assessment

REPO_ROOT = Path(__file__).resolve().parents[2]
INSECURE_CFG = REPO_ROOT / "fixtures" / "configurations" / "sample_insecure_claude_config.json"
CLEAN_CFG = REPO_ROOT / "fixtures" / "configurations" / "sample_clean_vscode_config.json"


def test_assessment_and_comparison_sarif_2_1_0_structure() -> None:
    snap_a = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json")
    snap_b = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json")

    report_b = run_assessment(snap_b)
    sarif_str = render_assessment_sarif(report_b)
    sarif = json.loads(sarif_str)

    assert sarif["version"] == SARIF_VERSION
    assert "sarif-schema-2.1.0.json" in sarif["$schema"]
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "INQUISITOR"
    assert len(run["results"]) == len(report_b.findings)

    rule_ids_in_driver = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids_in_driver
        assert res["level"] in {"error", "warning", "note"}
        assert "inquisitorFindingId/v1" in res["partialFingerprints"]
        assert "epistemic_class" in res["properties"]
        assert "verification_status" in res["properties"]

    # Baseline comparison SARIF
    comp = compare_against_baseline(create_baseline(snap_a), snap_b)
    comp_sarif = json.loads(render_comparison_sarif(comp))
    assert comp_sarif["version"] == SARIF_VERSION
    assert len(comp_sarif["runs"][0]["results"]) == len(comp.changes)
    assert comp_sarif["runs"][0]["properties"]["policy_passed"] is False


def test_config_audit_detects_weaknesses_and_redacts_all_secrets(tmp_path: Path) -> None:
    report = audit_mcp_config(INSECURE_CFG)
    assert report.detected_format == "claude_cursor_mcpServers"
    assert report.summary.server_count == 4

    rule_ids = {f.rule_id for f in report.findings}
    assert {"IQ-201", "IQ-202", "IQ-203", "IQ-204"}.issubset(rule_ids)
    assert any(f.severity == Severity.CRITICAL for f in report.findings)
    assert any(f.epistemic_class == EpistemicClass.INDETERMINATE for f in report.findings)

    # Security invariant: raw secret literals MUST NEVER appear in any rendered report
    raw_secrets = [
        "ghp_0123456789abcdefghij0123456789abcd",
        "plaintext-prod-secret-999",
        "static_query_secret_123",
        "literal-bearer-token-value-12345",
    ]
    json_out = render_json(report)
    term_out = render_config_audit_terminal(report)
    html_out = render_config_audit_html(report)
    for secret in raw_secrets:
        assert secret not in json_out
        assert secret not in term_out
        assert secret not in html_out

    assert "script-src 'none'" in html_out

    # Clean VS Code config with placeholders & pinned version produces 0 findings
    clean_report = audit_mcp_config(CLEAN_CFG)
    assert clean_report.detected_format == "vscode_servers"
    assert clean_report.findings == []

    # CLI audit-config integration + SARIF output + exit codes
    sarif_path = tmp_path / "config.sarif.json"
    code_fail = main(
        [
            "audit-config",
            "--config",
            str(INSECURE_CFG),
            "--format",
            "sarif",
            "--output",
            str(sarif_path),
            "--fail-on",
            "high",
        ]
    )
    assert code_fail == EXIT_THRESHOLD_OR_POLICY_FAIL
    parsed_sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert parsed_sarif["version"] == SARIF_VERSION
    assert len(parsed_sarif["runs"][0]["results"]) == len(report.findings)

    code_ok = main(["audit-config", "--config", str(CLEAN_CFG), "--fail-on", "low"])
    assert code_ok == EXIT_OK
