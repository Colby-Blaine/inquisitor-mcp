"""Unit tests for versioned policy recommendation export and triage plugin interface."""

from __future__ import annotations

import json
from pathlib import Path

from inquisitor import POLICY_RECOMMENDATION_SCHEMA_VERSION
from inquisitor.cli import EXIT_OK, main
from inquisitor.collectors import load_offline_snapshot
from inquisitor.policies import RecommendedToolPosture, export_policy_recommendations
from inquisitor.rules import run_assessment
from inquisitor.triage import DeterministicNullTriageProvider, FindingTriageProvider

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_policy_recommendation_export_for_clean_and_regressed_servers(tmp_path: Path) -> None:
    snap_a = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json")
    snap_b = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json")

    rec_a = export_policy_recommendations(run_assessment(snap_a))
    assert rec_a.schema_version == POLICY_RECOMMENDATION_SCHEMA_VERSION
    assert all(
        t.recommended_posture == RecommendedToolPosture.ALLOW_READ_ONLY
        for t in rec_a.tool_recommendations
    )
    assert rec_a.server_controls.disallow_dynamic_list_changes is False

    rec_b = export_policy_recommendations(run_assessment(snap_b))
    by_tool = {t.tool_name: t for t in rec_b.tool_recommendations}
    assert (
        by_tool["list_queue_tickets"].recommended_posture
        == RecommendedToolPosture.DENY_UNTIL_REMEDIATED
    )
    assert (
        by_tool["delete_audit_records"].recommended_posture
        == RecommendedToolPosture.DENY_UNTIL_REMEDIATED
    )
    assert (
        by_tool["run_diagnostics_sql"].recommended_posture
        == RecommendedToolPosture.REQUIRE_HUMAN_APPROVAL
    )
    assert rec_b.server_controls.disallow_dynamic_list_changes is True
    assert "helpdesk://config/prod-secrets.env" in rec_b.server_controls.denied_resource_uris

    # CLI export-policy round-trip
    out_file = tmp_path / "policy-rec-b.json"
    assert (
        main(
            [
                "export-policy",
                "--snapshot",
                str(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json"),
                "--output",
                str(out_file),
            ]
        )
        == EXIT_OK
    )
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["schema_version"] == POLICY_RECOMMENDATION_SCHEMA_VERSION
    assert len(parsed["tool_recommendations"]) == 4


def test_null_triage_provider_satisfies_protocol_and_preserves_findings() -> None:
    snap_b = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json")
    report_b = run_assessment(snap_b)
    provider = DeterministicNullTriageProvider()

    assert isinstance(provider, FindingTriageProvider)
    original_ids = [f.finding_id for f in report_b.findings]
    annotations = provider.annotate(report_b, report_b.findings)
    assert annotations == []
    assert [f.finding_id for f in report_b.findings] == original_ids
