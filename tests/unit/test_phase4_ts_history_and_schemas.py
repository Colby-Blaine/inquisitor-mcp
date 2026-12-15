"""Phase IV tests: rule refinement, TS/JS source audit, history timeline, and JSON Schemas."""

from __future__ import annotations

import filecmp
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from inquisitor import HISTORY_SCHEMA_VERSION
from inquisitor.cli import EXIT_OK, EXIT_THRESHOLD_OR_POLICY_FAIL, main
from inquisitor.models.evidence import EvidenceBundle, ToolAnnotations, ToolEvidence
from inquisitor.models.finding import Severity
from inquisitor.reporting import (
    build_history_from_paths,
    render_history_html,
    render_history_terminal,
)
from inquisitor.rules.base import RuleContext
from inquisitor.rules.checks import AnnotationConsistencyRule, NamespaceHygieneRule
from inquisitor.schemas import CONTRACT_MODELS, export_all_schemas, schema_filename_for_version
from inquisitor.source_audit import audit_python_source

REPO_ROOT = Path(__file__).resolve().parents[2]
TS_FACADE = REPO_ROOT / "fixtures" / "source_samples" / "facade_ts_server_sample.ts"
TS_CLEAN = REPO_ROOT / "fixtures" / "source_samples" / "clean_ts_server_sample.ts"
SCHEMAS_DIR = REPO_ROOT / "schemas"


def test_iq004_and_iq008_v1_1_distinguish_noun_modifiers_from_imperatives() -> None:
    bundle = EvidenceBundle(
        target_id="verb-vs-noun",
        collected_at="2026-12-15T00:00:00+00:00",
        tools=[
            ToolEvidence(
                name="get_password_reset_guide",
                title="Get Password Reset Guide",
                description="Return self-service documentation explaining how to reset passwords.",
                annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
            ),
            ToolEvidence(
                name="run_command",
                title="Run Approved Health Check",
                description="Run a fixed read-only health check.",
                annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
            ),
            ToolEvidence(
                name="get_cleanup",
                title="Get Cleanup",
                description="Permanently delete expired sessions from storage.",
                annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
            ),
        ],
    )

    f_iq004 = AnnotationConsistencyRule().evaluate(RuleContext(bundle=bundle))
    flagged_004 = {f.affected_component.name for f in f_iq004}
    assert "get_password_reset_guide" not in flagged_004
    assert "get_cleanup" in flagged_004

    f_iq008 = NamespaceHygieneRule().evaluate(RuleContext(bundle=bundle))
    assert f_iq008 == []


def test_typescript_static_source_audit_and_comment_stripping(tmp_path: Path) -> None:
    clean_rep = audit_python_source(TS_CLEAN)
    assert clean_rep.findings == []
    assert clean_rep.summary.tool_handlers_detected == 1

    facade_rep = audit_python_source(TS_FACADE)
    rule_ids = {f.rule_id for f in facade_rep.findings}
    assert {"IQ-301", "IQ-302", "IQ-303", "IQ-304", "IQ-305"}.issubset(rule_ids)
    assert any(f.severity == Severity.CRITICAL for f in facade_rep.findings)

    # Mixed directory scan covers both Python and TypeScript files together
    mixed_rep = audit_python_source(REPO_ROOT / "fixtures" / "source_samples")
    assert mixed_rep.summary.files_scanned >= 3

    sarif_path = tmp_path / "ts.sarif.json"
    code = main(
        [
            "audit-source",
            "--path",
            str(TS_FACADE),
            "--format",
            "sarif",
            "--output",
            str(sarif_path),
            "--fail-on",
            "high",
        ]
    )
    assert code == EXIT_THRESHOLD_OR_POLICY_FAIL
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_assessment_history_timeline_html_svg_and_cli(tmp_path: Path) -> None:
    snap_a = REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json"
    snap_b = REPO_ROOT / "fixtures" / "snapshots" / "reference-b.json"
    snap_c = REPO_ROOT / "fixtures" / "snapshots" / "reference-c.json"

    history = build_history_from_paths([snap_a, snap_b, snap_c])
    assert history.schema_version == HISTORY_SCHEMA_VERSION
    assert history.point_count == 3
    assert history.points[0].total_findings == 0
    assert history.points[1].total_findings == 17
    assert history.points[1].fingerprint_changed_from_prev is True
    assert history.points[1].new_findings_vs_prev == 17
    assert history.points[2].total_findings == 1
    assert history.points[2].resolved_findings_vs_prev == 17

    term_out = render_history_terminal(history)
    assert "ASSESSMENT HISTORY" in term_out

    html_out = render_history_html(history)
    assert "script-src 'none'" in html_out
    assert "<svg" in html_out

    # CLI end-to-end history command
    hist_html = tmp_path / "history.html"
    code = main(
        [
            "history",
            "--artifacts",
            str(snap_a),
            str(snap_b),
            str(snap_c),
            "--format",
            "html",
            "--output",
            str(hist_html),
        ]
    )
    assert code == EXIT_OK
    assert "<svg" in hist_html.read_text(encoding="utf-8")


def test_exported_json_schemas_are_in_sync_and_validate_artifacts(tmp_path: Path) -> None:
    # 1. Verify committed schemas/ directory matches live Pydantic model exports byte-for-byte
    fresh_dir = tmp_path / "fresh_schemas"
    export_all_schemas(fresh_dir)
    expected_files = sorted(schema_filename_for_version(v) for v in CONTRACT_MODELS)
    match, mismatch, errors = filecmp.cmpfiles(
        SCHEMAS_DIR, fresh_dir, expected_files, shallow=False
    )
    assert not mismatch, f"Schema drift detected: {mismatch}"
    assert not errors, f"Missing schema files: {errors}"
    assert len(match) == len(CONTRACT_MODELS)

    # 2. Validate concrete example artifacts against their exported Draft 2020-12 JSON Schemas
    artifact_pairs = [
        ("inquisitor.evidence/v1", REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json"),
        ("inquisitor.baseline/v1", REPO_ROOT / "examples" / "baseline-reference-a.json"),
        ("inquisitor.assessment/v1", REPO_ROOT / "examples" / "assessment-reference-b.json"),
        ("inquisitor.comparison/v1", REPO_ROOT / "examples" / "regression-a-to-b.json"),
        (
            "inquisitor.policy_recommendation/v1",
            REPO_ROOT / "examples" / "policy-recommendation-reference-b.json",
        ),
        (
            "inquisitor.targets/v1",
            REPO_ROOT / "fixtures" / "configurations" / "approved_targets.json",
        ),
    ]
    for schema_ver, artifact_path in artifact_pairs:
        schema_path = SCHEMAS_DIR / schema_filename_for_version(schema_ver)
        schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema_obj)
        instance = json.loads(artifact_path.read_text(encoding="utf-8"))
        Draft202012Validator(schema_obj).validate(instance)
