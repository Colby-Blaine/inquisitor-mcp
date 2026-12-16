"""Tests for Capispect rebranding compatibility with legacy INQUISITOR v0.1-v0.5 artifacts."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from capispect import EVIDENCE_SCHEMA_VERSION
from capispect.baselines import create_baseline, load_baseline_or_snapshot
from capispect.collectors.offline import load_offline_snapshot
from capispect.compat import (
    is_legacy_schema_version,
    normalize_rule_id,
    normalize_schema_version,
)
from capispect.policies.suppressions import (
    SuppressionEntry,
    SuppressionManifest,
    evaluate_suppressions,
)
from capispect.rules import get_rule_by_id, get_rule_metadata_by_id, run_assessment


def test_legacy_rule_id_aliases_resolve_to_cs_rules() -> None:
    assert normalize_rule_id("IQ-001") == "CS-001"
    assert normalize_rule_id("iq-503") == "CS-503"
    assert normalize_rule_id("CS-004") == "CS-004"

    rule = get_rule_by_id("IQ-003")
    assert rule is not None and rule.metadata.rule_id == "CS-003"
    meta = get_rule_metadata_by_id("IQ-501")
    assert meta is not None and meta.rule_id == "CS-501"


def test_legacy_schema_versions_load_cleanly(tmp_path: Path) -> None:
    assert is_legacy_schema_version("inquisitor.evidence/v1") is True
    assert normalize_schema_version("inquisitor.evidence/v1") == EVIDENCE_SCHEMA_VERSION
    assert normalize_schema_version("capispect.baseline/v1") == "capispect.baseline/v1"

    legacy_snap = {
        "schema_version": "inquisitor.evidence/v1",
        "target_id": "legacy-srv",
        "collection_mode": "offline",
        "collected_at": "2026-12-15T00:00:00+00:00",
        "protocol_version": "2025-11-25",
        "server_identity": {"name": "legacy-srv", "version": "1.0.0"},
        "capabilities": {"tools": {}},
        "transport": {"transport_type": "stdio", "command": "python"},
        "tools": [],
    }
    snap_path = tmp_path / "legacy_snap.json"
    snap_path.write_text(json.dumps(legacy_snap), encoding="utf-8")

    bundle = load_offline_snapshot(snap_path)
    assert bundle.schema_version == EVIDENCE_SCHEMA_VERSION
    assert bundle.target_id == "legacy-srv"

    # Legacy baseline with inquisitor.baseline/v1 schema_version
    base = create_baseline(bundle, baseline_id="legacy-base")
    base_dict = base.model_dump(mode="json")
    base_dict["schema_version"] = "inquisitor.baseline/v1"
    base_path = tmp_path / "legacy_base.json"
    base_path.write_text(json.dumps(base_dict), encoding="utf-8")
    loaded_base = load_baseline_or_snapshot(base_path, verify_integrity=True)
    assert loaded_base.baseline_id == "legacy-base"
    assert loaded_base.surface_fingerprint == base.surface_fingerprint


def test_legacy_iq_suppression_matches_cs_finding() -> None:
    snap_b = load_offline_snapshot(
        Path(__file__).resolve().parents[2] / "fixtures" / "snapshots" / "reference-b.json"
    )
    rep = run_assessment(snap_b)
    target_finding = next(f for f in rep.findings if f.rule_id == "CS-005")
    now = datetime(2026, 12, 16, 0, 0, 0, tzinfo=UTC)
    manifest = SuppressionManifest(
        entries=[
            SuppressionEntry(
                suppression_id="SUP-LEGACY-1",
                rule_id="IQ-005",
                target_id=snap_b.target_id,
                component_name=(
                    f"{target_finding.affected_component.component_type.value}:"
                    f"{target_finding.affected_component.name}"
                ),
                justification="Legacy suppression migrated from INQUISITOR v0.5.",
                approved_by="sec-team",
                created_at=(now - timedelta(days=1)).isoformat(),
                expires_at=(now + timedelta(days=30)).isoformat(),
            )
        ]
    )
    ev = evaluate_suppressions(rep.findings, manifest, target_id=snap_b.target_id, now=now)
    assert any(s.suppression_id == "SUP-LEGACY-1" for s in ev.suppressed_findings)
