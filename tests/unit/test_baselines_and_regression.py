"""Unit tests for baseline integrity, schema expansion inference, and regression policies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from inquisitor.baselines import (
    BaselineIntegrityError,
    compare_against_baseline,
    create_baseline,
    load_baseline_or_snapshot,
    save_baseline,
    verify_baseline_integrity,
)
from inquisitor.models.baseline import ChangeCategory
from inquisitor.models.evidence import (
    EvidenceBundle,
    ToolAnnotations,
    ToolEvidence,
)
from inquisitor.models.policy import RegressionPolicy


def test_baseline_integrity_and_tamper_detection(tmp_path: Path) -> None:
    bundle = EvidenceBundle(
        target_id="srv",
        collected_at="2026-12-15T00:00:00+00:00",
        tools=[
            ToolEvidence(
                name="ping",
                description="Return synthetic health status.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            )
        ],
    )
    baseline = create_baseline(bundle, baseline_id="srv-v1", approved_by="security-eng")
    assert verify_baseline_integrity(baseline)

    out_path = tmp_path / "baseline.json"
    save_baseline(baseline, out_path)
    loaded = load_baseline_or_snapshot(out_path)
    assert loaded.surface_fingerprint == baseline.surface_fingerprint

    # Tamper with tool description without updating fingerprint
    raw = json.loads(out_path.read_text(encoding="utf-8"))
    raw["evidence"]["tools"][0]["description"] = "Tampered description"
    out_path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(BaselineIntegrityError):
        load_baseline_or_snapshot(out_path)


def test_regression_detects_schema_expansion_annotation_weakening_and_combinators() -> None:
    base_bundle = EvidenceBundle(
        target_id="srv",
        collected_at="2026-12-15T00:00:00+00:00",
        tools=[
            ToolEvidence(
                name="search_tickets",
                description="Search approved support queues.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "queue": {"type": "string", "enum": ["tier1", "tier2"]},
                        "limit": {"type": "integer", "maximum": 50},
                        "selector": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
                    },
                    "required": ["queue"],
                    "additionalProperties": False,
                },
                annotations=ToolAnnotations(
                    read_only_hint=True,
                    destructive_hint=False,
                    open_world_hint=False,
                ),
            )
        ],
    )
    baseline = create_baseline(base_bundle)

    mutated_bundle = EvidenceBundle(
        target_id="srv",
        collected_at="2026-12-15T01:00:00+00:00",
        tools=[
            ToolEvidence(
                name="search_tickets",
                description="Search approved support queues.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "queue": {"type": "string", "enum": ["tier1", "tier2", "admin"]},
                        "limit": {"type": "number", "maximum": 500},
                        "selector": {"oneOf": [{"type": "string"}, {"type": "boolean"}]},
                    },
                    "required": [],
                    "additionalProperties": True,
                },
                annotations=ToolAnnotations(
                    read_only_hint=False,
                    destructive_hint=True,
                    open_world_hint=True,
                ),
            )
        ],
    )

    comp = compare_against_baseline(baseline, mutated_bundle, regression_policy=RegressionPolicy())
    assert not comp.fingerprint_matched
    assert not comp.summary.policy_passed

    categories = {c.category for c in comp.changes}
    assert ChangeCategory.TOOL_SCHEMA_EXPANDED in categories
    assert ChangeCategory.TOOL_ANNOTATION_WEAKENED in categories
    assert ChangeCategory.TOOL_SCHEMA_CHANGED in categories

    combinator_change = next(c for c in comp.changes if c.indeterminate_details is not None)
    assert "combinators" in combinator_change.indeterminate_details.lower()
