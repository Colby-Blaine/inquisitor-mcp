"""Unit tests for Phase VII empirical calibration infrastructure."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any

BENCHMARKS_DIR = Path(__file__).resolve().parents[2] / "benchmarks"


def _load_calibration_module() -> Any:
    mod_path = BENCHMARKS_DIR / "run_phase7_calibration.py"
    spec = importlib.util.spec_from_file_location("run_phase7_calibration", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_wilson_interval_bounds_and_edge_cases() -> None:
    cal = _load_calibration_module()
    assert cal.wilson_ci_95(0, 0) is None
    lo, hi = cal.wilson_ci_95(11, 12)
    assert 0.60 < lo < 0.70
    assert 0.95 < hi <= 1.0
    lo_full, hi_full = cal.wilson_ci_95(10, 10)
    assert lo_full > 0.70
    assert hi_full == 1.0


def test_frozen_final_holdout_digest_and_reproducibility() -> None:
    cal = _load_calibration_module()
    corpus_path = BENCHMARKS_DIR / "final_holdout_corpus.json"
    assert corpus_path.exists()
    raw_lf = corpus_path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw_lf).hexdigest()
    assert digest == "be5dd4a52e13649f9aa53965edc0f8d6eb4da6d84fb5f31681f3bf32c0ba8d72"

    result, queue = cal._evaluate_controlled_corpus(
        corpus_path,
        population_role="phase7_frozen_final_holdout_24",
    )
    assert result["total_cases"] == 24
    assert result["reproducibility_rate"] == 1.0
    assert result["expected_indeterminate_detection"] == "2/2"
    mo: dict[str, Any] = result["metadata_observable_metrics"]
    assert mo["counts"]["fp"] == 0
    assert mo["counts"]["tn"] == 10
    assert mo["counts"]["tp"] == 11
    assert mo["counts"]["fn"] == 1
    assert len(queue) > 0


def test_third_party_manifest_is_pinned_and_offline_only() -> None:
    from capispect.compat import normalize_schema_version

    manifest_path = BENCHMARKS_DIR / "third_party_manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert normalize_schema_version(data["manifest_version"]) == "capispect.third_party_corpus/v1"
    assert "STRICTLY OFFLINE ONLY" in data["execution_policy"]
    targets = data["targets"]
    assert len(targets) == 8
    for target in targets:
        assert len(target["revision"]) == 40
        assert "offline_supply_chain" in target["assessment_modes"]
        assert "live_mcp_metadata" in target["unavailable_evidence"]
