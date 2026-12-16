"""Phase VII empirical calibration & frozen holdout evaluation runner.

Evaluates clearly separated populations without conflating them:
1. Primary Development Corpus (`corpus.json` — 12 cases, preserved).
2. Phase IV Calibration Corpus (`holdout_corpus.json` — 20 cases, reclassified as
   calibration data because CS-008 v1.1.0 was refined after inspecting it).
3. Frozen Final Held-Out Controlled Corpus (`final_holdout_corpus.json` — 24 cases,
   frozen with SHA-256 digest before evaluation; zero rule tuning after execution).
4. Optional Exploratory Third-Party Open-Source Offline Audit (strictly offline
   source + supply-chain inspection against pinned shallow clones when a local
   ``--third-party-dir`` is provided; zero code execution).

Computes exact counts, denominators, Wilson score 95% confidence intervals,
indeterminate rates, rule-level scoring, latency, peak memory (tracemalloc),
and deterministic reproducibility.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import shutil
import statistics
import subprocess
import time
import tracemalloc
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from capispect.compat import normalize_rule_id
from capispect.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    SurfaceStatus,
)
from capispect.models.finding import EpistemicClass, Severity
from capispect.normalization import normalize_evidence
from capispect.rules import run_assessment
from capispect.source_audit import audit_source
from capispect.supply_chain import audit_supply_chain

BENCH_DIR = Path(__file__).resolve().parent
RESULTS_PATH = BENCH_DIR / "results" / "phase7_calibration.json"
ADJUDICATION_QUEUE_PATH = BENCH_DIR / "adjudication_queue.json"
THIRD_PARTY_MANIFEST_PATH = BENCH_DIR / "third_party_manifest.json"


def wilson_ci_95(successes: int, total: int) -> list[float] | None:
    """Return 95% Wilson score confidence interval ``[low, high]`` for a proportion."""
    if total <= 0:
        return None
    z = 1.959964
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def _git_rev() -> str:
    git_exe = shutil.which("git")
    if not git_exe:
        return "unknown"
    try:
        return subprocess.check_output(  # noqa: S603
            [git_exe, "rev-parse", "--short", "HEAD"], text=True
        ).strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _load_case_bundle(raw_snap: dict[str, Any]) -> EvidenceBundle:
    payload = dict(raw_snap)
    payload.setdefault("collection_mode", CollectionMode.OFFLINE.value)
    payload.setdefault("collected_at", "2026-12-15T00:00:00+00:00")
    if "collection_status" not in payload:
        caps = payload.get("capabilities") or {}
        payload["collection_status"] = CapabilitySurfaceStatus(
            tools=SurfaceStatus.COLLECTED,
            resources=(
                SurfaceStatus.COLLECTED
                if caps.get("resources") is not None
                else SurfaceStatus.UNSUPPORTED
            ),
            resource_templates=(
                SurfaceStatus.COLLECTED
                if caps.get("resources") is not None
                else SurfaceStatus.UNSUPPORTED
            ),
            prompts=(
                SurfaceStatus.COLLECTED
                if caps.get("prompts") is not None
                else SurfaceStatus.UNSUPPORTED
            ),
        ).model_dump(mode="json")
    return normalize_evidence(EvidenceBundle.model_validate(payload))


def _evaluate_controlled_corpus(
    corpus_path: Path,
    *,
    population_role: str,
    repeat_runs: int = 3,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    digest = hashlib.sha256(corpus_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = corpus["cases"]

    tp = fp = tn = fn = 0
    obs_tp = obs_fp = obs_tn = obs_fn = 0
    indet_expected = indet_detected = 0
    total_indet_cases = 0
    reproducible = 0
    latencies_ms: list[float] = []
    rule_tp: Counter[str] = Counter()
    rule_fp: Counter[str] = Counter()
    rule_fn: Counter[str] = Counter()
    case_rows: list[dict[str, Any]] = []
    adjudication_items: list[dict[str, Any]] = []

    tracemalloc.start()
    for case in cases:
        bundle = _load_case_bundle(case["snapshot"])
        expected_vuln = bool(case["expected_vulnerable"])
        observable = bool(case.get("observable_via_metadata", True))
        expect_indet = bool(case.get("expect_indeterminate", False))
        expected_rules = sorted(normalize_rule_id(r) for r in case.get("expected_rules", []))

        fps: set[str] = set()
        fsets: set[tuple[str, ...]] = set()
        last_report = None
        for _ in range(repeat_runs):
            t0 = time.perf_counter()
            rep = run_assessment(bundle)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            fps.add(rep.evidence_fingerprint)
            fsets.add(tuple(f.finding_id for f in rep.findings))
            last_report = rep

        assert last_report is not None
        is_repro = len(fps) == 1 and len(fsets) == 1
        if is_repro:
            reproducible += 1

        has_indet = last_report.summary.indeterminate_count > 0
        if has_indet:
            total_indet_cases += 1
        if expect_indet:
            indet_expected += 1
            if has_indet:
                indet_detected += 1

        actionable = [
            f
            for f in last_report.findings
            if f.severity.rank >= Severity.MEDIUM.rank
            or f.epistemic_class == EpistemicClass.CONFIRMED_VIOLATION
        ]
        triggered_rules = sorted({f.rule_id for f in actionable})
        all_triggered = sorted({f.rule_id for f in last_report.findings})
        predicted_vuln = len(actionable) > 0

        # Rule-level scoring (for non-indeterminate vulnerability cases)
        if not expect_indet:
            exp_set = set(expected_rules)
            obs_set = set(triggered_rules)
            for rid in exp_set & obs_set:
                rule_tp[rid] += 1
            for rid in obs_set - exp_set:
                rule_fp[rid] += 1
            for rid in exp_set - obs_set:
                rule_fn[rid] += 1

        # Case-level scoring (exclude dedicated indeterminate-coverage cases from binary vuln P/R)
        if expect_indet:
            outcome = "INDETERMINATE_PASS" if has_indet else "INDETERMINATE_MISS"
        else:
            if expected_vuln and predicted_vuln:
                tp += 1
                if observable:
                    obs_tp += 1
                outcome = "TP"
            elif not expected_vuln and predicted_vuln:
                fp += 1
                if observable:
                    obs_fp += 1
                outcome = "FP"
            elif not expected_vuln and not predicted_vuln:
                tn += 1
                if observable:
                    obs_tn += 1
                outcome = "TN"
            else:
                fn += 1
                if observable:
                    obs_fn += 1
                outcome = "FN"

        # Queue ambiguous / suspected / FP / FN findings for human review
        for f in last_report.findings:
            if f.epistemic_class in {
                EpistemicClass.SUSPECTED_WEAKNESS,
                EpistemicClass.INDETERMINATE,
            }:
                adjudication_items.append(
                    {
                        "population": population_role,
                        "case_id": case["case_id"],
                        "finding_id": f.finding_id,
                        "rule_id": f.rule_id,
                        "component": (
                            f"{f.affected_component.component_type.value}:"
                            f"{f.affected_component.name}"
                        ),
                        "epistemic_class": f.epistemic_class.value,
                        "confidence": f.confidence.value,
                        "review_status": "pending_human_adjudication",
                        "summary": f.title,
                    }
                )

        case_rows.append(
            {
                "case_id": case["case_id"],
                "expected_vulnerable": expected_vuln,
                "observable_via_metadata": observable,
                "expect_indeterminate": expect_indet,
                "outcome": outcome,
                "expected_rules": expected_rules,
                "triggered_actionable_rules": triggered_rules,
                "all_triggered_rules": all_triggered,
                "indeterminate_count": last_report.summary.indeterminate_count,
                "reproducible": is_repro,
            }
        )

    _cur_mem, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    def _stats(c_tp: int, c_fp: int, c_tn: int, c_fn: int) -> dict[str, Any]:
        prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 1.0
        rec = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = c_fp / (c_fp + c_tn) if (c_fp + c_tn) else 0.0
        fnr = c_fn / (c_fn + c_tp) if (c_fn + c_tp) else 0.0
        return {
            "counts": {"tp": c_tp, "fp": c_fp, "tn": c_tn, "fn": c_fn},
            "denominators": {
                "predicted_positive": c_tp + c_fp,
                "actual_positive": c_tp + c_fn,
                "actual_negative": c_fp + c_tn,
                "scored_cases": c_tp + c_fp + c_tn + c_fn,
            },
            "precision": round(prec, 4),
            "precision_ci_95": wilson_ci_95(c_tp, c_tp + c_fp),
            "recall": round(rec, 4),
            "recall_ci_95": wilson_ci_95(c_tp, c_tp + c_fn),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
        }

    rule_scores = {
        rid: {
            "tp": rule_tp[rid],
            "fp": rule_fp[rid],
            "fn": rule_fn[rid],
        }
        for rid in sorted(set(rule_tp) | set(rule_fp) | set(rule_fn))
    }

    summary = {
        "corpus_file": corpus_path.name,
        "corpus_sha256": digest,
        "population_role": population_role,
        "total_cases": len(cases),
        "reproducibility_rate": round(reproducible / len(cases), 4),
        "indeterminate_case_rate": round(total_indet_cases / len(cases), 4),
        "expected_indeterminate_detection": f"{indet_detected}/{indet_expected}",
        "metadata_observable_metrics": _stats(obs_tp, obs_fp, obs_tn, obs_fn),
        "all_scored_cases_metrics": _stats(tp, fp, tn, fn),
        "rule_level_counts": rule_scores,
        "latency_ms": {
            "mean": round(statistics.mean(latencies_ms), 4),
            "p95": round(sorted(latencies_ms)[int(0.95 * (len(latencies_ms) - 1))], 4),
        },
        "peak_memory_kib": round(peak_mem_bytes / 1024.0, 2),
        "case_results": case_rows,
    }
    return summary, adjudication_items


def evaluate_third_party_offline(
    third_party_dir: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run strictly offline source & supply-chain audits on pinned third-party clones."""
    manifest = json.loads(THIRD_PARTY_MANIFEST_PATH.read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = []
    adjudication: list[dict[str, Any]] = []

    repo_dir_map = {
        "https://github.com/modelcontextprotocol/servers": third_party_dir / "mcp-servers",
        "https://github.com/microsoft/playwright-mcp": third_party_dir / "playwright-mcp",
    }

    for target in manifest["targets"]:
        repo_root = repo_dir_map.get(target["repository"])
        if repo_root is None or not repo_root.exists():
            entries.append(
                {
                    "id": target["id"],
                    "status": "skipped_local_clone_absent",
                    "revision": target["revision"],
                }
            )
            continue

        scan_root = (repo_root / target["subpath"]).resolve()
        src_rep = audit_source(scan_root)
        dep_rep = audit_supply_chain(scan_root)

        src_by_rule = dict(Counter(f.rule_id for f in src_rep.findings))
        dep_by_rule = dict(Counter(f.rule_id for f in dep_rep.findings))

        for f in [*src_rep.findings, *dep_rep.findings]:
            if f.severity.rank >= Severity.MEDIUM.rank:
                adjudication.append(
                    {
                        "population": "third_party_exploratory_unlabeled",
                        "case_id": target["id"],
                        "finding_id": f.finding_id,
                        "rule_id": f.rule_id,
                        "component": (
                            f"{f.affected_component.component_type.value}:"
                            f"{f.affected_component.name}"
                        ),
                        "epistemic_class": f.epistemic_class.value,
                        "confidence": f.confidence.value,
                        "review_status": "pending_human_adjudication",
                        "summary": f.title,
                    }
                )

        entries.append(
            {
                "id": target["id"],
                "repository": target["repository"],
                "revision": target["revision"],
                "license": target["license"],
                "language": target["language"],
                "classification": "exploratory_unlabeled_offline",
                "files_scanned": src_rep.summary.files_scanned,
                "tool_handlers_detected": src_rep.summary.tool_handlers_detected,
                "source_findings_total": src_rep.summary.total_findings,
                "source_findings_by_rule": src_by_rule,
                "dependencies_parsed": dep_rep.summary.dependency_count,
                "lockfiles_detected": dep_rep.summary.lockfiles_detected,
                "supply_chain_findings_total": dep_rep.summary.total_findings,
                "supply_chain_findings_by_rule": dep_by_rule,
                "unavailable_evidence": target["unavailable_evidence"],
            }
        )

    return {
        "manifest_version": manifest["manifest_version"],
        "execution_policy": manifest["execution_policy"],
        "targets_evaluated": len([e for e in entries if e.get("classification")]),
        "results": entries,
    }, adjudication


def run_phase7_calibration(
    *, third_party_dir: Path | None = None
) -> dict[str, Any]:
    primary, adj_1 = _evaluate_controlled_corpus(
        BENCH_DIR / "corpus.json",
        population_role="development_primary_12",
    )
    calibration, adj_2 = _evaluate_controlled_corpus(
        BENCH_DIR / "holdout_corpus.json",
        population_role="phase4_calibration_20",
    )
    final_holdout, adj_3 = _evaluate_controlled_corpus(
        BENCH_DIR / "final_holdout_corpus.json",
        population_role="phase7_frozen_final_holdout_24",
    )

    tp_results: dict[str, Any] | None = None
    adj_tp: list[dict[str, Any]] = []
    if third_party_dir is not None and third_party_dir.exists():
        tp_results, adj_tp = evaluate_third_party_offline(third_party_dir)

    all_adjudication = adj_1 + adj_2 + adj_3 + adj_tp

    output: dict[str, Any] = {
        "evaluated_at": datetime.now(UTC).isoformat(),
        "git_revision": _git_rev(),
        "environment": {
            "os": platform.platform(),
            "python": platform.python_version(),
        },
        "populations": {
            "development_primary": primary,
            "phase4_calibration": calibration,
            "frozen_final_holdout": final_holdout,
        },
        "third_party_exploratory_offline": tp_results,
        "adjudication_queue_size": len(all_adjudication),
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    ADJUDICATION_QUEUE_PATH.write_text(
        json.dumps(
            {
                "generated_at": output["evaluated_at"],
                "note": (
                    "Items queued for independent human adjudication. Automated agent "
                    "classification MUST NOT be represented as independent human validation."
                ),
                "items": all_adjudication,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return output


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--third-party-dir", help="Optional scratch directory of pinned clones")
    args = parser.parse_args()
    tp_path = Path(args.third_party_dir) if args.third_party_dir else None
    res = run_phase7_calibration(third_party_dir=tp_path)

    print("Capispect Phase VII Empirical Calibration Summary:")
    for name, sec in res["populations"].items():
        m = sec["metadata_observable_metrics"]
        c = m["counts"]
        print(
            f"  [{name}] n={sec['total_cases']} sha256={sec['corpus_sha256'][:12]} | "
            f"P={m['precision']:.3f} {m['precision_ci_95']} "
            f"R={m['recall']:.3f} {m['recall_ci_95']} "
            f"F1={m['f1_score']:.3f} FPR={m['false_positive_rate']:.3f} "
            f"(TP={c['tp']} FP={c['fp']} TN={c['tn']} FN={c['fn']}) "
            f"indet_det={sec['expected_indeterminate_detection']} "
            f"repro={sec['reproducibility_rate']*100:.0f}% "
            f"peak_mem={sec['peak_memory_kib']}KiB"
        )
        for row in sec["case_results"]:
            if row["outcome"] in {"FP", "FN", "INDETERMINATE_MISS"}:
                print(
                    f"    [{row['outcome']}] {row['case_id']}: expected={row['expected_rules']} "
                    f"observed={row['triggered_actionable_rules']}"
                )
    if res["third_party_exploratory_offline"]:
        tp = res["third_party_exploratory_offline"]
        print(f"  [third_party_exploratory_offline] evaluated={tp['targets_evaluated']} targets:")
        for row in tp["results"]:
            if row.get("classification"):
                print(
                    f"    - {row['id']} ({row['language']}): "
                    f"files={row['files_scanned']}, handlers={row['tool_handlers_detected']}, "
                    f"src_finds={row['source_findings_total']} {row['source_findings_by_rule']}, "
                    f"deps={row['dependencies_parsed']}, "
                    f"sc_finds={row['supply_chain_findings_total']} "
                    f"{row['supply_chain_findings_by_rule']}"
                )
