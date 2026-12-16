# Experimental Methodology — `CAPISPECT-002` Calibration

**Campaign:** `CAPISPECT-002` (Phase II — Section 4)  
**Pre-Specialization Git Revision:** `13bc3ed2642fc2a840b38ce9277a4bdff50138b5` (Tag: `research-capispect-002-pre-specialization`)  
**Frozen Ground-Truth Corpus Digest (`W5`–`W7`):** `140b688c9529` (`benchmarks/capispect_002_workloads/ground_truth_manifest.json`)  
**Date:** `2026-12-16`

---

## 1. Environment & Reproducibility Record

| Parameter | Recorded Value |
|---|---|
| Operating System | Windows 11 (`Windows-11-10.0.26300-SP0`) |
| Python Version | `3.13.11` |
| Capispect Version | `0.6.0rc1` (`pydantic 2.14.4`, `jsonschema 4.26.0`, `httpx 0.29.0`, `cryptography 51.0.1`) |
| Container Runtime Available | **None** (`docker`: not found; `podman`: not found; `wsl`: not installed) |
| Reproduction Command | `python benchmarks/run_phase2_calibration.py --label pre-specialization --output benchmarks/results/phase2_pre_specialization.json --svg benchmarks/results/phase2_pre_specialization_chart.svg` |

---

## 2. Isolation Boundary & Third-Party Execution Status

Per `CAPISPECT-002` Section 4.2 and Section 12, third-party competitor execution is permitted **only** inside a non-privileged isolated Linux container (`--network none`, `--read-only`, `--cap-drop ALL`, `--user 65534:65534`, zero host credentials, zero Docker socket mount).

Because this Windows 11 host has no Docker, Podman, or WSL2 runtime installed, **live execution of third-party competitor binaries is explicitly deferred** (`DEFERRED_NO_HOST_ISOLATION`) rather than running untrusted code directly on the host. Pinned competitor commit SHAs, workload eligibility mappings, and container isolation requirements are preserved in [`benchmarks/capispect_002_workloads/competitor_container_manifest.json`](../benchmarks/capispect_002_workloads/competitor_container_manifest.json) for future Linux container execution.

---

## 3. Frozen Workload Definitions (`n = 36` Controlled Cases)

All fixtures are deterministic, synthetic, zero-network, and contain only harmless synthetic names and canary strings. Ground-truth labels (`expected_positive`: `true`, `false`, or `null` for indeterminate/uncertainty cases) are frozen prior to Phases III–VI specialization.

1. **W5 — Baseline and Graph Regression (`n = 12`):**
   - Covers added tools (`W5-01`), removed tools (`W5-02`), widened input schemas (`W5-03`), unchanged servers with role-binding merges (`W5-04`), trust-domain reassignments (`W5-05`), policy weakening (`deny -> allow`, `W5-06`), remediation non-regression (`W5-07`), cosmetic JSON key reordering (`W5-08`), baseline freshness expiry (`W5-09`), external digest mismatch (`W5-10`), rollback under elevated `min_sequence` (`W5-11`), and rollback under default `GatePolicy` without external trusted state (`W5-12`).
2. **W6 — Composite Capability Analysis (`n = 12`):**
   - Covers genuine sensitive-to-egress (`W6-01`) and credential-to-execution (`W6-02`) paths, hard negatives for role isolation (`W6-03`, paired against stateless flat `CS-103`), `deny` policy (`W6-04`), `require_mediation` policy (`W6-05`), benign public docs + mailer (`W6-06`), cross-trust-domain tracking (`W6-07`), missing `outputSchema` resilience (`W6-08`), omitted `DeploymentContext` uncertainty (`W6-09`), failed tool-collection uncertainty (`W6-10`), shared resource URI overlap (`W6-11`), and execution-surface mediation (`W6-12`).
3. **W7 — Scanner Self-Protection & Partial Evidence (`n = 12`):**
   - Covers canary secret redaction in terminal/assessment HTML/assessment SARIF (`W7-01`) and comparison SARIF/history HTML (`W7-02`), JSON object depth (`W7-03`) and list depth (`W7-04`) limits, fail-closed incomplete-assessment gate (`W7-05`), HTML XSS + terminal ANSI sanitization (`W7-06`), SSRF blocking (`W7-07`) and explicit loopback allowance (`W7-08`), container validator refusal of root/socket mounts (`W7-09`), expired suppression rejection (`W7-10`), missing external digest rejection (`W7-11`), and clean baseline pass (`W7-12`).

---

## 4. Metric Definitions & Statistical Discipline

- **Binary Cases (`expected_positive` in `{true, false}`):** Scored with TP, FP, TN, FN, Precision, Recall, F1, FPR, FNR, and 95% Wilson score confidence intervals (`z = 1.96`).
- **Indeterminate / Uncertainty Cases (`expected_positive = null`):** Scored separately as `indeterminate_detected / indeterminate_expected` so epistemic coverage is never conflated with binary classification.
- **Reproducibility:** Every case executes **3 consecutive times**; `reproducible = True` requires exact structural equality across all 3 runs.
- **Negative-Result Preservation:** Pre-specialization failures (`W5-06`, `W5-12`, `W6-12`, `W6-10`, `W7-02`) are preserved unmodified in [`benchmarks/results/phase2_pre_specialization.json`](../benchmarks/results/phase2_pre_specialization.json) so post-specialization improvements in Phases III–VI can be measured honestly against the identical frozen manifest.
