# Capispect — Rebranding & Migration Guide (`INQUISITOR` -> `Capispect`)

*Effective Version: `0.6.0rc1` | Date: `2026-12-16` | Directive: `CAPISPECT-001` Stage B*

---

## 1. Migration Rationale

Prior to `v0.6.0rc1`, this project was developed and released under the designation **INQUISITOR** (`inquisitor-mcp`). Ecosystem and registry reconnaissance identified existing projects using the *Inquisitor* name, including an existing Python distribution occupying the `inquisitor-mcp` namespace on PyPI.

To establish an unambiguous, conflict-free project identity, the project was renamed **Capispect** (derived from *capability inspection*) following nomenclature due diligence recorded in [docs/NAME_CLEARANCE.md](NAME_CLEARANCE.md).

---

## 2. Canonical Identifier Mapping

| Surface | Former (`v0.1.0`–`v0.5.0rc3`) | Current (`v0.6.0rc1+`) |
|---|---|---|
| Display Name | INQUISITOR | **Capispect** |
| GitHub Repository | `Colby-Blaine/inquisitor-mcp` | **`Colby-Blaine/capispect`** (renamed in place; old URL redirects) |
| Python Distribution | `inquisitor-mcp` | **`capispect`** |
| Python Import Package | `import inquisitor` | **`import capispect`** |
| CLI Executable | `inquisitor` | **`capispect`** |
| JSON Schema Namespace | `inquisitor.<kind>/v1` (`schemas/inquisitor.*.schema.json`) | **`capispect.<kind>/v1`** (`schemas/capispect.*.schema.json`) |
| Fingerprint Algorithm ID | `inquisitor-canonical-sha256-v1` | **`capispect-canonical-sha256-v1`** (identical SHA-256 algorithm) |
| Security Rule Identifiers | `IQ-001`..`IQ-503` | **`CS-001`..`CS-503`** (identical numeric suffixes & semantics) |
| SARIF Driver & Fingerprint Key | `INQUISITOR` / `inquisitorFindingId/v1` | **`Capispect`** / **`capispectFindingId/v1`** |
| Reusable GitHub Workflow | `.github/workflows/inquisitor-security-gate.yml` | **`.github/workflows/capispect-security-gate.yml`** |

---

## 3. Compatibility & Historical Artifact Handling

Capispect preserves backward readability for legacy `v0.1.0`–`v0.5.0rc3` evidence without silently discarding historical artifacts (`src/capispect/compat.py`):

| Artifact / Interface | Compatibility Behavior in `v0.6.0rc1` |
|---|---|
| **Offline Snapshots (`inquisitor.evidence/v1`)** | **Supported automatically** via `normalize_schema_version()` in `load_offline_snapshot`. Canonical `surface_fingerprint` hashes are **unchanged** for identical MCP metadata. |
| **Saved Reports (`capispect report`)** | **Supported automatically** for legacy `inquisitor.*/v1` assessment, comparison, config, fleet, source, supply-chain, behavioral, history, and graph artifacts. |
| **Rule ID Aliases (`IQ-XXX`)** | **Supported automatically** in `capispect rules describe IQ-001` and in suppression matching (`evaluate_suppressions` normalizes `IQ-XXX` -> `CS-XXX`). |
| **Security Baselines (`inquisitor.baseline/v1`)** | **Readable**, with one explicit breaking change: baselines containing non-zero findings will have new `finding_id` prefixes (`CS-XXX-...` instead of `IQ-XXX-...`), causing `baseline_fingerprint` and `approval_digest` to change. Re-create and re-approve baselines under `v0.6.0rc1` (`capispect baseline create` -> `capispect baseline approve`). Zero-finding baselines retain identical `surface_fingerprint` and `baseline_fingerprint`. |
| **Python Imports & CLI Scripts** | **Breaking change:** Replace `import inquisitor` with `import capispect`, `pip install inquisitor-mcp` with `capispect`, and `inquisitor` CLI invocations with `capispect`. |
| **Historical Research Evidence** | **Preserved unmodified:** All prior Git commits, `research-phase-*` tags, `v0.5.0rc1`–`v0.5.0rc3` tags, frozen benchmark corpora (`benchmarks/*corpus.json`), and historical result JSONs (`benchmarks/results/*.json`) remain intact without retroactive rewriting. |

---

## 4. Security Semantics Verification

Rule logic was **not modified** during the rename. Re-running the full test suite (`73` tests including legacy compatibility tests), `benchmarks/run_benchmark.py --check`, `benchmarks/run_phase7_calibration.py`, `benchmarks/graph_experiment.py`, and `scripts/run_demo.py` confirmed **identical** precision, recall, F1, FPR, indeterminate detection, and 100% deterministic reproducibility across all corpora.
