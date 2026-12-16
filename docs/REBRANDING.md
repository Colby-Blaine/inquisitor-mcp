# Capispect Rebranding & Namespace Migration Record

**Campaign:** `CAPISPECT-001`  
**Date Completed:** 2026-12-16  
**Former Designation:** INQUISITOR (`inquisitor-mcp`, `inquisitor`, `IQ-*`, `inquisitor.*/v1`)  
**Current Designation:** Capispect (`capispect`, `capispect`, `CS-*`, `capispect.*/v1`)  
**Migration Release:** `v0.6.0rc1` (Commit `07d77c4b484c2cba948c2f6a1d4d96cad7cbf2b4`)  
**Public Repository:** `https://github.com/ParkerFoundry/capispect`  
**Public Release URL:** `https://github.com/ParkerFoundry/capispect/releases/tag/v0.6.0rc1`

---

## 1. Rationale for Migration

Following initial public publication under `inquisitor-mcp` (`v0.5.0rc3`), ecosystem and package-registry reconnaissance identified pre-existing projects operating under the *Inquisitor* designation, including a pre-existing `inquisitor-mcp` Python package namespace on PyPI.

To avoid namespace collision and establish an unambiguous, conflict-free project identity prior to wider distribution, the project owner selected **Capispect** (derived from *capability inspection*). Direct registry and repository checks documented in [`docs/NAME_CLEARANCE.md`](NAME_CLEARANCE.md) confirmed zero exact matches across PyPI, npm, and GitHub repositories/organizations as of `2026-12-16`.

---

## 2. Renamed Interfaces & Canonical Mapping

| Interface | Former (`<= v0.5.0rc3`) | Current (`>= v0.6.0rc1`) |
|---|---|---|
| Display Name | INQUISITOR | Capispect |
| GitHub Repository | `ParkerFoundry/inquisitor-mcp` | `ParkerFoundry/capispect` |
| Python Distribution | `inquisitor-mcp` | `capispect` |
| Python Import Namespace | `import inquisitor` | `import capispect` |
| CLI Executable | `inquisitor` | `capispect` |
| JSON Schema Namespace | `inquisitor.<kind>/v1` | `capispect.<kind>/v1` |
| Exported Schema Files | `schemas/inquisitor.*.v1.schema.json` | `schemas/capispect.*.v1.schema.json` |
| Security Rule IDs | `IQ-001`..`IQ-503` | `CS-001`..`CS-503` (identical numeric suffixes) |
| Reusable CI Workflow | `.github/workflows/inquisitor-security-gate.yml` | `.github/workflows/capispect-security-gate.yml` |
| SARIF Tool Driver Name | `INQUISITOR` | `Capispect` |
| Environment Variables | `INQUISITOR_*` | `CAPISPECT_*` |

All 30 deterministic security rules retained their exact numeric suffixes (e.g., `IQ-001 -> CS-001`, `IQ-101 -> CS-101`, `IQ-501 -> CS-501`) and identical detection semantics.

---

## 3. Compatibility Implications & Migration Procedure

### Backward Read Compatibility (`src/capispect/compat.py`)

To avoid silently invalidating historical security evidence:

- **Legacy schema reading:** `capispect scan`, `capispect report`, and `BaselineManager.load()` accept both `capispect.*/v1` and legacy `inquisitor.*/v1` schema version strings via `normalize_schema_version()`.
- **Legacy rule ID aliasing:** `capispect rules describe IQ-001`, suppression manifests referencing `IQ-*`, and frozen historical benchmark corpora automatically resolve `IQ-XXX -> CS-XXX` via `normalize_rule_id()`.

### Breaking Changes Requiring Explicit Migration

1. **Python imports & CLI invocations:** Replace `inquisitor` with `capispect`.
2. **Baseline fingerprints & approval digests:** Because deterministic finding IDs incorporate rule prefixes (`CS-XXX` instead of `IQ-XXX`), baselines containing non-zero findings compute a new canonical SHA-256 fingerprint under `v0.6.0rc1`. Users migrating approved baselines must re-create (`capispect baseline create`), re-approve (`capispect baseline approve`), and update their external expected-digest anchor.
3. **GitHub Actions workflow references:** Update callers referencing `.github/workflows/inquisitor-security-gate.yml` to `.github/workflows/capispect-security-gate.yml`.

---

## 4. Preservation of Development History & Research Artifacts

- **Git history intact:** The existing repository was renamed **in place** via `PATCH /repos/ParkerFoundry/inquisitor-mcp` with zero commit squashing, rebasing, or history rewriting.
- **Historical tags preserved:** All historical phase and release tags (`research-phase-v-baseline`, `research-phase-vi-fortification`, `research-phase-vii-calibration`, `research-phase-viii-convergence`, `research-phase-ix-vigilance`, `v0.5.0rc1`, `v0.5.0rc2`, `v0.5.0rc3`) remain unmodified.
- **Frozen research corpora untouched:** `benchmarks/corpus.json` (`c7385580435a`), `benchmarks/holdout_corpus.json` (`9aa886102d5d`), `benchmarks/final_holdout_corpus.json` (`be5dd4a52e13`), and historical result JSONs in `benchmarks/results/` were preserved without alteration.

---

## 5. Verification & Public Migration Results (`2026-12-16`)

### Local Quality & Reproducibility Gates

| Gate | Command / Scope | Observed Result |
|---|---|---|
| Unit, Integration & Security Tests | `pytest -v` (incl. `tests/unit/test_rebranding_compat.py`) | **73 passed**, 0 failed |
| Lint & Static Security Checks | `ruff check src tests fixtures benchmarks scripts` | **0 errors** |
| Strict Type Checking | `mypy src` (73 source files) | **0 errors** |
| Benchmark Regression Check | `python benchmarks/run_benchmark.py --check` | **PASS** — identical metrics (Primary F1 `0.923`, Holdout F1 `0.957`, Regression `100%`, Shadowing `True`) |
| Flagship Demonstration | `python scripts/run_demo.py` | **PASS** — all 26 `examples/` artifacts regenerated under `Capispect` |
| Clean-Environment Wheel Verification | Isolated temporary venv outside repository | **PASS** — verified `--version` (`0.6.0rc1`), `rules describe IQ-001`, `scan`, `baseline create/approve/compare`, `graph build`, `gate`, `report --format html/sarif` (SARIF driver `Capispect`) |

### Release Artifacts (`v0.6.0rc1`)

| Artifact | Size (Bytes) | SHA-256 |
|---|---:|---|
| `capispect-0.6.0rc1-py3-none-any.whl` | `205,135` | `79f851e2d1783c04c37cdf184c119fda0ea2a9caa4cb842890dfdbdb937a7c4a` |
| `capispect-0.6.0rc1.tar.gz` | `386,629` | `74b645e7cd28f02231b03a48b8bfb60929c5ddde1f18f3370f1fc7b3549fff5d` |
| `SHA256SUMS.txt` | — | Verified against both artifacts |

Sdist archive inspection verified `198` packaged entries with `0` excluded local drafts or untracked files. PyPI publication remains deferred.

### Public GitHub Migration Verification

- **In-place rename:** Confirmed `ParkerFoundry/inquisitor-mcp` -> `ParkerFoundry/capispect` (`PUBLIC`).
- **HTTP redirect:** Verified `https://github.com/ParkerFoundry/inquisitor-mcp` returns `HTTP 301` -> `https://github.com/ParkerFoundry/capispect`.
- **Branch protection & topics:** Confirmed all 10 repository topics and `main` branch protection (requiring PR review + all 4 OS/Python status checks) remained intact after rename.
- **Hosted CI (`Capispect CI`, Run `49744076885` on `07d77c4`):** **SUCCESS** across all 4 matrix jobs (`ubuntu-latest` / `windows-latest` × Python `3.12` / `3.13`).
- **Hosted Security Gate & SARIF Upload (`Capispect MCP Security Gate`, Run `49744142047` on `07d77c4`):** **SUCCESS** (30s), including live `upload-sarif@v4` submission to GitHub Code Scanning.
- **Pre-Release Published:** `https://github.com/ParkerFoundry/capispect/releases/tag/v0.6.0rc1`.
