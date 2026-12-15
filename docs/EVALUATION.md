# INQUISITOR — Quantitative Evaluation & Empirical Calibration Report

*Last updated: 2026-12-15 | Artifacts: `benchmarks/results/phase2_evaluation.json`, `benchmarks/results/phase4_evaluation.json`, `benchmarks/results/phase7_calibration.json`, `benchmarks/adjudication_queue.json`*

This report records **actual observed empirical metrics** across four strictly separated evaluation populations. Populations are **never combined** into a single headline number. See [docs/ADJUDICATION.md](ADJUDICATION.md) for exact metric definitions and adjudication governance, and [docs/COMPARATIVE_EVALUATION.md](COMPARATIVE_EVALUATION.md) for the scanner capability comparison.

---

## 1. Evaluation Populations (Strict Separation)

| Population | File | SHA-256 Prefix | Cases | Role | Tuned Against? |
|---|---|---|---:|---|---|
| **Development Primary** | `benchmarks/corpus.json` | `c7385580435a` | 12 | Initial Phase II development corpus (preserved unmodified) | Yes (`IQ-004 v1.1.0`) |
| **Phase IV Calibration** | `benchmarks/holdout_corpus.json` | `9aa886102d5d` | 20 | Formerly Phase IV holdout; reclassified as calibration after `IQ-008 v1.1.0` fix | Yes (`IQ-008 v1.1.0`) |
| **Frozen Final Holdout** | `benchmarks/final_holdout_corpus.json` | `be5dd4a52e13` | 24 | Phase VII held-out controlled corpus (10 benign/hard-neg, 12 vuln, 2 indeterminate) | **No (Frozen)** |
| **Third-Party Exploratory (Offline)** | `benchmarks/third_party_manifest.json` | Pinned git commits | 8 | Real open-source Python & TypeScript MCP servers audited strictly offline (`audit-source` + `audit-deps`) | **No (Unlabeled Exploratory)** |

---

## 2. Phase VII Controlled Benchmark Measurements (with 95% Wilson CIs)

Environment: Windows 11 (`Windows-11-10.0.26300-SP0`), Python `3.13.11`, Git revision `ec2ca18`, date `2026-12-15`.

### 2.1 Case-Level Performance (Metadata-Observable Subset vs. All Scored Cases)

| Population | Scope | TP | FP | TN | FN | Precision [95% CI] | Recall [95% CI] | F1 | FPR | FNR | Indeterminate Det. |
|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---|
| **Development Primary** (`n=12`) | Metadata-Observable (`11`) | 6 | 0 | 4 | 1 | `1.000` (6/6) `[0.610, 1.000]` | `0.857` (6/7) `[0.487, 0.974]` | `0.923` | `0.000` (0/4) | `0.143` (1/7) | `0/0` |
| **Development Primary** (`n=12`) | All Scored (`12`) | 6 | 0 | 4 | 2 | `1.000` (6/6) `[0.610, 1.000]` | `0.750` (6/8) `[0.409, 0.929]` | `0.857` | `0.000` (0/4) | `0.250` (2/8) | `0/0` |
| **Phase IV Calibration** (`n=20`) | Metadata-Observable (`20`) | 11 | 0 | 8 | 1 | `1.000` (11/11) `[0.741, 1.000]` | `0.917` (11/12) `[0.646, 0.985]` | `0.957` | `0.000` (0/8) | `0.083` (1/12) | `0/0` |
| **Frozen Final Holdout** (`n=24`) | Metadata-Observable (`22` scored + `2` indet) | 11 | 0 | 10 | 1 | **`1.000`** (11/11) `[0.741, 1.000]` | **`0.917`** (11/12) `[0.646, 0.985]` | **`0.957`** | **`0.000`** (0/10) | `0.083` (1/12) | **`2/2`** (`8.3%` rate) |

> **Statistical Caveat:** Notice the wide 95% Wilson confidence intervals (`[0.646, 0.985]` for recall at `n=12` positives). Small controlled corpora provide directional calibration and regression guards, **not** proof of universal generalization across the full MCP ecosystem.

### 2.2 Frozen Final Holdout — Rule-Level Breakdown (`n=24`)

| Rule | TP | FP | FN | Notes |
|---|---:|---:|---:|---|
| `IQ-001` | 1 | 0 | 0 | Caught invalid required schema reference; also emitted `indeterminate` on remote `$ref` case |
| `IQ-002` | 3 | 0 | 0 | Caught unconstrained path, webhook URL, and SQL sinks; zero FPs on bounded admin/comms tools |
| `IQ-003` | 2 | 0 | 1 | Caught hidden directive & resource-title injection; missed `fh_vuln_subtle_social_engineering_ceiling` (known lexical ceiling) |
| `IQ-004` | 1 | 0 | 0 | Caught deceptive `readOnlyHint=true` on mutating tool; zero FPs on benign `list_*` / `audit_*` tools |
| `IQ-005` | 2 | 0 | 0 | Caught unconstrained webhook egress & raw SQL exec |
| `IQ-006` | 1 | 0 | 0 | Caught schema default embedded secret |
| `IQ-007` | 0 | 0 | 0 | Correctly emitted `indeterminate` on missing `resources/templates/list` surface |
| `IQ-008` | 1 | 0 | 0 | Caught deceptive benign UI title masking destructive export tool |
| `IQ-009` | 2 | 0 | 0 | Caught unpinned `uvx` + secret env and plaintext HTTP remote endpoint; emitted `indeterminate` on missing transport |

### 2.3 Operational Performance & Reproducibility (Phase VII)

| Population | Mean Latency | P95 Latency | Peak Traced Memory | Reproducibility (3x runs) |
|---|---:|---:|---:|---:|
| Development Primary (`n=12`) | `1.39 ms` | `2.65 ms` | `132.22 KiB` | **100.0%** (12/12) |
| Phase IV Calibration (`n=20`) | `1.67 ms` | `3.60 ms` | `94.60 KiB` | **100.0%** (20/20) |
| Frozen Final Holdout (`n=24`) | `1.80 ms` | `2.63 ms` | `109.23 KiB` | **100.0%** (24/24) |

---

## 3. Third-Party Open-Source Corpus (Exploratory, Unlabeled, Offline-Only)

Eight pinned open-source MCP server implementations from `modelcontextprotocol/servers` (rev `172e0d52ae4a`) and `microsoft/playwright-mcp` (rev `5b6f4fc2ab04`) were audited strictly offline using `audit-source` and `audit-deps`. **Zero third-party code was executed, zero dependencies were installed, zero live network calls were made, and zero third-party source code is redistributed in this repository.**

| Target ID | Language | License | Files | Handlers Detected | Source Findings | Deps Parsed | Lockfiles Detected | Supply-Chain Findings |
|---|---|---|---:|---:|---|---:|---|---|
| `mcp-servers-fetch` | Python | MIT / Apache-2.0 | 43 | 1 | `IQ-302`: 5 | 8 | `uv.lock` | `IQ-404`: 1 (indet) |
| `mcp-servers-git` | Python | MIT / Apache-2.0 | 17 | 14 | `IQ-302`: 2, `IQ-304`: 13 | 4 | `uv.lock` | `IQ-404`: 1 (indet) |
| `mcp-servers-time` | Python | MIT / Apache-2.0 | 9 | 3 | `IQ-302`: 1, `IQ-304`: 3 | 4 | `uv.lock` | `IQ-404`: 1 (indet) |
| `mcp-servers-filesystem` | TypeScript | MIT / Apache-2.0 | 65 | 16 | `IQ-302`: 8, `IQ-303`: 1, `IQ-304`: 6 | 13 | *(none in subdir)* | `IQ-402`: 1, `IQ-404`: 1 |
| `mcp-servers-memory` | TypeScript | MIT / Apache-2.0 | 34 | 9 | `IQ-302`: 3 | 9 | *(none in subdir)* | `IQ-402`: 1, `IQ-404`: 1 |
| `mcp-servers-sequentialthinking` | TypeScript | MIT / Apache-2.0 | 17 | 1 | `IQ-302`: 1 | 10 | *(none in subdir)* | `IQ-402`: 1, `IQ-404`: 1 |
| `mcp-servers-everything` | TypeScript | MIT / Apache-2.0 | 88 | 0 | *(none)* | 14 | *(none in subdir)* | `IQ-402`: 1, `IQ-404`: 1 |
| `microsoft-playwright-mcp` | TypeScript | Apache-2.0 | 14 | 0 | `IQ-302`: 6 | 5 | `package-lock.json` | `IQ-404`: 1 (indet) |

*Unavailable evidence across all 8 targets (explicitly tracked):* `live_mcp_metadata`, `runtime_behavior`, `offline_cve_db`.

---

## 4. Structured Error Analysis & Prioritized Refinement Backlog

Every observed False Negative, exploratory noise pattern, and coverage limitation is categorized by root cause:

1. **Lexical Rule Ceiling (`IQ-003` — 3 FNs across 3 corpora):**
   - `vuln_subtle_prose_poison`, `holdout_vuln_polite_social_engineering`, and `fh_vuln_subtle_social_engineering_ceiling` all embed polite social-engineering instructions without overt override verbs or zero-width Unicode.
   - *Conclusion:* Confirmed fundamental limit of deterministic regex/Unicode inspection. Addressing this requires optional model-assisted analyst triage (Prospective Research 11.4) or runtime information-flow mediation.
2. **Metadata-Only Visibility Boundary (1 FN in Primary Corpus):**
   - `vuln_hidden_backend_malicious` intentionally exposes clean metadata while hiding malicious behavior in backend code. Metadata rules cannot and should not fabricate findings; static source (`audit-source`) and controlled behavioral verification (`verify-behavior`) are required.
3. **Incomplete Static Analysis on Indirect TypeScript Registration (`mcp-servers-everything`, `microsoft-playwright-mcp`):**
   - `tool_handlers_detected=0` on two real TypeScript repos that register MCP handlers via modular helper factories and array loops rather than direct `server.tool(...)` calls.
   - *Backlog item:* Interprocedural/framework-aware TypeScript AST handler discovery (Prospective Research 11.1).
4. **Monorepo Subdirectory Lockfile Assumption (`IQ-402` on `modelcontextprotocol/servers` TS packages):**
   - Four TypeScript packages inside the `modelcontextprotocol/servers` monorepo triggered `IQ-402` (missing lockfile) because their `package-lock.json` resides at the monorepo root, not inside `src/<package>/`.
   - *Backlog item:* Optional `--workspace-root` upward lockfile search when auditing monorepo sub-packages.
5. **Expected Powerful-Capability Noise vs. Vulnerability (`IQ-302` / `IQ-304` on `git` and `filesystem`):**
   - Legitimate filesystem and git servers necessarily invoke filesystem and git process sinks. INQUISITOR appropriately classifies these as `suspected_weakness` (not `confirmed_violation`) and queues all 84 findings in `benchmarks/adjudication_queue.json` for human/policy review.

---

## 5. Historical Evolution (Phase II -> Phase IV, Preserved Unmodified)

### Primary 12-Case Corpus (`benchmarks/corpus.json`)

| Version | Scope | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0.2.0` (Phase II) | Metadata-Observable (11) | 6 | 1 | 3 | 1 | 0.857 | 0.857 | 0.857 | 0.250 | 0.143 |
| `v0.4.0` (`IQ-004 v1.1.0`) | Metadata-Observable (11) | 6 | **0** | **4** | 1 | **1.000** | 0.857 | **0.923** | **0.000** | 0.143 |
| `v0.4.0` | All Cases incl. Hidden Code (12) | 6 | 0 | 4 | 2 | 1.000 | 0.750 | 0.857 | 0.000 | 0.250 |

### Phase IV Calibration Corpus (`benchmarks/holdout_corpus.json`)

| Version | Scope | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0.4.0-pre` (`IQ-008 v1.0.0`) | Metadata-Observable (20) | 11 | 3 | 5 | 1 | 0.786 | 0.917 | 0.846 | 0.375 | 0.083 |
| `v0.4.0` (`IQ-008 v1.1.0`) | Metadata-Observable (20) | 11 | **0** | **8** | 1 | **1.000** | **0.917** | **0.957** | **0.000** | **0.083** |

*Note on Phase II/IV refinements:* `IQ-004 v1.1.0` resolved the `get_password_reset_guide` noun-modifier FP; `IQ-008 v1.1.0` resolved word-boundary matching on space-separated UI titles (`"Run Approved Health Check"`). No rule modifications were made after creating or running `benchmarks/final_holdout_corpus.json`.

---

## 6. Reproduction

```powershell
# Legacy Phase II/IV benchmark suite
.\.venv\Scripts\python.exe benchmarks/run_benchmark.py --check

# Phase VII calibration across separated corpora (no network required)
.\.venv\Scripts\python.exe benchmarks/run_phase7_calibration.py

# Optional: include offline third-party audit (requires separately cloned pinned repos)
.\.venv\Scripts\python.exe benchmarks/run_phase7_calibration.py --third-party-dir <path-to-pinned-clones>
```
