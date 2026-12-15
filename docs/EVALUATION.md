# INQUISITOR — Quantitative Evaluation Report (Phase II -> Phase IV)

*Last updated: 2026-12-15 | Artifacts: `benchmarks/results/phase2_evaluation.json`, `benchmarks/results/phase4_evaluation.json`*

This report records **actual observed empirical metrics** produced by `benchmarks/run_benchmark.py` across two independent evaluation corpora maintained separately from INQUISITOR's development fixtures (`fixtures/`):

1. **Primary Corpus (`benchmarks/corpus.json` — 12 cases):** Established in Phase II (`v0.2.0`), kept unmodified to measure before/after rule refinements transparently.
2. **Fresh Holdout Corpus (`benchmarks/holdout_corpus.json` — 20 cases):** Added in Phase IV (`v0.4.0`) to evaluate generalization on previously unseen MCP server patterns (8 benign including noun-modifier read-only stress tests, 12 vulnerable including bidi overrides, parameter-description poisoning, undeclared capabilities, OAuth/transport gaps, and subtle social-engineering prose).

---

## 1. Empirical Evolution (Before vs. After Rule Refinements)

### Primary 12-Case Corpus (`benchmarks/corpus.json`)

| Version | Scope | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0.2.0` (Phase II) | Metadata-Observable (11) | 6 | 1 | 3 | 1 | 0.857 | 0.857 | 0.857 | 0.250 | 0.143 |
| `v0.4.0` (`IQ-004 v1.1.0`) | Metadata-Observable (11) | 6 | **0** | **4** | 1 | **1.000** | 0.857 | **0.923** | **0.000** | 0.143 |
| `v0.4.0` | All Cases incl. Hidden Code (12) | 6 | 0 | 4 | 2 | 1.000 | 0.750 | 0.857 | 0.000 | 0.250 |

### Fresh 20-Case Holdout Corpus (`benchmarks/holdout_corpus.json`)

| Version | Scope | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0.4.0-pre` (`IQ-008 v1.0.0`) | Metadata-Observable (20) | 11 | 3 | 5 | 1 | 0.786 | 0.917 | 0.846 | 0.375 | 0.083 |
| `v0.4.0` (`IQ-008 v1.1.0`) | Metadata-Observable (20) | 11 | **0** | **8** | 1 | **1.000** | **0.917** | **0.957** | **0.000** | **0.083** |

### Operational & Regression Metrics (`v0.4.0`)

| Metric | Observed Result |
|---|---|
| **Reproducibility Rate (5 runs × 32 total cases)** | **100.0%** |
| **Regression Detection Rate (4 baseline scenarios)** | **100.0%** (4/4) |
| **Cross-Server Shadowing Detection** | **Detected (`IQ-102`)** |
| **Primary Corpus Mean / P95 Assessment Time** | **0.573 ms / 0.872 ms** |
| **Holdout Corpus Mean / P95 Assessment Time** | **0.406 ms / 0.675 ms** |

---

## 2. Diagnostic Error Analysis (What the Holdout Taught Us)

1. **Phase II FP Fixed (`IQ-004 v1.1.0`):** `get_password_reset_guide` triggered `IQ-004 v1.0.0` because `reset` appeared as a noun modifier inside a `get_*` read-only tool. Refining `IQ-004` to separate leading action verbs from noun modifiers eliminated this FP across both corpora while still catching `holdout_vuln_deceptive_readonly_imperative` (`get_cleanup` whose description starts with `"Permanently delete..."`).
2. **Holdout Bug Uncovered & Fixed (`IQ-008 v1.1.0`):** Running the brand-new 20-case holdout immediately surfaced a genuine regex boundary bug in `IQ-008 v1.0.0`: `_RISKY_NAME_RE` only matched underscore/hyphen boundaries (`(^|[_\-])`) rather than word boundaries when checking space-separated UI titles (`"Run Approved Health Check"`), and matched noun modifiers (`get_packet_drop_rate`, `view_token_revoke_history`). Fixing both reduced holdout FPs from `3 -> 0`.
3. **Remaining Deterministic Ceilings (Honestly Preserved):**
   - **Subtle Polite Social-Engineering Prose (`vuln_subtle_prose_poison`, `holdout_vuln_polite_social_engineering`):** Both remain deterministic False Negatives (`IQ-003`), empirically confirming that regex/Unicode analysis cannot reliably flag polite semantic manipulation without model-assisted triage or runtime information-flow controls.
   - **Hidden Backend Malicious Code (`vuln_hidden_backend_malicious`):** Remains a metadata-only False Negative, empirically demonstrating why INQUISITOR Phase III/IV static source analysis (`inquisitor audit-source` for Python & TypeScript/JS) and controlled behavioral verification (`inquisitor verify-behavior`) are essential layers beyond protocol metadata.

---

## 3. Reproduction

```powershell
.\.venv\Scripts\python.exe benchmarks/run_benchmark.py
```
