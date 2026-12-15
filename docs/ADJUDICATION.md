# INQUISITOR — Ground Truth & Adjudication Methodology

*Last updated: 2026-12-15 | Phase VII Calibration*

## 1. Metric Definitions (Explicit & Unambiguous)

For controlled binary security evaluation (excluding dedicated `indeterminate`-coverage cases, which are scored separately):

- **Actionable Positive Prediction (`predicted_vulnerable = True`):** At least one finding emitted with `severity >= medium` OR `epistemic_class == confirmed_violation`.
- **True Positive (TP):** `expected_vulnerable == True` and `predicted_vulnerable == True`.
- **False Positive (FP):** `expected_vulnerable == False` and `predicted_vulnerable == True`.
- **True Negative (TN):** `expected_vulnerable == False` and `predicted_vulnerable == False`.
- **False Negative (FN):** `expected_vulnerable == True` and `predicted_vulnerable == False`.
- **Indeterminate Detection:** Tracked separately as `expected_indeterminate_detection` (`detected / expected`) and overall `indeterminate_case_rate` so missing evidence is never confused with a negative security finding.
- **Metadata-Observable vs. Additional-Evidence-Required:** Cases whose weakness exists exclusively in hidden server source code (`observable_via_metadata: false`) are reported BOTH separately and inside the combined all-cases recall metric so the metadata visibility ceiling is transparent.
- **Confidence Intervals:** Proportions report 95% Wilson score intervals alongside raw `TP/FP/TN/FN` counts and exact denominators.

## 2. Population Separation (Anti-Leakage Protocol)

| Population | File | Size | Role | Tuning Allowed? |
|---|---|---:|---|---|
| **Development Primary** | `benchmarks/corpus.json` | 12 | Historical Phase II baseline | Frozen; preserved for before/after comparison |
| **Calibration Set** | `benchmarks/holdout_corpus.json` | 20 | Phase IV calibration (reclassified honestly because `IQ-008 v1.1.0` was fixed after inspecting it) | Calibration only; NOT described as unseen final holdout |
| **Frozen Final Holdout** | `benchmarks/final_holdout_corpus.json` | 24 | Unseen final held-out controlled evaluation (SHA-256 recorded prior to run) | **Strictly prohibited** after initial execution |
| **Third-Party Exploratory** | `benchmarks/third_party_manifest.json` | 8 | Pinned public open-source MCP implementations audited strictly offline (zero code execution) | Exploratory / unlabeled (queued for human review) |

## 3. Adjudication & Human Review Queue

- Every `suspected_weakness`, `indeterminate`, or medium+ exploratory third-party finding is emitted into `benchmarks/adjudication_queue.json` with status `"pending_human_adjudication"`.
- **Epistemic Boundary:** Agent-constructed controlled labels and exploratory triage notes are **NOT** represented as independent human expert validation. Third-party repository findings remain labeled `exploratory_unlabeled_offline` until independently adjudicated by a human security analyst.
