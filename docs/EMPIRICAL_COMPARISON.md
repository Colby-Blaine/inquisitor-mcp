# Empirical Calibration & Comparative Baseline (`CAPISPECT-002`)

**Campaign:** `CAPISPECT-002` (Phase II — Section 4)  
**Pre-Specialization Baseline:** Capispect `v0.6.0rc1` @ `13bc3ed` (`research-capispect-002-pre-specialization`)  
**Machine-Readable Results:** [`benchmarks/results/phase2_pre_specialization.json`](../benchmarks/results/phase2_pre_specialization.json)  
**Visualization:** [`benchmarks/results/phase2_pre_specialization_chart.svg`](../benchmarks/results/phase2_pre_specialization_chart.svg)

---

## 1. Capispect Pre-Specialization Measured Results (`W5`, `W6`, `W7`)

Executed cleanly in `361.6 ms` (108 total case evaluations across 3 determinism passes), peak traced memory `889.6 KiB`, `100%` byte-deterministic across all 36 cases (`corpus_sha256: 140b688c9529`):

| Workload | Cases | TP | FP | TN | FN | Precision (95% CI) | Recall (95% CI) | F1 | Indeterminate | Reproducible |
|---|---:|---:|---:|---:|---:|---|---|---:|---|---|
| **W5: Baseline & Graph Regression** | 12 | 8 | 0 | 2 | 2 | `1.000` `[0.676, 1.000]` | `0.800` `[0.490, 0.943]` | `0.889` | `0/0` | **100%** |
| **W6: Composite Capability Analysis** | 12 | 5 | 1 | 4 | 0 | `0.833` `[0.437, 0.970]` | `1.000` `[0.566, 1.000]` | `0.909` | `1/2` | **100%** |
| **W7: Self-Protection & Partial Evidence** | 12 | 9 | 0 | 2 | 1 | `1.000` `[0.701, 1.000]` | `0.900` `[0.596, 0.982]` | `0.947` | `0/0` | **100%** |

### Key Empirical Findings & Preserved Negative Results

1. **Direct Empirical Support for Role/Policy Graph Discrimination (`W6-03`, `W6-04`, `W6-05`):**
   - On `W6-03` (role-isolated HR vault + external mailer), Capispect's role-aware capability graph produced **`0` unconstrained paths**, whereas Capispect's own stateless flat fleet rule (`CS-103`) produced **`1` false-positive toxic-flow finding**.
   - On `W6-04` (`deny`) and `W6-05` (`require_mediation`), explicit destination policy context cleanly downgraded egress paths out of unconstrained high/critical counts while maintaining `0` false negatives on `W6-01`, `W6-02`, `W6-07`, `W6-08`, and `W6-11`.
2. **Genuine Pre-Specialization Gaps Exposed (Targets for Phases III–IV):**
   - **`W5-06` (FN — Policy Weakening Regression):** Weakening `destination_policies["external_egress"]` from `deny` to `allow` on an unchanged `path_id` produced `regressions=0` because `compare_capability_graphs()` only compared `path_id` sets, not severity/policy-status escalations.
   - **`W5-12` (FN — Default Rollback Without Trusted State):** Replaying a historical approved baseline under `GatePolicy(require_approved_baseline=True)` without an externally supplied digest or trusted state file passed (`state=passed`).
   - **`W6-12` (FP — Execution-Surface Policy Coverage):** `destination_policies={"execution_surface": "require_mediation"}` did not downgrade `CREDENTIAL_TO_EXECUTION_SURFACE` (`unconstrained=1`) because `analyzer.py` applied destination policies only to egress paths.
   - **`W6-10` (Indeterminate Gap):** A server with `collection_status.tools = SurfaceStatus.ERROR` did not append an entry to `CapabilityGraph.unknown_relationships` (`1/2` indeterminate detection on W6).
   - **`W7-02` (FN — Comparison SARIF Secret Leakage):** `render_comparison_sarif()` failed to redact the synthetic GitHub canary token (`comp_sarif_safe=False`), confirming the Phase I code-audit finding.

---

## 2. Third-Party Competitor Execution Matrix (`DEFERRED_NO_HOST_ISOLATION`)

Per Section 4.2, no third-party competitor was executed on the Windows 11 host because Docker, Podman, and WSL2 are unavailable. Unsupported workloads (based on pinned source inspection) are separated from deferred executable workloads:

| Tool (Pinned Commit) | W5 (Regression) | W6 (Capability Graph) | W7 (Self-Protection) | Status & Rationale |
|---|---|---|---|---|
| **Capispect** (`13bc3ed`) | **F1 `0.889`** (`8/10` R, `1.0` P) | **F1 `0.909`** (`5/5` R, `0.833` P) | **F1 `0.947`** (`9/10` R, `1.0` P) | Executed locally (project-owned code) |
| **MCPRadar** (`7f9e610`) | Deferred (eligible) | Deferred (eligible) | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` |
| **MCTS** (`a058130`) | Deferred (eligible) | Deferred (eligible) | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` |
| **MSCC** (`c71ecf0`) | Deferred (eligible) | Deferred (eligible) | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` |
| **MCPSec** (`fbc96bc`) | Deferred (eligible) | **Unsupported (N/A)** | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` (no graph) |
| **MCP-Lattice** (`e9e4bac`) | **Unsupported (N/A)** | Deferred (eligible) | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` (no baselines) |
| **AgentShield** (`b089130`) | Deferred (config only) | **Unsupported (N/A)** | Deferred (eligible) | `DEFERRED_NO_HOST_ISOLATION` (no live MCP/graph) |
| **Cisco MCP Scanner** (`2c9f29a`) | **Unsupported (N/A)** | **Unsupported (N/A)** | Deferred (`yara,schema` local track) | `DEFERRED_NO_HOST_ISOLATION` |
| **Snyk Agent Scan** (`154947d`) | **Unsupported (N/A)** | **Unsupported (N/A)** | Deferred (`inspect` redaction only) | Cloud API excluded; local track deferred |
| **MCP Aegis** (`3d18308`) | N/A (functional QA) | N/A (functional QA) | N/A (functional QA) | Adjacent functional test runner |

**Preserved Primary & Holdout Corpora:** Unmodified (`benchmarks/run_benchmark.py --check` continues to pass identically: Primary F1 `0.923`, Holdout F1 `0.957`).
