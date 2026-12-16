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

## 2. Isolated Container Competitor Benchmark Matrix (`EXECUTED_ISOLATED_PODMAN`)

Executed strictly inside hardened, non-privileged Podman `5.8.10` containers on WSL2 Linux (`--network=none`, `--read-only`, `--user=65534:65534`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--memory=1g`, `--cpus=1.0`, `--pids-limit=128`) via Capispect's live-verified `run_bounded_isolated_command()` runner (`benchmarks/run_isolated_competitor_benchmark.py`). Dependency installation was separated into build-time container images; all experimental evaluations executed 100% offline against synthetic fixtures with zero host execution, zero real credentials, and zero paid APIs or LLM inference.

- **Machine-Readable Results:** [`benchmarks/results/phase2_isolated_competitor_benchmark.json`](../benchmarks/results/phase2_isolated_competitor_benchmark.json)
- **Comparative Visualization:** [`benchmarks/results/phase2_isolated_competitor_chart.svg`](../benchmarks/results/phase2_isolated_competitor_chart.svg)
- **Methodological Rule:** Unsupported capabilities are explicitly separated (`sup=X/12`) and are **never** scored as false negatives. Precision/Recall/F1 are computed strictly over each tool's supported cases.

| Tool (Pinned Commit) | W5: Baseline & Regression | W6: Composite Capability Graph | W7: Self-Protection & Partial Evidence | Wall Time & Determinism |
|---|---|---|---|---|
| **Capispect** (post-spec, local) | **F1 `0.947`** (`12/12` sup; `9` TP, `0` FP, `2` TN, `1` FN) | **F1 `1.000`** (`12/12` sup; `5` TP, `0` FP, `5` TN, `0` FN; `2/2` indet) | **F1 `1.000`** (`12/12` sup; `10` TP, `0` FP, `2` TN, `0` FN) | `361.6 ms` (3 passes) · **100%** |
| **MCPRadar** (`7f9e610`) | **F1 `1.000`** (`5/12` sup; `3` TP, `0` FP, `2` TN, `0` FN) | **F1 `0.333`** (`9/12` sup; `1` TP, `1` FP, `4` TN, `3` FN) | **F1 `0.889`** (`6/12` sup; `4` TP, `0` FP, `1` TN, `1` FN) | `958.6 ms` · **100%** |
| **MCPSec** (`fbc96bc`) | **F1 `1.000`** (`4/12` sup; `3` TP, `0` FP, `1` TN, `0` FN) | **Unsupported** (`0/12` sup; no capability graph) | **F1 `1.000`** (`3/12` sup; `2` TP, `0` FP, `1` TN, `0` FN) | `531.2 ms` · **100%** |
| **MSCC** (`c71ecf0`) | **F1 `1.000`** (`3/12` sup; `2` TP, `0` FP, `1` TN, `0` FN) | **F1 `0.000`** (`8/12` sup; `0` TP, `0` FP, `5` TN, `3` FN on custom names)* | `1/12` sup (`1` TN, `0` FP) | `4,405.8 ms` · **100%** |
| **MCTS** (`a058130`) | **F1 `0.667`** (`5/12` sup; `2` TP, `1` FP, `1` TN, `1` FN) | **F1 `0.000`** (`9/12` sup; `0` TP, `0` FP, `5` TN, `4` FN) | `1/12` sup (`1` TN, `0` FP at `HIGH+`) | `1,352.1 ms` · **100%** |
| **MCP-Lattice** (`e9e4bac`) | **Unsupported** (`0/12` sup; no baselines) | **F1 `0.286`** (`9/12` sup; `1` TP, `2` FP, `3` TN, `3` FN) | `1/12` sup (`1` TN, `0` FP) | `2,391.2 ms` · **100%** |
| **AgentShield** (`b089130`) | Excluded from MCP-protocol track (static harness config only) | **Unsupported** (no capability graph) | Not containerized in Phase II run | Static coding-agent harness scope |
| **Cisco MCP Scanner** (`2c9f29a`) | **Unsupported** | **Unsupported** | Local `yara,schema` track outside W5/W6 focus | Cloud/LLM alignment excluded |
| **Snyk Agent Scan** (`154947d`) | **Unsupported** | **Unsupported** | Cloud API required for vulnerability scoring | Excluded (no external API calls) |
| **MCP Aegis** (`3d18308`) | N/A (functional QA) | N/A (functional QA) | N/A (functional QA) | Adjacent functional test runner |

*\*Supplementary Fairness Probe (`MSCC`):** On custom enterprise MCP server names (`hr-records-mcp`, `external-mailer-mcp`), MSCC's package-name catalog emitted `0` paths (`W6` F1 `0.000`); on a supplementary catalog-matched package triplet (`filesystem` + `fetch` + `gmail`), MSCC emitted `11` exposure paths. Similarly, a supplementary probe supplying explicit `outputSchema` on `W6-01` for `MCPRadar` still emitted `0` graph edges (`rules=[]`), while `MCPRadar` detected `W6-02` via cross-server rule `C005`.*

### Empirical Comparative Findings

1. **Strong Peer Performance Within Narrower Structural Baseline Surfaces (`W5`):** `MCPRadar` (`5/12`, F1 `1.000`), `MCPSec` (`4/12`, F1 `1.000`), and `MSCC` (`3/12`, F1 `1.000`) all achieved perfect F1 on the structural/config drift cases they support, and `MCPSec` cleanly enforced HMAC-SHA256 baseline authenticity (`W5-10`) and fail-closed missing-key checks (`W7-11`). On `MCTS` (`5/12`, F1 `0.667`), isolated execution confirmed that adding a new tool (`W5-01`) emitted `0` baseline diff findings while removing a risky tool (`W5-07`) still triggered a removal finding. None of the five peers support deployment-level role/trust-domain/policy graph regression (`W5-04..06`) or freshness/monotonic-sequence rollback enforcement (`W5-09`, `W5-11..12`).
2. **Measurable Advantage of Deployment-Aware Capability Modeling (`W6`):** Across custom enterprise MCP deployments (where server names are organization-specific and `outputSchema` is absent), peers achieved `W6` F1 between `0.000` and `0.333` (`MCPRadar` `0.333`, `MCP-Lattice` `0.286`, `MSCC` `0.000`, `MCTS` `0.000`; `MCPSec` unsupported), compared to Capispect's `1.000` across all 12 cases including `2/2` explicit uncertainty tracking (`W6-09`, `W6-10`). Critically, both `MCPRadar` (`C005`) and `MCP-Lattice` (`CAP-*`) triggered false positives on policy-mediated `W6-12` because they lack deployment policy context, and `MCP-Lattice` additionally triggered false positives on benign `W6-06` (`public-docs-mcp` + `external-mailer-mcp`).
3. **Self-Protection & Partial Evidence Maturity (`W7`):** `MCPRadar` (`6/12`, F1 `0.889` — passing schema depth limits, incomplete-scan policy gating, SSRF URL blocking, and expired suppression rejection, while emitting the unredacted canary in SARIF `W7-01`) and `MCPSec` (`3/12`, F1 `1.000`) demonstrated the strongest peer self-protection controls, while Capispect covered all `12/12` self-protection and partial-evidence cases (`F1 1.000`) including multi-format canary redaction and HTML/terminal sanitization.

**Preserved Primary & Holdout Corpora:** Unmodified (`benchmarks/run_benchmark.py --check` continues to pass identically: Primary F1 `0.923`, Holdout F1 `0.957`).
