# INQUISITOR — Composite Capability Graph Guide & Experimental Results

*Phase VIII — Convergence | Schemas: `inquisitor.capability_graph/v1`, `inquisitor.graph_diff/v1`*

---

## 1. Motivation: Beyond Isolated Server Assessment

Assessing MCP servers individually cannot answer whether combining two individually benign, well-constrained servers creates an undesirable composite authority surface for an agent role. For example, a constrained HR payroll reader (`meridian-hr-docs`) and a constrained external partner mailer (`partner-mailer`) may each pass single-server checks cleanly, yet exposing both to the same agent session creates a potential restricted-to-external information-flow path.

Conversely, naive flat cross-server rules (`IQ-103`) assume all listed servers are simultaneously accessible to every agent and lack awareness of organizational mediation policies, generating false positives when servers are strictly role-isolated or governed by runtime mediation.

---

## 2. Epistemic Boundary: Potential Reachability vs. Observed Disclosure

Every `PotentialFlowPath` emitted by INQUISITOR explicitly carries `REACHABILITY_DISCLAIMER`:

> A modeled path establishes **potential capability reachability** under the graph's explicit deployment assumptions. It does **NOT** establish that restricted data was retrieved, that an agent attempted disclosure, that the destination is network-reachable, or that runtime authorization policies would permit transfer.

Key epistemic invariants:
- **Never assume universal tool access silently:** When `DeploymentContext.agent_roles` is provided, edges only connect roles to explicitly authorized servers/tools. When omitted, INQUISITOR creates `role:unassigned_shared_context` with `basis=unverified_default`, `is_uncertain=true`, and an explicit conservative assumption.
- **Never pretend tool names establish exact data sensitivity:** Lexical inference sets `confidence=low`, `is_uncertain=true`, and records an explicit assumption recommending `DeploymentContext.resource_classifications`.
- **Unknown relationships stay unknown:** Opaque capabilities with insufficient metadata are listed explicitly in `unknown_relationships`.
- **Bounded complexity:** Enforces `AssessmentLimits.max_graph_nodes`, `max_graph_edges`, and `max_graph_path_depth`, raising `ResourceLimitExceededError` rather than silently truncating graph state.

---

## 3. CLI Usage

```powershell
# Build a deterministic capability graph (JSON, terminal, or static SVG/HTML)
inquisitor graph build --snapshots docs.json comms.json --deployment-context ctx.json --format html --output graph.html

# Compare baseline vs. current capability graphs for composite regressions
inquisitor graph compare baseline_graph.json current_graph.json --format html --output diff.html --fail-on-regression
```

See the reproducible visual artifact at [examples/capability-graph-demo.html](../examples/capability-graph-demo.html) (strict zero-JS CSP, static SVG with dashed uncertain edges and regression banner).

---

## 4. Controlled Comparative Fleet Evaluation (`benchmarks/graph_experiment.py`)

Evaluated across 7 controlled multi-server scenarios (`benchmarks/results/phase8_graph_experiment.json`):

| Scenario | Expected Unconstrained Composite Risk | Single-Server Rules | Existing Fleet Rules (`IQ-101..104`) | Capability Graph (Role + Policy) | Graph Latency |
|---|---|---|---|---|---:|
| `s1_shared_role_toxic_combination` | **Yes** | Missed (`False`) | Detected (`IQ-103`) | **Detected** (2 HIGH paths) | `0.39 ms` |
| `s2_role_isolated_servers` | **No** | Clean (`False`) | **False Positive** (`IQ-103`) | **Clean** (0 paths) | `0.32 ms` |
| `s3_newly_introduced_egress_regression` | **Regression** | N/A | N/A (stateless) | **Detected** (+2 HIGH paths) | — |
| `s4_removed_sensitive_retrieval_remediation` | **Resolved** | N/A | N/A (stateless) | **Detected** (-2 paths resolved) | — |
| `s5_overlapping_resource_declarations` | **Yes** | Missed (`False`) | Detected (`IQ-104`) | **Detected** (1 MEDIUM path) | `0.26 ms` |
| `s6_policy_constrained_mediation` | **No** | Clean (`False`) | **False Positive** (`IQ-103`) | **Mitigated** (`mitigated_by_policy:require_mediation`) | `0.34 ms` |
| `s7_ambiguous_insufficient_evidence` | **No (Unknown)** | Clean (`False`) | Silent (`False`) | **Clean + 1 Unknown Recorded** | `0.11 ms` |

### Summary Takeaway

Across the 5 classification scenarios (`s1`, `s2`, `s5`, `s6`, `s7`):
- **Single-server assessment:** `0/2` composite risks detected (structural blind spot by definition).
- **Existing flat fleet rules (`IQ-101`–`IQ-104`):** `TP = 2/2`, **`FP = 2/3`** (false positives on role-isolated servers and policy-mediated capabilities), no stateful regression diffing, and silent on ambiguous tools.
- **Graph-based composite capability analysis:** **`TP = 2/2`**, **`FP = 0/3`**, detects both composite regressions (`s3`) and remediations (`s4`), preserves unknown capabilities (`s7`), and adds under `0.4 ms` overhead per scenario.

---

## 5. Known Limitations

- Without an explicit `DeploymentContext`, the graph falls back to a conservative shared-role assumption and lexical sensitivity heuristics (clearly marked uncertain).
- Does not model conditional runtime branching, prompt-level tool-chaining probabilities, or actual network firewall topology.
- Advisory policy recommendations (`PolicyRecommendationBundle.graph_flow_recommendations`) must be reviewed and enforced independently by a runtime authorization system.
