# Automated Candidate Security Policy Synthesis — Research Study

**Campaign:** `CAPISPECT-002` (design) & `CAPISPECT-003` (implementation)  
**Status:** **IMPLEMENTED** (`src/capispect/synthesis/`, CLI `capispect synthesize`, `capispect.synthesis_constraints/v1`, `capispect.synthesis_result/v1`)  
**Date:** `2026-12-16`

---

## 1. Problem Formulation

Given:
- A normalized MCP deployment capability graph $G = (V, E)$ with agent roles $R$, servers $S$, tools $T$, data sources $D$, destinations/execution surfaces $X$, and policy posture map $P$,
- A set of **prohibited modeled capability paths** $\mathcal{B}(G, P)$ (e.g., unconstrained sensitive-source-to-external-egress or credential-to-execution paths), and
- A declared set of **required legitimate workflows** $\mathcal{W}_{\text{req}}$ (role $\to$ required tool/server capabilities that must remain functional),

**Objective:** Synthesize one or more ranked, explainable **candidate policy/deployment modifications** $\Delta$ (e.g., role-binding splits, `revoke_tool_access`, `change_destination_policy` to `require_mediation` or `deny`, or server isolation) such that:
1. Every prohibited path in $\mathcal{B}(G, P)$ is eliminated or mediated: $\mathcal{B}(G', P') = \emptyset$,
2. Every required legitimate workflow in $\mathcal{W}_{\text{req}}$ remains satisfied, and
3. Disruption cost $c(\Delta)$ is minimized across explicit engineering objectives.

---

## 2. Evaluation of Algorithmic & Formal Approaches

| Approach | Formal Mechanism | Strengths | Limitations for MCP Deployments |
|---|---|---|---|
| **Minimum / Weighted Edge & Vertex Cuts** | Max-flow / min-cut (`s-t` cuts or hitting sets over paths in $\mathcal{B}$) | Polynomial time for single-objective `s-t` cuts; transparent choke points | Pure min-cut cannot natively express arbitrary hard workflow-preservation side constraints $\mathcal{W}_{\text{req}}$ or role-splitting transformations (introducing a new role node $r'$). |
| **Weighted Hitting Set / Integer Linear Programming (ILP)** | Binary variable $x_m \in \{0,1\}$ per candidate atomic mitigation $m$; constraint $\sum_{m \in \text{covers}(p)} x_m \ge 1\;\forall p \in \mathcal{B}$; forbid breaking $\mathcal{W}_{\text{req}}$ | Exact optimal solution; directly minimizes weighted operational cost; clean multi-objective Pareto frontier | Expressive only over a pre-enumerated finite set of candidate mitigations; requires solver dependency (`scipy`/`pulp`/`ortools`) or bounded branch-and-bound for small $N$. |
| **Weighted Partial MaxSAT / SMT (Z3, CVC5)** | Hard clauses: eliminate all $p \in \mathcal{B}$ AND preserve all $w \in \mathcal{W}_{\text{req}}$; Soft clauses: minimize change cost & maximize least privilege; counterexample extraction on `UNSAT` | Handles complex conditional policies (wildcards, role hierarchies, trust-domain predicates, `deny > require_mediation > allow` precedence), directly produces **counterexample / UNSAT core** explaining *why* a workflow conflicts with a security requirement (as demonstrated in AWS Zelkova & Grasp) | Adds solver dependency (e.g., `z3-solver` optional extra) and requires careful encoding verification against an independent oracle. |
| **Multi-Objective Optimization (Pareto Frontier)** | Simultaneously optimize `(security risk reduction, operational disruption, human-approval friction, number of role splits)` | Surfaces distinct trade-offs to human reviewers (e.g., *Option A: add `require_mediation` on `external_egress`* vs. *Option B: split `hr-bot` into two roles*) rather than a single opaque answer | Requires calibrated cost weights; reviewer still must choose among non-dominated candidates. |

---

## 3. Critical Epistemic Limitations Under Incomplete Evidence

Automated policy synthesis on MCP infrastructure faces three fundamental epistemic hazards that do **not** exist in pure network/IAM synthesis:

1. **Heuristic Capability Inference Error Propagation:** If lexical heuristics misclassify a benign tool as `external_egress` (false positive) or miss an obfuscated exfiltration tool (false negative), an automated synthesizer will either propose unnecessary workflow-breaking restrictions or certify a synthesized policy as "eliminating all prohibited paths" while a hidden real path persists.
2. **Missing Evidence (`SurfaceStatus != COLLECTED`):** When a server's tools or deployment context are partially uncollected, synthesis **must refuse to declare completeness** (`INSUFFICIENT_COVERAGE` / conditional recommendation only), rather than synthesizing a false-assurance policy over an incomplete graph.
3. **Modeled Reachability $\neq$ Runtime Enforcement:** Synthesizing a `require_mediation` or `deny` policy in `DeploymentContext` only mitigates a modeled path if an actual runtime enforcement layer (gateway, MCP proxy, or host approval UX) enforces that policy at tool-invocation time.

Consequently, Capispect policy synthesis must remain **advisory candidate generation** verified via `capispect simulate`—never autonomous policy auto-application.

---

## 4. Recommended Next-Campaign Architecture (`CAPISPECT-003` Prerequisite)

1. **Two-Tier Solver Architecture (Zero Mandatory Heavy Runtime Deps):**
   - **Tier 1 (Built-in, zero external solver dep):** Exact bounded branch-and-bound **Weighted Hitting Set** over atomic `HypotheticalChange` mitigations (`revoke_tool_access`, `change_destination_policy`, `split_role`) for deployments with $\le 50$ candidate mitigations, generating a top-$k$ Pareto frontier of candidate `CounterfactualProposal` artifacts (`capispect.counterfactual_proposal/v1`).
   - **Tier 2 (Optional `[synthesis]` extra using `z3-solver` / MaxSAT):** Formal constraint encoding supporting complex multi-role hierarchies, hard workflow preservation $\mathcal{W}_{\text{req}}$, and **UNSAT-core counterexample explanations** proving when a required workflow is fundamentally incompatible with a prohibited-path invariant without mediation.
2. **Closed-Loop Verification via Phase VI (`capispect simulate`):** Every synthesized candidate `CounterfactualProposal` MUST be independently verified by running `simulate_counterfactual()` (and cross-checked against the reference oracle in tests) before presentation to human analysts.
3. **Prerequisites Before Implementation:**
   - Extend `DeploymentContext` with an optional `required_workflows` schema (`role -> list[server_or_tool]`).
   - Add a `split_role` operation to `ChangeOperationType` so synthesis can recommend least-privilege role decomposition rather than only tool revocation or destination denial.
   - Maintain strict refusal when any participating server has `SurfaceStatus != COLLECTED`.
