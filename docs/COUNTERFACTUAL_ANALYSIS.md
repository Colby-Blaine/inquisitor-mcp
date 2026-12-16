# Counterfactual Security Impact Analysis (`capispect simulate`)

**Campaign:** `CAPISPECT-002` (Phase VI — Providence)  
**Date:** `2026-12-16`  
**Implementation:** `src/capispect/simulation/` (`models.py`, `engine.py`)  
**Contracts:** `schemas/capispect.counterfactual_proposal.v1.schema.json`, `schemas/capispect.simulation_result.v1.schema.json`

---

## 1. Purpose & Architectural Invariants

Pre-merge deployment changes frequently alter aggregate agent authority even when no individual MCP server binary or schema changes—for example, mounting an existing outbound email server into a role that already reads confidential payroll records, shifting a server across trust domains, or relaxing a destination policy from `deny` to `allow`.

`capispect simulate` evaluates proposed deployment mutations offline before merge or deployment:

1. **Zero Mutation of Observed State:** All baseline `EvidenceBundle`s and `DeploymentContext` objects are deep-copied before applying hypothetical mutations. Live infrastructure is never contacted.
2. **Single Production Graph Engine:** Counterfactual analysis reuses `build_capability_graph()` and `compare_capability_graphs()` directly—no parallel graph engine exists.
3. **Emergent Multi-Change Detection:** When a proposal contains `>= 2` changes, the engine checks whether individually benign changes combine to introduce a composite regression (`multi_change_interaction_detected`).
4. **Explicit Epistemic Boundary:** Counterfactual predictions model *potential capability reachability under declared assumptions*—they never claim to prove future runtime exploit execution.

---

## 2. Supported Hypothetical Change Operations (`ChangeOperationType`)

| Operation | Description |
|---|---|
| `add_server` | Add a candidate MCP server `EvidenceBundle` (with optional role & trust domain) |
| `remove_server` | Remove an MCP server and strip its bindings from roles |
| `grant_tool_access` | Grant an agent role access to a server or specific `target:tool` |
| `revoke_tool_access` | Revoke server or tool access from an agent role (expanding whole-server grants cleanly) |
| `change_role_bindings` | Replace an agent role's complete grant list |
| `move_trust_domain` | Reassign a server to a different trust domain |
| `change_destination_policy` | Set destination/execution policy posture (`allow` / `deny` / `require_mediation`) |
| `modify_capability_declaration` | Alter a tool's description or MCP annotations (`readOnlyHint`, `openWorldHint`, etc.) |
| `modify_tool_schema` | Alter a tool's JSON Schema (`input_schema`) |

---

## 3. CLI Usage & Exit Codes

```powershell
capispect simulate \
    --baselines approved_hr.json approved_mailer.json \
    --deployment-context deployment_context.json \
    --changes proposal.json \
    --format json --output impact.json \
    --fail-on-regression
```

| Recommendation (`ReviewRecommendation`) | Exit Code (with `--fail-on-regression`) | Meaning |
|---|---:|---|
| `approve_low_impact` | `0` | Zero new regressions or trust-boundary crossings modeled |
| `review_required` | `1` | Medium/low regression or new trust-domain crossing requires human review |
| `block_recommended` | `1` | High/critical composite capability regression or policy weakening modeled |
| `insufficient_coverage` | `4` | Proposed deployment contains uncollected tool surface (`SurfaceStatus != collected`) |

---

## 4. Oracle-Validated Evaluation (`tests/security/test_counterfactual_simulation.py`)

Verified across all six scenario classes (`7` automated test cases):
1. Individually harmless role grant producing an unsafe composite sensitive-to-egress path (verified against `oracle_enumerate_paths` + strict non-mutation assertion).
2. Authority-preserving addition of a public docs server (`approve_low_impact`, exit `0`).
3. Authority-reducing revocation removing an existing composite path (`removed_risks >= 1`).
4. Policy weakening (`deny -> allow`) triggering `policy_weakening_escalation`.
5. Missing evidence (`SurfaceStatus.ERROR`) yielding `insufficient_coverage` (exit `4`).
6. Two changes combining into an unconstrained path + end-to-end CLI `capispect simulate` execution.
