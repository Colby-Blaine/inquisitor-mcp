# Assurance Verification Report — Phase III Fortification

**Campaign:** `CAPISPECT-002` (Phase III — Section 5)  
**Date:** `2026-12-16`  
**Verification Suite:** `pytest` (`89` passed), `ruff` (`0` errors), strict `mypy src` (`0` errors)

---

## 1. Statement & Branch Coverage Inventory (Security-Critical Subsystems)

Measured with `pytest --cov=capispect --cov-branch` across all 89 automated unit, integration, property-based, fuzzing, and oracle tests:

- **Repository Total:** `4,893 / 5,561` statements (`84.9%` combined), `1,395 / 1,842` branches (`75.7%` branch coverage).

| Security-Critical Subsystem | Statements | Combined % | Branches | Branch % | Notes on Uncovered Paths |
|---|---:|---:|---:|---:|---|
| `src/capispect/redaction.py` | `8 / 8` | `100.0%` | `2 / 2` | `100.0%` | Complete |
| `src/capispect/reporting/history_reporter.py` | `114 / 114` | `100.0%` | `12 / 12` | `100.0%` | Complete (redaction wired in Phase III) |
| `src/capispect/reporting/html_reporter.py` | `66 / 67` | `97.3%` | `7 / 8` | `87.5%` | Single fallback branch |
| `src/capispect/reporting/sarif_reporter.py` | `75 / 76` | `96.9%` | `20 / 22` | `90.9%` | Comparison SARIF redaction & `CS-REG-` migrated |
| `src/capispect/graph/builder.py` | `140 / 143` | `96.3%` | `42 / 46` | `91.3%` | Uncollected surface uncertainty added in Phase III |
| `src/capispect/graph/analyzer.py` | `152 / 161` | `91.6%` | `76 / 88` | `86.4%` | Deterministic precedence + exec-surface policy added |
| `src/capispect/rules/checks/cs001_schema_conformance.py` | `63 / 69` | `90.1%` | `37 / 42` | `88.1%` | Rare draft-error edge cases |
| `src/capispect/gates/evaluator.py` | `121 / 131` | `89.6%` | `34 / 42` | `81.0%` | Operational exception branches |
| `src/capispect/baselines/governance.py` | `87 / 97` | `87.2%` | `29 / 36` | `80.6%` | Expanded further in Phase IV (Ed25519) |
| `src/capispect/baselines/regression.py` | `245 / 282` | `83.7%` | `135 / 172` | `78.5%` | Edge schema diff branches |
| `src/capispect/graph/regression.py` | `67 / 76` | `83.3%` | `18 / 26` | `69.2%` | Policy-weakening escalation detection added |
| `src/capispect/collectors/network_guard.py` | `108 / 128` | `82.8%` | `36 / 46` | `78.3%` | Low-level socket exception fallbacks |
| `src/capispect/collectors/offline.py` | `54 / 66` | `78.9%` | `17 / 24` | `70.8%` | Fixed `UnicodeDecodeError` caught by Hypothesis fuzzing |
| `src/capispect/policies/suppressions.py` | `92 / 115` | `78.2%` | `23 / 32` | `71.9%` | CLI/file error paths |
| `src/capispect/execution/isolated_runner.py` | `56 / 81` | `65.7%` | `13 / 24` | `54.2%` | Live Docker/Podman execution paths blocked on Windows host |

---

## 2. Property-Based Testing, Adversarial Fuzzing & Predicate Mutations

Implemented in [`tests/security/test_property_invariants.py`](../tests/security/test_property_invariants.py) using `hypothesis`:

| Property / Test | Examples | Result | Real Defect Caught / Verified |
|---|---:|---|---|
| P1: Equivalent evidence key/list permutations produce identical `canonical_fingerprint` | 30 | **PASS** | Verified order-invariant hashing |
| P2: Server/tool input permutations preserve `graph_fingerprint` and `potential_paths` | 25 | **PASS** | Verified deterministic graph identity |
| P3: Adding unreachable isolated capabilities never introduces unrelated role paths | 20 | **PASS** | Verified role isolation monotonicity |
| P4: Removing server authority never introduces new authority paths | 20 | **PASS** | Verified authority removal monotonicity |
| P5: Expired suppressions (`1..3650` days past) can never authorize actionable findings | 20 | **PASS** | Verified fail-closed suppression expiry |
| P6: Incomplete mandatory `tools` (`ERROR`/`NOT_COLLECTED`/`UNSUPPORTED`) never yields `PASSED` | 12 | **PASS** | Verified `GateState.INCOMPLETE` (`exit 4`) |
| P7: Tampered approved baselines fail `verify_baseline_authenticity()` | 20 | **PASS** | Verified approval digest integrity |
| P8: Redaction preserves finding identity & removes synthetic GitHub canaries across terminal, HTML, SARIF, comparison SARIF, history HTML | 15 | **PASS** | Verified after remediating `W7-02` |
| Fuzz 1: Arbitrary text (`<=400` chars) against `audit_mcp_config` | 40 | **PASS** | Zero unhandled crashes |
| Fuzz 2: Arbitrary raw binary (`<=512` bytes) against `load_offline_snapshot` | 30 | **PASS** | **Caught real defect:** `offline.py:93` previously raised unhandled `UnicodeDecodeError` on `b'\x80'`; fixed to raise `InvalidSnapshotError` |
| Predicate Mutation Guards | Targeted | **PASS** | Verified depth boundary & SSRF scheme/userinfo/IMDS/hex-IP/IPv4-mapped IPv6 rejection |

---

## 3. Independent Exhaustive Graph Reference Oracle

Implemented in [`tests/security/test_graph_oracle.py`](../tests/security/test_graph_oracle.py) (`oracle_enumerate_paths` + `oracle_resolve_policy`), completely independent of `src/capispect/graph/analyzer.py`:

- Validated **100% set equality** across:
  1. Multiple agent roles + alternative parallel egress & execution paths;
  2. Cyclic graphs with injected back-edges + exact duplicate edges;
  3. Conflicting destination/execution policies (`deny > require_mediation > allow` precedence regardless of dictionary insertion order);
  4. Cross-trust-domain resource overlaps + missing-evidence (`SurfaceStatus.ERROR`) unknown relationship tracking;
  5. Policy-weakening regression detection on unchanged `path_id`s (`deny -> allow`).

**Explicit Epistemic Boundary:** Graph-oracle verification proves *correctness of graph reachability and policy resolution relative to the constructed graph model*—it does not prove the accuracy of upstream lexical heuristics that classify tool descriptions into sensitive sources or destinations.

---

## 4. Defects Identified & Remediated in Phase III

1. **`src/capispect/collectors/offline.py:94`:** Caught by binary fuzzing — now catches `UnicodeDecodeError` and raises `InvalidSnapshotError`.
2. **`src/capispect/reporting/sarif_reporter.py:224-283`:** `render_comparison_sarif` now applies `redact_sensitive_text()` and `_sanitize_sarif_artifact_uri()`, and migrates residual `IQ-REG-*` / `inquisitorChangeId/v1` to `CS-REG-*` / `capispectChangeId/v1`.
3. **`src/capispect/reporting/history_reporter.py:170`:** `_esc()` now applies `redact_sensitive_text()` before HTML escaping.
4. **`src/capispect/graph/builder.py:246-256`:** Servers with non-`COLLECTED` tool status or `ERROR` resource status now explicitly emit `unknown_relationships` entries.
5. **`src/capispect/graph/analyzer.py:58-82,340-366`:** Implemented deterministic policy precedence (`deny > require_mediation > allow`) and applied `destination_policies` (`execution_surface`) to `CREDENTIAL_TO_EXECUTION_SURFACE` paths.
6. **`src/capispect/graph/regression.py:141-168`:** Added `policy_weakening_escalation` detection for unchanged `path_id`s whose policy status weakens or severity increases.

---

## 5. Live Container Isolation Verification Status (§5.4)

- **Status:** **BLOCKED — UNVERIFIED LIVE** (Windows 11 host has no `docker`, `podman`, or `wsl` installed).
- **Existing Restrictions Preserved:** `run_bounded_isolated_command()` defaults to `allow_experimental_unverified=False`, `validate_isolation_spec()` refuses root UID and container socket mounts, and `mcp_discovery.py:403-407` fails closed (`IsolationUnavailableError`) when `require_isolation=True` (noting also that interactive stdio-over-container bridging is not yet wired into `discover`).
- No claim of verified live container isolation is made.
