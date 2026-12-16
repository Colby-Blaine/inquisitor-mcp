# INQUISITOR CLI Reference (`v0.5.0rc2`)

Every command documented below corresponds directly to implemented, tested CLI subcommands in `src/inquisitor/cli/main.py`.

## Exit Codes

| Exit Code | Constant | Meaning |
|---:|---|---|
| `0` | `EXIT_OK` | Success; no threshold, regression, coverage, or suppression failures |
| `1` | `EXIT_THRESHOLD_OR_POLICY_FAIL` | Findings met/exceeded `--fail-on`, regression policy failed, high-risk graph path/regression detected, or expired suppression found |
| `2` | `EXIT_INVALID_INPUT` | Invalid CLI args, malformed JSON/schema, unapproved target, baseline integrity/authenticity failure, invalid suppression, or resource limit exceeded |
| `3` | `EXIT_EXECUTION_ERROR` | Runtime collection/discovery error, unavailable required container isolation, or I/O failure |
| `4` | `EXIT_INCOMPLETE_COVERAGE` | `inquisitor gate` detected missing mandatory assessment coverage (never silently passes) |

---

## Core Commands

### 1. Offline Snapshot Assessment (`scan`)
```powershell
inquisitor scan --snapshot fixtures/snapshots/reference-b.json --format html --output report.html --fail-on high
```
Options: `--snapshot` (required), `--policy`, `--format {terminal,json,html,sarif}`, `--output`, `--fail-on {critical,high,medium,low,info}`.

### 2. Explicitly Approved Live Read-Only Discovery (`discover`)
```powershell
inquisitor discover --target reference-a --manifest fixtures/configurations/approved_targets.json --save-snapshot snap.json
inquisitor discover --target container-target --require-isolation  # experimental/unverified live; fails closed (exit 3) when isolation unavailable
```
Performs `initialize` and `list_*` enumeration **only**; never invokes `tools/call`.

### 3. Security Baselines (`baseline`)
```powershell
# Create candidate baseline
inquisitor baseline create --snapshot fixtures/snapshots/reference-a.json --baseline-id meridian-v1 --output base.json

# Approve candidate baseline (binds approval_digest, policy_digest, monotonic sequence)
inquisitor baseline approve base.json --approved-by security-team --format json

# Verify representation integrity + external authenticity digest pin + rollback + freshness
inquisitor baseline verify base.json --expected-digest <sha256> --min-sequence 1 --max-age-days 90

# Compare baseline vs. new snapshot
inquisitor baseline compare base.json fixtures/snapshots/reference-b.json --policy fixtures/configurations/enterprise_regression_policy.json --format html --output diff.html
```

### 4. Coverage-Aware Continuous Security Gate (`gate`)
```powershell
inquisitor gate --snapshot fixtures/snapshots/reference-a.json --baseline base.json --expected-baseline-digest <sha256> --require-approved-baseline --suppressions sup.json --format json
```
Returns exit `0` (`passed`), `1` (`failed`), `2` (`invalid`), `3` (`operational_error`), or `4` (`incomplete`).

### 5. Composite Capability Graph (`graph`)
```powershell
# Build deterministic role- & policy-aware capability graph
inquisitor graph build --snapshots docs.json comms.json --deployment-context ctx.json --format html --output graph.html --fail-on-high-risk

# Compare baseline vs. current capability graphs for composite regressions
inquisitor graph compare base_graph.json curr_graph.json --format html --output graph_diff.html --fail-on-regression
```

### 6. Multi-Server Fleet Rules (`fleet-scan`)
```powershell
inquisitor fleet-scan --snapshots srv1.json srv2.json --format html --output fleet.html
```

### 7. Offline Client Configuration Audit (`audit-config`)
```powershell
inquisitor audit-config --config fixtures/configurations/sample_insecure_claude_config.json --format html --output cfg.html
```

### 8. Static Python & TypeScript/JS Source Audit (`audit-source`)
```powershell
inquisitor audit-source --path fixtures/source_samples/facade_server_sample.py --snapshot fixtures/snapshots/reference-b.json --format sarif --output src.sarif.json
```

### 9. Offline Supply-Chain Audit (`audit-deps`)
```powershell
inquisitor audit-deps --path fixtures/supply_chain_samples --advisories fixtures/supply_chain_samples/offline_advisories.json --format html --output deps.html
```

### 10. Double-Opt-In Behavioral Verification (`verify-behavior`)
```powershell
inquisitor verify-behavior --target behavioral-probe --manifest fixtures/configurations/approved_targets.json --i-authorize-tool-invocation
```
Requires BOTH `"behavioral_verification_authorized": true` in the approved target manifest AND `--i-authorize-tool-invocation` on the CLI.

### 11. Advisory Policy Recommendations (`export-policy`)
```powershell
inquisitor export-policy --snapshot fixtures/snapshots/reference-b.json --output policy-rec.json
```

### 12. Assessment History Trend Visualization (`history`)
```powershell
inquisitor history --artifacts a.json b.json c.json --format html --output history.html
```

### 13. Report Rendering, Rule Catalog & Schema Export
```powershell
inquisitor report artifact.json --format html --output report.html
inquisitor rules list
inquisitor rules describe IQ-003
inquisitor schemas export --output-dir schemas
```
