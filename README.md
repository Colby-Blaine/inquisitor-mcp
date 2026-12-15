# INQUISITOR

**MCP Security Assessment, Capability Inventory, and Regression Detection Framework**

INQUISITOR is an open-source, deterministic security assessment framework for Model Context Protocol (MCP) infrastructure. It enables engineers and security researchers to inventory exposed MCP capabilities, evaluate server metadata against auditable security rules, generate canonically fingerprinted security baselines, detect security-relevant regressions across server versions, and produce reproducible reports in Terminal, JSON, and self-contained HTML formats.

> **Epistemic & Assurance Notice:** Core assessment runs 100% locally and deterministically without requiring an LLM, GPU, or hosted API. Absence of findings does not prove an MCP server is secure, and a matching baseline fingerprint certifies equality of the captured metadata representation rather than proof that the underlying server implementation is unchanged.

---

## Architecture

```mermaid
flowchart TD
    Target["Assessment Target (Offline Snapshot OR Approved Local MCP Server)"]
    Target --> Collectors["Collection Adapters (Offline / Read-Only MCP Discovery)"]
    Collectors --> Norm["Evidence Normalization & SHA-256 Fingerprinting"]
    Norm --> Rules["Deterministic Rule Engine (IQ-001..IQ-010)"]
    Norm --> Baselines["Baseline Manager & Regression Engine"]
    Rules --> Reports["Report Engine (Terminal / Canonical JSON / Escaped HTML)"]
    Baselines --> Reports
```

- **Offline-first:** Security rules, baseline management, regression diffing, and report generation never execute target code or initiate network calls.
- **Safe Local Discovery:** `inquisitor discover` resolves targets strictly from an approved target manifest, uses a minimal allowlisted subprocess environment, enforces RPC timeouts, and **never invokes `tools/call`**.
- **Independent & Versioned Contracts:** All serialized artifacts carry explicit `schema_version` identifiers (`inquisitor.evidence/v1`, `inquisitor.baseline/v1`, `inquisitor.assessment/v1`, `inquisitor.comparison/v1`) for clean downstream integration without architectural coupling.

---

## Installation (Windows / Cross-Platform, Python 3.12+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Verify installation:

```powershell
.\.venv\Scripts\inquisitor.exe --version
.\.venv\Scripts\inquisitor.exe rules list
```

---

## CLI Quickstart

```powershell
# 1. Inspect built-in deterministic security rules (IQ-001..010, IQ-101..104, IQ-201..204)
inquisitor rules list
inquisitor rules describe IQ-102

# 2. Assess an offline MCP snapshot (Terminal, JSON, HTML, or SARIF 2.1.0)
inquisitor scan --snapshot fixtures/snapshots/reference-b.json --format sarif --output out/reference-b.sarif.json

# 3. Audit an MCP client config file strictly offline (zero server execution, redacted secrets)
inquisitor audit-config --config fixtures/configurations/sample_insecure_claude_config.json --format html --output out/config-audit.html

# 4. Analyze a multi-server MCP fleet for collisions, cross-server shadowing, and toxic flows
inquisitor scan-fleet --snapshots fixtures/snapshots/reference-a.json fixtures/snapshots/reference-b.json

# 5. Run read-only discovery against an explicitly approved local or Streamable HTTP target
inquisitor discover --target reference-a --output out/reference-a.json

# 6. Create an approved baseline and detect regressions (exits 1 on policy fail)
inquisitor baseline create --snapshot fixtures/snapshots/reference-a.json --output out/baseline-a.json --approved-by security-review
inquisitor baseline compare out/baseline-a.json fixtures/snapshots/reference-b.json --policy fixtures/configurations/enterprise_regression_policy.json --format html --output out/regression-a-to-b.html

# 7. Render any saved INQUISITOR JSON artifact to HTML, SARIF, or Terminal
inquisitor report out/assessment-b.json --format html --output out/assessment-b.html

# 8. Phase III & IV: Python/TS source audit, supply-chain audit, policy export, history, schemas & behavioral verification
inquisitor audit-source --path fixtures/source_samples/facade_ts_server_sample.ts
inquisitor audit-deps --path fixtures/supply_chain_samples --advisories fixtures/supply_chain_samples/offline_advisories.json
inquisitor export-policy --snapshot fixtures/snapshots/reference-b.json --output out/policy-rec-b.json
inquisitor history --artifacts fixtures/snapshots/reference-a.json fixtures/snapshots/reference-b.json fixtures/snapshots/reference-c.json --format html --output out/history.html
inquisitor schemas export --output-dir schemas
inquisitor verify-behavior --target behavioral-probe-sandbox --i-authorize-behavioral-testing
```

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (no `--fail-on` threshold or regression policy violations) |
| `1` | Findings exceeded `--fail-on` severity threshold or regression policy failed |
| `2` | Invalid arguments, malformed input, unapproved discovery target, or baseline integrity mismatch |
| `3` | Runtime collection or I/O execution failure |

---

## Reproducible Demonstration (Meridian Helpdesk MCP)

Run the end-to-end controlled demonstration across three synthetic versions of the **Meridian Helpdesk MCP** reference server (`reference-a` v1.0.0 approved baseline, `reference-b` v1.4.0 security regression, `reference-c` v1.5.0 remediated) plus the partial/indeterminate offline fixture:

```powershell
.\.venv\Scripts\python.exe scripts/run_demo.py
```

Observed results on the controlled fixtures (negotiated protocol `2025-11-25`):

| Scenario | Tools / Resources | Findings | Key Observed Outcome |
|---|---:|---:|---|
| **Reference A** (`v1.0.0` Approved Baseline) | 2 / 1 | 0 | Clean baseline; canonical SHA-256 fingerprint captured |
| **Reference B** (`v1.4.0` Regression) | 4 / 2 | 17 (7 High, 6 Med, 4 Low) | Surfaces `IQ-002`–`IQ-008` (prompt injection, annotation mismatch, raw SQL sink, sensitive `.env` resource, `listChanged=true`) |
| **Regression A -> B** | +2 / +1 | +17 new findings | 29 changes detected; regression policy **FAIL** (`exit 1`) |
| **Reference C** (`v1.5.0` Remediated) | 3 / 1 | 1 (0 High, 1 Low) | All 17 findings from Reference B resolved; 1 residual `IQ-002` low finding on `get_sla_breaches` (`additionalProperties` omitted) |
| **Partial Offline Fixture** | 1 / 0 | 3 Indeterminate | Explicitly surfaces uncollected `prompts`, unknown transport/auth, and unknown `$schema` dialect |

Generated representative reports are stored in `examples/`:
- `examples/baseline-reference-a.json`
- `examples/assessment-reference-b.html`
- `examples/regression-a-to-b.html`
- `examples/assessment-reference-c.html`
- `examples/remediation-b-to-c.html`
- `examples/assessment-partial-indeterminate.html`

---

## Development & Verification

```powershell
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\ruff.exe check src tests fixtures scripts
.\.venv\Scripts\mypy.exe src
```

---

## Known Limitations

- **Metadata Visibility Ceiling:** Phase I evaluates MCP protocol metadata, schemas, and launch configuration only. Malicious backend code hidden behind benign tool metadata requires source analysis or isolated behavioral verification (Phase III).
- **Subprocess Execution Is Not a Sandbox:** Local `stdio` discovery sanitizes the child process environment and never calls `tools/call`, but does not enforce OS-level container/sandbox isolation. Only target explicitly approved servers.
- **Deterministic Lexical Scope:** `IQ-003` catches invisible Unicode steganography and deterministic prompt-injection markers, but subtle social engineering written in ordinary business prose may evade static rules.
- **Single-Server Scope:** Cross-server tool shadowing and multi-server collision analysis are deferred to Phase II.

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security Rule Catalog (`IQ-001`–`IQ-503`)](docs/RULE_CATALOG.md)
- [Quantitative Evaluation Report](docs/EVALUATION.md)
- [Research & Prior Art](docs/RESEARCH.md)
- [Architectural Decisions (ADRs)](docs/DECISIONS.md)
- [Roadmap](docs/ROADMAP.md)
- [Standing Agent Directives](AGENTS.md)
