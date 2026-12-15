# INQUISITOR — Roadmap

*Last updated: 2026-12-15*

## Phase I — Minimum Viable Assessment Engine (Completed)

- [x] Workspace initialization, git setup, Python 3.12+ packaging (`pyproject.toml`)
- [x] Research foundation & prior art analysis (`docs/RESEARCH.md`)
- [x] Threat model (`docs/THREAT_MODEL.md`), architecture (`docs/ARCHITECTURE.md`), ADRs (`docs/DECISIONS.md`), rule catalog (`docs/RULE_CATALOG.md`)
- [x] Structured, versioned evidence, finding, baseline, policy, and report models (`src/inquisitor/models/`)
- [x] Offline snapshot collector & controlled local MCP discovery collector (`src/inquisitor/collectors/`)
- [x] Canonical evidence normalizer & SHA-256 fingerprinting (`src/inquisitor/normalization/`)
- [x] Deterministic security rule engine with 10 rules `IQ-001`–`IQ-010` (`src/inquisitor/rules/`)
- [x] Baseline manager & security regression engine with schema domain-expansion inference (`src/inquisitor/baselines/`)
- [x] Terminal, canonical JSON, and self-contained escaped HTML reporters (`src/inquisitor/reporting/`)
- [x] CLI with consistent exit codes (`src/inquisitor/cli/`)
- [x] Controlled enterprise demonstration servers (Reference A, B, C), snapshots, approved target manifest, and ground-truth expectations (`fixtures/`)
- [x] Automated unit, integration, and self-security tests + `ruff` + `mypy --strict` verification
- [x] Representative generated HTML/JSON assessment & comparison reports (`examples/`)

---

## Phase II — Ecosystem Integration & Deeper Static Analysis (Completed)

- [x] **SARIF 2.1.0 Reporting:** Native SARIF 2.1.0 output (`--format sarif`) for assessments, baseline regressions, offline config audits, and fleet scans (`src/inquisitor/reporting/sarif_reporter.py`).
- [x] **MCP Deployment Configuration Auditing:** Strictly offline, read-only auditor (`inquisitor audit-config`, rules `IQ-201`–`IQ-204`) for Claude Desktop, Cursor, Windsurf, and VS Code MCP JSON configs with automatic secret redaction.
- [x] **Cross-Server Capability & Shadowing Analysis:** Multi-server offline fleet analyzer (`inquisitor scan-fleet`, rules `IQ-101`–`IQ-104`) detecting tool collisions, cross-server shadowing directives, toxic data-flow combinations, and resource URI overlaps.
- [x] **Streamable HTTP / Remote Discovery (Authorized):** Read-only discovery against explicitly approved HTTPS (or explicitly opted-in loopback test) Streamable HTTP targets with `follow_redirects=False` and RFC 9728 / RFC 8414 OAuth 2.1 metadata inspection (`src/inquisitor/collectors/http_discovery.py`).
- [x] **Independent Evaluation Benchmark Suite:** Disjoint 12-case corpus (`benchmarks/corpus.json`), reproducible runner (`benchmarks/run_benchmark.py`), and transparent empirical error analysis (`docs/EVALUATION.md`).

---

## Phase III — Code, Supply Chain & Controlled Behavioral Assurance (Completed)

- [x] **Static Source Analysis:** Zero-execution Python AST analyzer (`inquisitor audit-source`, rules `IQ-301`–`IQ-305`) detecting hidden side effects contradicting `readOnlyHint`/`openWorldHint`, dangerous execution/deserialization sinks, dynamic SQL, sensitive host paths, and disabled TLS (`src/inquisitor/source_audit/`).
- [x] **Dependency & Supply Chain Assessment:** Strictly offline manifest/lockfile/lifecycle auditor (`inquisitor audit-deps`, rules `IQ-401`–`IQ-404`) with optional offline advisory DB matching and explicit `indeterminate` coverage reporting (`src/inquisitor/supply_chain/`).
- [x] **Authorized Behavioral Verification:** Double-opt-in controlled verification (`inquisitor verify-behavior`, rules `IQ-501`–`IQ-503`) probing runtime schema enforcement, error/traceback disclosure, and live mid-session rug-pull drift (`src/inquisitor/behavioral/`).
- [x] **Optional Pluggable Triage Interface:** Zero-LLM default `FindingTriageProvider` protocol (`src/inquisitor/triage/`) enabling future opt-in advisory annotations without mutating deterministic findings.
- [x] **Versioned Policy Export:** Declarative, external runtime governance-isolated `inquisitor.policy_recommendation/v1` exporter (`inquisitor export-policy`, `src/inquisitor/policies/exporter.py`).

---

## Phase IV — Empirical Refinement, TypeScript Analysis, History & CI/CD (Completed)

- [x] **Empirical Rule Refinement & Holdout Evaluation:** Refined `IQ-004 v1.1.0` and `IQ-008 v1.1.0` (verb-vs-noun & title-boundary fixes), added a fresh 20-case independent holdout corpus (`benchmarks/holdout_corpus.json`), and recorded transparent before/after metrics in `docs/EVALUATION.md`.
- [x] **Assessment History & Trend Visualization:** Added `inquisitor history` (`inquisitor.history/v1`) with zero-JavaScript inline SVG sparklines and chronological drift tracking (`src/inquisitor/reporting/history_reporter.py`, `examples/meridian-history.html`).
- [x] **TypeScript / JavaScript Static Source Analysis:** Extended `inquisitor audit-source` to inspect `.ts`/`.tsx`/`.js`/`.mjs`/`.cjs` MCP servers strictly offline with comment stripping and `IQ-301`–`IQ-305` coverage (`src/inquisitor/source_audit/ts_js_audit.py`).
- [x] **Exported JSON Schema Contracts:** Added `inquisitor schemas export` generating Draft 2020-12 JSON Schemas (`schemas/*.schema.json`) for all 12 versioned contracts, verified by automated drift & validation tests.
- [x] **CI/CD & SARIF Security Gate Workflows:** Added `.github/workflows/ci.yml` (cross-platform Python 3.12/3.13 quality gates) and reusable `.github/workflows/inquisitor-security-gate.yml` (SARIF 2.1.0 upload to GitHub Code Scanning).

---

## Phase V — Pre-Review Hardening, Edge-Case Audit & Verification (Completed)

- [x] **SSRF & Credential URL Hardening:** Blocked private/loopback/link-local/reserved IP literals in RFC 9728 `authorization_servers` probes and rejected embedded userinfo URLs in `http_discovery.py`.
- [x] **Windows Console Encoding Safety:** Eliminated `cp1252` mojibake in terminal banners and added safe stdout encoding fallback in CLI output.
- [x] **Rule, Config, Source & Supply-Chain Gap Closure:** Added recursive nested-property inspection (`IQ-002`), resource/template/prompt title scanning (`IQ-003`), schema default/description credential scanning (`IQ-006`), `resource_templates` indeterminate coverage (`IQ-007`), resource-template policy enforcement (`IQ-010`), tool title & duplicate-count regression tracking, VS Code JSONC comment support + two-arg CLI secret flags (`IQ-201`), aliased TypeScript `child_process` detection + Python `wt` write modes (`IQ-301`/`IQ-302`), multi-line `pip-compile --generate-hashes` continuation parsing, and empty-dir `indeterminate` handling (`IQ-404`).
- [x] **CI Enforcement & Doc-Parity Tests:** Added `--check` assertion gate to `benchmarks/run_benchmark.py` (wired into `ci.yml`) and automated rule-catalog/version parity + all-renderer XSS security tests (`tests/security/test_phase5_hardening.py`).

---

## Unresolved Questions Requiring Future Research or Human Input

1. **Public Licensing Confirmation:** Apache-2.0 is provisionally selected in `LICENSE`; confirm preference prior to any public repository release.
2. **Real-World Calibration Corpus:** Select a curated set of public, open-source MCP server manifests (offline snapshots) to empirically measure Phase I false-positive rates outside synthetic fixtures.
3. **JSON Schema Combinator Expansion:** Determine how deep Phase II should go on `anyOf`/`oneOf`/`allOf`/`$ref` subsumption analysis vs. conservative `indeterminate` classification.
4. **CI Gate Defaults:** Confirm organizational defaults for exit code `1` severity thresholds (currently configurable via `--fail-on`, default `high`).
