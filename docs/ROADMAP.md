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

## Phase II — Ecosystem Integration & Deeper Static Analysis (Deferred)

- [ ] **SARIF 2.1.0 Reporting:** Integrate INQUISITOR findings natively into GitHub Code Scanning and CI pipelines.
- [ ] **MCP Deployment Configuration Auditing:** Read-only offline parser for Claude Desktop, Cursor, VS Code, and enterprise gateway MCP configuration files (without auto-launching servers).
- [ ] **Cross-Server Capability & Shadowing Analysis:** Evaluate multi-server configurations for cross-server tool name collisions, shadowing directives, and combined exfiltration paths.
- [ ] **Streamable HTTP / Remote Discovery (Authorized):** Support read-only discovery against explicitly approved HTTPS endpoints with OAuth 2.1 metadata (`RFC 8414` / `RFC 9728`) inspection.
- [ ] **Independent Evaluation Benchmark Suite:** Curated, separate benchmark corpus (`benchmarks/`) measuring precision, recall, F1, false-positive rate, and execution latency independently of development fixtures.

---

## Phase III — Code, Supply Chain & Controlled Behavioral Assurance (Future)

- [ ] **Static Source Analysis:** AST inspection of Python/TypeScript MCP server implementations to detect mismatches between declared annotations/schemas and runtime side effects (e.g., `subprocess`, raw SQL, filesystem writes inside a `readOnlyHint: true` handler).
- [ ] **Dependency & Supply Chain Assessment:** Lockfile pinning checks, vulnerability scanning integration, and provenance checks.
- [ ] **Authorized Behavioral Verification:** Isolated sandbox testing against explicitly authorized targets to verify schema enforcement, error handling, and injection resilience.
- [ ] **Optional Model-Assisted Triage Plugin:** Opt-in secondary layer for natural-language semantic review, strictly decoupled from deterministic core findings.
- [ ] **Policy Export Adapters:** Versioned JSON export of assessment-derived least-privilege policy recommendations consumable by external runtime governance systems via stable contracts.

---

## Unresolved Questions Requiring Future Research or Human Input

1. **Public Licensing Confirmation:** Apache-2.0 is provisionally selected in `LICENSE`; confirm preference prior to any public repository release.
2. **Real-World Calibration Corpus:** Select a curated set of public, open-source MCP server manifests (offline snapshots) to empirically measure Phase I false-positive rates outside synthetic fixtures.
3. **JSON Schema Combinator Expansion:** Determine how deep Phase II should go on `anyOf`/`oneOf`/`allOf`/`$ref` subsumption analysis vs. conservative `indeterminate` classification.
4. **CI Gate Defaults:** Confirm organizational defaults for exit code `1` severity thresholds (currently configurable via `--fail-on`, default `high`).
