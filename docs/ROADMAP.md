# Capispect — Project Roadmap

*Last updated: 2026-12-16 | Version: `0.6.0rc1` (Experimental Public Release Candidate — MIT License)*

---

## Completed Milestones

- **Phase I — Minimum Viable Assessment Engine (`v0.1.0`):** Offline & read-only approved `stdio` discovery, canonical SHA-256 normalization, `CS-001`–`CS-010`, baselines & schema-expansion regression, Terminal/JSON/zero-JS HTML reports, Meridian Helpdesk A/B/C fixtures.
- **Phase II — Protocol Expansion & Fleet Rules (`v0.2.0`):** OASIS SARIF 2.1.0, offline MCP client config auditor (`CS-201`–`CS-204`), cross-server fleet analyzer (`CS-101`–`CS-104`), authorized Streamable HTTP & RFC 9728/8414 OAuth discovery, 12-case primary benchmark.
- **Phase III — Multi-Layer Assurance (`v0.3.0`):** Python AST source auditor (`CS-301`–`CS-305`), offline supply-chain auditor (`CS-401`–`CS-404`), versioned policy recommendation exporter, zero-LLM triage interface, double-opt-in behavioral verifier (`CS-501`–`CS-503`).
- **Phase IV — Calibration, TypeScript & CI Contracts (`v0.4.0`):** `CS-004`/`CS-008 v1.1.0` verb-vs-noun refinements, 20-case holdout corpus, assessment history SVG timeline, TypeScript/JS static source analysis, Draft 2020-12 JSON Schema contracts, GitHub Actions CI & SARIF workflows.
- **Phase V & V-A — Hardening & Preservation (`research-phase-v-baseline`):** OAuth SSRF/credential guards, Windows encoding safety, JSONC & multi-line hash parsing, clean preservation baseline and digest inventory.
- **Phase VI — Fortification (`research-phase-vi-fortification`):** Expanded 8-subsystem threat model, fail-closed hardened container runner (`isolated_runner.py`), DNS-aware IPv4/IPv6 SSRF guard with `trust_env=False`, iterative JSON depth & inventory limits, centralized canary-tested secret redaction.
- **Phase VII — Calibration (`research-phase-vii-calibration`):** Frozen 24-case final holdout corpus (`be5dd4a52e13...`, zero post-run tuning, Wilson 95% CIs), 8 pinned real open-source MCP servers audited strictly offline, adjudication queue (`84` items), structured error analysis.
- **Phase VIII — Convergence (`research-phase-viii-convergence`):** Role- & policy-aware composite capability graph (`capispect.capability_graph/v1`), bounded potential information-flow analysis, graph-based composite regression detection (`capispect.graph_diff/v1`), static zero-JS SVG/HTML visualizer, advisory graph policy export, 7-scenario comparative evaluation (`FP 2/3 -> 0/3`).
- **Phase IX — Vigilance (`research-phase-ix-vigilance`):** Baseline lifecycle & external-digest authenticity verification, scoped expiring suppression governance (`capispect.suppressions/v1`), 5-state coverage-aware security gate (`capispect.gate_result/v1`, exit `0/1/2/3/4`), hardened reusable CI workflow.
- **Phase X & Consecration (`v0.5.0rc1`–`v0.5.0rc3`):** MIT License conversion (`Copyright (c) 2026 Colby Parker`), socket-bound DNS SSRF pinning & OAuth Bearer token isolation, experimental container restriction, defense-in-depth SARIF/HTML/SVG/terminal redaction, cross-platform LF determinism, live SARIF upload to GitHub Code Scanning, public GitHub publication.
- **Campaign `CAPISPECT-001` (`v0.6.0rc1`):** Nomenclature due diligence (`docs/NAME_CLEARANCE.md`), in-place public repository rename (`Colby-Blaine/capispect`), package/CLI/schema/rule namespace migration with backward read compatibility (`capispect.compat`), `v0.6.0rc1` Pre-Release, and read-only source-level comparative reconnaissance across 7 public MCP security repositories (`docs/PRIOR_ART.md`, `docs/COMPARATIVE_ANALYSIS.md`, `docs/DIFFERENTIATION.md`, `docs/DEVELOPMENT_PROVENANCE.md`, `docs/COMPARATIVE_BENCHMARK_PLAN.md`, `docs/STRATEGIC_RECOMMENDATION.md`, `docs/CAMPAIGN_001_REVIEW.md`).

---

## Prioritized Next Objectives (Direction B Specialize + Direction C Complement + Direction E Research)

Grounded in `docs/STRATEGIC_RECOMMENDATION.md`:

1. **Optional Asymmetric Cryptographic Signing (Ed25519 / Sigstore):** Add optional asymmetric signing for baselines and capability graphs to complement external SHA-256 digest anchors.
2. **Linux Container Live Verification:** Exercise `isolated_container` mode on a Linux host/runner with Podman or Docker installed.
3. **Read-Only External Evidence Importers:** Add schema-validated offline adapters to ingest standard SARIF 2.1.0 outputs and external MCP inventory JSONs into Capispect's composite capability graph and continuous-assurance gate.
4. **Scoped Empirical Comparative Benchmark (Workloads W5, W6, W7):** Execute [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md) in isolated Linux containers to measure composite-graph precision, regression recall, and scanner self-protection across deterministic peers.
5. **Deterministic Unicode De-Obfuscation in `CS-003`:** Harden lexical prompt-injection checks against Variation-Selector, Unicode-Tag, and homoglyph smuggling.
6. **PyPI Distribution:** Deferred until post-RC stabilization; currently distributed via GitHub Releases (`v0.6.0rc1`).

### Explicitly Out of Scope (Avoided Redundant Directions)
- Multi-language CFG/taint SAST compilers, 14-client workstation/binary-signing agents, general-purpose functional YAML `tools/call` test runners, raw YARA/Sigma/fuzzing signature races, and online CVE/SIEM platforms (see `docs/STRATEGIC_RECOMMENDATION.md` §3).
