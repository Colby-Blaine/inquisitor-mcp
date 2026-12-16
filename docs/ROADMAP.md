# Capispect — Project Roadmap

*Last updated: 2026-12-16 | Version: `0.7.0rc1` (Experimental Public Release Candidate — MIT License)*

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
- **Campaign `CAPISPECT-001` (`v0.6.0rc1`):** Nomenclature due diligence (`docs/NAME_CLEARANCE.md`), in-place public repository rename (`Colby-Blaine/capispect`), package/CLI/schema/rule namespace migration with backward read compatibility (`capispect.compat`), `v0.6.0rc1` Pre-Release, and read-only source-level comparative reconnaissance across 7 public MCP security repositories.
- **Campaign `CAPISPECT-002` (Specialization & Empirical Assurance):** Expanded source-level corpus to 9 repositories (`MCP-Lattice`, `AgentShield`) + adjacent research synthesis (`docs/RESEARCH_LANDSCAPE.md`); froze W5/W6/W7 calibration suite (`140b688c9529`); fortified with branch coverage, Hypothesis property invariants, binary/text fuzzing, and an exhaustive reference graph oracle (`docs/ASSURANCE_VERIFICATION.md`); implemented optional Ed25519 baseline signing + TUF-inspired `TrustedBaselineState` (`docs/CRYPTOGRAPHIC_ASSURANCE.md`), SARIF/MCPRadar/Cisco/MCP-Aegis external ingestion & 6-relation correlation (`docs/EXTERNAL_EVIDENCE.md`), counterfactual change simulation (`capispect simulate`, `docs/COUNTERFACTUAL_ANALYSIS.md`), and policy synthesis research (`docs/POLICY_SYNTHESIS_RESEARCH.md`); `22` exported JSON Schemas, `110` passing tests.

- **Post-`CAPISPECT-002` Isolation & Empirical Closure:** Live-verified `isolated_runner.py` AND end-to-end interactive stdio-over-container MCP discovery (`capispect discover --require-isolation`) on Podman `5.8.10` / WSL2 Linux cgroupv2 (`tests/security/test_live_container_isolation.py` — 7 tests covering non-root UID, host env/FS confinement, `--read-only`, `--network=none`, kernel OOM/PID caps, `kill`-before-`rm` timeout cleanup, and `anyio` `ExceptionGroup` timeout unwrapping), and executed the pinned 5-peer W5/W6/W7 competitor benchmark strictly inside hardened `--network=none` Podman containers (`benchmarks/run_isolated_competitor_benchmark.py`, `benchmarks/results/phase2_isolated_competitor_benchmark.json`).

- **Post-`v0.7.0rc1` Real-World Empirical Study & `CS-003 v1.1.0` Unicode Hardening:** Hardened `CS-003` (`1.1.0`) with deterministic Variation-Selector smuggling detection, Unicode Tag ASCII decoding, NFKC folding, and mixed-script homoglyph de-obfuscation (`tests/unit/test_cs003_unicode_hardening.py`). Executed a live isolated Podman study across 8 real open-source MCP servers (`80` tools, `8` resources, `7` prompts; `0/80` `CS-003` FPs), preserved the pre-calibration real-world blind spot (`real_oss_mcp_study_baseline.json`), and calibrated `graph/builder.py` for generic local file/repo reads, URL-fetch/browser egress, and JS evaluation (`docs/REAL_WORLD_STUDY.md`).

---

## Prioritized Next Objectives

1. **Two-Tier Advisory Policy Synthesis (`CAPISPECT-003`):** Implement built-in Weighted Hitting Set + optional `[synthesis]` Z3/MaxSAT solver with UNSAT-core counterexamples verified closed-loop via `capispect simulate` (`docs/POLICY_SYNTHESIS_RESEARCH.md`).
2. **PyPI Distribution & Next Public Release (`v0.7.0`):** Pending explicit human authorization.

### Explicitly Out of Scope (Avoided Redundant Directions)
- Multi-language CFG/taint SAST compilers, 14-client workstation/binary-signing agents, general-purpose functional YAML `tools/call` test runners, raw YARA/Sigma/fuzzing signature races, and online CVE/SIEM platforms (see `docs/STRATEGIC_RECOMMENDATION.md` §3).
