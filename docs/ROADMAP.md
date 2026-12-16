# INQUISITOR — Project Roadmap

*Last updated: 2026-12-15 | Version: `0.5.0rc2` (Experimental Public Release Candidate — MIT License)*

---

## Completed Milestones

- **Phase I — Minimum Viable Assessment Engine (`v0.1.0`):** Offline & read-only approved `stdio` discovery, canonical SHA-256 normalization, `IQ-001`–`IQ-010`, baselines & schema-expansion regression, Terminal/JSON/zero-JS HTML reports, Meridian Helpdesk A/B/C fixtures.
- **Phase II — Protocol Expansion & Fleet Rules (`v0.2.0`):** OASIS SARIF 2.1.0, offline MCP client config auditor (`IQ-201`–`IQ-204`), cross-server fleet analyzer (`IQ-101`–`IQ-104`), authorized Streamable HTTP & RFC 9728/8414 OAuth discovery, 12-case primary benchmark.
- **Phase III — Multi-Layer Assurance (`v0.3.0`):** Python AST source auditor (`IQ-301`–`IQ-305`), offline supply-chain auditor (`IQ-401`–`IQ-404`), versioned policy recommendation exporter, zero-LLM triage interface, double-opt-in behavioral verifier (`IQ-501`–`IQ-503`).
- **Phase IV — Calibration, TypeScript & CI Contracts (`v0.4.0`):** `IQ-004`/`IQ-008 v1.1.0` verb-vs-noun refinements, 20-case holdout corpus, assessment history SVG timeline, TypeScript/JS static source analysis, 12 Draft 2020-12 JSON Schema contracts, GitHub Actions CI & SARIF workflows.
- **Phase V & V-A — Hardening & Preservation (`research-phase-v-baseline`):** OAuth SSRF/credential guards, Windows encoding safety, JSONC & multi-line hash parsing, clean preservation baseline and digest inventory.
- **Phase VI — Fortification (`research-phase-vi-fortification`):** Expanded 8-subsystem threat model, fail-closed hardened container runner (`isolated_runner.py`), DNS-aware IPv4/IPv6 SSRF guard with `trust_env=False`, iterative JSON depth & inventory limits, centralized canary-tested secret redaction.
- **Phase VII — Calibration (`research-phase-vii-calibration`):** Frozen 24-case final holdout corpus (`be5dd4a52e13...`, zero post-run tuning, Wilson 95% CIs), 8 pinned real open-source MCP servers audited strictly offline, adjudication queue (`84` items), comparative evaluation, structured error analysis.
- **Phase VIII — Convergence (`research-phase-viii-convergence`):** Role- & policy-aware composite capability graph (`inquisitor.capability_graph/v1`), bounded potential information-flow analysis, graph-based composite regression detection (`inquisitor.graph_diff/v1`), static zero-JS SVG/HTML visualizer, advisory graph policy export, 7-scenario comparative evaluation (`FP 2/3 -> 0/3`).
- **Phase IX — Vigilance (`research-phase-ix-vigilance`):** Baseline lifecycle & external-digest authenticity verification, scoped expiring suppression governance (`inquisitor.suppressions/v1`), 5-state coverage-aware security gate (`inquisitor.gate_result/v1`, exit `0/1/2/3/4`), hardened reusable CI workflow.
- **Phase X — Ascension (`v0.5.0rc1`) & INQUISITOR-003 Consecration (`v0.5.0rc2`):** MIT License conversion (`Copyright (c) 2026 Colby Parker`), socket-bound DNS SSRF pinning & OAuth Bearer token isolation, experimental container restriction, defense-in-depth SARIF/HTML/SVG/terminal redaction, clean wheel & sdist verification, single-command flagship demonstration, public docs, draft technical article, portfolio materials, Phase XI interoperability proposal, and GitHub publication runbook.

---

## Pending / Deferred (Requires Human Authorization or External Infrastructure)

1. **Linux Container Live Verification:** Exercise `isolated_container` mode on a Linux host/runner with Podman or Docker installed.
2. **Public Repository & Hosted CI Publication:** Human authorization required before creating a GitHub repo, enabling branch protection/`CODEOWNERS`, or publishing to PyPI/LinkedIn/portfolio site.
3. **Ownership & Distribution Sign-Off:** Final human confirmation of `Copyright (c) 2026 Colby Parker` MIT attribution prior to making the GitHub repository public (`docs/LICENSING_REVIEW.md`).
4. **Empirical Third-Party Scanner Head-to-Head:** Requires separate authorization to install/execute third-party scanner software (Snyk Agent Scan, Cisco MCP Scanner).
5. **Phase XI — Covenant (external runtime governance Interoperability):** Architectural proposal complete (`docs/PHASE_XI_external runtime governance_PROPOSAL.md`); implementation requires a separate directive.
6. **Post-Release Research Backlog (Sections 11.1–11.8):** Prioritized in `docs/RESEARCH_BACKLOG.md`.
