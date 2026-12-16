# Campaign Review & Final Handoff — `CAPISPECT-001`

**Campaign:** `CAPISPECT-001` — Rebranding and Competitive Technical Reconnaissance  
**Date Completed:** `2026-12-16`  
**Status:** Complete (Stages A–I finished and verified)

---

## 1. Rebranding Status (Stages A–B)

| Field | Verified Value |
|---|---|
| **Final Project Designation** | **Capispect** (formerly *INQUISITOR* / `inquisitor-mcp`) |
| **Nomenclature Due Diligence** | [`docs/NAME_CLEARANCE.md`](NAME_CLEARANCE.md) — `0` exact conflicts on PyPI, npm, and GitHub (`2026-12-16`); formal trademark registries unverified and noted |
| **Public Repository URL** | `https://github.com/ParkerFoundry/capispect` (in-place rename; old URL `inquisitor-mcp` verified returning `HTTP 301`) |
| **Package & Import Namespace** | `capispect` (`import capispect`) |
| **CLI Namespace** | `capispect` (`capispect --version` -> `capispect 0.6.0rc1`) |
| **Schema & Rule Namespaces** | `capispect.<kind>/v1` (16 schemas) and `CS-001`..`CS-503` |
| **Latest Release Version** | `v0.6.0rc1` Pre-Release (`https://github.com/ParkerFoundry/capispect/releases/tag/v0.6.0rc1`; PyPI deferred) |
| **Rebranding Commit** | `07d77c4b484c2cba948c2f6a1d4d96cad7cbf2b4` (full Git history, `research-phase-*` tags, `v0.5.0rc1`–`v0.5.0rc3`, and frozen benchmark corpora preserved unmodified) |
| **Compatibility Status** | Automatic read compatibility via `src/capispect/compat.py` for legacy `inquisitor.*/v1` snapshots/reports and `IQ-*` rule IDs; baselines containing non-zero findings require re-creation/re-approval due to `CS-` finding ID prefixes (documented in [`docs/REBRANDING.md`](REBRANDING.md)) |
| **Local Verification** | `pytest`: **73 passed**; `ruff`: **0 errors**; `mypy src`: **0 errors** (73 files); `run_benchmark.py --check`: **PASS** (identical metrics: Primary F1 `0.923`, Holdout F1 `0.957`); clean-venv wheel smoke test: **PASS** |
| **Hosted GitHub Verification** | `Capispect CI` (Run `49744076885`, 4-job Ubuntu/Windows × Py 3.12/3.13): **SUCCESS**; `Capispect MCP Security Gate` (Run `49744142047`, live SARIF upload): **SUCCESS**; branch protection & 10 topics preserved |

---

## 2. Competitive Research Summary (Stages C–F)

Seven public repositories were cloned read-only into an external isolated workspace (zero third-party code executed) and audited directly at the source-code level on `2026-12-16`:

| Repository | Pinned Commit | License | Category | Closest Overlap with Capispect |
|---|---|---|---|---|
| `gensecaihq/mcpscc` | `c71ecf04e6` | Apache-2.0 | Group A | Exposure-path scoring (3-way config catalog Cartesian product), unsigned config lockfile, YAML policy |
| `MCP-Audit/MCTS` | `a058130e56` | Apache-2.0 | Group A | Attack Graph v3 (5 layers, 12 YAML templates), Findings Trust Layer, HTML+SVG dashboard, GitHub Action |
| `pfrederiksen/mcpsec` | `fbc96bc5c2` | Apache-2.0 | Group A | Deterministic OWASP MCP checks, HMAC-SHA256 config baselines, `DialContext` IP-pinned SSRF guard, SARIF |
| `yatuk/mcpradar` | `7f9e610f19` | MIT | Group B | **Closest overall deterministic governance peer**: zero-LLM core, Ed25519 signed snapshots, expiring suppressions, `require_complete_scan`, schema/surface `Differ`, container sandbox |
| `cisco-ai-defense/mcp-scanner` | `2c9f29a226` | Apache-2.0 | Group B | Offline `static` scan, Unicode YARA, `SAFE`/`UNSAFE`/`UNKNOWN` + `CoverageLimitExceeded`, 10-language static analysis (LLM-judged) |
| `snyk/agent-scan` | `154947d6cd` | Apache-2.0 | Group B | Endpoint/client/MCP discovery and local redaction (100% of vulnerability detection moved to Snyk cloud API; local pinning deleted in `79334d0`) |
| `taurgis/mcp-aegis` | `3d18308450` | MIT | Group C | Adjacent/complementary functional QA harness (`tools/call` YAML/JS assertions); zero security assessment rules |

**Unverified Conclusions:** Because no competitor binaries or tests were executed, cross-tool precision/recall/latency comparisons remain unverified empirically (scoped protocol recorded in [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md)). Closed-source cloud backends (`snyk/agent-scan`, Cisco AI Defense API) and secondary uncloned repos (`panavinsingh/MCP-Lattice`, `affaan-m/agentshield`) were not audited at source level.

---

## 3. Provenance Summary (Stage G)

- **Chronology:** All 7 examined repositories predate Capispect's initial commit (`2026-12-15`) by 6 to 20 months (`2025-04-10` through `2026-06-03`). Capispect's full phased Git history (`research-phase-v-baseline` through `v0.6.0rc1`) is preserved unmodified in [`docs/DEVELOPMENT_PROVENANCE.md`](DEVELOPMENT_PROVENANCE.md).
- **Similarities:** Observed overlaps reflect shared OWASP MCP security principles, standard MCP/RFC 9728/SARIF protocols, and independent implementations of common engineering patterns (e.g., canonical JSON hashing, expiring suppressions, dial-time IP pinning). Behind shared vocabulary ("capability graph", "baselines"), internal architectures differ substantially.
- **Provenance Concerns:** **None identified.** Zero unexpected literal code similarities were found, and zero competitor code was imported into Capispect.

---

## 4. Strategic Verdict (Explicit Answers to All 8 Required Questions)

### 1. Does an existing project already perform substantially everything Capispect performs?
**No—not in a single tool, though individual subsystems overlap substantially across multiple peers.**
`yatuk/mcpradar` comes closest on deterministic offline-capable scanning, governance (Ed25519 signing, expiring suppressions, `require_complete_scan`), and drift diffing. However, `mcpradar` lacks Capispect's role-, trust-domain-, and policy-context-aware composite capability graph (`analyzer/context.py` matches primitive `"string"->"string"` schema types with no roles, trust zones, policy pruning, or graph diffing), lacks secret redaction (`R106` leaks up to 80 chars of raw secrets), has a DNS-rebinding TOCTOU in `safe_http.py:98-99`, and lacks offline MCP evidence snapshot ingestion into its rule engine. Conversely, no single tool combines Capispect's deployment-aware capability graph + `graph compare` + freshness/rollback-chained baseline governance + 16 versioned JSON Schemas + full defense-in-depth self-protection.

### 2. Which capabilities are commonplace across existing tools?
Source inspection confirmed the following are **not unique to Capispect**:
- Zero-LLM deterministic MCP metadata & client-config scanning (`mcpradar`, `mcpsec`, `mcpscc`, default `MCTS`).
- Prompt-injection / tool-poisoning lexical & YARA/Sigma rules (`mcpradar`, `MCTS`, `mcpscc`, `cisco`, `mcpsec`).
- Live stdio and Streamable HTTP capability enumeration (`mcpradar`, `MCTS`, `cisco`, `snyk`).
- SARIF 2.1.0 and HTML/JSON reporting (`mcpradar`, `MCTS`, `mcpsec`, `mcpscc`).
- Scoped expiring finding suppressions (`mcpradar` `policy/engine.py`).
- Coverage-aware incomplete-scan rejection (`mcpradar` `require_complete_scan`, `cisco` `UNKNOWN`/`CoverageLimitExceeded`, `MCTS` `--strict-live`).
- Basic config/snapshot hashing (`mcpradar`, `mcpsec`, `mcpscc`, `MCTS`).

### 3. Which Capispect mechanisms are meaningfully distinct?
Four mechanisms are **Tier 1 (substantially distinct within the examined 7-repo corpus)**, plus one strong composite engineering advantage:
1. **Role-, trust-domain-, and policy-context-aware composite capability graphs** (`src/capispect/graph/`) modeling explicit agent roles (`DeploymentContext`), trust boundaries, uncertain edges, and policy-constrained reachability.
2. **Deterministic composite capability graph regression detection** (`capispect graph compare`, `src/capispect/graph/regression.py`) — absent from all 7 inspected repositories.
3. **Baseline freshness (`max_baseline_age_days`) and monotonic rollback-chain governance** (`previous_baseline_fingerprint`) integrated into a unified 5-state coverage-aware gate (`PASS`, `FAIL_FINDINGS`, `FAIL_REGRESSION`, `FAIL_GOVERNANCE`, `INCOMPLETE_ASSESSMENT`).
4. **16 exported, CI-verified versioned JSON Schema contracts** (`schemas/capispect.*.v1.schema.json`) enabling offline pipeline decoupling and external interoperability.
5. **Composite scanner self-protection across every operational surface simultaneously:** Socket-bound IP-pinned SSRF guard + sanitized stdio child `env` + approved-target manifests + centralized canary-tested secret redaction across JSON/HTML/SARIF/terminal + HTML/SVG/terminal escaping (whereas `mcpscc`, `MCTS`, `cisco`, and `mcp-aegis` leak full host `os.environ` to stdio subprocesses, and `mcpradar`, `MCTS`, and `mcpscc` YARA leak raw secrets into reports).

### 4. Which competing projects are stronger, and in what respects?
- **`cisco-ai-defense/mcp-scanner`:** Far stronger multi-language static program analysis (Python AST + 10-language tree-sitter CFG, forward dataflow, taint, interprocedural call graphs), Unicode anti-evasion YARA preprocessing, MCP SDK v2 + full OAuth client auth, VirusTotal triage, and Docker-sandboxed package analysis.
- **`snyk/agent-scan`:** Far stronger cross-platform workstation/endpoint discovery (14+ agents, WSL, multi-user, VS Code JS extraction, skills), macOS `codesign` & Windows Authenticode verification, `detect-secrets` redaction, and enterprise runtime guard integration.
- **`yatuk/mcpradar`:** Stronger cryptographic baseline signing (asymmetric Ed25519), live supply-chain auditing (OSV.dev CVEs, CycloneDX 1.7 SBOM, zip-bomb-safe non-installing archive fetcher), verified digest-pinned `--network none` Docker/Podman sandboxing, and official MCP conformance tests.
- **`MCP-Audit/MCTS`:** Broader threat taxonomy & rule catalog (79 techniques, 29 Sigma, 10 YARA, 104 regression fixtures), live protocol fuzzing (`FuzzRunner`), multi-factor v2 scoring with uncertainty intervals, and interactive Chart.js HTML dashboard.
- **`pfrederiksen/mcpsec`:** Stronger zero-dependency single-binary Go deployment (3 deps), enterprise SIEM integration (OCSF 2001 JSON, Splunk HEC + contract-tested Splunk app), fail-closed HMAC-SHA256 config baselines, and duplicate-JSON-key rejection.
- **`gensecaihq/mcpscc`:** Broader agent-context surface (`SKILL.md`, `CLAUDE.md`/`AGENTS.md` persistent memory prose exfiltration), 100-server curated catalog, and local SQLite fleet dashboard.
- **`taurgis/mcp-aegis`:** Superior general-purpose functional YAML/JS testing harness (complementary, non-security domain).

### 5. Does Capispect have a defensible reason to continue as an independent project?
**Yes—provided it stays disciplined and specialized rather than trying to win a generalist scanner feature race.**
Capispect occupies a concrete, defensible architectural niche: **offline-first, deployment-aware composite capability intelligence and continuous assurance governance** with rigorous epistemic discipline and scanner self-protection. That niche is neither solved by cloud-only tools (`snyk/agent-scan`), nor by single-server LLM/SAST scanners (`cisco-mcp-scanner`), nor by current cross-server heuristics (`mcpscc`, `mcpradar`, `MCTS`).

### 6. Should Capispect specialize, integrate, or continue its present direction?
**Specialize (Direction B) + Complement Existing Tools (Direction C), while maintaining Research Reference rigor (Direction E).**
Do **not** continue unrestricted generalist expansion (Direction A). Concentrate future effort on: (1) strengthening the role/trust-domain/policy-aware capability graph and graph regression engine, (2) adding optional Ed25519 signing to close the cryptographic authenticity gap with `mcpradar`, (3) verifying the existing fail-closed container runner on Linux/Docker, and (4) adding thin offline importers for standard outputs (SARIF 2.1.0, `snyk-agent-scan inspect --json`) so Capispect can govern evidence collected by stronger specialized scanners.

### 7. What empirical comparisons would most improve confidence in these conclusions?
Executing **Workloads W5 (Baseline & Graph Regression), W6 (Multi-Server Composite Capability Precision/FP Rate), and W7 (Scanner Self-Protection & Partial Evidence)** from [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md) in isolated Linux containers against deterministic peers (`mcpradar`, `mcpsec`, `MCTS`, `mcpscc`). Specifically, empirically measuring false-positive rates on policy-constrained and role-isolated multi-server fleets (W6) and verifying canary secret/host-env leakage (W7) would directly test Capispect's strongest architectural hypotheses.

### 8. Which future development objectives should be abandoned because they merely duplicate mature alternatives?
1. Building a multi-language CFG/dataflow/taint SAST compiler (mature in `cisco-mcp-scanner`).
2. Building 14-client workstation/WSL/OS-binary-signing discovery agents (mature in `snyk/agent-scan`, `mcpscc`, `mcpsec`).
3. Building a general-purpose YAML functional `tools/call` test runner (mature in `taurgis/mcp-aegis`).
4. Racing on raw lexical/YARA/Sigma rule counts or live protocol fuzzing (mature in `MCTS` and `cisco-mcp-scanner`).
5. Building online CVE feed syncers, CycloneDX SBOM pipelines, or proprietary SIEM dashboards (mature in `mcpradar` and `mcpsec`).

---

## 5. Campaign Deliverables Index

- [`docs/NAME_CLEARANCE.md`](NAME_CLEARANCE.md) — Stage A nomenclature & registry due diligence
- [`docs/REBRANDING.md`](REBRANDING.md) — Stage B migration record, compatibility, checksums & hosted verification
- [`docs/PRIOR_ART.md`](PRIOR_ART.md) — Stages C–D examined repositories, pinned commits, licenses & ecosystem references
- [`docs/COMPARATIVE_ANALYSIS.md`](COMPARATIVE_ANALYSIS.md) — Stages E–F 6-category capability matrix & subsystem architecture comparison
- [`docs/DIFFERENTIATION.md`](DIFFERENTIATION.md) — Stage H 13-hypothesis differentiation classification
- [`docs/DEVELOPMENT_PROVENANCE.md`](DEVELOPMENT_PROVENANCE.md) — Stage G preserved chronologies & similarity review
- [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md) — Stage I controlled future benchmark protocol
- [`docs/STRATEGIC_RECOMMENDATION.md`](STRATEGIC_RECOMMENDATION.md) — Stage H strategic evaluation (Directions A–E)
- [`docs/CAMPAIGN_001_REVIEW.md`](CAMPAIGN_001_REVIEW.md) — Section 15 final handoff & strategic verdict
