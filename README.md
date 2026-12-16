# Capispect (`v0.8.0`)

*Formerly **INQUISITOR** — renamed in `v0.6.0rc1` to avoid existing package namespace conflicts (see [Rebranding & Migration Guide](docs/REBRANDING.md)).*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![Status: Experimental Release Candidate](https://img.shields.io/badge/status-experimental%20RC-orange.svg)](#operational-support-matrix)

**Deterministic, offline-first security assurance for analyzing MCP deployment capabilities, detecting authority and policy regressions, correlating security evidence, and evaluating proposed infrastructure changes.**

Capispect is an open-source, deterministic, zero-LLM security assessment and continuous assurance framework for **Model Context Protocol (MCP)** servers and multi-server agent deployments. It inventories exposed MCP capabilities, evaluates metadata, configs, static source, and dependencies against 30 auditable rules, models role-, trust-domain-, and policy-aware composite capability graphs, verifies optional Ed25519-signed baselines and TUF-inspired rollback state, ingests and correlates external SARIF/scanner evidence, simulates proposed deployment changes counterfactually (`capispect simulate`), synthesizes minimal-disruption remediation plans (`capispect synthesize`), and exports reproducible Terminal, JSON, zero-JS HTML/SVG, SARIF 2.1.0, and `24` Draft 2020-12 JSON Schema artifacts.

> **Release Scope Notice:** Capispect `v0.8.0` is an **open-source security assessment and assurance instrument** (MIT License), not production-certified enterprise software. Core assessment runs 100% locally and deterministically without an LLM, GPU, or paid inference provider. Absence of findings never proves an MCP server is secure, a matching baseline fingerprint certifies representation equality rather than unchanged server code, modeled capability graph paths establish *potential reachability under explicit assumptions*—not observed data disclosure—and synthesized policies remain advisory candidates until enforced by an external gateway or MCP host.

---

## Why MCP Infrastructure Security Matters

MCP servers expose local filesystems, internal APIs, databases, and external messaging surfaces directly to AI agents. Assessing servers in isolation—or delegating security verdicts solely to non-deterministic LLM prompts—creates recurring blind spots:
- Tool descriptions, schemas, and annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) are **untrusted server assertions**, not verified controls.
- Individually reasonable servers (e.g., an internal HR document reader and an external partner mailer) can compose into unintended authority paths when mounted into the same agent role.
- Server definitions and schemas drift silently across versions unless pinned to trustworthy, externally authenticated baselines.

---

## Principal Capabilities

- **30 Deterministic Security Rules (`CS-001`–`CS-503`):** Protocol/schema conformance, permissive inputs, prompt-injection & Unicode indicators, annotation contradictions, high-risk sinks, sensitive data, cross-server fleet shadowing (`CS-101`–`CS-104`), offline MCP client JSONC configs (`CS-201`–`CS-204`), zero-execution Python AST & TypeScript/JS source analysis (`CS-301`–`CS-305`), offline supply-chain auditing (`CS-401`–`CS-404`), and double-opt-in behavioral verification (`CS-501`–`CS-503`).
- **Role- & Policy-Aware Composite Capability Graphs (`capispect graph`):** Models servers, tools, resources, agent roles, data sources, destinations, execution surfaces, and trust domains with oracle-verified bounded path composition, deterministic policy precedence (`deny > require_mediation > allow`), policy-weakening regression diffing, and static zero-JS SVG/HTML diagrams.
- **Counterfactual Simulation & Two-Tier Advisory Policy Synthesis (`capispect simulate`, `capispect synthesize`):** Evaluates hypothetical deployment proposals (server additions/removals, role-binding edits, `split_role`, trust-domain shifts, policy changes) on isolated copies before merge, and synthesizes ranked Pareto-optimal remediation plans via built-in exact Weighted Hitting Set or optional `[synthesis]` Z3 MaxSAT with native UNSAT cores—closed-loop verified through `capispect simulate` while preserving declared `required_workflows`.
- **Cryptographic & Coverage-Aware Governance (`capispect baseline`, `capispect gate`):** Supports external SHA-256 digest anchoring, optional domain-separated **Ed25519** signatures (`TrustRootConfig`), TUF-inspired external rollback/freshness state (`TrustedBaselineState`), scoped expiring suppressions, and five structured `GateState` outcomes (`passed`=0, `failed`=1, `invalid`=2, `operational_error`=3, `incomplete`=4).
- **External Evidence Ingestion & Correlation (`capispect ingest`, `capispect correlate`):** Ingests untrusted SARIF 2.1.0, MCPRadar JSON, Cisco MCP Scanner JSON, and MCP Aegis JSON into versioned contracts with strict epistemic and trust boundaries (imported findings remain unverified and never override policies or approvals).
- **Hardened Self-Protection & Interoperability Contracts:** Socket-bound DNS-resolution SSRF protection, sanitized stdio child environments, iterative JSON depth/size limits, centralized canary-tested pattern redaction, ANSI terminal sanitization, zero-JS CSP HTML/SVG rendering, and `24` exported Draft 2020-12 JSON Schemas in `schemas/`.

---

## Operational Support Matrix (`v0.8.0`)

| Operational Mode | Release Status | Notes |
|---|---|---|
| **Offline assessment & synthesis** (`scan`, `audit-config`, `audit-source`, `audit-deps`, `graph`, `simulate`, `synthesize`, `gate`) | **Supported & verified** | Default mode; zero target execution, zero network I/O |
| **Trusted local discovery** (`discover` on `stdio` approved targets) | **Supported (explicit manifest)** | Allowlisted sanitized env, `shell=False`, read-only `list_*` only (never `tools/call`); subprocess is **not** a sandbox |
| **Approved remote discovery** (`discover` on Streamable HTTP + OAuth) | **Supported (socket-bound SSRF guard)** | HTTPS default, `follow_redirects=False`, `trust_env=False`, `retries=0`, single-resolution IP socket binding, unauthenticated bounded OAuth probes |
| **Isolated container execution** (`discover --require-isolation`, `isolated_container`) | **Supported (live-verified on Podman 5.8 / Linux cgroupv2)** | `--network=none`, `--read-only`, `--user=65534:65534`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, kernel OOM/PID limits, immediate `kill`+`rm -f` teardown; fails closed when runtime or delegated cgroupv2 is unavailable |
| **Arbitrary untrusted server execution** | **Unsupported** | Refused by design; manifest allowlist required |
| **Unrestricted scanning of unrelated infrastructure** | **Unsupported / out of scope** | Never supported |

---

## Installation (Python 3.12+)

From source checkout or downloaded GitHub Release wheel (or `pip install capispect` once published via OIDC):

```bash
python -m venv .venv
.venv/bin/pip install .
# Optional Tier-2 Z3 MaxSAT solver for `capispect synthesize --solver z3_maxsat`:
.venv/bin/pip install ".[synthesis]"
# Or for development & tests:
.venv/bin/pip install -e ".[dev]"

capispect --version
```

---

## 30-Second Quickstart & Flagship Demonstration

```bash
# 1. Assess an offline MCP snapshot against all built-in rules
capispect scan --snapshot fixtures/snapshots/reference-b.json

# 2. Synthesize ranked, closed-loop verified remediation proposals
capispect synthesize \
  --baselines fixtures/snapshots/reference-b.json \
  --emit-proposal top_plan.json

# 3. Independently simulate the synthesized proposal before merge
capispect simulate \
  --baselines fixtures/snapshots/reference-b.json \
  --changes top_plan.json --fail-on-regression
```

Reproduce the complete **Meridian Helpdesk MCP** end-to-end narrative in a single command (approved baseline -> passing gate -> regressed update -> structural diff + HTML + SARIF -> composite capability graph regression -> gate rejection -> remediation -> inline SVG history trend):

```powershell
.\.venv\Scripts\python.exe scripts/run_demo.py
```

Observed results on the controlled Meridian Helpdesk fixtures (`v0.6.0rc1`, MCP protocol `2025-11-25`):

| Stage | Observed Findings / Changes | Gate Outcome | Representative Artifacts (`examples/`) |
|---|---|---|---|
| **Reference A (`v1.0.0` Approved Baseline)** | `0` findings, `seq=1` approved | **PASSED** (`exit 0`) | `baseline-reference-a.json`, `gate-reference-a-pass.json` |
| **Reference B (`v1.4.0` Security Regression)** | `17` findings (`7` High, `6` Med, `4` Low), `29` structural diffs | **FAILED** (`exit 1`) | `assessment-reference-b.html`, `regression-a-to-b.html`, `assessment-reference-b.sarif.json`, `gate-reference-b-fail.json` |
| **Composite Capability Graph (A -> B + Mailer)** | `+2` newly modeled HIGH potential egress paths | Regression (`HIGH`) | `meridian-capability-graph.html`, `meridian-capability-graph.json` |
| **Reference C (`v1.5.0` Remediated)** | `1` Low residual finding (`-17` resolved) | **PASSED** (`exit 0`) | `assessment-reference-c.html`, `remediation-b-to-c.html`, `meridian-history.html` |
| **Partial Offline Fixture** | `3` explicit `indeterminate` conditions | Coverage gap surfaced | `assessment-partial-indeterminate.html` |

See [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) for all commands and exit codes (`0`, `1`, `2`, `3`, `4`).

---

## Architecture Overview

```mermaid
flowchart TD
    Target["MCP Infrastructure (Offline Snapshots / Configs / Source / Approved Targets)"]
    Target --> Assess["Assessment Engine (30 Rules, AST/TS, Supply Chain, Socket-Bound SSRF & Limits)"]
    Assess --> Norm["Canonical Normalization & SHA-256 Fingerprinting"]
    Norm --> Graph["Capability Intelligence (Role/Policy Graph, Counterfactual Simulation & Policy Synthesis)"]
    Norm --> Assurance["Assurance Engine (Ed25519 Baselines, Expiring Suppressions, 5-State Gate)"]
    Graph --> Assurance
    Assurance --> Reports["Analyst Interface (Terminal / JSON / Zero-JS HTML+SVG / SARIF 2.1.0 / 24 Schemas)"]
```

---

## Selected Experimental Results

Evaluated across strictly separated populations with sample sizes and 95% Wilson confidence intervals ([docs/EVALUATION.md](docs/EVALUATION.md), [docs/CAPABILITY_GRAPH.md](docs/CAPABILITY_GRAPH.md)):

- **Frozen 24-Case Held-Out Controlled Corpus (`SHA-256: be5dd4a52e13...`, zero post-run rule tuning):** `11/12` positive cases detected (`91.7%` recall, 95% CI `[64.6%, 98.5%]`), `0/10` false positives (`100%` precision, 95% CI `[74.1%, 100%]`), `F1 = 0.957`, `2/2` indeterminate cases detected, `100%` deterministic reproducibility (`1.80 ms` mean). *Small synthetic corpus results do not imply universal real-world detection.*
- **Exploratory Offline Audit of 8 Pinned Open-Source MCP Servers:** Audited strictly offline (`audit-source` + `audit-deps`, zero code execution), surfacing concrete real-world static gaps (indirect TypeScript tool registration and monorepo root lockfile placement). Exploratory findings are unlabeled and not claimed as confirmed vulnerabilities.
- **7-Scenario Controlled Composite Capability Graph Comparison:** Role- and policy-aware capability graphs achieved `TP=2/2`, `FP=0/3` vs. `TP=2/2`, `FP=2/3` for stateless flat fleet rules (`0.11–0.39 ms` per scenario).
- **Isolated Container Comparative Benchmark (W5–W7, 36 Cases, `SHA-256: 140b688c9529`):** Five pinned deterministic peers (`MCPRadar`, `MCPSec`, `MSCC`, `MCTS`, `MCP-Lattice`) were executed strictly inside hardened `--network=none` Podman 5.8.10 containers against synthetic fixtures (unsupported capabilities reported as `N/A`, never FN). On custom enterprise composite capability analysis (`W6`), Capispect achieved `F1 = 1.000` across `12/12` cases (with `2/2` uncertainty tracking) vs. `0.000–0.333` across peers ([docs/EMPIRICAL_COMPARISON.md](docs/EMPIRICAL_COMPARISON.md)).
- **Real-World Live Isolated Open-Source MCP Study (`19` Real Servers, `224` Tools — Official + Community Cohorts):** Live-discovered 8 official reference servers (`80` tools) and **11 independent community-authored PyPI/npm MCP servers** (`144` tools: `duckduckgo-mcp-server`, `excel-mcp-server`, `mcp-obsidian`, `mcp-pypi`, `mcp-shell-server`, `wikipedia-mcp`, `@wonderwhy-er/desktop-commander`, `@mauricio.wolff/mcp-obsidian`, `@cyanheads/arxiv-mcp-server`, `duckduckgo-websearch`, `mcp-server-commands`) strictly inside `--network=none` Podman containers (`0/224` `CS-003` false positives). Evaluated closed-loop Tier-1 & Tier-2 Z3 policy synthesis (`6/6` solver parity, `100%` closed-loop verified) alongside 4 isolated peers (`MCPRadar`, `MCTS`, `MSCC`, `MCP-Lattice`) on real community fleets, exposing real-world prose boilerplate inflation and domain-verb gaps ([docs/REAL_WORLD_STUDY.md](docs/REAL_WORLD_STUDY.md), [docs/TECHNICAL_ARTICLE.md](docs/TECHNICAL_ARTICLE.md)).

### Empirical Visuals

![Real-World Community MCP Fleet Study (11 Indie Servers, 144 Tools)](benchmarks/results/real_world_community_chart.svg)

![Isolated Podman W5-W7 Comparative Benchmark (5 Pinned Peers)](benchmarks/results/phase2_isolated_competitor_chart.svg)

---

## Security Limitations

- **Deterministic lexical ceiling:** Polite social-engineering prompt injection without trigger syntax remains a known false negative of `CS-003`.
- **Static analysis boundaries:** Indirect TypeScript handler registration (`0` handlers detected on 2 real TS repos) and monorepo root lockfile layouts remain known limitations.
- **Pattern-based secret redaction:** Centralized redaction catches common token formats (AWS, GitHub, API keys, PEM blocks, Bearer headers), but cannot guarantee removal of arbitrary unstructured confidential data; treat raw evidence bundles as sensitive.
- **Container isolation operational scope:** `capispect.execution.isolated_runner` and interactive stdio-over-container discovery (`capispect discover --require-isolation`) have been live-verified on Podman `5.8.10` / WSL2 Linux cgroupv2 (`tests/security/test_live_container_isolation.py`, verifying non-root UID `65534:65534`, host env/FS confinement, `--read-only`, `--network=none`, kernel OOM/PID limits, and immediate `kill`+`rm -f` descendant cleanup). Discovery fails closed whenever a container runtime is missing, unreachable, or lacks delegated cgroupv2 controllers (default rootless WSL2 without delegated cgroupv2 fails closed).

---

## Ecosystem Context & Prior Art

Capispect operates within a growing open-source MCP security ecosystem alongside established scanners and testing tools (including `mcpradar`, `mcpsec`, `MCTS`, `mcpscc`, `cisco-ai-defense/mcp-scanner`, `snyk/agent-scan`, and functional test harnesses such as `mcp-aegis`). Capispect focuses specifically on **offline-first, deployment-aware composite capability graphs, structural graph regression detection, and continuous assurance governance** backed by versioned JSON Schema contracts—intended to run standalone on MCP metadata/snapshots or complement deeper multi-language SAST, workstation discovery, and functional testing tools. See [Prior Art](docs/PRIOR_ART.md), [Comparative Analysis](docs/COMPARATIVE_ANALYSIS.md), [Differentiation](docs/DIFFERENTIATION.md), and [Strategic Recommendation](docs/STRATEGIC_RECOMMENDATION.md) for source-level analysis.

---

## Documentation

- [CLI Reference](docs/CLI_REFERENCE.md) | [CI/CD Integration Guide](docs/CI_CD_GUIDE.md) | [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md)
- [Architecture](docs/ARCHITECTURE.md) | [Threat Model](docs/THREAT_MODEL.md) | [Rule Catalog (30 Rules)](docs/RULE_CATALOG.md) | [Capability Graph Guide](docs/CAPABILITY_GRAPH.md) | [Baseline Governance](docs/BASELINE_GOVERNANCE.md)
- [Empirical Evaluation](docs/EVALUATION.md) | [Experimental Methodology](docs/EXPERIMENTAL_METHODOLOGY.md) | [Empirical Comparison](docs/EMPIRICAL_COMPARISON.md) | [Real-World OSS Study](docs/REAL_WORLD_STUDY.md) | [Technical Article](docs/TECHNICAL_ARTICLE.md) | [Assurance Verification](docs/ASSURANCE_VERIFICATION.md)
- [Cryptographic Assurance](docs/CRYPTOGRAPHIC_ASSURANCE.md) | [External Evidence](docs/EXTERNAL_EVIDENCE.md) | [Counterfactual Analysis](docs/COUNTERFACTUAL_ANALYSIS.md) | [Policy Synthesis Research](docs/POLICY_SYNTHESIS_RESEARCH.md)
- [Prior Art (9 Repos)](docs/PRIOR_ART.md) | [Comparative Analysis](docs/COMPARATIVE_ANALYSIS.md) | [Differentiation](docs/DIFFERENTIATION.md) | [Research Landscape](docs/RESEARCH_LANDSCAPE.md) | [Development Provenance](docs/DEVELOPMENT_PROVENANCE.md) | [Comparative Benchmark Plan](docs/COMPARATIVE_BENCHMARK_PLAN.md) | [Strategic Recommendation](docs/STRATEGIC_RECOMMENDATION.md)
- [Licensing Review](docs/LICENSING_REVIEW.md) | [Rebranding & Migration](docs/REBRANDING.md) | [Name Clearance](docs/NAME_CLEARANCE.md) | [ADRs](docs/DECISIONS.md) | [Roadmap](docs/ROADMAP.md) | [Research Backlog](docs/RESEARCH_BACKLOG.md) | [Changelog](CHANGELOG.md)

## License

Released under the **MIT License** — see [LICENSE](LICENSE).
