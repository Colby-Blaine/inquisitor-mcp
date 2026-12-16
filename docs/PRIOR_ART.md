# MCP Security Ecosystem — Prior Art & Examined Repositories

**Campaign:** `CAPISPECT-001` (Stages C–E) & `CAPISPECT-002` (Phase I Expansion)  
**Examination Date:** `2026-12-16`  
**Inspection Methodology:** Read-only static source-code inspection in an isolated external workspace (`git clone --no-recurse-submodules` with hooks disabled). Zero third-party installation scripts, build hooks, test suites, or server executables were run. All third-party files were treated as untrusted research data.

---

## 1. Primary Source-Inspected Comparison Corpus (9 Repositories)

Every repository below was cloned read-only, pinned to its examined Git commit SHA, and inspected at the source-code level (not README-only).

| Group | Project | Repository | License | Lang | Created (GitHub) | Earliest Root Commit | Examined Commit (`HEAD`) | Latest Release / Tag | Commits | Stars (2026-12-16) |
|---|---|---|---|---|---|---|---|---|---:|---:|
| **A** | **MSCC (`mcpscc`)** | `https://github.com/gensecaihq/mcpscc` | Apache-2.0 | Python | `2025-12-02` | `fe53bca1f6` (`2025-12-05`) | `c71ecf04e6` (`2026-08-09`) | `v0.3.1` (`2026-08-09`; pkg `0.4.0`) | 11 | 8 |
| **A** | **MCTS** | `https://github.com/MCP-Audit/MCTS` | Apache-2.0 | Python | `2026-06-03` | `e817760ecc` (`2026-06-03`) | `a058130e56` (`2026-06-18`) | `v0.1.4` (`2026-06-11`) | 152 | 32 |
| **A** | **MCPSec Audit** | `https://github.com/pfrederiksen/mcpsec` | Apache-2.0 | Go | `2026-03-06` | `b2c9e1ef26` (`2026-03-05`) | `fbc96bc5c2` (`2026-12-15`) | `v1.3.0` (`2026-11-04`) | 25 | 4 |
| **A** | **MCP-Lattice** | `https://github.com/panavinsingh/MCP-Lattice` | Apache-2.0 | Go | `2026-03-19` | `a7c48a95a1` (`2026-03-19`) | `e9e4bace6c` (`2026-03-29`) | — | 17 | 9 |
| **B** | **MCPRadar** | `https://github.com/yatuk/mcpradar` | MIT | Python | `2026-05-25` | `1eaed07d5c` (`2026-05-25`) | `7f9e610f19` (`2026-12-02`) | `v1.0.0-rc4` tag (pkg `1.1.0-rc1`) | 176 | 4 |
| **B** | **Cisco MCP Scanner** | `https://github.com/cisco-ai-defense/mcp-scanner` | Apache-2.0 | Python | `2025-09-24` | `f0e0a09575` (`2025-09-23`) | `2c9f29a226` (`2026-12-15`) | `4.8.9` (`2026-12-15`) | 206 | 1,149 |
| **B** | **Snyk Agent Scan** | `https://github.com/snyk/agent-scan` | Apache-2.0 | Python | `2025-04-07` | `d90cdb7497` (`2025-04-10`) | `154947d6cd` (`2026-12-11`) | `v0.7.4` (`2026-12-10`) | 928 | 3,358 |
| **B** | **AgentShield (`ecc-agentshield`)** | `https://github.com/affaan-m/agentshield` | MIT | TypeScript | `2026-02-11` | `bb42845f70` (`2026-02-11`) | `b0891303bd` (`2026-12-14`) | `v1.6.0` | 221 | 1,533 |
| **C** | **MCP Aegis** | `https://github.com/taurgis/mcp-aegis` | MIT | JavaScript | `2025-09-05` | `b596406652` (`2025-09-05`) | `3d18308450` (`2026-11-30`) | `v1.0.18` (`2025-09-22`) | 233 | 0 |

---

## 2. Technical Objectives & Architectural Summaries

### Priority Group A — Closest Architectural Competitors

1. **MSCC (`gensecaihq/mcpscc` @ `c71ecf04e6`)**
   - *Documented objective:* Local-only security scanner for AI agents and MCP mapping how MCP servers, agent skills (`SKILL.md`), and persistent memory (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`) chain into toxic exposure paths, with drift detection, policy-as-code, and a local fleet dashboard.
   - *Verified source architecture:* Python CLI (`mscc`) combining 64 regex patterns (`src/mscc/scanner/static.py`), 5 skill/memory prose rules (`context.py`), 23 YARA rules (`yara_scanner.py`), raw stdio JSON-RPC live discovery (`mcp/client.py`), a 100-server hardcoded package catalog feeding a 3-way Cartesian-product exposure scorer (`composition/paths.py`), an unsigned JSON config/file lockfile (`integrity.py`), YAML policy checks (`policy.py`), and a SQLite fleet dashboard (`dashboard/`). Unwired FastAPI/PostgreSQL/Redis/Celery scaffolding exists in `api/` and `worker/`.

2. **MCTS (`MCP-Audit/MCTS` @ `a058130e56`)**
   - *Documented objective:* Local-first security scanner for MCP servers combining static multi-language discovery, live stdio/HTTP discovery, protocol fuzzing, attack-graph modeling, auditable v2 risk scores, and JSON/SARIF/HTML CI reporting with no mandatory cloud API.
   - *Verified source architecture:* Python alpha (`0.1.4`, `mcp-mcts`) implementing 36+ default analyzers across 79 `MCTS-T` techniques, 29 bundled Sigma rules (`sigma_metadata.py`), 10 YARA files, Python AST taint (`sast/python/taint.py`) plus shallow regex-assisted TS/Go/Rust checks, live `FuzzRunner` (`fuzz/runner.py`), Attack Graph v3 (`scoring/attack_graph*.py` with 12 YAML templates), Findings Trust Layer (`reporting/finding_validator.py`), multi-factor v2 risk scoring with uncertainty intervals (`scoring/engine_v2.py`, `uncertainty.py`), a FastMCP server (`mcts-mcp`), and a rich Chart.js + SVG HTML dashboard.

3. **MCPSec Audit (`pfrederiksen/mcpsec` @ `fbc96bc5c2`)**
   - *Documented objective:* Single-binary OWASP MCP Top 10:2025 beta security scanner for MCP client configs, DXT bundles, source directories, and remote Streamable HTTP MCP endpoints, targeting CI/CD and enterprise SIEM (OCSF/Splunk) ingestion.
   - *Verified source architecture:* Clean Go 1.25 CLI (`3` direct dependencies) with 13 structural Go checks (`internal/checks/`), 10 embedded Sigma-style YAML rules (`rules/*.yaml`), 4 conservative lexical source checks (`internal/scanner/source.go`), paginated Streamable HTTP live enumeration with `DialContext` IP-pinned SSRF protection (`internal/scanner/active.go`), fail-closed HMAC-SHA256 config baselines (`baseline.go`), duplicate-JSON-key rejection, and OCSF 2001 + SARIF 2.1.0 + Splunk HEC output with a contract-tested Splunk dashboard.

4. **MCP-Lattice (`panavinsingh/MCP-Lattice` @ `e9e4bace6c`)**
   - *Documented objective:* Go security scanner for MCP servers combining pattern, semantic, and capability-graph analysis to detect emergent cross-server risks.
   - *Verified source architecture:* Early Go 1.22 prototype (`3` direct dependencies, `8` test files) supporting live stdio `tools/list`/`resources/list` via custom JSON-RPC (`internal/connector/stdio.go`; HTTP transport unwired in `http.go:40-44,99-103`). Layer 2 (`layer2_semantic.go`) is a TF-IDF/keyword fallback rather than a transformer; Layer 3 (`layer3_capability.go`) runs unanchored `strings.Contains` matching into 12 capability strings and checks 11 hardcoded pairs without traversing its generated edges (`buildEdges()` is unused by detectors; `TraceDataFlows()` and `ScanOffline()` are dead code). No baselines, suppressions, or CI exit codes on findings.

### Priority Group B — Established & High-Overlap Security Assessment Tools

5. **MCPRadar (`yatuk/mcpradar` @ `7f9e610f19`)**
   - *Documented objective:* Deterministic MCP security scanner targeting tool poisoning, prompt injection, supply-chain attacks, schema/surface drift, cross-server context risks, and policy-gated CI/CD before AI agents execute tools.
   - *Verified source architecture:* Mature zero-LLM Python framework (`1.1.0-rc1`, 81 `.py` files, strict `mypy`, 80% coverage CI, `@modelcontextprotocol/conformance` tests) featuring metadata/schema rules (`R001`, `R101`–`R114`), Python AST + JS regex/Semgrep source rules (`S001`–`S011`), config checks (`M001`–`M007`), OSV.dev CVE matching + CycloneDX 1.7 SBOM + safe non-installing package fetcher (`fetch/fetcher.py`), digest-pinned `--network none` Docker/Podman sandboxing (`sandbox/container.py`), Ed25519 snapshot signing (`snapshot/signing.py`), YAML policy-as-code with expiring owner-attributed suppressions and `require_complete_scan` gating (`policy/engine.py`), SQLite history + `Differ`, and a primitive-type-matching cross-server attack graph (`analyzer/context.py`).

5. **Cisco MCP Scanner (`cisco-ai-defense/mcp-scanner` @ `2c9f29a226`)**
   - *Documented objective:* Enterprise multi-engine MCP security scanner combining YARA, Cisco AI Defense cloud inspection, LLM-as-a-judge, multi-language static/behavioral code alignment, VirusTotal file triage, readiness checks, and hardened package sandboxing.
   - *Verified source architecture:* Large Python CLI + FastAPI server (`v4.8.9`, 94 `.py` files) integrating MCP SDK v2 (`mcp>=2.0.0`), full OAuth/Bearer/API-key/proxy-relay auth, Unicode anti-evasion YARA (`yara_analyzer.py`), compiler-grade 10-language static analysis (Python AST + tree-sitter CFG, forward dataflow, taint, interprocedural call graphs, cross-file analysis in `static_analysis/` — whose outputs feed an LLM alignment judge), explicit `SAFE`/`UNSAFE`/`UNKNOWN` tri-state with `CoverageLimitExceeded` budgets, VirusTotal 3-tier triage, Docker-sandboxed PyPI/npm scanning, and a 141-file malicious behavioral evaluation suite.

7. **Snyk Agent Scan (`snyk/agent-scan` @ `154947d6cd`)**
   - *Documented objective:* Cross-platform security scanner and runtime guard installer for AI agents, MCP servers, and agent skills (evolved from `invariantlabs-ai/mcp-scan`).
   - *Verified source architecture:* Mature Python endpoint collector/redactor + Snyk cloud API client (`v0.7.4`, 59 src files / 18.4k LOC, 50 test files / 36.4k LOC). Performs best-in-class discovery across 14+ agents, WSL, multi-user profiles, plugins, skills, and VS Code JS extensions, verifies macOS `codesign` and Windows Authenticode signatures, applies `detect-secrets` multi-pass local redaction, and forwards sanitized payloads to Snyk's closed-source cloud backend (`api.snyk.io`) where **100% of security vulnerability detection occurs**. Legacy local rules and `Storage.py` pinning/rug-pull hashing were removed in commit `79334d0` (`2026-03-10`).

8. **AgentShield (`affaan-m/agentshield` @ `b0891303bd`, `ecc-agentshield` v1.6.0)**
   - *Documented objective:* Static security auditor, policy gate, and evidence-pack generator for AI coding-agent harnesses (Claude Code, Codex, Hermes, Cursor, Windsurf, Cline, Roo, Gemini, Copilot, VS Code, Zed) and static MCP server configurations.
   - *Verified source architecture:* Mature TypeScript/Node `>=20` CLI & GitHub Action (`84` Vitest test files, `268` built-in rules across 15 modules, including `49` static MCP config/remote/OAuth/bridge rules in `src/rules/mcp*.ts`), `runtimeConfidence` source-context classification, finding-level SHA-256 baselines, expiring policy exceptions (`src/policy/evaluate.ts`), redacted SHA-256 evidence packs, multi-repo fleet triage, and optional Anthropic LLM audit/injection modes. Explicitly performs **zero live MCP protocol inspection** (`docs/BENCHMARK.md:32`) and has **zero capability graph**.

### Priority Group C — Adjacent Testing Infrastructure

9. **MCP Aegis (`taurgis/mcp-aegis` @ `3d18308450`)**
   - *Documented objective:* Unified declarative YAML and programmatic JavaScript testing framework for MCP servers.
   - *Verified source architecture:* Pure Node.js ESM (`>=18`) black-box functional QA harness (`v1.0.18`, 62 src files, 51 test files) running over stdio with 35+ structured pattern matchers (`match:partial:`, `match:arrayElements:`, `match:crossField:`, numeric/date matchers) and LLM-friendly validation diagnostics. Contains **zero security rules** and actively executes `tools/call` against developer-owned servers; complementary to, rather than competitive with, a security assessment framework.

---

## 3. Additional Ecosystem Sightings (Metadata-Only Reconnaissance)

A targeted GitHub ecosystem scan on `2026-12-16` identified additional public MCP/agent security projects not cloned or source-inspected (note: `panavinsingh/MCP-Lattice` and `affaan-m/agentshield` were promoted into the source-inspected corpus above in `CAPISPECT-002` Phase I). Remaining sightings are recorded solely as metadata-only awareness references:

- **`riseandignite/mcp-shield`** (TypeScript, MIT, created `2025-04-15`, 555 stars): Early open-source MCP server security scanner.
- **`NVIDIA/SkillSpector`** (Python, Apache-2.0, created `2026-03-21`, 29,821 stars): AI agent skill security scanner.
- **`zakariaf/SecScanMCP`** (Python, AGPL-3.0, created `2025-07-27`, 5 stars): Multi-analyzer YARA MCP scanner.
- **`LakshyaPachisia12/MCPTrace`** (Rust, created `2026-08-21`, 1 star) & **`psandhir/horustrace`** (Python, Apache-2.0, created `2026-09-15`, 0 stars): Emerging capability/dataflow tracing projects.

For non-MCP adjacent security research (Cloud IAM formal verification, authorization/attack graphs, TUF/in-toto/SLSA/Sigstore, and policy synthesis), see [`docs/RESEARCH_LANDSCAPE.md`](RESEARCH_LANDSCAPE.md).

---

## 4. Standards & Foundational Research References

- **Model Context Protocol Specification:** `2025-06-18` and `2025-11-25` revisions (`https://modelcontextprotocol.io/specification`) — defines `initialize`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), Streamable HTTP, and RFC 9728 / OAuth 2.1 authorization metadata.
- **OWASP MCP Top 10:2025 (Beta) & OWASP MCP Security Cheat Sheet:** (`https://owasp.org/`) — defines `MCP01`–`MCP10` risk taxonomy (secret/token exposure, privilege escalation, tool poisoning, supply chain, command injection, intent hijacking, auth/transport, audit/logging, shadow MCP, context over-exposure).
- **OASIS SARIF 2.1.0:** Static Analysis Results Interchange Format (`https://docs.oasis-open.org/sarif/sarif/v2.1.0/`).
- **Prior Research on MCP Tool Poisoning, Shadowing & Rug Pulls:** Invariant Labs initial disclosures (`2025-04`) establishing tool description prompt injection, cross-server tool shadowing, and post-approval tool-definition rug pulls; subsequent academic and industry work on toxic agent flows combining untrusted data ingestion, sensitive data access, and external egress.
