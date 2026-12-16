# Independent Development & Provenance Review

**Campaign:** `CAPISPECT-001` (Stage G)  
**Review Date:** `2026-12-16`  
**Objective:** Record Capispect's preserved development chronology alongside the publicly observable chronologies of the 7 inspected MCP security repositories, and classify technical similarities accurately without unsupported claims of intellectual priority, novelty, or copying.

---

## 1. Chronological Record (Verified from Public Git Histories)

> **Epistemic Caveat:** Git commit timestamps reflect local committer/author clocks and repository initialization events; they do not by themselves conclusively prove intellectual priority, earliest ideation date, or independent authorship. All dates below are reported strictly as observable repository facts as of `2026-12-16`.

### 1.1 Comparison Corpus Chronology (Earliest Root Commit to Examined `HEAD`)

| Project | Repository | GitHub Created | Earliest Root Commit | Latest Tag / Release | Examined `HEAD` |
|---|---|---|---|---|---|
| **Snyk Agent Scan** (orig. `invariantlabs-ai/mcp-scan`) | `snyk/agent-scan` | `2025-04-07` | `d90cdb7497` (`2025-04-10`) — *initial release* | `v0.7.4` (`2026-12-10`) | `154947d6cd` (`2026-12-11`) |
| **MCP Aegis** | `taurgis/mcp-aegis` | `2025-09-05` | `b596406652` (`2025-09-05`) — *Initial commit* | `v1.0.18` (`2025-09-22`) | `3d18308450` (`2026-11-30`) |
| **Cisco MCP Scanner** | `cisco-ai-defense/mcp-scanner` | `2025-09-24` | `f0e0a09575` (`2025-09-23`) — *Initial commit of mcp-scanner* | `4.8.9` (`2026-12-15`) | `2c9f29a226` (`2026-12-15`) |
| **MSCC (`mcpscc`)** | `gensecaihq/mcpscc` | `2025-12-02` | `fe53bca1f6` (`2025-12-05`) — *Initial release: MSCC v0.1.0* | `v0.3.1` (`2026-08-09`) | `c71ecf04e6` (`2026-08-09`) |
| **MCPSec Audit** | `pfrederiksen/mcpsec` | `2026-03-06` | `b2c9e1ef26` (`2026-03-05`) — *initial MCPSec Audit scaffold* | `v1.3.0` (`2026-11-04`) | `fbc96bc5c2` (`2026-12-15`) |
| **MCPRadar** | `yatuk/mcpradar` | `2026-05-25` | `1eaed07d5c` (`2026-05-25`) — *Initial commit: MCPRadar v0.1.0* | `v1.0.0-rc4` (pkg `1.1.0-rc1`) | `7f9e610f19` (`2026-12-02`) |
| **MCTS** | `MCP-Audit/MCTS` | `2026-06-03` | `e817760ecc` (`2026-06-03`) — *Initial commit* | `v0.1.4` (`2026-06-11`) | `a058130e56` (`2026-06-18`) |

### 1.2 Capispect Preserved Chronology (`ParkerFoundry/capispect`, formerly `inquisitor-mcp`)

All 7 comparison repositories **predate Capispect's initial commit (`2026-12-15`)** by 6 to 20 months. Capispect's preserved Git history records its phased engineering progression without squashing or backdating:

| Commit | Date (Local `-07:00`) | Tag | Milestone |
|---|---|---|---|
| `2ec2e32` | `2026-12-15 15:27` | — | Phase I: Core evidence models, offline & approved local discovery, normalizer, deterministic rule engine (`IQ-001`–`IQ-010`), baselines, regression diff, JSON/HTML/terminal reports |
| `7ea411c` | `2026-12-15 15:38` | — | Phase II: SARIF 2.1.0, client config audit, cross-server fleet analysis, Streamable HTTP/OAuth discovery, benchmark suite |
| `39271aa` | `2026-12-15 15:54` | — | Phase III: Python AST source audit, offline supply-chain audit, policy export, triage interface, opt-in behavioral verification |
| `92ebf76` | `2026-12-15 16:04` | — | Phase IV: Rule refinements, 20-case holdout eval, history timeline, TypeScript source audit, JSON Schemas, CI/SARIF workflows |
| `bb208de` | `2026-12-15 16:09` | `research-phase-v-baseline` | Phase V: SSRF guards, Windows encoding safety, CI benchmark gate, 48-test verification |
| `6a50517` | `2026-12-15 16:28` | `research-phase-vi-fortification` | Phase VI: Experimental isolated container runner, DNS SSRF guard, resource limits, secret redaction, threat model matrix |
| `cfc37ee` | `2026-12-15 16:34` | `research-phase-vii-calibration` | Phase VII: Empirical calibration, frozen 24-case holdout with Wilson CIs, pinned third-party offline audit |
| `88f6f20` | `2026-12-15 16:40` | `research-phase-viii-convergence` | Phase VIII: Role- and policy-aware composite capability graph, graph regression diffing, SVG visualization |
| `36a095d` | `2026-12-15 16:44` | `research-phase-ix-vigilance` | Phase IX: Baseline authenticity governance, freshness/rollback chains, scoped expiring suppressions, 5-state coverage-aware gates |
| `43e979a` | `2026-12-15 16:48` | `v0.5.0rc1` | Phase X: Initial release candidate, flagship Meridian Helpdesk demo, docs |
| `cb8a1b4` | `2026-12-15 18:39` | `v0.5.0rc2` | Consecration: MIT license, socket-bound IP-pinned SSRF, unauthenticated OAuth discovery, defense-in-depth hardening |
| `44d1c61` | `2026-12-15 23:52` | `v0.5.0rc3` | Cross-platform LF determinism, SARIF URI normalization (`37c8060`), initial public release |
| `07d77c4` | `2026-12-16 00:28` | `v0.6.0rc1` | `CAPISPECT-001` Stage B: In-place rebrand & namespace migration to `Capispect` (`ParkerFoundry/capispect`) |

### 1.3 Prior-Art Awareness During Initial Development

Capispect's early `docs/RESEARCH.md` (created in Phase I, `2ec2e32`) explicitly referenced official MCP specifications, OWASP MCP guidance, Cisco MCP Scanner, and Snyk Agent Scan (`invariantlabs-ai/mcp-scan`), while **not** yet having performed source-level reconnaissance of `mcpscc`, `MCTS`, `mcpsec`, `mcpradar`, or `mcp-aegis`. Those five projects were first inspected at source level during `CAPISPECT-001` (`2026-12-16`) after initial public release—precisely why **Section 6 of `AGENTS.md` (Standing Phase Zero Doctrine)** was established to mandate registry and ecosystem reconnaissance prior to future public extensions or projects.

---

## 2. Classification of Observed Technical Similarities

Inspecting source code across all 8 codebases (Capispect + 7 comparison targets) reveals clear structural convergence alongside genuinely divergent implementations:

| Similarity Category | Observed Examples Across Corpus | Assessment |
|---|---|---|
| **Common Security Principles** | Treating tool descriptions as untrusted prompt-injection surfaces; avoiding implicit `tools/call` during discovery; redacting credentials; blocking SSRF to cloud metadata (`169.254.169.254`); failing CI on incomplete scans (`Capispect`, `MCPRadar`, `MCTS`, `Cisco`, `MCPSec`, `Snyk`). | Expected convergence on foundational application-security and OWASP MCP Top 10 principles. |
| **Standard Protocol Implementations** | Using official `mcp` Python SDK `stdio_client`/`streamable_http_client` to call `initialize`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`; parsing RFC 9728 `/.well-known/oauth-protected-resource`; emitting OASIS SARIF 2.1.0 (`Capispect`, `MCPRadar`, `MCTS`, `Cisco`, `Snyk`, `MCPSec`). | Dictated directly by the MCP specification, RFC 9728/8414, and OASIS SARIF 2.1.0. |
| **Common Software Engineering Patterns** | Python `src/` layout with Hatchling, Pydantic v2 models, Ruff, strict `mypy`, pytest, canonical JSON (`sort_keys=True`) + SHA-256 hashing (`Capispect`, `MCPRadar`, `MCTS`, `MSCC`). | Standard modern Python security-tooling stack. |
| **Similar Independently Implemented Features** | Scoped expiring YAML/JSON suppressions (`Capispect` & `MCPRadar`); dial-time IP-pinned SSRF guards (`Capispect` in Python httpx transport & `MCPSec` in Go `DialContext`); Docker/Podman `--network none --cap-drop ALL --read-only` container runner definitions (`Capispect`, `MCPRadar`, `Cisco`); client JSON config auditing for Claude/Cursor/VS Code (`Capispect`, `MSCC`, `MCPSec`, `MCPRadar`, `MCTS`, `Snyk`, `Cisco`). | Independently engineered solutions converging on well-known security patterns (e.g., CIS Docker hardening flags, standard dial-time IP pinning, standard exception-expiration governance). |
| **Substantially Different Architectural Designs Behind Similar Terminology** | **Capability graphs / attack paths:** Capispect (role/trust-domain/policy-aware BFS + `graph compare`) vs. MSCC (3-way Cartesian product over config package catalog) vs. MCPRadar (primitive `"string"->"string"` JSON Schema type graph) vs. MCTS (5-layer graph with 12 YAML templates and hardcoded tool names). **Baselines:** Capispect (external digest anchor + freshness/rollback chains) vs. MCPRadar (Ed25519 signed SQLite snapshots) vs. MCPSec (HMAC-SHA256 config hash) vs. MCTS (unsigned tool desc/schema hash). | Despite overlapping vocabulary, internal data models, algorithms, and security guarantees differ fundamentally across projects. |
| **Distinctive Algorithmic or Unexpected Literal Source-Code Similarities** | **None identified.** | Direct inspection across all 7 cloned repositories revealed zero unexpected literal code overlap, shared helper implementations, or copied rule catalogs between Capispect and any inspected repository. |

---

## 3. Provenance Integrity Statement & Evidentiary Limits

1. **Zero Imported Competitor Code:** No code, rule files, YARA/Sigma signatures, fixtures, or schemas from any of the 7 inspected repositories were copied, adapted, or added to Capispect during `CAPISPECT-001`. All clones were kept strictly in an isolated external scratch directory and deleted after analysis.
2. **No Unsupported Novelty or Priority Claims:** Because all 7 comparison repositories were initialized before Capispect (`2025-04` to `2026-06` vs. `2026-12`), Capispect makes **no claim of temporal priority** over deterministic MCP scanning, toxic-flow modeling, snapshot hashing, expiring suppressions, or SARIF reporting. Capispect's technical case rests solely on its concrete architectural design and trade-offs documented in [`docs/DIFFERENTIATION.md`](DIFFERENTIATION.md).
3. **Human & Agent-Assisted Engineering Provenance:** Capispect was developed under human architectural direction, research design, technical decision authority, and validation oversight with AI-assisted implementation, as documented in project history and ADR records (`docs/DECISIONS.md`).
4. **Limits of Available Evidence:** Provenance verification covered the 7 cloned open-source repositories at their pinned commits. Closed-source cloud backends (`snyk/agent-scan` API, Cisco AI Defense API) and uninspected secondary repositories (`docs/PRIOR_ART.md` §3) cannot be audited at source level.
