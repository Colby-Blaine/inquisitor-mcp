# Source-Level Comparative Technical Analysis

**Campaign:** `CAPISPECT-001` & `CAPISPECT-002` (9-Repository Source-Level Architecture Comparison)  
**Examination Date:** `2026-12-16`  
**Capispect Baseline:** `CAPISPECT-002` (`22` schemas, Ed25519 signing, external evidence ingestion, counterfactual simulation)  
**Comparison Corpus:** 9 source-inspected public repositories pinned to exact commit SHAs (see [`docs/PRIOR_ART.md`](PRIOR_ART.md)).

> **Methodological Note:** All classifications below are derived exclusively from **static source-code inspection** of architectural capabilities at pinned commits—not executed reproductions and not README claims. This document compares implemented security architectures at a high level and makes no vulnerability disclosures regarding third-party tools. No third-party code was executed during this analysis.

---

## 1. Classification Legend

- **Implemented (`Impl`)**: Working, tested implementation verified in source code.
- **Partially implemented (`Partial`)**: Narrow scope, heuristic/stubbed core, missing major advertised paths, or confirmed functional bugs limiting scope.
- **Experimental (`Exp`)**: Implemented behind explicit opt-in or explicitly marked experimental/unverified in current environment.
- **External integration (`Ext`)**: Capability depends on an external cloud API, LLM provider, or external CLI tool.
- **Documented/unverified (`Doc-only`)**: Claimed in docs or scaffolded without wired execution.
- **Not identified (`None`)**: Not located within the examined source tree at the pinned commit.
- **Not applicable (`N/A`)**: Outside the tool's stated category (e.g., functional test runner `mcp-aegis`).

---

## 2. Six-Category Assessment Capability Matrix

### 2.1 Protocol Assessment

| Capability | Capispect (`0.6.0rc1`) | MSCC (`c71ecf0`) | MCTS (`a058130`) | MCPSec (`fbc96bc`) | MCPRadar (`7f9e610`) | Cisco (`2c9f29a`) | Snyk (`154947d`) | MCP Aegis (`3d18308`) |
|---|---|---|---|---|---|---|---|---|
| Offline evidence snapshot assessment | **Impl** (`offline.py`) | Partial (manifest/config only) | **Impl** (`static_json.py`; omits `capability`) | Partial (config/DXT only) | Partial (`policy check` on reports; no snapshot->RuleEngine) | **Impl** (`static` subcommand) | None (`inspect` collects only) | N/A |
| Stdio MCP capability enumeration | **Impl** (approved targets, MCP SDK) | Partial (raw JSON-RPC, no pagination) | **Impl** (MCP SDK; also calls `resources/read`) | None | **Impl** (MCP SDK; bounded 50-page pagination) | **Impl** (MCP SDK v2/v1) | **Impl** (MCP SDK + consent) | Partial (custom framing, `initialized` bug, FIFO pairing) |
| Streamable HTTP / SSE discovery | **Impl** (Streamable HTTP) | None | **Impl** (SSE + Streamable HTTP) | **Impl** (Streamable HTTP JSON/SSE, paginated) | **Impl** (HTTP/SSE + exp `2026-07-28` stateless) | **Impl** (HTTP/SSE + proxy relay) | **Impl** (6-step HTTP/SSE fallback) | None |
| OAuth metadata discovery / auth | **Impl** (RFC 9728/8414 metadata; bearer isolated) | None (detects opaque Claude cache only) | Partial (`client_credentials` token fetch; static OAuth config audit) | Partial (env bearer token; static OAuth config checks) | **Impl** (RFC 9728/8414 metadata; no client auth flow) | **Impl** (full OAuth/Bearer/API-key client auth) | Partial (pre-provisioned token file) | None |
| JSON Schema validation & constraint depth | **Impl** (`jsonschema` + CS-001/CS-002 property analysis) | Partial (`maxLength` + `eval(` in default only) | Partial (heuristic schema poisoning; no `jsonschema`) | Partial (checks `inputSchema` presence only) | **Impl** (bounded Schema 2020-12 walker, R109/R113/R114) | Partial (bounded `$ref` URI check MCPS-011; readiness heuristics) | Ext (remote Snyk backend) | N/A |
| Tool annotations analysis (`readOnlyHint`, etc.) | **Impl** (`CS-004` consistency checks) | None | **Impl** (`annotation_honesty.py`) | None | Partial (R105 scope mismatch) | Partial (readiness heuristics) | Ext | N/A |
| Resources, templates & prompts assessment | **Impl** (all 4 list calls) | Partial (omits `resources/templates/list`) | Partial (omits templates; calls `resources/read`) | Partial (omits templates) | **Impl** (all 4 list calls) | **Impl** (all 4 + `prompts/get` + `resources/read`) | **Impl** (all 4 list calls) | Partial (`tools/list` + raw `sendMessage`) |
| Partial / unavailable evidence handling | **Impl** (explicit `indeterminate` + coverage states) | Partial (warns on opaque remote connectors) | Partial (`discovery_warnings` + `--strict-live`) | **Impl** (`MCP08-201..203` + refuses config over-claiming) | **Impl** (`surface_status` + `incomplete` flag) | **Impl** (`SAFE`/`UNSAFE`/`UNKNOWN` + `CoverageLimitExceeded`) | **Impl** (`X001`–`X009` error codes) | N/A |

### 2.2 Security Detection

| Capability | Capispect | MSCC | MCTS | MCPSec | MCPRadar | Cisco | Snyk | MCP Aegis |
|---|---|---|---|---|---|---|---|---|
| Prompt-injection / tool-poisoning indicators | **Impl** (`CS-003` lexical + Unicode/bidi) | **Impl** (64 regex + 23 YARA + skill prose) | **Impl** (regex + 29 Sigma + 10 YARA + opt-in LLM) | Partial (10 substrings; `"[INST]"` casing bug) | **Impl** (R101–R104, R109) | **Impl** (Unicode-deobfuscating YARA + API/LLM) | **Ext** (remote Snyk API only) | None |
| Cross-server tool shadowing / collisions | **Impl** (`CS-101`–`CS-104`) | None | Partial (single-server/heuristic text check) | Partial (intra-server dupes only) | **Impl** (C001 exact, C002 fuzzy similarity) | None (single-tool text label only) | None (removed in v0.6) | None |
| Annotation inconsistencies | **Impl** (`CS-004`) | None | **Impl** (`annotation_honesty.py`) | None | Partial (R105) | Partial (readiness) | Ext | None |
| Sensitive data & credential detection | **Impl** (`CS-006`, `CS-201`, `CS-304`, `CS-502`) | **Impl** (regex + YARA) | **Impl** (`data_leakage.py` + opt-in embeddings) | **Impl** (`MCP01-101..105` + YAML) | **Impl** (R106 regex + Shannon entropy) | Partial (YARA `credential_harvesting`) | **Ext** (local redaction; remote risk scoring) | None |
| Client configuration inspection | **Impl** (`CS-201`–`CS-204`, standard configs) | **Impl** (13+ clients + DXT + skills/memory) | **Impl** (`mcp_config_audit.py` + `inventory`) | **Impl** (14+ clients + DXT + shadow allowlist) | **Impl** (`M001`–`M007`, 8+ client paths + Claude hooks) | **Impl** (`config`, `known-configs`) | **Impl** (14+ clients, WSL, multi-user, VS Code JS extraction) | None |
| Source-level static analysis | Partial (Python AST `CS-301`–`CS-305` + TS/JS lexical) | Partial (6-lang regex; no AST) | Partial (Python AST taint; shallow TS/Go/Rust regex; opt-in Semgrep) | Partial (4 conservative regexes) | Partial (Python AST `S001`–`S011` + JS regex / opt-in Semgrep) | **Impl** (Python AST + 10-lang tree-sitter CFG/dataflow/taint; verdict requires **Ext** LLM) | None (VS Code JS config extraction only) | None |
| Dependency & supply-chain analysis | **Impl** (offline lockfile/manifest `CS-401`–`CS-404`) | Partial (unpinned `npx`/`uvx` in configs; skips lockfiles) | **Impl** (unpinned manifests/Docker + opt-in `pip-audit`/`npm audit`/VT + `vet`) | Partial (unpinned `npx`/`uvx`/Docker/git in configs) | **Impl** (lockfiles + OSV.dev CVEs + CycloneDX SBOM + typosquat + safe archive fetch) | **Impl** (Docker `pypi-scan`/`npm-scan` + `pip-audit` + VirusTotal) | Partial (binary codesign/Authenticode + remote skill deps) | None |
| Behavioral verification / fuzzing | **Exp** (explicit opt-in contract probes `CS-501`–`CS-503`) | None | Partial (`FuzzRunner` real; `probe/behavioral.py` & `jailbreak.py` synthetic stubs) | None | Partial (`ReadOnlyProber` invokes read-like tools; silently enabled by `--sandbox`) | **Ext** (code-vs-desc LLM alignment, not live `tools/call`) | None | **Impl** (functional QA `tools/call`, not security) |

### 2.3 Composite Capability Intelligence

| Capability | Capispect | MSCC | MCTS | MCPSec | MCPRadar | Cisco | Snyk | MCP Aegis |
|---|---|---|---|---|---|---|---|---|
| Cross-server capability graph representation | **Impl** (typed nodes/edges in `graph/models.py`) | Partial (flat `ServerNode` list; no edges; 3-way Cartesian product) | **Impl** (5 layers, 8 node kinds, 11 edge kinds; hardcoded tool names) | None | Partial (`AttackGraphNode`/`Edge` matching primitive schema types) | None | None (per-server component flags via cloud API) | None |
| Agent-role modeling (`DeploymentContext`) | **Impl** (explicit agent roles & server bindings) | None | None | None | None | None | None | None |
| Trust-domain modeling | **Impl** (explicit trust domains & boundary crossings) | Partial (grouped by config file only) | Partial (4 static node trust levels; no custom zones) | None | None | None | None | None |
| Organizational policy context in graph | **Impl** (`destination_policies` classifies/downgrades egress paths as `mitigated_by_policy:*`; exec paths currently unconstrained) | Partial (post-hoc max score / forbid auto-approved) | None (post-scan numeric CI gates only) | None | None | None | None | None |
| Potential information-flow / execution-authority paths | **Impl** (bounded fixed-pattern role-scoped path composition) | Partial (3-tuple `source -> sensitive -> egress` from config catalog) | Partial (12 YAML templates + all-pairs heuristic `INVOKES` edges) | None | Partial (BFS over `"string"->"string"` type matches; empty without `outputSchema`) | None | None | None |
| Uncertain relationship representation | **Impl** (`GraphEdge.is_uncertain`, `unknown_relationships`, `missing_evidence`) | Partial (`confidence=0.4` heuristic flag; excluded from score) | Partial (edge `confidence`/`evidence_strength`; no missing-evidence edges) | None | None | None | None | None |
| Graph-based regression detection (`graph compare`) | **Impl** (`graph/regression.py`; separate CLI from `capispect gate`) | None | None | None | None | None | None | None |
| Evidence-linked graph explanations | **Impl** (edge/path evidence links + SVG) | Partial (single formatted path string) | Partial (returns canned static template text) | None | Partial (rule/path list + DOT with escaping bug) | None | None | None |

### 2.4 Continuous Assurance & Governance

| Capability | Capispect | MSCC | MCTS | MCPSec | MCPRadar | Cisco | Snyk | MCP Aegis |
|---|---|---|---|---|---|---|---|---|
| Deterministic security snapshots & fingerprints | **Impl** (canonical JSON + SHA-256 across full surface + findings) | Partial (`spec_hash` omits `env`, `autoApprove`, live tools) | Partial (hashes tool desc+schema only; omits prompts/resources/graph) | **Impl** (canonical JSON SHA-256 over config servers; omits live tools) | **Impl** (SQLite + canonical JSON SHA-256 + Ed25519) | None | None (`Storage.py` deleted in `79334d0`) | None |
| Structural & finding regression detection | **Impl** (added/removed/modified tools, schemas, annotations, findings, graphs) | Partial (added/removed/modified server specs & files only) | Partial (modified/removed tools only; **silently ignores added tools**) | Partial (added/removed/modified config server hash only) | **Impl** (`Differ`: cosmetic/behavioral/security + surface degradation) | None | None | Manual tests only |
| Baseline authenticity / trust anchor | **Impl** (external expected SHA-256 digest + approval metadata) | None | None | **Impl** (fail-closed HMAC-SHA256 via env key) | **Impl** (asymmetric Ed25519 signed envelopes) | None | None | None |
| Baseline freshness & rollback resistance | **Partial** (`max_baseline_age_days` opt-in; `baseline_sequence >= min_sequence` + recorded `supersedes_baseline_fingerprint`; requires external digest or elevated `min_sequence` against rollback) | None | None | None (explicitly noted in `roadmap.md`) | Partial (semver rollback rule R110; no signed chain/expiry) | None | None | None |
| Scoped, expiring finding suppressions | **Impl** (per-rule/target/finding, rationale, approver, expiry, visible in output) | Partial (inline `mscc:ignore` in static engine only; no expiry) | None (`--ignore-issues-codes` unimplemented) | Partial (global rule-ID `--ignore`; no scope/expiry) | **Impl** (YAML `rule_id`, glob `target`, `expires`, `owner`, `justification`; fail on expired) | None | Partial (`--ci --ignore-risks`; global, no expiry) | None |
| Coverage-aware incomplete-assessment gates | **Impl** (5-state `GateState`: `passed`=0, `failed`=1, `invalid`=2, `operational_error`=3, `incomplete`=4) | Partial (exit 2 on scan error) | Partial (`--strict-live`/`--strict-discovery` CLI only) | Partial (`MCP08-201..203` findings) | **Impl** (`require_complete_scan: true` + SARIF `executionSuccessful`) | Partial (tri-state `UNKNOWN` + `CoverageLimitExceeded`) | Partial (rich exit codes `10–49` for operational errors) | None |
| Reusable CI/CD security gate workflow | **Impl** (`.github/workflows/capispect-security-gate.yml` + SARIF) | Partial (CLI exit codes) | **Impl** (`action/action.yml` + SARIF) | **Impl** (checksum-verified `action.yml` + SARIF) | **Impl** (CLI policy gate + SARIF) | Partial (CLI exit codes) | Partial (`--ci` flag; requires Snyk cloud + `--dangerously-run-mcp-servers`) | Partial (exit 0/1) |

### 2.5 Operational Security & Scanner Self-Protection

| Capability | Capispect | MSCC | MCTS | MCPSec | MCPRadar | Cisco | Snyk | MCP Aegis |
|---|---|---|---|---|---|---|---|---|
| 100% offline core (no mandatory LLM / cloud API) | **Impl** | **Impl** | **Impl** (LLM/cloud opt-in) | **Impl** | **Impl** (OSV/registry opt-in) | Partial (YARA/readiness offline; API/LLM/behavioral require cloud/LLM) | **None** (100% cloud-dependent for security risks) | **Impl** (no security engine) |
| Sanitized child env on local stdio | **Impl** (strict allowlist stripping host secrets) | None (default subprocess env) | None (default subprocess env) | N/A (no stdio execution) | Partial (container strips env; host mode uses SDK defaults) | None (default subprocess env) | Partial (passes `server_config.env`; skips stdio by default in unattended mode) | None (default subprocess env) |
| Explicit approved-target manifest for local exec | **Impl** | None | None (consent flag only) | N/A | Partial (`--sandbox` or `--allow-host-exec` opt-in) | None | Partial (interactive y/n consent or `--dangerously-run-mcp-servers`) | Explicit single config |
| Container / sandbox isolation | **Impl** (live-verified Podman 5.8 / cgroupv2 runner + interactive `discover --require-isolation` stdio-over-container bridging; fail-closed without runtime) | None | None | N/A | **Impl** (digest-pinned `--network none` Docker/Podman + plugin worker) | **Impl** (hardened Docker for `pypi-scan`/`npm-scan` only; none for `stdio`) | None | None |
| SSRF controls & DNS destination binding | **Impl** (socket/transport IP pinning + redirect disabled + no ambient proxy) | None | None (HTTP client without IP-pinning guard) | **Impl** (`DialContext` IP pinning + redirect re-validation) | Partial (DNS validation + redirect checks without socket IP pinning) | Partial (IP validation on package downloads) | Partial (blocks link-local/metadata; allows private; documents DNS TOCTOU) | N/A |
| Resource-consumption limits | **Impl** (JSON size/depth, inventory caps, hardcoded schema depths, subprocess timeouts; no cursor pagination yet) | Partial (10 MB file cap, timeouts) | Partial (500 KB file, 100 KB resource, API rate/concurrency limits) | **Impl** (10 MB config, 1 MB YAML, 4 MB HTTP, 100 pages) | **Impl** (schema walker 32d/10k nodes/0.1s, 50 pages, zip-bomb checks) | **Impl** (`CoverageLimitExceeded` budgets, 5k schema nodes) | Partial (skill/JS/remote-discovery caps) | Partial (timeouts only; unbounded stdout/stderr buffer) |
| Centralized secret redaction across reports | **Impl** (canary-tested across terminal, assessment/fleet/config/history HTML, graph SVG/HTML, assessment & comparison SARIF; raw JSON evidence bundles kept intact for fidelity) | Partial (prefix masking in static/context analyzers) | Partial (`$HOME` path redaction & config key-names) | Partial (built-in checks omit raw secret values) | None (raw match details stored in structured findings) | Partial (docker debug log redaction) | **Impl** (`detect-secrets` multi-pass redaction on scan uploads) | None |
| Report rendering safety (HTML/SVG/terminal) | **Impl** (zero-JS HTML/SVG escaping + terminal ANSI sanitization) | Partial (HTML escaped in static reports; local dashboard UI uses client-side templates) | Partial (Jinja autoescape + client-side `escapeHtml`) | **Impl** (strips control chars in terminal; no HTML) | Partial (CEF escaping; GraphViz DOT export; no HTML) | **Impl** (strong terminal control-char escaping; no HTML) | **Impl** (Rich `Text`/`escape`; no HTML) | Console/JSON only |

### 2.6 Engineering, Packaging & Research Methodology

| Capability | Capispect | MSCC | MCTS | MCPSec | MCPRadar | Cisco | Snyk | MCP Aegis |
|---|---|---|---|---|---|---|---|---|
| Reporting formats | Terminal, JSON, HTML, SVG, SARIF 2.1.0 | Terminal, JSON, SARIF, MD, HTML, SVG badge, PDF | Terminal, JSON, SARIF 2.1.0, HTML+Chart.js+SVG, MD | Terminal, OCSF 2001 JSON, SARIF 2.1.0, Splunk HEC | Terminal, JSON, SARIF 2.1.0, CEF, CycloneDX 1.7 SBOM, DOT | Terminal, JSON (`raw`/`summary`/`table`) | Terminal, JSON | Console, JSON |
| Exported versioned JSON Schemas | **Impl** (16 `capispect.*.v1.schema.json`) | None | None | Partial (OCSF schema documented) | Partial (versioned report JSON; no standalone schemas) | None | Partial (versioned Pydantic API models) | None |
| Automated tests & CI strictness | 73 tests, Ruff, strict `mypy`, Win+Linux CI | 128 tests, Ruff, Linux CI (no mypy in CI) | 765 tests, 70% cov gate, CodeQL | 52 Go tests `-race`, `golangci-lint`, Splunk contract test | 52 test files, strict `mypy`, 80% cov gate, 3-OS CI, MCP conformance | 99 test files, Ubuntu CI, CodeQL (non-strict mypy) | 50 test files (36.4k LOC), 6-platform CI, PyInstaller tests | 51 test files (18k LOC), Node 18/20/22 CI |
| Reproducible benchmarks / held-out corpus | **Impl** (frozen 24-case holdout w/ CIs + 7-scenario graph eval + pinned 3rd-party offline corpus) | None committed (claims 20-config/370-skill offline runs) | Partial (104 regression fixtures; 11-server internal scoring corpus) | None | Partial (instance-level calibration harness; rc4 snapshot mostly 1 demo server) | Partial (141-file malicious behavioral corpus + determinism bench; 3 benign controls) | None (proprietary backend) | None |

### 2.7 Expanded Phase I Additions (`MCP-Lattice` & `AgentShield`)

Two additional repositories identified during ecosystem reconnaissance were cloned and audited at source level in `CAPISPECT-002` Phase I:

| Dimension | `panavinsingh/MCP-Lattice` (`e9e4bace6c`, Go) | `affaan-m/agentshield` (`b0891303bd`, TS, v1.6.0) |
|---|---|---|
| **Protocol & Collection** | Stdio-only custom JSON-RPC (`tools/list`, `resources/list`); HTTP transport unwired (`http.go:40-44,99-103`); no `prompts`/annotations/pagination; 5 IDE config parsers | **Zero live MCP protocol client** (`docs/BENCHMARK.md:32`); deep static multi-harness discovery (17 file types across 12+ coding-agent harnesses + hook script resolution) |
| **Detection Rules** | 34 YAML templates (6 dead `tools/call` templates; 11 regex-on-command `connection` templates); L2 semantic is a TF-IDF keyword fallback (`layer2_semantic.go:15-16`) | **268 built-in rules** across 15 modules (49 strong static MCP config/remote/OAuth/bridge rules in `src/rules/mcp*.ts`) + external packs + `runtimeConfidence` context + opt-in Anthropic LLM modes |
| **Capability Graph** | **Flat capability-pair matcher:** unanchored `strings.Contains` into 12-cap enum + 11 hardcoded pairs (`layer3_capability.go`); generated `edges` never read by any detector; `TraceDataFlows()` dead code; zero roles/domains/policy/diff | **None** (5-line regex proximity taint + single-file static config shadowing only) |
| **Baselines & Governance** | None (CLI exits `0` even on `CRITICAL` findings) | Finding-level SHA-256 baselines, **expiring policy exceptions** (`active`/`expiring_soon`/`expired`), 6 policy packs + promotion, redacted SHA-256 evidence packs, multi-repo fleet triage, 32-output GitHub Action; no cryptographic signing or MCP tool-definition baselines |
| **Operational Security Posture** | Live stdio config discovery without container sandboxing, env allowlist, or SSRF guard | Strong static safety, zero-JS HTML escaping, and evidence redaction; optional `--sandbox` hook runner sanitizes env at host-process level without OS container isolation |
| **Tests & Maturity** | 8 `*_test.go` files (0 graph/scanner tests) | **84 Vitest test files**, 22-config regression corpus, real-repo FP audit, candid `docs/BENCHMARK.md` |

---

## 3. Subsystem-Level Architectural Comparisons (Stage F)

### 3.1 Capability Graph Semantics

Five inspected repositories implement or advertise cross-server or capability-chain reasoning: **Capispect**, **MSCC**, **MCTS**, **MCPRadar**, and **MCP-Lattice**. Inspecting their source code proves that identical marketing vocabulary ("capability graph", "attack paths", "toxic flows") masks fundamentally different technical architectures (`MCP-Lattice`'s Layer 3 reduces to unanchored substring matching + 11 flat capability pairs with unused edges):

| Dimension | Capispect (`src/capispect/graph/`) | MSCC (`src/mscc/composition/`) | MCTS (`src/mcts/scoring/attack_graph*.py`) | MCPRadar (`src/mcpradar/analyzer/context.py`) |
|---|---|---|---|---|
| **Underlying Structure** | Explicit typed directed graph (`GraphNode`, `GraphEdge`, `PotentialFlowPath`; 8 emitted node kinds, 6 emitted edge kinds) | **No graph/edges**: flat `ServerNode` list with 3-way Cartesian product (`paths.py:65-72`) | Explicit 5-layer directed graph (`8` node kinds, `11` edge kinds) | Directed tool graph (`AttackGraphNode`, `AttackGraphEdge`) |
| **Inputs** | Normalized MCP `EvidenceBundle`s (tools, schemas, annotations, resources) + explicit `DeploymentContext` | **Client config package names** + `SKILL.md`/memory files only (ignores `tools/list`!) | Static/live `MCPServerInfo` + analyzer findings + 15 edge producers | Live `tools/list` `inputSchema` & `outputSchema` + regex server classifiers |
| **Capability Inference** | Explicit deterministic capability tagging from normalized tool/resource/schema/annotation evidence | 100-entry hardcoded package-name substring catalog (`catalog.py`) + 3 regex fallbacks (`0.4` conf) | 5 coarse regex booleans + reference-server tool-name heuristics (`attack_graph_producers.py`) | Primitive JSON Schema type intersection (`output_schema & input_schema`) + regex keyword sets |
| **Role & Trust-Domain Modeling** | **First-class**: agent roles bound to server subsets, explicit trust domains, `trust_domains_crossed` path tracking | None (only groups by client config file) | Static 4-level `TrustLevel` enum; zero agent roles or custom trust zones | None |
| **Policy Context** | **First-class**: `destination_policies` with deterministic precedence (`deny > require_mediation > allow`) applied to egress & execution-surface paths | Post-hoc `max_exposure_score` / `forbid_auto_approved_paths` | None (`GUARDS` edges not evaluated by template matcher) | None |
| **Reachability & Path Semantics** | Oracle-verified bounded fixed-pattern role-scoped path composition (`analyzer.py`) | Multiplies 3 catalog dials × `approval_multiplier` (`1.0`/`0.55`/`0.3`) | Bounded DFS matching 12 YAML subsequence templates + heuristic `INVOKES` edges | BFS (`max_depth=5`/`3`) over primitive type matches (`"string"->"string"` dense when `outputSchema` present, empty when absent) |
| **Graph Regression Diffing** | **Implemented** (`capispect graph compare`: paths, policy-weakening escalations, destinations, sources, exec surfaces, trust crossings, assumptions) + `capispect simulate` | None | None | None |
| **Explanations** | Evidence-linked per-edge & per-path rationale + SVG | Single arrow string (`a -> b -> c`) | Static `explanation_steps` from YAML templates | Path string + GraphViz DOT export |

**Architectural Verdict:** Capispect's role-, trust-domain-, and policy-context-aware composite capability graph with structural graph regression diffing is **genuinely distinct** in the examined corpus. It is not merely renamed terminology for MSCC's config-catalog Cartesian product, MCPRadar's primitive JSON-type graph, or MCTS's template-matched single-server attack graph.

### 3.2 Baseline, Authenticity & Continuous Governance Semantics

| Dimension | Capispect | MCPRadar | MCPSec | MSCC | MCTS |
|---|---|---|---|---|---|
| **What Is Baselined** | Full normalized `EvidenceBundle` (server info, caps, tools, schemas, annotations, resources, prompts) + findings | SQLite `ScanReport` + `Fingerprint` + signed snapshot envelope | Local config `MCPServer` struct JSON (excludes live `active` tools) | Config `{command, args, url}` + skill/memory file SHA-256 (excludes `env`, `autoApprove`, live tools) | Tool `{description, input_schema}` only (excludes prompts, resources, graph, findings) |
| **Authenticity & Trust Anchor** | External SHA-256 digest + optional domain-separated **Ed25519 signature** (`TrustRootConfig`) + bound approval metadata | **Asymmetric Ed25519 signature** (`snapshot/signing.py`, `--public-key`) | **Symmetric HMAC-SHA256** (`MCPSEC_BASELINE_KEY`, fail-closed) | None | None |
| **Self-Approval Prevention** | Candidate PR cannot pass external digest or `TrustRootConfig` Ed25519 signature check | Enforced when `--public-key` is externally pinned | Enforced when `MCPSEC_BASELINE_KEY` is an external CI secret | None | None |
| **Freshness & Rollback** | Opt-in `max_age_days`, envelope `expires_at`, `<=300s` clock-skew check, and TUF-inspired external `TrustedBaselineState` (`latest_sequence` + `supersedes_baseline_fingerprint` chaining) | Semver rollback rule `R110`; no signed age/chain expiry | None (acknowledged in `docs/roadmap.md:22`) | None | None |
| **Regression Coverage** | Structural + finding regressions in `gate`; composite-graph & policy-weakening regressions in `graph compare` & `simulate` | Structural + finding + `surface_status` degradation (`Differ`; not wired to `policy check`) | Added/removed/modified config server hash only | Added/removed/modified config spec or file hash | Modified/removed tools only (`metadata_diff.py`) |
| **Suppression Governance** | Scoped (`rule_id`, component/finding), rationale, approver, expiry, visible (never marked resolved) | Scoped YAML (`rule_id`, glob `target`, `expires`, `owner`, `justification`); expired triggers policy failure | Global rule-ID `--ignore` (no scope/expiry) | Inline `mscc:ignore` in static analyzer only | None |
| **Incomplete Assessment Outcome** | Distinct `GateState.INCOMPLETE` (`incomplete`, exit `4`) | `require_complete_scan: true` fails policy + SARIF `executionSuccessful=false` | Emits `MCP08-201..203` findings | Exit code 2 on scan error | CLI `--strict-live`/`--strict-discovery` (exit 2; not in YAML policy) |

**Architectural Verdict:** **MCPRadar** and **Capispect** are the two strongest deterministic continuous-assurance designs in the corpus, with complementary strengths: MCPRadar holds a genuine advantage in **asymmetric Ed25519 snapshot signing**, while Capispect uniquely integrates **external trust-anchor digest binding + freshness/rollback chains + structural/finding/graph regression diffing + scoped expiring suppressions + a unified 5-state coverage-aware gate**.

### 3.3 Detection Methodology Comparison

- **Pure Deterministic Offline Engines:** Capispect (30 rules + Python AST/JS lexical + offline supply chain), MCPRadar (R001/R101–R114 + S001–S011 + M001–M007 + C001–C007 + D001/T001), MCPSec (13 Go checks + 10 YAML rules + 4 source regexes), and MSCC (64 regex + 5 prose + 23 YARA).
- **Hybrid Deterministic + Opt-In External/LLM Engines:** MCTS (36+ default deterministic + Sigma/YARA/fuzz + opt-in LLM/Semgrep/VT) and Cisco MCP Scanner (YARA/Readiness/Protocol/Schema offline/local + default Cisco API + LLM-as-a-judge + compiler-grade 10-language static extraction feeding an LLM alignment verdict + FP-only LLM `MetaAnalyzer`).
- **Cloud-Only Detection Engine:** Snyk Agent Scan (`v0.7.4`) performs 0% security detection locally; all vulnerability scoring is remote and closed-source.
- **Depth vs. Breadth Observation:** Cisco's 10-language tree-sitter CFG/dataflow/taint/interprocedural layer (`static_analysis/`) is by far the deepest static code analyzer in the ecosystem—even though its final alignment verdict depends on an LLM. MCTS has the broadest lexical/technique catalog (79 techniques, 104 regression fixtures). Neither automatically translates into higher precision or lower operational risk without epistemic restraint and scanner self-protection.

### 3.4 Epistemic and Evidence Models

| Project | Epistemic Model Observed in Source | Comparison to Capispect |
|---|---|---|
| **Capispect** | Explicit 4-state `EpistemicClass` (`confirmed_violation`, `suspected_weakness`, `informational`, `indeterminate`) orthogonal to severity, confidence, and coverage; explicit `GateState.INCOMPLETE` (exit `4`). | Baseline reference. |
| **MCTS** | **Closest peer on epistemic discipline**: Findings Trust Layer (`finding_kind`: `security`/`hygiene`/`coverage`; `evidence_strength`: `weak`/`moderate`/`strong`/`verified`; `rule_stability`; `display_severity` capping for unproven overlaps) + v2 uncertainty intervals. **Undermined by** synthetic "live" probe stubs (`behavioral.py`/`jailbreak.py`) that get boosted to `validated`/`live_probe`. | Comparable sophistication on post-hoc trust gating, but weakened by synthetic probe elevation and lack of explicit `indeterminate` finding state. |
| **Cisco MCP Scanner** | Explicit tri-state `is_safe: True | False | None` (`SAFE`/`UNSAFE`/`UNKNOWN`) + hard `CoverageLimitExceeded` preventing silent truncation + `ProtocolAnalyzer` omitting unprovable checks. | Strong operational honesty on scan completeness, though no distinction between confirmed violation vs suspected weakness per finding. |
| **MCPSec** | Strong informal epistemic restraint: explicitly refuses to flag missing `auth`/`logging`/`rateLimit` from client configs (`auth.go:17-19`), emits `MCP08-201..203` on catalog unavailability, labels lexical source hits as review candidates (`source.go:64`). | Aligned philosophy, expressed informally in rule design rather than as a formal typed finding classification. |
| **MCPRadar** | Strong coverage honesty (`surface_status` + `incomplete` + `require_complete_scan`), rule calibration discipline (`>=3` TP & `>=3` hard-negative requirement), but findings themselves lack a formal `confirmed` vs `suspected` vs `indeterminate` epistemic taxonomy. | Comparable coverage discipline; less granular finding-level epistemology. |
| **MSCC & Snyk** | Severity/confidence or opaque `0..1000` risk scores; operational errors separated in Snyk (`X001`–`X009`), absent as structured states in MSCC. | Conventional risk-score models. |

**Architectural Verdict:** Capispect's epistemic rigor is **unusually strict and consistent**—not wholly unheard of (MCTS's Trust Layer, Cisco's tri-state `UNKNOWN`, MCPSec's config restraint, and MCPRadar's `surface_status` reflect a maturing industry consensus), but Capispect is the most consistent about combining formal 4-state finding classifications, explicit coverage gaps, zero fabricated live probes, and deterministic reproducibility across the entire pipeline.

---

## 4. Competitor Strengths vs. Capispect Strengths (Candid Summary)

### Where Competing Projects Are Clearly Stronger Than Capispect
1. **Static Program Analysis Depth (`cisco-mcp-scanner`):** 10-language tree-sitter CFG, forward dataflow, taint tracking, interprocedural call graphs, and cross-file analysis far surpass Capispect's lightweight Python AST + JS/TS lexical checks.
2. **Workstation, Skill, Memory & Binary Discovery (`snyk/agent-scan`, `mcpscc`, `mcpsec`):** 13–14 client auto-discoverers across OSes/WSL, `SKILL.md` / `CLAUDE.md` / `AGENTS.md` scanning, VS Code JS extension extraction, and macOS `codesign` / Windows Authenticode binary identity verification.
3. **Asymmetric Signing, Live Supply-Chain & Verified Sandboxing (`mcpradar`):** Ed25519 snapshot signing, OSV.dev CVE matching, CycloneDX 1.7 SBOM, non-installing zip-bomb-safe archive fetcher, and verified Docker/Podman sandboxing (Capispect's container runner remains experimental/unverified on this host).
4. **Threat Rule Breadth & Unicode De-Obfuscation (`MCTS`, `cisco-mcp-scanner`):** 79 techniques / 29 Sigma / 10 YARA / live protocol fuzzing (`MCTS`) and Unicode Variation-Selector / Sneaky-Bits / Unicode-Tag / homoglyph YARA decoding (`cisco`).
5. **Enterprise SIEM & Zero-Dependency Binary (`mcpsec`):** Single Go binary with 3 dependencies, OCSF 2001 JSON, Splunk HEC + contract-tested Splunk app.
6. **General-Purpose Functional MCP Testing (`mcp-aegis`):** Expressive 35-matcher YAML + JS developer QA harness (complementary domain).

### Where Capispect Is Demonstrably Stronger (Source-Verified)
1. **Role-, Trust-Domain-, and Policy-Aware Composite Capability Graph, Graph Regression Diffing & Counterfactual Simulation:** Models deployment roles, trust boundaries, deterministic policy precedence (`deny > require_mediation > allow`), uncertain relationships, structural graph regression diffing (`graph compare`), and isolated pre-merge counterfactual simulation (`simulate`).
2. **End-to-End Defense-in-Depth Scanner Self-Protection:** Simultaneously enforces socket-bound IP-pinned SSRF protection, sanitized stdio child environments, approved-target manifests, centralized canary-tested secret redaction across derived reports (terminal, HTML, SVG, SARIF), and zero-JS HTML/SVG escaping.
3. **Unified Offline-First Continuous Assurance Pipeline:** Integrates offline normalized `EvidenceBundle`s, optional Ed25519 signatures + TUF-inspired `TrustedBaselineState` rollback resistance, scoped expiring suppressions, `22` exported Draft 2020-12 JSON Schemas, external SARIF/scanner evidence correlation, and a 5-state coverage-aware CI gate.
4. **Reproducible Held-Out & Oracle-Verified Evaluation Methodology:** Committed, digest-pinned holdout and W5–W7 calibration corpora with Wilson confidence intervals, Hypothesis property invariants, parser fuzzing, and an independent exhaustive reference graph oracle.

---

## 5. Uncertain Findings & Comparative Limitations

1. **No Executed Comparative Benchmarks:** No competitor code was executed on this host (`DEFERRED_NO_HOST_ISOLATION`). Detection precision, recall, runtime latency, and memory overhead across tools remain **unverified empirically** (see [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md) and [`docs/EMPIRICAL_COMPARISON.md`](EMPIRICAL_COMPARISON.md)).
2. **Opaque Cloud Backends:** Snyk Agent Scan's backend (`api.snyk.io`) and Cisco AI Defense's cloud inspect endpoint are closed-source; their internal detection logic cannot be audited from client source code.
3. **Point-in-Time Snapshot (`2026-12-16`):** Active repositories release frequently; all architectural notes reflect the pinned commits recorded in [`docs/PRIOR_ART.md`](PRIOR_ART.md).
4. **Remaining Secondary Ecosystem Projects:** Projects listed in [`docs/PRIOR_ART.md`](PRIOR_ART.md) §3 were noted via metadata only and were not cloned or audited at source level.
