# Changelog

All notable changes to Capispect (formerly INQUISITOR) are documented in this file.

## [0.8.0] — 2026-12-16 (Two-Tier Policy Synthesis, Community OSS Study & PyPI OIDC, Tag `v0.8.0`)

### Added
- **Two-Tier Advisory Policy Synthesis (`CAPISPECT-003`, `capispect synthesize`, `src/capispect/synthesis/`):**
  - **Tier 1 (`builtin_hitting_set`, zero external deps):** Exact MRV branch-and-bound Weighted Hitting Set returning a Pareto-optimal remediation frontier across `(disruption_cost, human_friction, change_count)` with minimal UNSAT-core conflict diagnostics.
  - **Tier 2 (`z3_maxsat`, optional `pip install 'capispect[synthesis]'`):** Weighted Partial MaxSAT via `z3.Optimize` with native Z3 `unsat_core()` extraction and exact optimal-cost parity with Tier 1.
  - **Closed-Loop Verification & Hard Workflow Preservation:** Every synthesized candidate `CounterfactualProposal` is independently verified via `simulate_counterfactual()`, preserves declared `DeploymentContext.required_workflows`, supports least-privilege `ChangeOperationType.SPLIT_ROLE`, refuses completeness on incomplete evidence (`INSUFFICIENT_COVERAGE`, exit `4`), and exports `24` Draft 2020-12 JSON Schemas (`capispect.synthesis_constraints/v1`, `capispect.synthesis_result/v1`).
- **`CS-003 v1.1.0` Deterministic Unicode De-Obfuscation (`src/capispect/rules/checks/cs003_prompt_injection.py`):** Added Variation-Selector smuggling detection (`U+E0100..U+E01EF` and dense `U+FE00..U+FE0F` runs while preserving normal emoji), Unicode Tag ASCII payload decoding (`U+E0020..U+E007E`), NFKC normalization, invisible/soft-hyphen stripping, and mixed-script Cyrillic/Greek homoglyph folding (`0/224` false positives across 19 real OSS servers).
- **Live Isolated 19-Server Real-World Open-Source MCP Study (`docs/REAL_WORLD_STUDY.md`, `docs/TECHNICAL_ARTICLE.md`):**
  - **Cohort 1 (8 Official Reference Servers, `80` Tools):** Exposed and closed a real synthetic-to-real lexical blind spot in `graph/builder.py` (calibrating uncertain local file/repo reads, URL-fetch/browser egress, and JS evaluation while keeping `0%` FP on benign utility fleets).
  - **Cohort 2 (11 Independent Community-Authored PyPI/npm Servers, `144` Tools):** Evaluated closed-loop `discover -> graph -> simulate -> synthesize` (`6/6` Tier-1/Z3 parity, `100%` closed-loop verified) alongside 4 isolated peers (`MCPRadar`, `MCTS`, `MSCC`, `MCP-Lattice`) on real community fleets (`benchmarks/run_community_mcp_study.py`).
- **PyPI OIDC Trusted Publishing Workflow (`.github/workflows/publish-pypi.yml`):** Least-privilege `workflow_dispatch` release pipeline for TestPyPI and PyPI via OIDC (`pypa/gh-action-pypi-publish@release/v1`) with pre-publish quality gates and `twine check --strict`.
- **Visual Showcase (`README.md`):** Embedded zero-JS SVG empirical comparison and real-world community fleet study charts directly on the repository landing page.

### Fixed
- **Closed-Loop Synthesis Multi-Change Interaction Filter (`src/capispect/synthesis/engine.py`):** Filtered out unverified candidate plans where combining `SPLIT_ROLE` and `REVOKE_TOOL_ACCESS` on the same server left a same-server path active in the newly created role—caught directly by closed-loop simulation during the community MCP study.

## [0.7.0rc1] — 2026-12-16 (Specialization, Live Container Isolation & Empirical Benchmark, Tag `v0.7.0rc1`)

### Added
- **Cryptographic Baseline Authenticity & Rollback Governance (`docs/CRYPTOGRAPHIC_ASSURANCE.md`):** Optional domain-separated Ed25519 baseline envelope signing (`capispect baseline keygen`, `sign`, `verify`, `TrustRootConfig`) alongside external SHA-256 digest anchoring and TUF-inspired external rollback/freshness state (`TrustedBaselineState`, `<=300s` clock-skew tolerance, `supersedes_baseline_fingerprint` chain checks).
- **External Evidence Ingestion & Correlation (`docs/EXTERNAL_EVIDENCE.md`):** Offline ingestion (`capispect ingest`) for OASIS SARIF 2.1.0, MCPRadar JSON, Cisco MCP Scanner JSON, and MCP Aegis JSON into versioned contracts with strict untrusted-evidence provenance, plus 6-relation cross-source correlation (`capispect correlate`).
- **Counterfactual Deployment Simulation (`capispect simulate`, `docs/COUNTERFACTUAL_ANALYSIS.md`):** Non-mutating before-merge simulation of server additions/removals, agent-role bindings, trust-domain changes, and destination/execution policy edits (`capispect.counterfactual_proposal/v1` -> `capispect.counterfactual_impact/v1`).
- **Interactive Stdio-over-Container MCP Discovery & Live Podman Verification (`src/capispect/collectors/mcp_discovery.py`, `src/capispect/execution/isolated_runner.py`, `tests/security/test_live_container_isolation.py`):** Wired `capispect discover --require-isolation` over hardened containers (`--network=none`, `--read-only`, `--user=65534:65534`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, zero host env passthrough) and live-verified all 9 isolation invariants on Podman `5.8.10` / WSL2 Linux cgroupv2.
- **Fortification & Formal Graph Verification (`docs/ASSURANCE_VERIFICATION.md`):** Added Hypothesis property-based invariants, bounded binary/text fuzzing, an independent exhaustive reference graph oracle (`tests/security/test_graph_oracle.py`), and `22` exported Draft 2020-12 JSON Schemas in `schemas/`.
- **Empirical Calibration & Isolated 5-Peer Container Benchmark (`docs/EMPIRICAL_COMPARISON.md`, `benchmarks/run_isolated_competitor_benchmark.py`):** Froze the 36-case W5/W6/W7 calibration suite (`140b688c9529`) and executed five pinned peers (`MCPRadar`, `MCPSec`, `MSCC`, `MCTS`, `MCP-Lattice`) inside hardened `--network=none` Podman containers alongside Capispect (`W6` F1 `1.000` across `12/12` cases vs. `0.000–0.333` across peers; unsupported capabilities separated as `N/A`, never FN).
- **Research & Policy Synthesis Foundations:** Expanded source-level prior art to 9 repositories (`docs/PRIOR_ART.md`, `docs/COMPARATIVE_ANALYSIS.md`), synthesized adjacent authorization/attack-graph literature (`docs/RESEARCH_LANDSCAPE.md`), and specified two-tier advisory policy synthesis (`docs/POLICY_SYNTHESIS_RESEARCH.md`).

### Fixed
- **Container Timeout Cleanup Race (`src/capispect/execution/isolated_runner.py`):** `force_remove_container()` now issues `kill` (immediate `SIGKILL`) before `rm -f` so timed-out containers and descendant processes cannot linger during Podman's default 10s `SIGTERM` grace period.
- **Async Timeout Unwrapping (`src/capispect/collectors/mcp_discovery.py`):** Recursively unwraps `TimeoutError` inside `anyio` `ExceptionGroup`s and triggers immediate container teardown before draining `stdio_client`.
- **Phase III Hardening Fixes:** Caught invalid UTF-8 binary snapshots cleanly (`InvalidSnapshotError`), wired centralized canary redaction into comparison SARIF and history HTML reports, enforced deterministic graph policy precedence (`deny > require_mediation > allow`) across both egress and execution surfaces, added policy-weakening graph regression detection, and tracked failed tool/resource collection surfaces in `CapabilityGraph.unknown_relationships`.
- **CI Maintenance:** Upgraded GitHub Actions workflows to `actions/checkout@v7` and `actions/setup-python@v7` (Node 24 native).

## [0.6.0rc1] — 2026-12-16 (Rebranding to Capispect, Tag `v0.6.0rc1`)

### Changed
- **Project Renamed (`INQUISITOR` -> `Capispect`):** Renamed the repository (`capispect`), Python distribution and import package (`capispect`), CLI executable (`capispect`), JSON Schema namespace (`capispect.*`), fingerprint algorithm identifier (`capispect-canonical-sha256-v1`), and security rule IDs (`IQ-001`..`IQ-503` -> `CS-001`..`CS-503`) to avoid existing package namespace conflicts (`inquisitor-mcp` on PyPI). See `docs/NAME_CLEARANCE.md` and `docs/REBRANDING.md`.
- **Legacy Compatibility (`src/capispect/compat.py`):** Added backward-compatible reading of legacy `inquisitor.*/v1` snapshots, baselines, reports, and `IQ-XXX` rule aliases in CLI/suppressions while preserving all historical Git commits, tags, frozen corpora, and benchmark results untouched.
- **No Rule Semantic Changes:** Underlying security check logic is unchanged; all 73 tests and historical benchmark metrics reproduce identically.

## [0.5.0rc3] — 2026-12-15 (Cross-Platform Hosted CI & Public Pre-Release, Tag `v0.5.0rc3`)

### Fixed
- **Cross-Platform Determinism (Windows/Linux CI):** Added `.gitattributes` (`eol=lf`), LF-normalized frozen holdout corpus SHA-256 verification (`tests/unit/test_phase7_calibration.py`, `benchmarks/run_phase7_calibration.py`), and explicit `newline="\n"` in `src/inquisitor/schemas/exporter.py` so exported JSON Schemas match byte-for-byte across Windows and Linux.
- **Repository Governance:** Added `.github/CODEOWNERS` covering workflows, `SECURITY.md`, `schemas/`, and `fixtures/configurations/`.

## [0.5.0rc2] — 2026-12-15 (INQUISITOR-003 Consecration — Experimental Release Candidate, Tag `v0.5.0rc2`)

### Changed & Fixed (Under Feature Freeze)
- **License Conversion (Authorized):** Converted INQUISITOR from provisional Apache-2.0 to the standard unmodified **MIT License** (`Copyright (c) 2026 Colby Parker`) in `LICENSE`, `pyproject.toml`, `README.md`, and documentation while preserving all third-party attributions (`docs/LICENSING_REVIEW.md`, ADR-015).
- **Socket-Bound DNS SSRF Defense (`src/inquisitor/collectors/network_guard.py`, `http_discovery.py`):** Fixed confirmed DNS-rebinding TOCTOU defect by introducing `ValidatedAsyncNetworkBackend`, resolving DNS once inside `connect_tcp`, rejecting multi-record responses containing any restricted IPv4/IPv6/IPv4-mapped IPv6 address, and binding TCP directly to the validated IP while preserving original-hostname TLS SNI and X.509 verification (`retries=0`, `trust_env=False`, `follow_redirects=False`).
- **OAuth Bearer Token Isolation & Bounded Reads (`src/inquisitor/collectors/http_discovery.py`):** Fixed confirmed token-exposure defect by executing `inspect_oauth_metadata()` through a dedicated unauthenticated `httpx.AsyncClient` with a `512 KiB` response size cap and iterative JSON depth validation.
- **Experimental Container Runner Restriction (`src/inquisitor/execution/isolated_runner.py`):** Restricted `run_bounded_isolated_command()` behind explicit `allow_experimental_unverified=False` default (Docker/Podman/WSL2 unavailable on validation host), added unique `--name` and forced `rm -f` cleanup on timeout, and added live discovery inventory limits in `mcp_discovery.py` and `http_discovery.py`.
- **Defense-in-Depth Redaction & Sanitization (`reporting/`, `graph/visualizer.py`, `cli/main.py`):** Closed literal secret leak in SARIF rule descriptors, applied `redact_sensitive_text()` across HTML, SVG, SARIF, and Terminal outputs, sanitized ANSI escapes on `gate`/`graph` terminal renderers, enforced bounded JSON depth on CLI loaders, and deduplicated graph regression node labels.
- **Release Verification:** Verified wheel + sdist build with SHA-256 checksums, 7-command clean-venv install, and `70` passing tests.

## [0.5.0rc1] — 2026-12-15 (Phase X Ascension — Public Release Candidate, Tag `v0.5.0rc1`)

### Added
- **Release Packaging & Clean Install Verification:** Bumped version to `0.5.0rc1`, refreshed `.venv` package metadata, and verified non-editable wheel (`inquisitor_mcp-0.5.0rc1-py3-none-any.whl`) installation and CLI execution inside a clean isolated virtualenv.
- **Single-Command Flagship Demonstration (`scripts/run_demo.py`):** Expanded to generate the full Meridian Helpdesk lifecycle (approved baseline, coverage-aware gate pass/fail/remediated JSONs, structural diff HTML/SARIF, composite capability graph HTML/SVG, advisory policy recommendations with graph controls, and assessment history SVG).
- **Public Documentation & Reviews:** Added `CONTRIBUTING.md`, `SECURITY.md`, `docs/CLI_REFERENCE.md`, `docs/CI_CD_GUIDE.md`, `docs/LICENSING_REVIEW.md`, updated `README.md`, `docs/ROADMAP.md`, and `docs/DECISIONS.md`.
- **Future Research:** Added prioritized post-release research backlog (`docs/RESEARCH_BACKLOG.md`).

## [0.5.0-dev] — 2026-12-15 (Phase IX Vigilance, Tag `research-phase-ix-vigilance`)

### Added
- **Baseline Lifecycle & Authenticity Governance (`src/inquisitor/baselines/governance.py`):** Distinguishes `candidate`, `approved`, `superseded`, and `invalid` baselines with monotonic sequencing (`baseline_sequence`), `policy_digest` binding, `approval_digest`, freshness checks (`max_age_days`), and external trust-anchor verification (`--expected-digest`) preventing PR self-approval.
- **Versioned Suppression Governance (`src/inquisitor/policies/suppressions.py`, `inquisitor.suppressions/v1`):** Requires exact `rule_id`, `target_id`, `component_name` (wildcards hard-rejected), justification, approver, and expiration; preserves suppressed findings explicitly as `suppressed_not_resolved` and fails on expired suppressions.
- **Coverage-Aware Continuous Security Gate (`src/inquisitor/gates/evaluator.py`, `inquisitor.gate_result/v1`):** Returns five distinct structured outcomes (`passed`=0, `failed`=1, `invalid`=2, `operational_error`=3, `incomplete`=4) so missing evidence or untrusted baselines never silently pass.
- **CLI & CI Hardening:** Added `inquisitor baseline approve`, `inquisitor baseline verify`, and `inquisitor gate`; hardened `.github/workflows/inquisitor-security-gate.yml` with `permissions: {}` top-level least privilege, env-var input hygiene, offline PR default, and documented external repo controls in `docs/BASELINE_GOVERNANCE.md`.

## [0.5.0-dev] — 2026-12-15 (Phase VIII Convergence, Tag `research-phase-viii-convergence`)

### Added
- **Composite Capability Graph Engine (`src/inquisitor/graph/`):** Versioned `inquisitor.capability_graph/v1` and `inquisitor.graph_diff/v1` contracts modeling servers, tools, resources, agent roles, data sources, destinations, execution surfaces, and trust domains with explicit evidence provenance, assumptions, and bounded limits (`max_graph_nodes`, `max_graph_edges`, `max_graph_path_depth`).
- **Role- & Policy-Aware Potential Flow Analysis (`analyzer.py`):** Distinguishes potential capability reachability from observed disclosure, respects `DeploymentContext.agent_roles` and `destination_policies`, and preserves ambiguous tools explicitly in `unknown_relationships`.
- **Graph-Based Composite Regression Detection (`regression.py`):** Detects newly introduced risky paths, newly reachable destinations, newly exposed sensitive sources, new execution surfaces, trust-domain crossings, and resolved paths.
- **Static Zero-JS SVG/HTML Visualizer (`visualizer.py`):** Renders strictly escaped layered capability topology diagrams with dashed uncertain edges and regression overlays (`examples/capability-graph-demo.html`).
- **CLI & Policy Export Integration:** Added `inquisitor graph build`, `inquisitor graph compare`, `inquisitor report` graph rendering, and advisory `graph_flow_recommendations` inside `inquisitor.policy_recommendation/v1`.
- **Comparative Fleet Evaluation (`benchmarks/graph_experiment.py`, `docs/CAPABILITY_GRAPH.md`):** Demonstrated `TP=2/2, FP=0/3` vs. `TP=2/2, FP=2/3` for stateless flat fleet rules across 7 controlled scenarios (`0.11–0.39 ms`).

## [0.5.0-dev] — 2026-12-15 (Phase VII Calibration, Tag `research-phase-vii-calibration`)

### Added
- **Frozen Final Held-Out Controlled Corpus (`benchmarks/final_holdout_corpus.json`):** 24-case frozen corpus (`be5dd4a52e13...`) covering clean tools, hard negatives, bounded admin/comms tools, metadata-observable vulnerabilities, and 2 explicit indeterminate-coverage cases (`Precision=1.000 [0.741, 1.000]`, `Recall=0.917 [0.646, 0.985]`, `FPR=0.000`, `2/2` indeterminate detection, zero post-run rule tuning).
- **Pinned Third-Party Open-Source Corpus Manifest (`benchmarks/third_party_manifest.json`):** 8 pinned public MCP servers (`modelcontextprotocol/servers` @ `172e0d52...`, `microsoft/playwright-mcp` @ `5b6f4fc2...`) audited strictly offline (`audit-source` + `audit-deps`), surfacing real-world monorepo lockfile and indirect TS handler discovery gaps.
- **Empirical Calibration Runner (`benchmarks/run_phase7_calibration.py`):** Computes exact counts/denominators, 95% Wilson score CIs, rule-level scores, latency, `tracemalloc` peak memory, reproducibility, and emits `benchmarks/results/phase7_calibration.json` + `benchmarks/adjudication_queue.json` (84 items).
- **Adjudication & Comparative Documentation:** Added `docs/ADJUDICATION.md`, `docs/COMPARATIVE_EVALUATION.md`, and expanded `docs/EVALUATION.md` with strict 4-population separation and structured error analysis.

## [0.5.0-dev] — 2026-12-15 (Phase VI Fortification, Tag `research-phase-vi-fortification`)

### Added
- **Isolated Container Runner (`src/inquisitor/execution/isolated_runner.py`):** Hardened non-privileged container argv builder (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, UID `65534:65534`, CPU/memory/PID caps, socket-mount refusal) with strict fail-closed `IsolationUnavailableError` when `podman`/`docker` is unavailable (never falls back to unrestricted local subprocess).
- **DNS-Resolution-Aware SSRF Guard (`src/inquisitor/collectors/network_guard.py`):** Validates resolved IPv4, IPv6, and IPv4-mapped IPv6 addresses, rejects alternate numeric IP encodings (`0x...`, decimal, octal, shorthand), blocks CGNAT/private/link-local/loopback, and disables ambient proxies (`trust_env=False`).
- **Configurable Resource Limits (`src/inquisitor/limits.py`):** Iterative JSON depth validation (`validate_json_depth`), explicit inventory size caps (`max_tools`, `max_resources`, `max_prompts`), ReDoS stress tests, and explicit `indeterminate` handling for remote `$ref` URIs in `IQ-001`.
- **Centralized Secret Redaction (`src/inquisitor/redaction.py`):** Redacts AWS/GitHub/API/PEM/Bearer canary secrets across derived excerpts, Terminal, SARIF, and stderr exception messages.
- **Expanded Scanner Self-Protection Threat Model (`docs/THREAT_MODEL.md`):** Added complete 8-subsystem trust-boundary and unresolved-exposure matrix.

## [0.4.0] — 2026-12-15 (Phases I–V Baseline, Tag `research-phase-v-baseline`)

### Added
- **Phase I:** Offline & approved local `stdio` MCP discovery (`initialize`, `list_*`, never `tools/call`), canonical SHA-256 evidence normalization, 10 single-server deterministic rules (`IQ-001`–`IQ-010`), baselines & JSON Schema domain-expansion regression engine, Terminal/JSON/zero-JS HTML reporting, Meridian Helpdesk reference servers (A/B/C).
- **Phase II:** OASIS SARIF 2.1.0 reporting, offline MCP client configuration auditor (`IQ-201`–`IQ-204`), cross-server fleet collision/shadowing/toxic-flow analyzer (`IQ-101`–`IQ-104`), authorized Streamable HTTP & RFC 9728/8414 OAuth 2.1 discovery, independent 12-case benchmark suite.
- **Phase III:** Zero-execution Python AST source auditor (`IQ-301`–`IQ-305`), offline dependency/supply-chain auditor (`IQ-401`–`IQ-404`), versioned policy recommendation exporter (`inquisitor.policy_recommendation/v1`), zero-LLM-default triage interface, double-opt-in controlled behavioral verifier (`IQ-501`–`IQ-503`).
- **Phase IV:** `IQ-004`/`IQ-008 v1.1.0` verb-vs-noun refinements, fresh 20-case holdout benchmark corpus, assessment history & inline SVG trend visualizer (`inquisitor.history/v1`), TypeScript/JavaScript static source analysis, 12 exported Draft 2020-12 JSON Schema contracts, GitHub Actions CI & SARIF security gate workflows.
- **Phase V:** OAuth SSRF IP blocking & URL credential rejection, Windows `cp1252` console encoding safety, nested schema/title/default/template rule hardening, VS Code JSONC & two-arg secret flag redaction, aliased TS `child_process` detection, multi-line `pip-compile` hash parsing, `--check` CI benchmark enforcement.
- **Phase V-A:** Verified preservation baseline tagged `research-phase-v-baseline` with recorded environment and corpus digests.
