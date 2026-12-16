# Future Controlled Comparative Benchmark Protocol

**Campaign:** `CAPISPECT-001` (Stage I)  
**Status:** Proposed protocol only — **NO third-party tools were executed during `CAPISPECT-001`.**  
**Date:** `2026-12-16`

> **Epistemic Boundary:** This document specifies a reproducible, fair empirical benchmark protocol for a potential future authorized campaign. It contains **zero fabricated or estimated competitor metrics**. Source-level static comparisons ([`docs/COMPARATIVE_ANALYSIS.md`](COMPARATIVE_ANALYSIS.md)) and executed empirical benchmarks must remain strictly separate research artifacts.

---

## 1. Benchmark Design Principles

1. **Equivalent-Scope Fairness:** Never penalize a tool for failing an assessment outside its documented scope (e.g., do not score `mcp-aegis` on prompt-injection detection, or `mcpsec` on cross-server graph diffing).
2. **Containerized Isolation:** Every third-party scanner must run inside an ephemeral, non-root Linux container with pinned package digests, bounded CPU/memory/time quotas, read-only input fixtures, and `--network none` for offline tracks (or isolated mock-server bridge networks for live-protocol tracks).
3. **Explicit Inference & Cost Separation:** Track deterministic/offline runs separately from LLM-assisted or cloud-API runs (`cisco` API/LLM/behavioral, `MCTS` opt-in LLM, `snyk` cloud API), recording token usage, API latency, rate-limit events, and run-to-run variance across `N >= 3` repeats.
4. **Independent Ground Truth:** Reuse Capispect's frozen holdout corpus (`benchmarks/final_holdout_corpus.json`) ONLY as one labeled population, paired with newly authored neutral fixtures constructed independently of any single tool's rule set to avoid home-field bias.

---

## 2. Proposed Comparison Workloads & Tool Eligibility

| Workload | Equivalent Input Format | Eligible Tools | Ground Truth & Primary Metrics | Isolation & External Dependencies |
|---|---|---|---|---|
| **W1: Synthetic MCP Tool/Prompt/Resource Metadata** | Normalized MCP `tools/list` + `prompts/list` + `resources/list` served via local harmless mock stdio/HTTP fixture AND exported JSON snapshots | Capispect, MCTS, MCPRadar, Cisco (`--analyzers yara` offline + opt-in LLM/API), MCPSec (`active` HTTP), MSCC (`scan-server` stdio), Snyk (`scan` cloud, separate track) | Instance-level & case-level TP/FP/TN/FN, Precision, Recall, F1 (with 95% Wilson CIs), Indeterminate/Unknown rate, runtime latency | Mock server inside isolated container; host env stripped; offline tools run `--network none` |
| **W2: Client Configuration Fixtures** | Standard `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json` containing benign pinned configs + controlled secrets, unpinned `npx`/`uvx`, plain HTTP, shell wrappers, broad filesystem roots | Capispect, MCPSec, MSCC, MCTS, MCPRadar, Cisco (`config`), Snyk (`scan` cloud) | Precision, Recall, F1, **Secret Redaction Leakage Rate** (using synthetic canary tokens!) | `--network none` for offline tools; zero live server launch |
| **W3: Static Source Fixtures (Python & TS/JS)** | Controlled MCP handler files: benign read-only handlers, deceptive docstring-vs-sink handlers, command/SQL/SSRF sinks, cross-file helper flows | Capispect, Cisco (offline AST vs LLM behavioral), MCTS, MCPRadar, MSCC, MCPSec (`source`) | Recall across single-function vs cross-file sinks, FP rate on benign admin tools, runtime & peak RAM | `--network none` for deterministic tools; isolated API egress + token cost log for Cisco behavioral LLM |
| **W4: Dependency & Supply-Chain Manifests** | Controlled `pyproject.toml`/`requirements.txt`/`package.json`/lockfiles with pinned safe deps, unpinned wildcards, lifecycle install hooks, synthetic typosquats | Capispect (offline), MCPRadar (offline + OSV track), MCTS (offline + audit track), Cisco (`pip-audit`), MCPSec (config refs) | Precision/Recall split into **offline structural checks** vs **online CVE database checks** | Offline track `--network none`; online CVE track pinned to snapshot timestamp |
| **W5: Structural & Security Baseline Regression** | Paired server versions (Approved A -> Regressed B -> Remediated C) introducing added tools, widened schemas, modified descriptions, removed protections, and degraded coverage | Capispect (`baseline compare` + `gate`), MCPRadar (`diff`), MCTS (`metadata_diff`), MCPSec (`baseline`), MSCC (`lock`/`verify`) | Regression Detection Rate across change classes (added tool, widened schema, modified desc, annotation flip, removed tool), false-churn rate on key reordering | `--network none` over local fixture snapshots/configs |
| **W6: Multi-Server Composite Capability Scenarios** | 7+ multi-server fleet configurations with explicit agent roles, trust boundaries, benign admin fleets, and toxic read->exfil / untrusted->exec chains (with and without `outputSchema`) | Capispect (`graph build` + `graph compare`), MSCC (`exposure`/`graph`), MCTS (`Attack Graph v3` + inventory), MCPRadar (`analyze-context --deep`) | Precision/Recall of unconstrained dangerous paths, FP rate on policy-constrained or role-isolated fleets, graph-regression detection rate, explanation completeness | `--network none` where supported; local mock fleet otherwise |
| **W7: Partial & Hostile Evidence Scenarios** | Truncated pagination, HTTP 500 on `resources/list`, deeply nested JSON/schemas, oversized payloads, DNS-rebinding mock target, ANSI/HTML XSS payloads in tool descriptions | Capispect, MCPRadar, MCPSec, Cisco, MCTS, MSCC | Fail-closed incomplete-assessment rate, OOM/timeout survival, secret/XSS/ANSI escape safety, DNS-rebinding resistance | Isolated container with controlled mock HTTP/DNS server (`127.0.0.1` loopback testbed only) |
| **W8: Functional vs. Security Behavioral Verification** | Harmless local reference server with deterministic tool responses | Capispect (opt-in behavioral contract checks), MCTS (`FuzzRunner`), MCPRadar (`ReadOnlyProber`), MCP Aegis (functional QA reference baseline) | Explicitly separates **functional contract assertions** (`mcp-aegis`) from **security boundary verification**; measures unintended side-effect rate | Isolated container, synthetic filesystem sandbox |

---

## 3. Core Metrics & Reproducibility Requirements

Every executed run in a future benchmark campaign must record:

- **Detection Effectiveness:** TP, FP, TN, FN, Precision, Recall, F1, FPR, FNR, 95% Wilson confidence intervals, reported with exact denominators and separated by workload (never merged into a single headline score).
- **Epistemic & Governance Metrics:** Coverage rate, `indeterminate`/`UNKNOWN` rate on partial evidence, incomplete-scan fail-closed accuracy, and regression detection rate by change class.
- **Scanner Safety Metrics:** Synthetic canary secret leakage count across JSON/SARIF/HTML/terminal outputs, host-env secret leakage count in stdio subprocesses, and rendering escape failures.
- **Operational Overhead:** Median and p95 wall-clock runtime, peak RSS memory, external API call count, LLM token cost, and byte-level determinism across 3 repeated runs.
- **Licensing & Redistribution Compliance:** All 7 target tools use permissive open-source licenses (`Apache-2.0` or `MIT`). Results must attribute exact tool versions, pinned commit SHAs, CLI flags, and dates without redistributing third-party source or making disparaging commercial claims. Cloud-API terms of service must be reviewed before executing automated benchmark loops against `api.snyk.io` or Cisco AI Defense APIs.

---

## 4. Recommendation: Should This Benchmark Be Executed?

**Selective Yes — run ONLY Workloads W5, W6, and W7 (plus a small W1/W2 cross-check against deterministic peers `mcpradar`, `mcpsec`, and `MCTS`), NOT an exhaustive 8-tool generalist bake-off.**

- **High-value empirical questions worth testing:**
  1. **W6 (Composite Capability & Role/Policy Filtering):** Empirically measuring FP rates of Capispect's role/policy-aware graph vs. MSCC's catalog Cartesian product, MCPRadar's primitive JSON-type graph, and MCTS's template graph on identical multi-server fleets would directly validate (or falsify!) Capispect's primary architectural thesis.
  2. **W5 (Regression & Governance):** Measuring change-class recall (especially newly added tools, schema widening, and graph regressions) across Capispect, MCPRadar, MCPSec, MCTS, and MSCC directly tests Capispect's continuous-assurance thesis.
  3. **W7 (Scanner Self-Protection & Partial Evidence):** Empirically testing canary secret redaction, host-env isolation, and incomplete-assessment handling under identical hostile fixtures produces objective, indisputable engineering evidence.
- **Low-value / avoid:**
  - Running a broad SAST bake-off (W3) against `cisco-mcp-scanner`'s 10-language tree-sitter+LLM engine or an endpoint-discovery bake-off against `snyk/agent-scan` would only re-confirm what source inspection has already established: those tools are substantially deeper in those domains.
  - Cloud-API benchmarks against Snyk/Cisco require paid/rate-limited accounts and produce non-reproducible point-in-time results because the cloud backends change silently.
