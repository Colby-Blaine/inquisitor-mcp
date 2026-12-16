# Differentiation Analysis & Hypothesis Testing

**Campaign:** `CAPISPECT-001` & `CAPISPECT-002` (9-Repository Source-Level Differentiation Review)  
**Date:** `2026-12-16`  
**Scope:** Evidence-backed evaluation of 13 candidate Capispect differentiators against the 9 source-inspected repositories in [`docs/PRIOR_ART.md`](PRIOR_ART.md).

---

## 1. Classification Framework

Each candidate differentiator is treated as a falsifiable hypothesis and classified into one of five tiers based strictly on inspected source code:

1. **Tier 1 — Substantially distinct within the examined comparison corpus**
2. **Tier 2 — Present elsewhere but implemented differently**
3. **Tier 3 — Present elsewhere with comparable semantics**
4. **Tier 4 — Present elsewhere with stronger implementation**
5. **Tier 5 — Insufficient evidence to determine**

---

## 2. Candidate Differentiator Matrix

| # | Candidate Differentiator | Classification | Evidence-Backed Rationale & Citations |
|---|---|---|---|
| 1 | **Role- and policy-aware composite capability graphs** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/graph/`) explicitly models agent roles (`DeploymentContext`), trust-domain boundaries (`trust_domains_crossed`), uncertainty (`is_uncertain`, `unknown_relationships`, `missing_evidence`), and `destination_policies` with deterministic precedence (`deny > require_mediation > allow`) across egress and execution-surface paths. None of the 9 inspected repos model agent roles or policy-aware graph composition. |
| 2 | **Composite capability regression detection (`graph compare`) & counterfactual simulation (`simulate`)** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/graph/regression.py`, `src/capispect/simulation/`) deterministically diffs capability graphs (including policy-weakening escalations on unchanged `path_id`s) and simulates hypothetical pre-merge deployment changes without mutating observed state. **Zero** of the 9 inspected repos implement graph-level regression diffing or pre-merge counterfactual deployment simulation. |
| 3 | **Baseline freshness and rollback resistance** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/baselines/governance.py`, `signing.py`) enforces `max_age_days`, envelope `expires_at`, `<=300s` future clock-skew checks, and TUF-inspired external `TrustedBaselineState` (`latest_sequence`, equivocation rejection, and `supersedes_baseline_fingerprint` chaining). None of the 9 inspected repos enforce external rollback-state verification. |
| 4 | **Versioned assurance & interoperability schemas (22 JSON Schemas)** | **Tier 1 — Substantially distinct** | Capispect exports 22 deterministic, CI-verified `schemas/capispect.*.v1.schema.json` contracts covering evidence, assessments, baselines, trust roots, trusted rollback state, external evidence, correlation, counterfactual proposals, simulation results, capability graphs, graph diffs, suppressions, gate results, and policy recommendations. |
| 5 | **Scanner self-protection (defense-in-depth across surfaces)** | **Tier 2 — Present elsewhere, implemented differently** | Individual controls exist elsewhere: `mcpsec` (`active.go`) matches Capispect's dial-time IP-pinned SSRF guard; `mcpradar` and `cisco` have verified Docker sandboxing (Capispect's `isolated_runner.py` remains experimental/unverified live on Windows and stdio-over-container bridging is not yet wired into `mcp_discovery.py`); `snyk` and `agentshield` provide strong redaction. Capispect combines socket-bound DNS SSRF pinning + sanitized stdio child `env` + approved-target manifests + centralized canary-tested redaction across derived reports + zero-JS HTML/SVG escaping. |
| 6 | **Coverage-aware security gates (5-state `GateState`)** | **Tier 2 — Present elsewhere, implemented differently** | `mcpradar` (`require_complete_scan: true`) and `MCTS` (`--strict-live`/`--strict-discovery`) prevent incomplete scans from silently passing. Capispect defines five structured `GateState` outcomes (`passed`=0, `failed`=1, `invalid`=2, `operational_error`=3, `incomplete`=4) in `gates/evaluator.py`. |
| 7 | **Evidence-backed epistemic classifications & explicit `indeterminate` state** | **Tier 2 — Present elsewhere, implemented differently** | `MCTS` implements a Findings Trust Layer, `cisco` implements tri-state `SAFE`/`UNSAFE`/`UNKNOWN` + `CoverageLimitExceeded`, and `agentshield` implements `runtimeConfidence` source context. Capispect's 4-state `EpistemicClass` (`confirmed_violation`, `suspected_weakness`, `informational`, `indeterminate`) is orthogonal to severity and confidence and caps imported external findings at unverified states. |
| 8 | **Offline-first operation over normalized evidence bundles** | **Tier 2 — Present elsewhere, implemented differently** | `MCTS` and `cisco` support offline JSON snapshot scans, and `mcpsec`/`mcpscc`/`mcpradar`/`agentshield` run offline over configs/source. Capispect treats a normalized, schema-validated `EvidenceBundle` as the universal offline contract feeding rules, baselines, regression diffing, capability graphs, simulation, and reporting. |
| 9 | **Reproducible experimental methodology (frozen holdout + oracle + CIs)** | **Tier 2 — Present elsewhere, implemented differently** | `mcpradar`, `MCTS`, `cisco`, and `agentshield` each maintain evaluation suites. Capispect combines digest-pinned holdout and W5–W7 calibration corpora with Wilson confidence intervals, Hypothesis property invariants, parser fuzzing, and an independent exhaustive reference graph oracle. |
| 10 | **Deterministic operation without mandatory external inference** | **Tier 3 — Present elsewhere with comparable semantics** | **Not unique to Capispect.** `mcpradar`, `mcpsec`, `mscc`, `agentshield` (default), `MCP-Lattice`, and default-mode `MCTS` all execute deterministically without an LLM or paid cloud API. |
| 11 | **Scoped, expiring suppression governance** | **Tier 3 — Present elsewhere with comparable semantics** | Both **`mcpradar`** and **`agentshield`** implement scoped, expiring, owner-attributed suppressions/exceptions. Capispect matches this bar and keeps suppressed findings visible without marking them resolved, without claiming exclusivity. |
| 12 | **Baseline approval authenticity (Ed25519 / HMAC / Digest)** | **Tier 3 — Present elsewhere with comparable cryptographic semantics** | Capispect now supports optional domain-separated **Ed25519** signatures (`TrustRootConfig` with key rotation & revocation) alongside external SHA-256 digest anchoring, achieving cryptographic parity with **`mcpradar`** (Ed25519) and exceeding **`mcpsec`**'s symmetric HMAC-SHA256. |
| 13 | **Multi-language SAST, workstation/harness discovery & live supply-chain CVE/SBOM** | **Tier 4 — Present elsewhere with stronger implementation** | Not a Capispect differentiator: `cisco-mcp-scanner` (10-language tree-sitter CFG/dataflow/taint), `agentshield` (268 rules across 12+ AI coding-agent harnesses & hooks), `snyk/agent-scan` (14-agent endpoint/WSL/VS Code/Authenticode discovery), `mcpscc` (skills/memory prose + 13 clients), `mcpradar` (OSV.dev CVEs + CycloneDX 1.7 SBOM + verified Docker sandbox), and `mcpsec` (single Go binary + OCSF/Splunk) are substantially stronger in these domains. |

---

## 3. Summary of Defensible Positioning

### What Capispect Can Defensibly Claim (Evidence-Backed)
- **Distinct architectural focus:** An offline-first, deterministic **deployment-aware composite capability intelligence and continuous assurance engine** combining:
  1. Role-, trust-domain-, and policy-context-aware composite capability graphs with deterministic **structural graph regression diffing** (`graph compare`);
  2. A unified governance lifecycle combining external baseline digest anchors, **freshness/rollback-chain checks**, structural + finding + graph regression detection, scoped expiring suppressions, and a **5-state coverage-aware gate**;
  3. **16 versioned JSON Schema contracts** designed for offline pipeline interoperability; and
  4. **Defense-in-depth scanner self-protection** across socket-bound SSRF, sanitized stdio child environments, approved target manifests, centralized secret redaction, and safe HTML/SVG/terminal rendering.

### What Capispect MUST NOT Claim
- Capispect is **not** the only deterministic, offline, zero-LLM MCP security scanner (`mcpradar`, `mcpsec`, `mscc`, and default `MCTS` share this property).
- Capispect is **not** the only tool with expiring scoped suppressions or coverage-aware CI gates (`mcpradar` implements comparable semantics).
- Capispect is **not** cryptographically stronger on baseline signing than `mcpradar` (Ed25519) or `mcpsec` (HMAC-SHA256).
- Capispect does **not** lead the ecosystem in static source-analysis depth (`cisco`), workstation/skill discovery (`snyk`, `mcpscc`), threat-signature breadth (`MCTS`), live CVE/SBOM generation (`mcpradar`), or SIEM integration (`mcpsec`).
- Capispect's experimental container isolation runner is **unverified** on the development host and must not be positioned as equivalent to `mcpradar`'s or `cisco`'s exercised Docker sandboxes.
