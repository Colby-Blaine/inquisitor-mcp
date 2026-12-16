# Differentiation Analysis & Hypothesis Testing

**Campaign:** `CAPISPECT-001` (Stage H)  
**Date:** `2026-12-16`  
**Scope:** Evidence-backed evaluation of 13 candidate Capispect differentiators against the 7 source-inspected repositories in [`docs/PRIOR_ART.md`](PRIOR_ART.md).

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
| 1 | **Role- and policy-aware composite capability graphs** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/graph/models.py`, `builder.py`, `analyzer.py`) explicitly models agent roles (`DeploymentContext`), trust-domain boundaries, uncertain edges, and policy rules that prune/classify composite paths. None of the 7 inspected repos model agent roles or policy-constrained graph reachability (`mcpscc` is a flat 3-way Cartesian product over config package names; `MCTS` uses hardcoded tool names + 5 regex booleans without roles/policy; `mcpradar` matches primitive JSON Schema `"string"->"string"` types without roles/trust domains/policy; the remaining 4 lack local capability graphs). |
| 2 | **Composite capability regression detection (`graph compare`)** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/graph/regression.py`) deterministically diffs two capability graphs to detect newly reachable unconstrained composite paths and authority expansions. **Zero** of the 7 inspected repos implement graph-level regression diffing. |
| 3 | **Baseline freshness and rollback resistance** | **Tier 1 — Substantially distinct** | Capispect (`src/capispect/baselines/manager.py`, `gates/evaluator.py`) enforces configurable `max_baseline_age_days` and monotonic `previous_baseline_fingerprint` rollback chaining. `mcpsec` (`docs/roadmap.md:22`) explicitly notes its HMAC baselines lack expiry/rollback; `mcpradar` checks semver downgrades (`R110`) but lacks signed baseline age/chain enforcement; all other repos lack baseline freshness/rollback governance. |
| 4 | **Versioned assurance & interoperability schemas (16 JSON Schemas)** | **Tier 1 — Substantially distinct** | Capispect exports 16 deterministic, CI-verified `schemas/capispect.*.v1.schema.json` contracts covering evidence, assessments, baselines, comparisons, capability graphs, graph diffs, suppressions, gate results, and policy recommendations. None of the 7 inspected repos publish a comparable versioned multi-artifact JSON Schema contract suite (only `mcpsec` documents OCSF 2001 mapping and `snyk` versions internal Pydantic API request/response models). |
| 5 | **Scanner self-protection (defense-in-depth across all surfaces)** | **Tier 2 — Present elsewhere, implemented differently (stronger composite posture in Capispect; stronger container isolation in `mcpradar`)** | Individual controls exist elsewhere: `mcpsec` (`active.go:45-65`) matches Capispect's dial-time IP-pinned SSRF guard; `mcpradar` (`sandbox/container.py`) and `cisco` (`docker_build.py`) have verified Docker sandboxing (whereas Capispect's container runner is experimental/unverified on Windows); `snyk` (`redact.py`) has deep `detect-secrets` redaction (bypassed in `remote_discovery/executor.py`). However, **Capispect uniquely combines** socket-bound DNS SSRF pinning + sanitized stdio child `env` + approved-target manifests + centralized canary-tested redaction across all outputs + HTML/SVG/terminal escaping without leaking host `os.environ` (`mcpscc`, `MCTS`, `cisco`, `mcp-aegis`, and `mcpradar --allow-host-exec` all leak host env) or raw secrets (`mcpradar` R106, `mcpscc` YARA, `MCTS`). |
| 6 | **Coverage-aware security gates (5-state outcome semantics)** | **Tier 2 — Present elsewhere, implemented differently** | `mcpradar` (`policy/engine.py:152-155`, `require_complete_scan: true`) and `MCTS` (`--strict-live`/`--strict-discovery`) prevent incomplete scans from silently passing. Capispect distinguishes five structured gate outcomes (`PASS`, `FAIL_FINDINGS`, `FAIL_REGRESSION`, `FAIL_GOVERNANCE`, `INCOMPLETE_ASSESSMENT`) uniting findings, baseline/graph regressions, governance authenticity/freshness, and coverage completeness in one machine-readable contract. |
| 7 | **Evidence-backed epistemic classifications & explicit `indeterminate` state** | **Tier 2 — Present elsewhere, implemented differently** | `MCTS` implements a Findings Trust Layer (`finding_kind`, `evidence_strength`, `display_severity` capping) and `cisco` implements tri-state `SAFE`/`UNSAFE`/`UNKNOWN` + `CoverageLimitExceeded`. Capispect's 4-state `FindingClassification` (`confirmed_violation`, `suspected_weakness`, `informational`, `indeterminate`) is orthogonal to severity and confidence and avoids `MCTS`'s synthetic-probe elevation flaw (`probe/behavioral.py`, `probe/jailbreak.py`). |
| 8 | **Offline-first operation over normalized evidence bundles** | **Tier 2 — Present elsewhere, implemented differently** | `MCTS` (`static_json.py`) and `cisco` (`static` subcommand) support offline JSON snapshot scans, and `mcpsec`/`mcpscc`/`mcpradar` run offline over configs/source. Capispect uniquely treats a normalized, schema-validated `EvidenceBundle` as the universal offline contract feeding rules, baselines, regression diffing, capability graphs, and reporting with zero live server coupling. |
| 9 | **Reproducible experimental methodology (frozen holdout + CIs)** | **Tier 2 — Present elsewhere, implemented differently** | `mcpradar` (`validation/metrics.py`) has a strong instance-level calibration harness (though its committed rc4 table relies heavily on 1 demo server); `MCTS` has 104 regression fixtures and an 11-server scoring corpus; `cisco` has a 141-file malicious behavioral corpus + LLM determinism benchmark (only 3 benign controls). Capispect commits a digest-pinned 24-case holdout corpus with Wilson confidence intervals, 7-scenario graph comparison, and pinned third-party offline corpus verified in CI—still small in absolute sample size, so framed as disciplined rather than definitive. |
| 10 | **Deterministic operation without mandatory external inference** | **Tier 3 — Present elsewhere with comparable semantics** | **Not unique to Capispect.** `mcpradar`, `mcpsec`, `mscc`, and default-mode `MCTS` all execute deterministically without an LLM or paid cloud API. (This differentiates Capispect sharply from `snyk/agent-scan` and `cisco-mcp-scanner`'s default/behavioral modes, but NOT from the deterministic open-source cohort.) |
| 11 | **Scoped, expiring suppression governance** | **Tier 3 — Present elsewhere with comparable semantics** | `mcpradar` (`policy/engine.py:141-187,251-280`) already implements scoped YAML suppressions requiring `rule_id`, `target` glob, `expires`, `owner`, and `justification` and failing policy checks on expiration. Capispect matches this bar and keeps suppressed findings visible in outputs without marking them resolved, but cannot claim exclusivity. |
| 12 | **Baseline approval authenticity** | **Tier 4 — Present elsewhere with stronger cryptographic implementation** | Capispect prevents baseline self-approval via external SHA-256 expected-digest anchors + approval metadata (`approved_by`, policy hash). However, **`mcpradar`** (`snapshot/signing.py`) implements **asymmetric Ed25519 cryptographic signatures** with `--public-key` verification, and **`mcpsec`** (`baseline.go`) implements fail-closed **HMAC-SHA256** signing. Capispect's external digest + approval/freshness/rollback lifecycle is operationally sound in CI, but lacks asymmetric cryptographic signatures. |
| 13 | **Multi-language static analysis, workstation discovery & live supply-chain CVE/SBOM** | **Tier 4 — Present elsewhere with stronger implementation** | Not a Capispect differentiator: `cisco-mcp-scanner` (10-language tree-sitter CFG/dataflow/taint), `snyk/agent-scan` (14-agent endpoint/WSL/VS Code/Authenticode discovery), `mcpscc` (skills/memory prose + 13 clients), `mcpradar` (OSV.dev CVEs + CycloneDX 1.7 SBOM + verified Docker sandbox), and `mcpsec` (single Go binary + OCSF/Splunk) are substantially stronger in these domains. |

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
