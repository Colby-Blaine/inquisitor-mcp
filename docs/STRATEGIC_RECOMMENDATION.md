# Strategic Recommendation & Future Roadmap Positioning

**Campaign:** `CAPISPECT-001` (Stage H — Section 9.3)  
**Date:** `2026-12-16`  
**Basis:** Direct source-level inspection of 7 public MCP security repositories ([`docs/COMPARATIVE_ANALYSIS.md`](COMPARATIVE_ANALYSIS.md), [`docs/DIFFERENTIATION.md`](DIFFERENTIATION.md)).

---

## 1. Evaluation of Strategic Directions (A–E)

| Direction | Evaluation Based on Source Evidence | Verdict |
|---|---|---|
| **Direction A — Continue Unrestricted Independent Expansion** | **Not recommended as a generalist scanner.** Competing directly across every surface (10-language tree-sitter SAST against `cisco-mcp-scanner`, 14-agent endpoint/WSL/Authenticode discovery against `snyk/agent-scan`, 79-technique/Sigma/YARA/fuzzing catalogs against `MCTS`, OSV/SBOM/container scanning against `mcpradar`, or OCSF/Splunk Go binaries against `mcpsec`) would expend massive effort duplicating mature, better-resourced alternatives with diminishing marginal value. | **Reject** (for broad generalist scope) |
| **Direction B — Specialize** | **Strongly supported.** Source inspection confirmed a clear, unoccupied technical niche where Capispect is already materially ahead of all 7 inspected repositories: **deployment-aware (role-, trust-domain-, and policy-context-aware) composite capability graph reasoning, structural capability regression detection (`graph compare`), and defense-in-depth offline continuous assurance governance** backed by versioned JSON Schema contracts. | **Adopt (Primary)** |
| **Direction C — Complement Existing Tools** | **Strongly supported.** Capispect's strict offline `EvidenceBundle` and 16 versioned JSON Schemas position it cleanly as a **downstream capability-intelligence and continuous-assurance governance layer** that can ingest/correlate MCP inventories and findings from established collectors/scanners (e.g., `snyk/agent-scan inspect`, `cisco-mcp-scanner` static/behavioral outputs, `mcpradar` SARIF, or functional QA via `mcp-aegis`) without re-implementing their collection engines. | **Adopt (Secondary)** |
| **Direction D — Contribute or Integrate Directly Into Another Repo** | **Premature / partial fit.** `mcpradar` is the closest architectural peer (MIT, Python, deterministic, Ed25519 signing, expiring suppressions), and selective upstream contributions or schema alignment are viable. However, `mcpradar` centers on live single-server scanning + supply-chain SBOMs with a primitive JSON-type cross-server graph, whereas Capispect's core value is its offline-first, role/trust-domain/policy-aware capability graph, 16 versioned schemas, and strict self-protection architecture. | **Optional / Opportunistic only** |
| **Direction E — Maintain as a Research Reference** | **Strongly supported alongside B + C.** Capispect's frozen holdout corpus with Wilson confidence intervals, 7-scenario graph comparison, explicit 4-state epistemic taxonomy, and full preserved development chronology (`research-phase-*` tags) make it a strong, reproducible research reference and portfolio artifact. | **Adopt (Supporting)** |

### Recommended Combined Strategy: **Direction B (Specialize) + Direction C (Complement) + Direction E (Research Reference)**

Position Capispect explicitly as:
> **A deterministic, offline-first MCP capability intelligence, structural regression detection, and continuous assurance engine** — focused on deployment-aware composite capability graphs, baseline/graph governance gates, versioned assurance contracts, and defense-in-depth scanner self-protection — designed to operate standalone on MCP metadata/snapshots or complement deeper SAST, endpoint-discovery, and functional testing tools.

---

## 2. Capabilities Worth Preserving (Core Differentiating Assets)

1. **Role-, Trust-Domain-, and Policy-Aware Composite Capability Graph & `graph compare` (`src/capispect/graph/`):** The single clearest Tier 1 technical differentiator in the examined ecosystem.
2. **Unified Offline Continuous Assurance Lifecycle (`baselines/`, `gates/`, `policies/`):** External baseline digest anchors, freshness (`max_baseline_age_days`), monotonic rollback chains (`previous_baseline_fingerprint`), scoped expiring suppressions, and 5-state coverage-aware gates (`PASS`, `FAIL_FINDINGS`, `FAIL_REGRESSION`, `FAIL_GOVERNANCE`, `INCOMPLETE_ASSESSMENT`).
3. **16 Exported Versioned JSON Schema Contracts (`schemas/capispect.*.v1.schema.json`):** Enables clean interoperability with external collectors, CI pipelines, and downstream enforcement systems without architectural coupling.
4. **Defense-in-Depth Scanner Self-Protection:** Socket-bound IP-pinned SSRF guard, sanitized stdio child environment, approved-target manifests, centralized canary-tested secret redaction across all formats, and strict HTML/SVG/terminal escaping.
5. **Four-State Epistemic Discipline & Reproducible Evaluation Harness:** Keeping `confirmed_violation`, `suspected_weakness`, `informational`, and `indeterminate` strictly separated, backed by frozen digest-pinned evaluation corpora.

---

## 3. Redundant Development Directions to Abandon

To avoid duplicating mature alternatives where other projects have overwhelming momentum or depth, Capispect should **explicitly avoid investing in**:

1. **Multi-language compiler-grade SAST / CFG / taint engines:** `cisco-mcp-scanner` already implements a 10-language tree-sitter CFG/dataflow/taint/interprocedural layer; Capispect should keep its lightweight Python/TS source rules as supplementary offline checks rather than building a competing SAST compiler.
2. **Workstation multi-agent endpoint discovery & OS binary signing:** `snyk/agent-scan` (14+ agents, WSL, multi-user, VS Code JS extraction, Authenticode/`codesign`) and `mcpscc` (13 clients, `SKILL.md`/`CLAUDE.md`) already dominate endpoint discovery.
3. **General-purpose declarative YAML functional MCP test runners:** `taurgis/mcp-aegis` already solves functional `tools/call` QA testing cleanly; Capispect's behavioral mode should stay strictly opt-in and security-boundary focused.
4. **Massive lexical YARA/Sigma signature races & live protocol fuzzers:** `MCTS` (79 techniques, 29 Sigma, 10 YARA, `FuzzRunner`) and `cisco-mcp-scanner` already cover broad lexical/fuzzing surfaces.
5. **Enterprise SIEM platforms & online CVE feed infrastructure:** `mcpsec` (OCSF 2001 + Splunk app) and `mcpradar` (OSV.dev CVE sync + CycloneDX 1.7 SBOM) already serve those niches well.

---

## 4. High-Leverage Next Objectives (Post-Campaign Backlog)

When future engineering work resumes (after feature freeze), the highest-leverage improvements informed directly by this comparative research are:

1. **Optional Asymmetric Cryptographic Signing for Baselines & Graphs (Ed25519 / Sigstore):** Closes the sole governance gap where `mcpradar` (`Ed25519`) and `mcpsec` (`HMAC-SHA256`) currently surpass Capispect's external SHA-256 digest anchor.
2. **Live Linux Container Verification of `isolated_runner.py`:** Exercise and verify Capispect's existing fail-closed Docker/Podman isolation runner on a Linux/Docker host so it graduates from *experimental/unverified* to *verified*.
3. **Read-Only Evidence Importers (Direction C Complementarity):** Add narrow, schema-validated adapters to import `snyk-agent-scan inspect --json` inventories or SARIF 2.1.0 outputs from `mcpradar`/`mcpsec`/`MCTS` into Capispect's composite capability graph and continuous-assurance gate.
4. **Targeted Empirical Benchmark (Workloads W5, W6, W7):** Execute the scoped comparative benchmark in [`docs/COMPARATIVE_BENCHMARK_PLAN.md`](COMPARATIVE_BENCHMARK_PLAN.md) in isolated containers to empirically measure role/policy-aware graph precision, baseline regression recall, and scanner self-protection against deterministic peers (`mcpradar`, `mcpsec`, `MCTS`, `mcpscc`).
5. **Hardened Unicode De-Obfuscation in `CS-003`:** Adopt deterministic Variation-Selector / Unicode-Tag / homoglyph normalization before lexical matching (a clean, high-signal hardening lesson observed in `cisco-mcp-scanner`'s YARA preprocessor without copying any code).
