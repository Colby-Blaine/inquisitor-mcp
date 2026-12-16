# Capispect — System Architecture

*Version: 0.4.0 | Last updated: 2026-12-15*

## 1. Architectural Overview

Capispect implements a strictly unidirectional, offline-capable assessment pipeline separating **evidence collection**, **canonical normalization**, **rule evaluation**, **baseline/regression comparison**, and **report rendering**.

```mermaid
flowchart TD
    Target["Assessment Target\n(Offline Snapshot OR Approved Local MCP Server)"]
    Target --> Collectors

    subgraph Collectors["1. Collection Adapters (capispect.collectors)"]
        Offline["OfflineSnapshotCollector\n(Zero code exec / zero network)"]
        Discovery["LocalMCPDiscoveryCollector\n(Approved targets only; initialize + list*; NO tools/call)"]
    end

    Collectors -->|"RawEvidenceBundle"| Norm["2. Evidence Normalizer\n(capispect.normalization)\nCanonical sorting, defaults, SHA-256 fingerprints"]

    Norm -->|"EvidenceBundle (canonical)"| Rules["3. Security Rule Engine\n(capispect.rules)\nIndependent deterministic rules CS-001..CS-010"]
    Norm -->|"EvidenceBundle (canonical)"| BaseMgr["4. Baseline Manager\n(capispect.baselines)\nVersioned SecurityBaseline + integrity hash"]

    BaseMgr -->|"Baseline A vs B"| RegEng["5. Regression Engine\n(capispect.baselines.regression)\nStructural diff, schema expansion, policy check"]

    Rules -->|"list[Finding] + RuleExecutionRecord"| ReportModel["6. AssessmentReport / ComparisonReport\n(capispect.models)"]
    RegEng -->|"RegressionResult + RegressionFinding"| ReportModel

    ReportModel --> Renderers

    subgraph Renderers["7. Report Engine (capispect.reporting)"]
        Term["Terminal Reporter\n(ANSI/control-safe)"]
        JSONRep["JSON Reporter\n(Deterministic canonical JSON)"]
        HTMLRep["HTML Reporter\n(Self-contained, CSP, strict escaping)"]
    end
```

---

## 2. Core Architectural Invariants

1. **Offline-First Core:** `normalization`, `rules`, `baselines`, `policies`, and `reporting` have zero dependency on live MCP transports or subprocesses. Every live discovery run produces an `EvidenceBundle` that can be saved and re-evaluated offline with identical results.
2. **Rules Never Touch Targets:** Every security rule receives only a read-only canonical `EvidenceBundle` and an optional `AssessmentPolicy`. Rules cannot initiate network calls, read arbitrary host files, or invoke tools.
3. **Reporting Never Decides Security State:** Reporters strictly serialize and render pre-computed `AssessmentReport` and `ComparisonReport` models.
4. **Explicit Unavailability:** Collection gaps (e.g., server does not support `resources/list`, discovery failed on `prompts/list`, or offline snapshot omitted transport metadata) are recorded as `CollectionStatus` (`collected`, `unsupported`, `not_collected`, `error`) so rules can emit `indeterminate` findings instead of false negatives.
5. **Deterministic Identity & Fingerprinting:**
   - Normalized collections (tools, resources, resource templates, prompts, capabilities) are canonically sorted by stable keys.
   - Fingerprints use SHA-256 over canonical JSON (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`) excluding volatile runtime metadata (collection timestamp, local file path).
   - Finding IDs (`CS-XXX-<12-char-sha256>`) are derived deterministically from `(rule_id, component_type, component_name, evidence_key)` so findings correlate cleanly across repeated scans and baseline comparisons.

---

## 3. Operational Modes

| Mode | Network / Subprocess | Tool Execution (`tools/call`) | Intended Use |
|---|---|---|---|
| **Offline** | None | Never | Analyzing saved snapshots, baselines, fixtures, CI artifacts |
| **Discovery** | Approved targets only (local stdio in Phase I) | **Strictly prohibited** | Authorized `initialize` + `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` |
| **Behavioral Verification** | Reserved (Phase III+) | Controlled isolated sandbox only | Not implemented in Phase I |

---

## 4. Module Structure

```text
src/capispect/
├── __init__.py              # Package version and public schema versions
├── models/
│   ├── evidence.py          # EvidenceBundle, ToolEvidence, ResourceEvidence, CollectionStatus, TransportMetadata
│   ├── finding.py           # Finding, Severity, Confidence, EpistemicClass, VerificationStatus, EvidenceItem
│   ├── baseline.py          # SecurityBaseline, BaselineComparison, ChangeItem, ChangeSignificance
│   ├── policy.py            # AssessmentPolicy, RegressionPolicy, ApprovedTargetManifest
│   └── report.py            # AssessmentReport, SummaryCounts, RuleExecutionRecord
├── collectors/
│   ├── base.py              # Collector protocol & bounded input loading
│   ├── offline.py           # OfflineSnapshotCollector (loads raw or canonical snapshots)
│   ├── mcp_discovery.py     # LocalMCPDiscoveryCollector (official MCP SDK stdio client, sanitized env)
│   └── http_discovery.py    # Authorized Streamable HTTP + RFC 9728 / RFC 8414 OAuth 2.1 inspector
├── normalization/
│   └── normalizer.py        # Canonical sorting, deterministic JSON, SHA-256 fingerprinting
├── rules/
│   ├── base.py              # SecurityRule ABC, RuleMetadata, RuleContext
│   ├── registry.py          # Rule registry & deterministic execution engine
│   ├── cross_server.py      # Multi-server fleet collision, shadowing & toxic-flow engine (CS-101..104)
│   └── checks/              # CS-001 through CS-010 (independently testable modules)
├── config_audit/
│   └── auditor.py           # Offline MCP client config auditor (CS-201..204, redacted secrets)
├── source_audit/
│   ├── python_ast.py        # Zero-execution Python AST analyzer (CS-301..305)
│   └── ts_js_audit.py       # Zero-execution TypeScript/JavaScript static analyzer (CS-301..305)
├── supply_chain/
│   └── auditor.py           # Offline manifest/lockfile/advisory auditor (CS-401..404)
├── behavioral/
│   └── verifier.py          # Double-opt-in controlled behavioral verification (CS-501..503)
├── baselines/
│   ├── manager.py           # Baseline creation, persistence, integrity verification
│   └── regression.py        # Baseline diffing, JSON Schema domain-expansion inference, policy gates
├── policies/
│   ├── loader.py            # Policy & approved-target manifest loader/validator
│   └── exporter.py          # Versioned policy recommendation exporter (external governance)
├── schemas/
│   └── exporter.py          # Draft 2020-12 JSON Schema contract exporter (schemas/*.schema.json)
├── triage/
│   └── interface.py         # Optional zero-LLM-default FindingTriageProvider extension protocol
├── reporting/
│   ├── terminal.py          # Control-character-safe terminal formatter
│   ├── json_reporter.py     # Deterministic JSON serializer
│   ├── html_reporter.py     # Self-contained HTML generator with CSP & strict escaping
│   ├── sarif_reporter.py    # OASIS SARIF 2.1.0 CI/Code Scanning serializer
│   └── history_reporter.py  # Chronological trend & inline SVG zero-JS HTML visualizer
└── cli/
    └── main.py              # CLI commands & consistent exit codes
```

---

## 5. Data Format Versioning & External Interoperability Boundary

All top-level serialized artifacts include an explicit `schema_version` field (e.g., `"capispect.evidence/v1"`, `"capispect.baseline/v1"`, `"capispect.assessment/v1"`, `"capispect.comparison/v1"`).

Future external systems (such as runtime authorization frameworks or CI security platforms) may consume Capispect's versioned JSON outputs without any Python-level dependency or shared internal code. Capispect makes zero assumptions about external runtime internals.

---

## 6. Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (assessment or comparison completed without exceeding fail threshold / policy gate) |
| `1` | Policy or severity threshold exceeded (findings or regressions above configured threshold) |
| `2` | Invalid user input, CLI arguments, schema validation error, or unapproved target |
| `3` | Execution or collection failure (e.g., target startup timeout, transport error, I/O error) |

---

## 7. Measurable Phase I Acceptance Criteria

1. **Vertical Slice Complete:** All CLI commands (`scan`, `discover`, `baseline create`, `baseline compare`, `report`, `rules list`, `rules describe`) operate end-to-end on Windows (Python 3.12+).
2. **Live + Offline Parity:** `capispect discover` against Reference A, B, and C local MCP servers produces canonical snapshots that match expected ground-truth capabilities and yield deterministic fingerprints across repeated runs.
3. **Rule Coverage & Accuracy:** All 10 Phase I rules (`CS-001`–`CS-010`) pass unit tests covering positive, negative, and `indeterminate` cases with documented rationales and limitations.
4. **Regression Detection:** Comparing Reference A -> B detects added tools, broadened schemas, weakened annotations, suspicious instructions, newly exposed resources, and newly introduced findings; comparing Reference B -> C detects remediated findings and residual uncertainties.
5. **Security Self-Tests:** Automated security tests verify HTML XSS escaping, terminal ANSI escape neutralization, rejection of unapproved discovery targets, sanitized child environments, and zero `tools/call` invocation during discovery.
6. **Code Quality:** `pytest` passes 100%, `ruff check` reports 0 errors (including `S` security rules), and `mypy --strict` passes with 0 errors.
