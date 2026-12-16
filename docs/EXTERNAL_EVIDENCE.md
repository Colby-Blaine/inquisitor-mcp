# External Evidence Ingestion & Multi-Scanner Correlation

**Campaign:** `CAPISPECT-002` (Phase V — Section 7)  
**Date:** `2026-12-16`  
**Implementation:** `src/capispect/external/` (`models.py`, `importers.py`, `correlator.py`)  
**Contracts:** `schemas/capispect.external_evidence.v1.schema.json`, `schemas/capispect.correlation.v1.schema.json`

---

## 1. Architectural Role & Epistemic Trust Boundaries

Following `CAPISPECT-001`'s strategic recommendation (**Direction C — Complement Existing Tools**), Capispect ingests and correlates offline findings from specialized security scanners and functional test harnesses without executing them or coupling to their runtime implementations.

**Non-Negotiable Epistemic & Security Invariants:**
1. **Unverified Until Confirmed:** Imported findings are strictly capped at `suspected_weakness`, `informational`, or `indeterminate` with `verification_status = unverified`. They **never** automatically become `confirmed_violation`.
2. **Incomplete Coverage Honesty:** Every `ExternalEvidenceBundle` explicitly records `coverage_limitations` stating that imported observations do not establish complete assessment of an MCP deployment.
3. **Strict Governance Isolation:** Imported external evidence participates in correlation and reporting (`GateEvaluationResult.external_evidence_summary`) but **can never** modify `GatePolicy`, approve baselines, create suppressions, or override `GateState.INCOMPLETE` / `GateState.INVALID`.
4. **Bounded Untrusted Parsing & Redaction:** All ingested files enforce size limits, JSON depth limits, observation count caps (`2,000`), UTF-8 failure handling, deduplication, and `redact_sensitive_text()`.

---

## 2. Supported Formats & Adapter Selection Rationale

| Format | CLI Flag | Source Schema Verified | Why Included / Epistemic Mapping |
|---|---|---|---|
| **OASIS SARIF 2.1.0** | `--source-format sarif` | Standard OASIS SARIF 2.1.0 | Universal interchange format emitted by `mcpradar`, `mcpsec`, `MCTS`, `mcpscc`, `agentshield`, and CodeQL. Maps `invocations[].executionSuccessful=false` to coverage limitations. |
| **MCPRadar JSON** | `--source-format mcpradar` | `mcpradar` `v1.1` `ScanReport` (`CAPISPECT-001` audit) | Closest deterministic peer (OSV CVEs, SBOM, source rules). Maps `incomplete=true` to `indeterminate` and redacts raw finding detail substrings on ingestion. |
| **Cisco MCP Scanner JSON** | `--source-format cisco` | `cisco-mcp-scanner` `raw` output (`CAPISPECT-001` audit) | Deepest 10-language static/behavioral analyzer. Preserves tri-state `is_safe=null` (`UNKNOWN`) explicitly as `indeterminate`. |
| **MCP Aegis JSON** | `--source-format mcp-aegis` | `mcp-aegis` `--json` (`{summary, suites}`) (`CAPISPECT-001` audit) | Adjacent functional QA harness. Explicitly scoped as functional behavioral observations, never security assurance proof. |

*Deferred adapter:* Snyk Agent Scan JSON (`v2026-07-10`) is deferred because its vulnerability scoring requires a Snyk cloud account; it can be added without modifying the core `ExternalEvidenceBundle` contract.

> **Verification Honesty Note:** Because no third-party scanners were executed on this host, adapters have been validated against synthetic fixtures constructed directly from the source-verified output schemas audited in `CAPISPECT-001` (not live third-party tool runs).

---

## 3. Six-Relation Evidence Correlation Model

`correlate_evidence()` maps external observations onto Capispect assessments, `CapabilityGraph` nodes, agent roles, and trust domains while **preserving original native and external severities separately** (never averaging or overwriting):

- `corroborating`: Native Capispect and external scanner both flag risk on the same `(target_id, component)`.
- `contradictory`: External source reports benign/passing status (e.g., functional QA passes) while Capispect flags a security finding on the same component.
- `duplicate`: Repeated `(source_tool, rule_id, target_id, component)` observation across imported bundles.
- `independent`: External tool reports an observation outside native metadata rule triggers (e.g., functional test or deep SAST finding).
- `unresolved_identity`: External target or component cannot be matched to any known server/tool in the deployment.
- `insufficient_evidence`: External source reported `indeterminate` / `incomplete` / `UNKNOWN` status.

---

## 4. CLI Usage

```powershell
capispect ingest scanner_output.sarif --source-format sarif --output external.json
capispect correlate --assessments assessment.json --externals external.json \
    --graph capability_graph.json --deployment-context context.json --output correlation.json
```
