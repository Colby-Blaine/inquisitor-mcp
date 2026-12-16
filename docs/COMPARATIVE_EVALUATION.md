# INQUISITOR — Comparative Tool Evaluation

*Last updated: 2026-12-15 | Phase VII Calibration*

This comparative evaluation examines contemporary MCP security scanners and adjacent general-purpose analysis tools across equivalent scopes only. No tool is penalized for omitting features outside its stated mission.

---

## 1. Evaluated Tools & Scope Inventory

| Tool | Maintainer / Repo | License | Primary Scope | Execution Model |
|---|---|---|---|---|
| **INQUISITOR (`v0.5.0rc2`)** | Project-owned | MIT | MCP metadata, baselines/regressions, configs, Python/TS source, supply chain, fleet shadowing, role/policy capability graphs, coverage-aware gates, opt-in behavioral | 100% offline/deterministic local Python; zero LLM/API |
| **Snyk Agent Scan** (`snyk/agent-scan`, formerly Invariant `mcp-scan`) | Snyk (acquired Invariant Labs, June 2025) | Apache-2.0 CLI + Snyk Cloud | Local IDE config discovery, stdio tool metadata scanning, rug-pull hash tracking, prompt injection & toxic flows | Local CLI + Snyk cloud inspection API for semantic analysis |
| **Cisco AI Defense MCP Scanner** (`cisco-ai-defense/mcp-scanner`) | Cisco AI Defense | Apache-2.0 | MCP servers/tools/prompts/resources, Python source/code analysis, `pip-audit`, YARA, optional VirusTotal | Hybrid: YARA offline + LLM-as-a-Judge / Cisco AI Defense Inspect API |
| **Semgrep / Bandit** | Semgrep Inc. / PyCQA | LGPL-2.1 / Apache-2.0 | General-purpose SAST across Python/TS/JS | Local static AST/pattern rules (not MCP-protocol-aware by default) |
| **`pip-audit` / OSV-Scanner** | PyPA / Google | Apache-2.0 | Live/OSV CVE dependency auditing | Online OSV/PyPI advisory queries (or local OSV DB mirrors) |

---

## 2. Feature & Methodology Comparison (Equivalent Scopes)

| Capability Area | INQUISITOR | Snyk Agent Scan | Cisco MCP Scanner | General SAST / SCA |
|---|---|---|---|---|
| **Zero-LLM / Fully Offline Core** | **Yes** (all 30 rules + baselines) | Partial (cloud API for full checks) | Partial (YARA offline; semantic needs LLM/API) | Yes (SAST); partial (SCA) |
| **Explicit `indeterminate` & Coverage Modeling** | **Yes** (4 epistemic classes) | No | No | No |
| **Canonical Baseline & Schema Domain-Expansion Diff** | **Yes** (field-level + policy gates) | Hash-mismatch pinning | Point-in-time scans | N/A |
| **Prompt Injection / Tool Poisoning** | Deterministic lexical + Unicode Tag/bidi (limited on subtle prose) | Cloud/ML semantic guardrails (stronger on subtle prose) | YARA + LLM-as-a-Judge (stronger on subtle prose) | N/A |
| **Offline MCP Client Config Audit** | **Yes** (zero execution, JSONC, secret redaction) | Auto-discovers & launches local stdio servers | Supported | Manual rules |
| **Cross-Server Shadowing & Fleet Analysis** | **Yes** (`IQ-101`–`IQ-104` + Phase VIII graph) | Toxic-flow checks | Partial | N/A |
| **Static Source Analysis** | Intra-procedural Python AST + TS/JS (`IQ-301`–`IQ-305`) | Limited | Deep code + LLM behavioral mismatch | Deep multi-language SAST (Semgrep) |
| **Supply Chain / Live CVE DB** | Offline manifest/hash/script audit + optional local advisory JSON | Limited | `pip-audit` + VirusTotal | Full live OSV/PyPI/npm CVE DBs |
| **SARIF 2.1.0 CI Output** | **Yes** | Available via Snyk platform | Supported | Yes |

---

## 3. Empirical Head-to-Head Execution Status

- **Blocked Pending Separate Authorization:** Installing and executing third-party scanners that require cloud API credentials (Snyk Agent Scan cloud API, Cisco AI Defense Inspect API / LLM-as-a-Judge keys) or executing third-party MCP server packages was **not** performed during this offline campaign per Section 15 standing constraints.
- **Honest Summary:** INQUISITOR is **not** superior to LLM-backed scanners on subtle natural-language social-engineering prose, nor is it a replacement for mature general-purpose SAST (Semgrep) or live vulnerability feeds (`pip-audit`/OSV). INQUISITOR's distinct engineering value lies in **reproducible zero-LLM determinism, explicit epistemic & coverage modeling, canonical schema-expansion regression gating, zero-execution config/source auditing, and composite cross-server capability analysis**.
