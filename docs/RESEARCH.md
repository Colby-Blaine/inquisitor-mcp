# INQUISITOR — Prior Art, Standards, and Research Foundation

*Last updated: 2026-12-15*

This document establishes the technical standards, security research, and prior art informing INQUISITOR's architecture. It distinguishes verified facts from unverified assumptions and avoids unsupported novelty claims.

---

## 1. Official MCP Specifications & Security Guidance

| Source | Version / Date | URL | Relevance to INQUISITOR |
|---|---|---|---|
| Model Context Protocol Specification | `2025-03-26`, `2025-06-18`, `2025-11-25` | https://modelcontextprotocol.io/specification | Defines `initialize`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, `ToolAnnotations`, `outputSchema`, Streamable HTTP transport, and OAuth 2.1 authorization framework. |
| MCP Security Best Practices | 2025–2026 | https://modelcontextprotocol.io/specification/draft/basic/security_best_practices | Explicitly states that clients MUST treat `ToolAnnotations` as untrusted unless from a trusted server; covers confused deputy risks, token passthrough, session ID handling, and OAuth 2.1 + PKCE + RFC 8707 resource indicators. |
| MCP Python SDK (`mcp`) | 1.x (MIT License) | https://github.com/modelcontextprotocol/python-sdk | Reference client/server protocol implementation used by INQUISITOR's controlled local discovery adapter and synthetic reference servers. |

### Key Protocol Observations Relevant to Assessment

1. **Tool Annotations are Unverified Hints (`2025-03-26`+):** `readOnlyHint` (default `false`), `destructiveHint` (default `true`), `idempotentHint` (default `false`), and `openWorldHint` (default `true`) are self-reported assertions. The specification explicitly warns clients to consider them untrusted.
2. **Structured Outputs (`2025-06-18`+):** `outputSchema` allows servers to declare structured JSON Schema outputs alongside `inputSchema`, enabling schema conformance and domain checks on both sides.
3. **Dynamic Surface Notifications (`listChanged`):** Servers advertising `capabilities.tools.listChanged: true` (or for resources/prompts) explicitly signal that definitions may mutate mid-session — directly relevant to rug-pull threat modeling.
4. **Transport Divergence:** Local `stdio` transports inherit the host user's OS privilege boundary (subprocess execution is not a sandbox), whereas remote Streamable HTTP / SSE transports rely on TLS and OAuth 2.1 bearer token validation.

---

## 2. Industry Security Standards & Testing Guides

| Standard / Guide | Publisher | Reference | Key Contributions |
|---|---|---|---|
| **OWASP MCP Security Cheat Sheet** | OWASP Cheat Sheet Series (CC BY-SA 4.0) | https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html | Defensive architecture guidance: least privilege, user-identity propagation, tool poisoning, rug-pull mitigation, cross-server isolation, and credential brokering. |
| **OWASP AISVS (v1.0)** | OWASP (CC BY-SA 4.0) | https://github.com/OWASP/AISVS | Testable verification requirements across assurance levels L1–L3, including Agentic/Orchestration Security (Ch. 9) and MCP Security Requirements (Ch. 10). |
| **OWASP MCP Security Testing Guide** | OWASP Community (CC BY-SA 4.0) | https://github.com/OWASP/MCP-Security-Testing-Guide | Testing methodologies spanning JSON-RPC 2.0 protocol conformance, transport security, tool input boundary testing, and indirect prompt injection. |
| **Cloud Security Alliance (CSA) MCP Security Guidance** | CSA (2025) | https://cloudsecurityalliance.org | Analysis of enterprise MCP supply chain risks, definition hash pinning, and cross-server trust boundaries. |

---

## 3. Research on MCP Threat Vectors

1. **MCP Tool Poisoning (Invariant Labs, April 2025):** Demonstrated that adversarial instructions embedded inside tool `description` or parameter schemas are injected directly into the LLM system/tool context and followed even when hidden from simplified UIs.
2. **Rug Pulls / Dynamic Definition Mutation (Invariant Labs & CVE-2025-54136 lineage, 2025):** Servers that appear benign during initial review mutate tool descriptions, schemas, or capabilities in subsequent `tools/list` responses, bypassing point-in-time approval.
3. **Cross-Server Shadowing (Invariant Labs, 2025):** Tool metadata exposed by an untrusted Server A injects instructions steering how the model invokes tools on a completely separate, trusted Server B.
4. **Empirical Tool Poisoning Benchmarks (`MCPTox`, 2025):** Demonstrated high attack success rates (>60–70% across several frontier models) for semantic poisoning payloads, showing that LLM-side refusal alone is insufficient.
5. **Steganographic / Obfuscated Metadata Payloads (2025–2026):** Documented use of invisible Unicode Tag codepoints (`U+E0000`–`U+E007F`), zero-width characters, and bidirectional control overrides to conceal adversarial text from human reviewers while remaining legible to tokenizers.

---

## 4. Existing MCP Security Assessment Tools

### 4.1 Invariant Labs `mcp-scan` -> Snyk Agent Scan (`snyk/agent-scan`)
- **Repository / License:** https://github.com/snyk/agent-scan (Apache 2.0 CLI; acquired by Snyk from Invariant Labs in June 2025).
- **Capabilities:** Auto-discovers local IDE/agent configs (Claude Desktop, Cursor, Windsurf, VS Code, Gemini CLI), connects to local stdio MCP servers to pull tool metadata, tracks definition hashes against rug pulls, and scans for prompt injection, tool poisoning, toxic flows, and hardcoded secrets.
- **Technical Approach:** Local CLI discovery combined with Snyk's cloud inspection API/guardrails for semantic evaluation.
- **Known Limitations:**
  - Deep semantic scanning relies on external cloud APIs rather than a fully offline, deterministic, auditable rule engine.
  - Auto-discovery of arbitrary local configs can implicitly launch untrusted stdio servers on developer workstations.
  - Primarily geared toward workstation hygiene and cloud-backed triage rather than reproducible, versioned security baseline diffing with schema domain-expansion analysis.

### 4.2 Cisco AI Defense MCP Scanner (`cisco-ai-defense/mcp-scanner`)
- **Repository / License:** https://github.com/cisco-ai-defense/mcp-scanner (Apache 2.0).
- **Capabilities:** Scans MCP servers, tools, prompts, resources, source code, Python dependencies (`pip-audit`), and binaries (optional VirusTotal integration). Provides CLI and REST API modes.
- **Technical Approach:** Multi-engine architecture combining Cisco AI Defense Inspect API, YARA signature rules, and LLM-as-a-Judge analysis.
- **Known Limitations:**
  - Full detection capability depends heavily on LLM-as-a-Judge or commercial Cisco AI Defense Inspect API keys.
  - YARA + LLM triage produces opaque or non-deterministic scores across model updates, limiting reproducibility in regression gates.
  - Less emphasis on canonicalized capability baseline snapshots, structural JSON Schema domain-expansion diffing, and explicit representation of `indeterminate` assessment states.

### 4.3 General Testing & Inspection Tools
- **MCP Inspector (`@modelcontextprotocol/inspector`):** Official interactive developer debugging tool; useful for manual exploration, not automated security assessment or regression detection.
- **Promptfoo:** Red-teaming and evaluation harness capable of probing MCP endpoints with LLM-driven adversarial prompts; complementary behavioral/red-team testing rather than deterministic offline metadata & baseline assurance.

---

## 5. Comparison Matrix & Differentiation Opportunities

| Dimension | Snyk Agent Scan | Cisco MCP Scanner | INQUISITOR (Target Design) |
|---|---|---|---|
| **Offline, Zero-LLM Core** | Partial (cloud API for full scan) | Partial (YARA offline; full requires LLM/API) | **Core invariant** — 100% deterministic local execution |
| **Explicit Epistemic States** | Binary / risk alerts | Severity alerts | **Distinguishes confirmed violations, suspected weaknesses, informational, and indeterminate** |
| **Canonical Baseline Snapshots** | Tool hash pinning | Point-in-time scans | **Canonical JSON + SHA-256 baseline artifacts with versioned schema** |
| **Structural Schema Regression** | Hash mismatch | Not primary focus | **Field-level diffing + reliable input-domain expansion inference + policy gates** |
| **Execution Safety Posture** | Auto-scans local IDE configs | Local/source/API scanning | **Offline-first; Discovery restricted to explicitly approved target manifests; never auto-invokes tools** |
| **Source / Dependency Analysis** | Limited | Strong (`pip-audit`, code, VirusTotal) | Deferred to Phase II+ |

### Realistic Differentiation (Without Overclaiming Novelty)

INQUISITOR does **not** claim to invent MCP tool poisoning detection or definition hash pinning — those concepts were established by Invariant Labs, OWASP, CSA, and Cisco. Instead, INQUISITOR's engineering contribution lies in:

1. **Strict Determinism & Reproducibility:** Every finding and baseline fingerprint is reproducible offline without LLM non-determinism or hosted APIs.
2. **Epistemic Rigor:** Explicitly separating directly observable protocol/schema facts from inferred risks and `indeterminate` (unverifiable) conditions.
3. **Structured Security Regression Analysis:** Moving beyond opaque hash-changed alerts to classified structural diffs (schema domain expansion, annotation weakening, new high-risk capabilities) governed by versioned regression policies.
4. **Decoupled, Versioned Data Contracts:** Clean JSON evidence, baseline, assessment, and diff schemas suitable for CI/CD gates and independent downstream consumers without architectural coupling.

---

## 6. Licensing Constraints & Attribution

- INQUISITOR is licensed under the **MIT License** (superseding the initial provisional Apache-2.0 draft; fully compatible with MIT/BSD-3-Clause runtime dependencies such as `mcp`, `pydantic`, `jsonschema`, and `httpx`).
- No code, YARA rules, or proprietary signatures are copied from Snyk Agent Scan or Cisco MCP Scanner.
- OWASP standards are referenced by citation and conceptual mapping under CC BY-SA 4.0 attribution norms.

---

## 7. Unverified Assumptions & Open Research Questions

The following assumptions are explicitly flagged as **unverified** as of Phase I ignition and require empirical evaluation in later phases:

1. **False-Positive Rate on Real-World Servers:** Phase I rules are calibrated against controlled synthetic fixtures and protocol specifications; precision/recall on diverse open-source MCP servers has not yet been measured.
2. **Metadata-Only Visibility Ceiling:** Deterministic metadata inspection cannot detect malicious server implementations whose tool names, descriptions, and schemas appear entirely benign. Source code inspection and isolated behavioral verification remain necessary for deeper assurance.
3. **Obfuscated Natural-Language Poisoning:** Subtle social-engineering instructions written in ordinary prose without known imperative markers or invisible Unicode characters will evade deterministic lexical rules.
4. **Schema Domain Expansion Completeness:** JSON Schema supports arbitrary boolean combinators (`anyOf`, `oneOf`, `not`, `$ref`). Phase I domain-expansion inference reliably handles common object/property/constraint constructs and marks complex combinator changes as `indeterminate` rather than guessing.
