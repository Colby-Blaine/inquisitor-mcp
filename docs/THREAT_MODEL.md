# INQUISITOR — Threat Model

*Version: 0.1.0 | Last updated: 2026-12-15*

This threat model addresses two distinct scopes:
1. **Assessed Infrastructure Threats:** Security threats in MCP servers and integrations that INQUISITOR is designed to surface or flag for verification.
2. **Self-Protection Threats (Assessor Attack Surface):** Threats targeting INQUISITOR itself, the analyst's workstation, or downstream consumers when inspecting potentially hostile MCP servers and artifacts.

---

## 1. System Boundaries & Trust Zones

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone"]
        Target["Assessed MCP Server / Raw Snapshot"]
    end

    subgraph Boundary["Explicit Authorization Boundary"]
        Registry["Approved Target Manifest"]
        Adapter["Collection Adapter (Offline or Discovery)"]
    end

    subgraph Core["INQUISITOR Trusted Analysis Core"]
        Norm["Evidence Normalizer"]
        Rules["Deterministic Rule Engine"]
        Base["Baseline & Regression Engine"]
        Report["Report Engine (Escaped Output)"]
    end

    subgraph Consumer["Analyst / CI Consumer Zone"]
        Term["Terminal / JSON / HTML Artifact"]
    end

    Target -->|Untrusted metadata| Adapter
    Registry -->|Explicit allowlist| Adapter
    Adapter -->|RawEvidence| Norm
    Norm -->|Canonical EvidenceBundle| Rules
    Norm -->|Canonical EvidenceBundle| Base
    Rules --> Report
    Base --> Report
    Report --> Term
```

### Trust Assumptions
- **Untrusted:** Assessed MCP server binaries, server JSON-RPC responses, tool names/descriptions/titles, JSON Schemas, resource URIs/descriptions, prompt templates, and external snapshot files.
- **Trusted:** INQUISITOR's own Python codebase, the operator-supplied approved target manifest, and operator-supplied policy files.
- **Explicit Non-Assumption:** Launching a local stdio MCP server as a child process does **NOT** constitute a security sandbox.

---

## 2. Threats in Assessed MCP Infrastructure (Detection Scope)

| Threat ID | Threat Category | Description | Observable via Metadata? | Phase I Coverage |
|---|---|---|---|---|
| **T-MCP-01** | Tool Poisoning & Indirect Prompt Injection | Adversarial instructions, concealment directives, or invisible Unicode characters embedded in tool/resource/prompt metadata to hijack LLM behavior. | Partially (lexical/Unicode patterns observable; subtle semantic prose may evade) | `IQ-003` |
| **T-MCP-02** | Rug Pull / Silent Capability Mutation | Server alters tool descriptions, schemas, annotations, or exposed tools/resources after initial approval. | Yes, via baseline comparison + `listChanged` surface detection | Baseline Regression Engine + `IQ-007` |
| **T-MCP-03** | Misleading / Spoofed Annotations | Server marks a mutating or destructive tool as `readOnlyHint: true` or `destructiveHint: false` to bypass client confirmation UIs. | Partially (contradictions between name/description/annotations observable; hidden runtime side effects are not) | `IQ-004` |
| **T-MCP-04** | Over-Permissive Input Domains | Unconstrained strings, `additionalProperties: true`, or untyped objects increase path traversal, command/SQL injection, and parameter smuggling surfaces. | Yes (structural schema weakness observable; actual exploitability requires code/runtime verification) | `IQ-002` |
| **T-MCP-05** | Excessive / High-Risk Capabilities | Server exposes shell execution, arbitrary SQL/code evaluation, or unrestricted outbound dispatch beyond least-privilege needs. | Partially (surface indicators + policy checks) | `IQ-005`, `IQ-010` |
| **T-MCP-06** | Sensitive Data & Credential Exposure | Server exposes sensitive resource URI templates, accepts raw credentials via LLM-visible tool parameters, or embeds hardcoded secrets in metadata. | Partially | `IQ-006` |
| **T-MCP-07** | Protocol & Schema Non-Conformance | Malformed `inputSchema`/`outputSchema` or mismatched capability declarations causing unpredictable client validation or parser differentials. | Yes | `IQ-001`, `IQ-007` |
| **T-MCP-08** | Namespace Collisions & Shadowing | Duplicate, confusable, or deceptively titled tools causing ambiguous routing or UI spoofing. | Yes (within-server in Phase I; cross-server in Phase II) | `IQ-008` |
| **T-MCP-09** | Insecure Transport & Auth Posture | Unencrypted remote HTTP endpoints, missing auth visibility, shell-wrapped stdio commands, or unpinned remote package runners (`npx`/`uvx`). | Partially (requires config/connection metadata; marked `indeterminate` if absent) | `IQ-009` |
| **T-MCP-10** | Malicious Hidden Server Code | Server presents completely benign metadata while executing malicious logic internally when invoked. | **No** (out of scope for metadata-only analysis) | Explicitly documented limitation; deferred to source/behavioral phases |

---

## 3. Threats Against INQUISITOR Itself (Self-Protection)

| Threat ID | Attack Vector | Impact | Mitigation in INQUISITOR |
|---|---|---|---|
| **T-SELF-01** | **Stored XSS in HTML Reports** | Hostile server injects `<script>`, event handlers, or crafted HTML into tool descriptions/names/URIs; executes in analyst's browser when opening report. | Strict `html.escape(..., quote=True)` on every interpolated field; strict Content-Security-Policy `<meta>` header (`default-src 'none'; style-src 'unsafe-inline'`); no inline JavaScript required; automated security tests verifying XSS payload escaping. |
| **T-SELF-02** | **Arbitrary Command Execution via Discovery** | Attacker tricks analyst into scanning an unapproved target manifest or malicious stdio command, executing code on analyst's machine. | Offline mode performs zero subprocess/network calls. Discovery mode requires an explicitly approved target registry entry with explicit opt-in (`--allow-local-execution` or target ID lookup in approved manifest), rejects shell invocation (`shell=False`), and never calls `tools/call`. |
| **T-SELF-03** | **Host Secret Leakage to Local Subprocess** | Local stdio MCP server reads `os.environ` to steal AWS keys, GitHub tokens, SSH agent sockets, or API keys from the analyst's machine. | Discovery collector constructs a minimal allowlisted environment dictionary (`PATH`, `SYSTEMROOT`/`WINDIR` on Windows, `PYTHONPATH` if explicitly approved) instead of inheriting the full host `os.environ`. |
| **T-SELF-04** | **Resource Exhaustion / Parser DoS** | Hostile server or snapshot supplies deeply nested JSON Schemas, huge descriptions (tens of MB), or hangs indefinitely during MCP `initialize`/`tools/list`. | Enforce bounded RPC timeouts on discovery calls, bounded recursion depth during schema inspection, and input size limits on offline snapshot loading. |
| **T-SELF-05** | **Terminal Escape Injection** | Hostile server embeds ANSI escape sequences or control characters in tool names/descriptions to spoof or manipulate analyst terminal output. | Sanitize ASCII control characters and ANSI CSI/OSC escape sequences before rendering terminal output. |
| **T-SELF-06** | **Indirect Prompt Injection Against Agent Operators** | If an AI agent inspects an INQUISITOR JSON/terminal report containing raw hostile tool descriptions, embedded instructions might attempt to hijack the reviewing agent. | Truncate and clearly delimit raw evidence snippets as quoted data; surface `IQ-003` warnings prominently; document in `AGENTS.md` that assessed evidence is strictly untrusted data. |
| **T-SELF-07** | **Baseline Tampering / False Assurance** | Analyst mistakes a matching baseline SHA-256 fingerprint for proof that the server's backend code is unchanged. | Every baseline and comparison report explicitly notes that fingerprint equality certifies equality of the *captured metadata representation*, not of underlying server code or runtime behavior. |
| **T-SELF-08** | **SSRF via Malicious OAuth Metadata** | Hostile remote HTTPS MCP server advertises an `authorization_servers` entry pointing to cloud metadata (`169.254.169.254`) or internal private IPs. | `http_discovery.py` disables HTTP redirects (`follow_redirects=False`), blocks embedded URL credentials, and rejects RFC 8414 probes to private/loopback/link-local/reserved IP literals unless strictly same-origin with an explicitly opted-in loopback target. |
| **T-SELF-09** | **Secondary Secret Leakage in Audit Artifacts** | Auditing a client config or server metadata containing hardcoded credentials echoes raw tokens into CI JSON/HTML/SARIF reports. | `IQ-006`, `IQ-201`, and `IQ-502` redact all matched credential literals and URL query values before emitting evidence summaries; automated security tests verify zero raw secret leakage across JSON, Terminal, HTML, and SARIF renderers. |

---

## 4. Residual Risks & Out-of-Scope Threats (Phase I)

- **OS-Level Process Isolation:** Phase I does not wrap local stdio targets in containers, AppArmor, or Job Objects. Therefore, Discovery mode MUST ONLY be run against project-owned or explicitly trusted/isolated reference servers.
- **Runtime Behavioral Vulnerabilities:** SQL injection, SSRF, or filesystem traversal inside a server's runtime handler cannot be confirmed without source analysis or authorized behavioral verification in an isolated sandbox.
- **Multi-Server Cross-Tool Shadowing:** Analyzing interactions across multiple simultaneously loaded MCP servers is planned for Phase II.
