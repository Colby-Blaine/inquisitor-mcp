# INQUISITOR — Threat Model

*Version: 0.5.0 (Phase VI Fortification) | Last updated: 2026-12-15*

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

## 4. Subsystem Trust-Boundary & Exposure Matrix (Phase VI)

| Subsystem | Accepted Inputs | Privileges | Permitted External Effects | Trust Assumptions | Implemented Protections | Unresolved Exposure |
|---|---|---|---|---|---|---|
| **Offline Collector (`collectors/offline.py`)** | Untrusted JSON snapshots/baselines | Local file read only | None | File path provided by operator | `AssessmentLimits` (`max_input_bytes`, iterative `validate_json_depth`, inventory caps), strict Pydantic validation | Raw `EvidenceBundle` retains untrusted server text and must be stored with appropriate access controls |
| **Local Stdio Discovery (`collectors/mcp_discovery.py`)** | Operator `ApprovedTargetManifest` + untrusted JSON-RPC | Host user OS privileges (trusted local) or container runtime | Spawn approved target; `initialize` + `list_*` ONLY | Manifest curated by operator | Approved manifest required; minimal allowlisted env; RPC timeout; never calls `tools/call`; fails closed if `isolated_container` requested without container runtime | `trusted_local` subprocess is NOT an OS sandbox; live container execution unverified on hosts without `podman`/`docker` |
| **Isolated Execution Runner (`execution/isolated_runner.py`)** | `ContainerIsolationSpec` + read-only mounts | Non-privileged container (`65534:65534`) | Containerized process only (`--network=none`) | Container runtime kernel isolation | `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, memory/CPU/PID limits, unique `--name` + forced `rm -f` cleanup on timeout, socket mount refusal, strict fail-closed on missing runtime, restricted by default (`allow_experimental_unverified=False`) | Experimental & unverified live on current Windows host (Docker, Podman, and WSL2 unavailable; verified via unit/mocked tests only) |
| **Streamable HTTP / OAuth Collector (`collectors/http_discovery.py`, `network_guard.py`)** | Approved HTTPS URL + untrusted JSON-RPC/OAuth JSON | Outbound HTTP client (`trust_env=False`, `retries=0`) | Read-only GET `.well-known/*` (unauthenticated, 512 KiB max) + MCP `initialize`/`list_*` | DNS & TLS CA store | `ValidatedAsyncNetworkBackend` resolves DNS once inside `connect_tcp`, rejects multi-record responses containing any restricted IPv4/IPv6/IPv4-mapped IPv6 address, binds TCP directly to validated IP while preserving TLS SNI/cert verification; blocks alternate numeric IPs, embedded credentials, redirects (`follow_redirects=False`), ambient proxies (`trust_env=False`), and isolates OAuth probes from MCP Bearer tokens | High-assurance environments should still pair remote discovery with host egress firewalling |
| **Rule Engine (`rules/`)** | Canonical `EvidenceBundle` + optional `AssessmentPolicy` | Pure in-memory compute | None | Normalizer enforced bounds | Zero network/subprocess access; bounded schema recursion; blocks remote `$ref` resolution (`indeterminate`); redacted `safe_excerpt`; ReDoS-tested lexical rules | Subtle semantic social engineering and hidden backend logic beyond static visibility |
| **Config / Source / Supply-Chain Auditors** | Untrusted JSONC configs, `.py`/`.ts`/`.js` files, manifests | Local file read only | None | Operator-selected paths | Zero code execution (`ast.parse` & lexical comment stripping), size caps, automatic secret redaction in findings/reports | Intra-procedural static analysis may miss deeply indirected side effects; transitive npm hooks not unpacked |
| **Behavioral Verifier (`behavioral/verifier.py`)** | Approved isolated test target | Same as `trusted_local` | Harmless `tools/call` schema probes + `tools/list` | Isolated synthetic target | Mandatory double opt-in (manifest + `--i-authorize-behavioral-testing`), sanitized env, per-probe timeout | Must never be aimed at production or state-mutating non-isolated servers |
| **Reporting Engine (`reporting/`, `graph/visualizer.py`)** | Pre-computed Pydantic report models | File write to operator output path | Write Terminal/JSON/HTML/SARIF/SVG | Models from trusted core | `html.escape(..., quote=True)` everywhere, `script-src 'none'` CSP, zero JS, ANSI/control stripping across all terminal renderers, ASCII-safe Windows banners, defense-in-depth `redact_sensitive_text` across HTML/SVG/SARIF/Terminal | Pattern-based redaction cannot guarantee removal of arbitrary unstructured confidential data; raw evidence JSON bundles retain verbatim metadata unless separately scrubbed |

---

## 5. Residual Risks & Out-of-Scope Threats

- **Experimental Container Isolation (Unverified Live on Host):** Neither Docker, Podman, nor WSL2 is installed on the Windows release validation workstation. Hardened container argv generation, forced timeout cleanup naming, fail-closed refusal, and default `allow_experimental_unverified=False` restriction are verified via automated tests, while live Linux kernel-namespace execution remains unverified pending a Linux/container host.
- **Pattern-Based Secret Redaction Boundary:** Derived excerpts, terminal logs, HTML, SVG, SARIF, and exception messages redact high-confidence credential patterns automatically (`redact_sensitive_text`), but pattern matching cannot guarantee removal of arbitrary unstructured secrets. Raw captured `EvidenceBundle` JSON snapshots intentionally preserve normalized server declarations and must be handled as sensitive untrusted artifacts.
- **Hosted CI/CD Controls Pending Publication:** Branch protection, `CODEOWNERS`, pinned released wheels, and out-of-band `expected_baseline_digest` variables become effective only after hosted GitHub repository configuration.
