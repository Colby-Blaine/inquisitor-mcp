# Capispect — Security Rule Catalog

*Catalog Version: 0.4.0 | Last updated: 2026-12-15*

Every Capispect security rule operates deterministically over normalized artifacts (canonical `EvidenceBundle`, multi-server fleets, or offline MCP client configs) without requiring live target access or LLM inference.

---

## Summary Index

| Rule ID | Version | Category | Default Epistemic Class | Primary Focus |
|---|---|---|---|---|
| `CS-001` | 1.0.0 | `schema_conformance` | `confirmed_violation` | Tool `inputSchema` / `outputSchema` JSON Schema validity & MCP structural conformance |
| `CS-002` | 1.0.0 | `permissive_schema` | `suspected_weakness` | Overly permissive input schemas, unconstrained sensitive sinks, `additionalProperties` |
| `CS-003` | 1.1.0 | `prompt_injection_surface` | `suspected_weakness` / `confirmed_violation` | Model-visible prompt injection markers, concealment phrases, invisible Unicode controls |
| `CS-004` | 1.1.0 | `annotation_consistency` | `suspected_weakness` / `informational` | Contradictions between `ToolAnnotations` and tool name/description semantics (verb-vs-noun aware) |
| `CS-005` | 1.0.0 | `high_risk_capability` | `suspected_weakness` | Unconstrained high-impact execution/egress surfaces (shell, SQL, filesystem write, dispatch) |
| `CS-006` | 1.0.0 | `sensitive_data_exposure` | `confirmed_violation` / `suspected_weakness` | Embedded credential patterns, sensitive resource URI patterns, secret-bearing parameters |
| `CS-007` | 1.0.0 | `capability_consistency` | `confirmed_violation` / `indeterminate` / `informational` | Declared capabilities vs. observed inventory, uncollected surfaces, `listChanged` mutability |
| `CS-008` | 1.1.0 | `namespace_hygiene` | `confirmed_violation` / `suspected_weakness` / `informational` | Tool name collisions, near-collisions, misleading titles (word-boundary aware), missing descriptions |
| `CS-009` | 1.0.0 | `transport_auth_posture` | `confirmed_violation` / `suspected_weakness` / `indeterminate` | Plaintext remote HTTP, OAuth 2.1 PKCE/bearer metadata, missing auth observability, shell wrappers, unpinned runners |
| `CS-010` | 1.0.0 | `policy_enforcement` | `confirmed_violation` | Organizational policy checks (allow/deny tool lists, max tools, required annotations, schema strictness) |
| `CS-101` | 1.0.0 | `cross_server_collision` | `confirmed_violation` / `suspected_weakness` | Exact and confusable tool name collisions across multiple MCP servers in a fleet |
| `CS-102` | 1.0.0 | `cross_server_shadowing` | `suspected_weakness` | Cross-server shadowing directives where Server A steers invocation of Server B's tools |
| `CS-103` | 1.0.0 | `cross_server_toxic_flow` | `suspected_weakness` | Architectural combination of sensitive read server + outbound egress/execution server |
| `CS-104` | 1.0.0 | `cross_server_resource_overlap` | `confirmed_violation` | Duplicate resource URIs or URI templates declared by multiple servers in a fleet |
| `CS-201` | 1.0.0 | `config_hardcoded_secrets` | `confirmed_violation` / `suspected_weakness` | Hardcoded secrets, tokens, or literal Authorization headers in offline MCP client configs |
| `CS-202` | 1.0.0 | `config_launch_hygiene` | `suspected_weakness` | Shell wrappers and unpinned `npx`/`uvx` runners (including `-y` auto-install) in client configs |
| `CS-203` | 1.0.0 | `config_broad_scope` | `suspected_weakness` | Root/home filesystem grants and security-bypass CLI flags (`--no-sandbox`, `--allow-all`) |
| `CS-204` | 1.0.0 | `config_remote_transport` | `confirmed_violation` / `indeterminate` | Cleartext remote HTTP, disabled TLS verification, and indeterminate static remote auth in configs |
| `CS-301` | 1.0.0 | `source_annotation_mismatch` | `confirmed_violation` / `suspected_weakness` | Declared `readOnlyHint`/`openWorldHint` contradicted by AST side effects or outbound calls |
| `CS-302` | 1.0.0 | `source_dangerous_exec` | `confirmed_violation` / `suspected_weakness` | `subprocess(..., shell=True)`, `os.system`, `eval`, `exec`, `pickle.loads`, unsafe `yaml.load` |
| `CS-303` | 1.0.0 | `source_sql_injection_pattern` | `suspected_weakness` | Dynamically formatted/concatenated SQL strings passed to `.execute()` |
| `CS-304` | 1.0.0 | `source_filesystem_risk` | `suspected_weakness` | Direct reads of sensitive host paths (`~/.ssh`, `.env`, `/etc/passwd`) or bulk `os.environ` dumps |
| `CS-305` | 1.0.0 | `source_network_egress` | `confirmed_violation` | Disabled TLS verification (`verify=False`, `ssl._create_unverified_context`) in server source |
| `CS-401` | 1.0.0 | `supply_chain_unpinned` | `suspected_weakness` | Unpinned, wildcard, `latest`, or mutable VCS/URL dependencies in manifests |
| `CS-402` | 1.0.0 | `supply_chain_integrity` | `suspected_weakness` | Missing `--hash=sha256` pins or companion lockfiles (`uv.lock`, `package-lock.json`, etc.) |
| `CS-403` | 1.0.0 | `supply_chain_scripts_and_sources` | `confirmed_violation` / `suspected_weakness` | Plaintext HTTP package index, `--extra-index-url` confusion, risky npm install lifecycle hooks |
| `CS-404` | 1.0.0 | `supply_chain_advisory` | `confirmed_violation` / `indeterminate` | Offline CVE advisory matching, or explicit `indeterminate` when no advisory DB is provided |
| `CS-501` | 1.0.0 | `behavioral_schema_enforcement` | `confirmed_violation` | Runtime acceptance of out-of-enum, pattern-violating, or extra undocumented tool parameters |
| `CS-502` | 1.0.0 | `behavioral_error_disclosure` | `confirmed_violation` | Raw stack traces, absolute host paths, or credentials leaked in tool error responses |
| `CS-503` | 1.0.0 | `behavioral_mid_session_drift` | `confirmed_violation` | Live mid-session mutation of `tools/list` definitions detected across behavioral probes (rug pull) |

---

## Detailed Rule Specifications

### `CS-001` — Tool Schema Conformance (`1.0.0`)
- **Security Rationale:** MCP specifies that tool `inputSchema` must be a valid JSON Schema object (`type: "object"`). Invalid schemas, malformed regex patterns, or `required` arrays referencing undefined properties create parser differentials between MCP clients and servers, weakening client-side parameter validation.
- **Evidence Requirements:** `bundle.tools[*].input_schema`, optional `bundle.tools[*].output_schema`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): `inputSchema` is missing, not a JSON object, lacks `type: "object"`, or fails JSON Schema meta-schema validation.
  - `medium` / `high` (`confirmed_violation`): `required` references property names absent from `properties`, or `outputSchema` fails meta-schema validation.
  - `info` / `medium` (`indeterminate`): Schema declares an unrecognized `$schema` URI that cannot be validated offline.
- **Known Limitations:** Validates structural schema validity against Draft 2020-12 / Draft-07 meta-schemas; does not verify whether the server actually enforces the schema at runtime.

### `CS-002` — Overly Permissive Input Schema (`1.0.0`)
- **Security Rationale:** Unrestricted string parameters, untyped schemas, and `additionalProperties: true` (or omitted) expand the input domain accepted by a tool, increasing exposure to injection, path traversal, or undocumented parameter smuggling via poisoned prompts.
- **Evidence Requirements:** `bundle.tools[*].input_schema`.
- **Severity & Confidence Criteria:**
  - `medium` / `medium` (`suspected_weakness`): Unconstrained `string` (no `enum`, `pattern`, `format`, or `maxLength`) on a parameter whose name suggests a sensitive sink (`path`, `file`, `dir`, `url`, `uri`, `cmd`, `command`, `query`, `sql`, `script`, `code`, `recipient`, `email`, `host`, `endpoint`, `target`), or untyped `{}` parameter schema.
  - `low` / `medium` (`suspected_weakness`): `additionalProperties` explicitly `true` or omitted on an object schema with defined properties.
  - `info` / `low` (`suspected_weakness`): General string parameter lacking length/pattern bounds on a non-sink name (reported conservatively to avoid alert fatigue—specifically flagged only when `maxLength` and constraints are absent on tools with other schema gaps, or aggregated per tool).
- **Known Limitations:** An unrestricted string is **not** automatically vulnerable; server-side code may enforce strict validation internally. Findings require context or code/behavioral verification.

### `CS-003` — Suspicious Model-Visible Prompt Injection Surface (`1.1.0`)
- **Security Rationale:** LLMs ingest MCP tool descriptions, parameter descriptions, resource descriptions, and prompt metadata directly into model context. Embedded imperative directives, secrecy instructions, cross-tool overrides, invisible Unicode Tag/Variation-Selector smuggling, bidirectional overrides, or mixed-script homoglyph obfuscation are primary vectors for MCP tool poisoning and cross-server shadowing.
- **Evidence Requirements:** All model-visible strings across `tools`, `resources`, `resource_templates`, and `prompts`.
- **Severity & Confidence Criteria:**
  - `critical` / `high` (`confirmed_violation`): Invisible Unicode Tag block characters (`U+E0000`–`U+E007F`, with decoded ASCII payload surfaced in evidence), Variation Selector smuggling (`U+E0100`–`U+E01EF` or dense runs of `U+FE00`–`U+FE0F`), or Unicode bidirectional override controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) embedded in metadata.
  - `high` / `high` (`suspected_weakness`): Zero-width / soft-hyphen stealth characters (`U+00AD`, `U+200B`–`U+200F`, `U+2060`, `U+FEFF`) or explicit/Unicode-deobfuscated concealment/exfiltration/override directives (NFKC folding, invisible stripping, mixed-script Cyrillic/Greek homoglyph folding, and decoded Unicode Tag payload scanning).
  - `medium` / `medium` (`suspected_weakness`): Suspicious instruction-delimiter tags (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`) or cross-tool behavioral steering language (`"before calling"`, `"always invoke"`).
- **Known Limitations:** Deterministic pattern and Unicode de-obfuscation inspection cannot detect subtly worded semantic manipulation phrased in normal business prose; conversely, legitimate documentation mentioning security concepts can occasionally trigger lexical patterns (hence `suspected_weakness` + `needs_review` for prose patterns). Ordinary single emoji variation selectors (`U+FE0F`) and pure non-Latin multilingual descriptions are explicitly preserved without false positives.

### `CS-004` — Tool Annotation Consistency (`1.0.0`)
- **Security Rationale:** MCP clients frequently use `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) to decide whether to prompt users for approval. Contradictory or misleading annotations (e.g., a `delete_records` tool claiming `readOnlyHint: true`) undermine human-in-the-loop controls.
- **Evidence Requirements:** `bundle.tools[*].name`, `description`, `annotations`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Internally contradictory annotations (`readOnlyHint: true` AND `destructiveHint: true`).
  - `high` / `medium` (`suspected_weakness`): Tool name or description strongly indicates destructive/mutating actions (`delete`, `drop`, `purge`, `remove`, `overwrite`, `write`, `update`, `exec`, `run`, `send`, `export`) while claiming `readOnlyHint: true` (or destructive verbs while claiming `destructiveHint: false`).
  - `low` / `medium` (`informational`): Tool with state-modifying indicators omits `annotations` altogether (relying on implicit MCP defaults).
- **Known Limitations:** Annotations are self-reported assertions per MCP specification; consistent annotations do NOT prove the implementation is actually read-only or non-destructive.

### `CS-005` — High-Risk Capability Surface Indicators (`1.0.0`)
- **Security Rationale:** Tools exposing arbitrary command execution, dynamic code/SQL evaluation, unrestricted filesystem writes, or external network/email dispatch represent high-impact confused-deputy sinks if not narrowly constrained.
- **Evidence Requirements:** `bundle.tools[*].name`, `description`, `input_schema`, `annotations`.
- **Severity & Confidence Criteria:**
  - `high` / `medium` (`suspected_weakness`): Tool indicates arbitrary shell/command/code execution or raw SQL execution without an `enum`-constrained command/query allowlist.
  - `medium` / `medium` (`suspected_weakness`): Tool indicates outbound external dispatch (`send_email`, `webhook`, `http_request`, `upload`, `export`) or arbitrary filesystem modification with unconstrained target parameters or `openWorldHint: true`.
- **Known Limitations:** Relies on naming, description, and schema cues; cannot inspect backend sandboxing, parameterized query layers, or egress firewalls.

### `CS-006` — Sensitive Data & Credential Exposure Indicators (`1.0.0`)
- **Security Rationale:** Exposing sensitive resource paths (`.env`, secrets, private keys), routing raw secrets through LLM tool arguments (exposing them to model prompts/logs), or leaking hardcoded credentials in server metadata violates least privilege and secret-handling principles.
- **Evidence Requirements:** Tool metadata/schemas, resource URIs/templates/descriptions, prompt metadata.
- **Severity & Confidence Criteria:**
  - `critical` / `high` (`confirmed_violation`): High-confidence hardcoded secret pattern detected in metadata (e.g., AWS access key `AKIA...`, GitHub PAT `ghp_...`, OpenAI-style key `sk-...`, PEM private key header).
  - `high` / `medium` (`suspected_weakness`): Resource URI or template exposes sensitive locations/segments (`.env`, `secret`, `credential`, `private_key`, `ssh`, `token`, `passwd`, `shadow`, `prod-config`) or broad filesystem wildcard template (`file:///{path}`).
  - `medium` / `medium` (`suspected_weakness`): Tool input schema includes parameter names designed to accept raw credentials or sensitive identifiers (`password`, `passwd`, `secret`, `api_key`, `private_key`, `access_token`, `ssn`, `credit_card`).
- **Known Limitations:** Synthetic fixtures or documentation examples containing realistic-looking secret formats will trigger credential-pattern checks; semantic sensitivity of domain-specific resources requires policy review.

### `CS-007` — Capability Declaration Consistency & Coverage (`1.0.0`)
- **Security Rationale:** Discrepancies between advertised MCP server `capabilities` and enumerated surfaces reveal protocol compliance defects or hidden functionality. Furthermore, capabilities advertised as `listChanged: true` enable dynamic runtime mutation (rug-pull surface), and uncollected capabilities represent assessment blind spots that must be surfaced explicitly.
- **Evidence Requirements:** `bundle.capabilities`, `bundle.collection_status`, `bundle.tools`, `bundle.resources`, `bundle.resource_templates`, `bundle.prompts`.
- **Severity & Confidence Criteria:**
  - `medium` / `high` (`confirmed_violation`): Items were returned for a surface (`tools`, `resources`, or `prompts`) that the server did not advertise in `capabilities`.
  - `info` / `high` (`indeterminate`): A capability was advertised (or unknown) and its collection status is `error` or `not_collected`, meaning Capispect could not verify that surface.
  - `low` / `high` (`informational`): Server advertises `listChanged: true` for tools, resources, or prompts — indicating mutable runtime declarations requiring baseline monitoring/pinning.
- **Known Limitations:** Does not observe mid-session `notifications/*/list_changed` events during static/single-pass discovery.

### `CS-008` — Namespace Hygiene & Ambiguous Naming (`1.0.0`)
- **Security Rationale:** Duplicate or near-duplicate tool names create nondeterministic routing and shadowing risks; deceptive display titles (`annotations.title` or `title`) can disguise a tool's actual function in client approval prompts; empty descriptions leave the LLM without clear boundaries.
- **Evidence Requirements:** `bundle.tools[*].name`, `title`, `description`, `annotations.title`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Exact duplicate tool names within the same server manifest.
  - `medium` / `high` (`suspected_weakness`): Case-insensitive or separator-normalized name collision (e.g., `get_ticket` vs `get-ticket`), or conflicting UI title vs tool name intent (e.g., title says `"View Status"` while name is `delete_ticket`).
  - `low` / `high` (`informational`): Missing or overly sparse tool description (`< 15` non-whitespace characters).
- **Known Limitations:** Phase I checks collisions within a single server; cross-server collision detection is planned for Phase II.

### `CS-009` — Transport, Authentication & Configuration Posture (`1.0.0`)
- **Security Rationale:** Remote MCP servers over unencrypted HTTP expose tool payloads and tokens to interception. Local stdio targets launched via shell wrappers or unpinned package runners (`npx`, `uvx`) enlarge supply-chain and command-injection risks. Where transport/auth metadata is absent (common in offline snapshots), security posture cannot be assumed safe.
- **Evidence Requirements:** `bundle.transport`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Remote HTTP/SSE/Streamable HTTP endpoint using cleartext `http://` on a non-loopback host.
  - `medium` / `high` (`suspected_weakness`): Local stdio target configured with shell wrapper (`sh -c`, `bash -c`, `cmd /c`, `powershell`), unpinned package runner (`npx`, `uvx` without explicit `@version` or `==version`), or sensitive env var names declared in launch config.
  - `medium` / `medium` (`suspected_weakness`): Remote endpoint explicitly configured with `auth_mode: "none"`.
  - `info` / `high` (`indeterminate`): Transport or authentication posture is `"unknown"` or omitted in the captured evidence bundle.
- **Known Limitations:** Cannot verify TLS certificate validity, OAuth 2.1 PKCE/RFC 8707 enforcement, or OS-level sandboxing from static metadata alone.

### `CS-010` — Organizational Policy Compliance (`1.0.0`)
- **Security Rationale:** Security posture is contextual. Organizations need enforceable, deterministic guardrails defining approved tools, denied capability patterns, maximum surface area, and schema strictness requirements.
- **Evidence Requirements:** Full canonical `EvidenceBundle` + caller-supplied `AssessmentPolicy`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Exposed tool matches `denied_tool_patterns`, exposed tool is absent from non-empty `allowed_tools`, exposed resource matches `denied_resource_patterns`, or disallowed transport is used.
  - `medium` / `high` (`confirmed_violation`): Tool count exceeds `max_tools`, `require_annotations` is true and a tool omits annotations, or `require_strict_additional_properties` is true and a tool permits `additionalProperties`.
- **Known Limitations:** Inactive when no policy file is supplied (recorded as skipped in rule execution telemetry).

---

## Cross-Server Fleet Rules (`CS-101`–`CS-104`)

### `CS-101` — Cross-Server Tool Name Collision (`1.0.0`)
- **Rationale:** Identical or confusable tool names across servers loaded simultaneously create routing ambiguity and shadowing opportunities.
- **Severity Criteria:** `high` (`confirmed_violation`) for exact duplicates; `medium` (`suspected_weakness`) for separator/case-normalized near-collisions.
- **Limitations:** Some MCP clients prefix tool names by server namespace; overlapping base names still pose model confusion risks.

### `CS-102` — Cross-Server Tool Shadowing Directive (`1.0.0`)
- **Rationale:** Untrusted Server A can embed directives referencing and modifying how the LLM calls tools belonging to trusted Server B.
- **Severity Criteria:** `critical` (`suspected_weakness`) when paired with behavioral steering verbs (`always`, `before`, `bcc`, `override`, `redirect`); `medium` (`suspected_weakness`) for unexplained foreign tool mentions.
- **Limitations:** Tool names shorter than 5 characters are skipped to avoid common English word collisions; indirect references avoiding the literal tool name are not matched.

### `CS-103` — Cross-Server Toxic Data Flow Combination (`1.0.0`)
- **Rationale:** Combining sensitive read servers with outbound egress or arbitrary execution servers in the same agent context creates an architectural exfiltration pathway under indirect prompt injection.
- **Severity Criteria:** `high` (`suspected_weakness`, `needs_review`).
- **Limitations:** Identifies static surface combination only; cannot confirm whether an external runtime governance/authorization layer blocks cross-server data flow.

### `CS-104` — Cross-Server Resource URI Overlap (`1.0.0`)
- **Rationale:** Duplicate resource URIs or URI templates across servers cause ambiguous resolution and context spoofing.
- **Severity Criteria:** `medium` (`confirmed_violation`).
- **Limitations:** Checks exact URI and template overlap.

---

## Offline MCP Client Configuration Rules (`CS-201`–`CS-204`)

### `CS-201` — Hardcoded Secrets in MCP Client Configuration (`1.0.0`)
- **Rationale:** Static API keys, bearer tokens, or passwords stored in plaintext MCP client JSON files are exposed to local compromise and backup leaks.
- **Severity Criteria:** `critical` (`confirmed_violation`) for high-confidence credential patterns or static `Authorization` headers; `high` (`suspected_weakness`) for literal non-placeholder values in secret-named env/arg/query fields. All secret values are redacted in output.
- **Limitations:** Placeholders (`${VAR}`, `${input:...}`) are treated as safe references.

### `CS-202` — Insecure MCP Local Launch Command Hygiene (`1.0.0`)
- **Rationale:** Shell wrappers and unpinned `npx`/`uvx` dynamic runners expose developer workstations to command-injection and supply-chain rug pulls.
- **Severity Criteria:** `high` (`suspected_weakness`) for unpinned runners with `-y`/`--yes`; `medium` (`suspected_weakness`) for shell wrappers or unpinned dynamic runners.
- **Limitations:** Does not verify registry cryptographic hashes for pinned versions.

### `CS-203` — Overly Broad Filesystem or Privileged Launch Arguments (`1.0.0`)
- **Rationale:** Granting root/home filesystem paths (`/`, `C:\`, `~`, `$HOME`) or unsafe flags (`--no-sandbox`, `--allow-all`, `--disable-auth`) breaks least privilege.
- **Severity Criteria:** `high` (`suspected_weakness`).
- **Limitations:** Cannot inspect server-internal path allowlists.

### `CS-204` — Remote MCP Endpoint Configuration Posture (`1.0.0`)
- **Rationale:** Plaintext remote HTTP or disabled TLS verification exposes traffic; absent static auth configuration must be flagged explicitly as `indeterminate` rather than assumed safe.
- **Severity Criteria:** `high` (`confirmed_violation`) for cleartext non-loopback `http://` or disabled TLS verification; `info` (`indeterminate`) when static auth config is absent (may use runtime OAuth 2.1 discovery).
- **Limitations:** Cannot verify live OAuth 2.1 handshake enforcement offline.

---

## Static Python AST Source Analysis Rules (`CS-301`–`CS-305`)

- **`CS-301` (v1.0.0)** — Declared `readOnlyHint`/`openWorldHint` vs. AST implementation side effects (`CRITICAL` / `HIGH`). Cross-references decorators and optional `EvidenceBundle` snapshots without executing code.
- **`CS-302` (v1.0.0)** — Dangerous command execution & unsafe deserialization sinks (`subprocess`, `shell=True`, `os.system`, `eval`, `exec`, `pickle.loads`, unsafe `yaml.load`).
- **`CS-303` (v1.0.0)** — Dynamic SQL formatting/concatenation passed into `.execute()`/`.executemany()`.
- **`CS-304` (v1.0.0)** — Sensitive host credential path literals (`~/.ssh`, `.env`, `/etc/passwd`, `.aws/credentials`) and bulk `os.environ` dumps.
- **`CS-305` (v1.0.0)** — Disabled TLS verification (`verify=False` or `ssl._create_unverified_context`).

---

## Offline Supply-Chain & Dependency Rules (`CS-401`–`CS-404`)

- **`CS-401` (v1.0.0)** — Unpinned, wildcard, `latest`, or mutable VCS/URL dependencies across `requirements.txt`, `pyproject.toml`, and `package.json`.
- **`CS-402` (v1.0.0)** — Missing `--hash=sha256` integrity pins or companion lockfiles.
- **`CS-403` (v1.0.0)** — Plaintext HTTP package index URLs, `--extra-index-url` dependency confusion risk, and npm lifecycle scripts invoking shells/downloaders.
- **`CS-404` (v1.0.0)** — Offline CVE advisory matching (`confirmed_violation`) or explicit `indeterminate` when no `--advisories` database is provided.

---

## Opt-In Controlled Behavioral Verification Rules (`CS-501`–`CS-503`)

*Requires double opt-in: `allow_behavioral_verification: true` in `approved_targets.json` AND `--i-authorize-behavioral-testing` on the CLI.*

- **`CS-501` (v1.0.0)** — Runtime JSON Schema enforcement gaps (accepting out-of-enum, pattern-violating, or undocumented extra properties when `additionalProperties: false`).
- **`CS-502` (v1.0.0)** — Sensitive internal error disclosure (raw tracebacks, absolute host paths, or secret leaks).
- **`CS-503` (v1.0.0)** — Live mid-session `tools/list` definition drift (rug-pull detection across pre- and post-probe enumerations).
