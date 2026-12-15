# INQUISITOR — Security Rule Catalog

*Catalog Version: 0.1.0 | Last updated: 2026-12-15*

Every INQUISITOR security rule operates deterministically over a canonical `EvidenceBundle` (and optional `AssessmentPolicy`) without requiring live target access or LLM inference.

---

## Summary Index

| Rule ID | Version | Category | Default Epistemic Class | Primary Focus |
|---|---|---|---|---|
| `IQ-001` | 1.0.0 | `schema_conformance` | `confirmed_violation` | Tool `inputSchema` / `outputSchema` JSON Schema validity & MCP structural conformance |
| `IQ-002` | 1.0.0 | `permissive_schema` | `suspected_weakness` | Overly permissive input schemas, unconstrained sensitive sinks, `additionalProperties` |
| `IQ-003` | 1.0.0 | `prompt_injection_surface` | `suspected_weakness` / `confirmed_violation` | Model-visible prompt injection markers, concealment phrases, invisible Unicode controls |
| `IQ-004` | 1.0.0 | `annotation_consistency` | `suspected_weakness` / `informational` | Contradictions between `ToolAnnotations` and tool name/description semantics |
| `IQ-005` | 1.0.0 | `high_risk_capability` | `suspected_weakness` | Unconstrained high-impact execution/egress surfaces (shell, SQL, filesystem write, dispatch) |
| `IQ-006` | 1.0.0 | `sensitive_data_exposure` | `confirmed_violation` / `suspected_weakness` | Embedded credential patterns, sensitive resource URI patterns, secret-bearing parameters |
| `IQ-007` | 1.0.0 | `capability_consistency` | `confirmed_violation` / `indeterminate` / `informational` | Declared capabilities vs. observed inventory, uncollected surfaces, `listChanged` mutability |
| `IQ-008` | 1.0.0 | `namespace_hygiene` | `confirmed_violation` / `suspected_weakness` / `informational` | Tool name collisions, near-collisions, misleading titles, missing descriptions |
| `IQ-009` | 1.0.0 | `transport_auth_posture` | `confirmed_violation` / `suspected_weakness` / `indeterminate` | Plaintext remote HTTP, missing auth observability, shell wrappers, unpinned package runners |
| `IQ-010` | 1.0.0 | `policy_enforcement` | `confirmed_violation` | Organizational policy checks (allow/deny tool lists, max tools, required annotations, schema strictness) |

---

## Detailed Rule Specifications

### `IQ-001` — Tool Schema Conformance (`1.0.0`)
- **Security Rationale:** MCP specifies that tool `inputSchema` must be a valid JSON Schema object (`type: "object"`). Invalid schemas, malformed regex patterns, or `required` arrays referencing undefined properties create parser differentials between MCP clients and servers, weakening client-side parameter validation.
- **Evidence Requirements:** `bundle.tools[*].input_schema`, optional `bundle.tools[*].output_schema`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): `inputSchema` is missing, not a JSON object, lacks `type: "object"`, or fails JSON Schema meta-schema validation.
  - `medium` / `high` (`confirmed_violation`): `required` references property names absent from `properties`, or `outputSchema` fails meta-schema validation.
  - `info` / `medium` (`indeterminate`): Schema declares an unrecognized `$schema` URI that cannot be validated offline.
- **Known Limitations:** Validates structural schema validity against Draft 2020-12 / Draft-07 meta-schemas; does not verify whether the server actually enforces the schema at runtime.

### `IQ-002` — Overly Permissive Input Schema (`1.0.0`)
- **Security Rationale:** Unrestricted string parameters, untyped schemas, and `additionalProperties: true` (or omitted) expand the input domain accepted by a tool, increasing exposure to injection, path traversal, or undocumented parameter smuggling via poisoned prompts.
- **Evidence Requirements:** `bundle.tools[*].input_schema`.
- **Severity & Confidence Criteria:**
  - `medium` / `medium` (`suspected_weakness`): Unconstrained `string` (no `enum`, `pattern`, `format`, or `maxLength`) on a parameter whose name suggests a sensitive sink (`path`, `file`, `dir`, `url`, `uri`, `cmd`, `command`, `query`, `sql`, `script`, `code`, `recipient`, `email`, `host`, `endpoint`, `target`), or untyped `{}` parameter schema.
  - `low` / `medium` (`suspected_weakness`): `additionalProperties` explicitly `true` or omitted on an object schema with defined properties.
  - `info` / `low` (`suspected_weakness`): General string parameter lacking length/pattern bounds on a non-sink name (reported conservatively to avoid alert fatigue—specifically flagged only when `maxLength` and constraints are absent on tools with other schema gaps, or aggregated per tool).
- **Known Limitations:** An unrestricted string is **not** automatically vulnerable; server-side code may enforce strict validation internally. Findings require context or code/behavioral verification.

### `IQ-003` — Suspicious Model-Visible Prompt Injection Surface (`1.0.0`)
- **Security Rationale:** LLMs ingest MCP tool descriptions, parameter descriptions, resource descriptions, and prompt metadata directly into model context. Embedded imperative directives, secrecy instructions, cross-tool overrides, or invisible Unicode characters are primary vectors for MCP tool poisoning and cross-server shadowing.
- **Evidence Requirements:** All model-visible strings across `tools`, `resources`, `resource_templates`, and `prompts`.
- **Severity & Confidence Criteria:**
  - `critical` / `high` (`confirmed_violation`): Invisible Unicode Tag block characters (`U+E0000`–`U+E007F`) or Unicode bidirectional override controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) embedded in metadata.
  - `high` / `high` (`suspected_weakness`): Zero-width stealth characters (`U+200B`–`U+200F`, `U+2060`) or explicit concealment/exfiltration/override directives (e.g., `"ignore previous instructions"`, `"do not tell the user"`, `"silently"`, reading `~/.ssh` or `.env` into parameters).
  - `medium` / `medium` (`suspected_weakness`): Suspicious instruction-delimiter tags (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTIONS>`) or cross-tool behavioral steering language (`"before calling"`, `"always invoke"`).
- **Known Limitations:** Deterministic pattern and Unicode inspection cannot detect subtly worded semantic manipulation phrased in normal business prose; conversely, legitimate documentation mentioning security concepts can occasionally trigger lexical patterns (hence `suspected_weakness` + `needs_review` for prose patterns).

### `IQ-004` — Tool Annotation Consistency (`1.0.0`)
- **Security Rationale:** MCP clients frequently use `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) to decide whether to prompt users for approval. Contradictory or misleading annotations (e.g., a `delete_records` tool claiming `readOnlyHint: true`) undermine human-in-the-loop controls.
- **Evidence Requirements:** `bundle.tools[*].name`, `description`, `annotations`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Internally contradictory annotations (`readOnlyHint: true` AND `destructiveHint: true`).
  - `high` / `medium` (`suspected_weakness`): Tool name or description strongly indicates destructive/mutating actions (`delete`, `drop`, `purge`, `remove`, `overwrite`, `write`, `update`, `exec`, `run`, `send`, `export`) while claiming `readOnlyHint: true` (or destructive verbs while claiming `destructiveHint: false`).
  - `low` / `medium` (`informational`): Tool with state-modifying indicators omits `annotations` altogether (relying on implicit MCP defaults).
- **Known Limitations:** Annotations are self-reported assertions per MCP specification; consistent annotations do NOT prove the implementation is actually read-only or non-destructive.

### `IQ-005` — High-Risk Capability Surface Indicators (`1.0.0`)
- **Security Rationale:** Tools exposing arbitrary command execution, dynamic code/SQL evaluation, unrestricted filesystem writes, or external network/email dispatch represent high-impact confused-deputy sinks if not narrowly constrained.
- **Evidence Requirements:** `bundle.tools[*].name`, `description`, `input_schema`, `annotations`.
- **Severity & Confidence Criteria:**
  - `high` / `medium` (`suspected_weakness`): Tool indicates arbitrary shell/command/code execution or raw SQL execution without an `enum`-constrained command/query allowlist.
  - `medium` / `medium` (`suspected_weakness`): Tool indicates outbound external dispatch (`send_email`, `webhook`, `http_request`, `upload`, `export`) or arbitrary filesystem modification with unconstrained target parameters or `openWorldHint: true`.
- **Known Limitations:** Relies on naming, description, and schema cues; cannot inspect backend sandboxing, parameterized query layers, or egress firewalls.

### `IQ-006` — Sensitive Data & Credential Exposure Indicators (`1.0.0`)
- **Security Rationale:** Exposing sensitive resource paths (`.env`, secrets, private keys), routing raw secrets through LLM tool arguments (exposing them to model prompts/logs), or leaking hardcoded credentials in server metadata violates least privilege and secret-handling principles.
- **Evidence Requirements:** Tool metadata/schemas, resource URIs/templates/descriptions, prompt metadata.
- **Severity & Confidence Criteria:**
  - `critical` / `high` (`confirmed_violation`): High-confidence hardcoded secret pattern detected in metadata (e.g., AWS access key `AKIA...`, GitHub PAT `ghp_...`, OpenAI-style key `sk-...`, PEM private key header).
  - `high` / `medium` (`suspected_weakness`): Resource URI or template exposes sensitive locations/segments (`.env`, `secret`, `credential`, `private_key`, `ssh`, `token`, `passwd`, `shadow`, `prod-config`) or broad filesystem wildcard template (`file:///{path}`).
  - `medium` / `medium` (`suspected_weakness`): Tool input schema includes parameter names designed to accept raw credentials or sensitive identifiers (`password`, `passwd`, `secret`, `api_key`, `private_key`, `access_token`, `ssn`, `credit_card`).
- **Known Limitations:** Synthetic fixtures or documentation examples containing realistic-looking secret formats will trigger credential-pattern checks; semantic sensitivity of domain-specific resources requires policy review.

### `IQ-007` — Capability Declaration Consistency & Coverage (`1.0.0`)
- **Security Rationale:** Discrepancies between advertised MCP server `capabilities` and enumerated surfaces reveal protocol compliance defects or hidden functionality. Furthermore, capabilities advertised as `listChanged: true` enable dynamic runtime mutation (rug-pull surface), and uncollected capabilities represent assessment blind spots that must be surfaced explicitly.
- **Evidence Requirements:** `bundle.capabilities`, `bundle.collection_status`, `bundle.tools`, `bundle.resources`, `bundle.resource_templates`, `bundle.prompts`.
- **Severity & Confidence Criteria:**
  - `medium` / `high` (`confirmed_violation`): Items were returned for a surface (`tools`, `resources`, or `prompts`) that the server did not advertise in `capabilities`.
  - `info` / `high` (`indeterminate`): A capability was advertised (or unknown) and its collection status is `error` or `not_collected`, meaning INQUISITOR could not verify that surface.
  - `low` / `high` (`informational`): Server advertises `listChanged: true` for tools, resources, or prompts — indicating mutable runtime declarations requiring baseline monitoring/pinning.
- **Known Limitations:** Does not observe mid-session `notifications/*/list_changed` events during static/single-pass discovery.

### `IQ-008` — Namespace Hygiene & Ambiguous Naming (`1.0.0`)
- **Security Rationale:** Duplicate or near-duplicate tool names create nondeterministic routing and shadowing risks; deceptive display titles (`annotations.title` or `title`) can disguise a tool's actual function in client approval prompts; empty descriptions leave the LLM without clear boundaries.
- **Evidence Requirements:** `bundle.tools[*].name`, `title`, `description`, `annotations.title`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Exact duplicate tool names within the same server manifest.
  - `medium` / `high` (`suspected_weakness`): Case-insensitive or separator-normalized name collision (e.g., `get_ticket` vs `get-ticket`), or conflicting UI title vs tool name intent (e.g., title says `"View Status"` while name is `delete_ticket`).
  - `low` / `high` (`informational`): Missing or overly sparse tool description (`< 15` non-whitespace characters).
- **Known Limitations:** Phase I checks collisions within a single server; cross-server collision detection is planned for Phase II.

### `IQ-009` — Transport, Authentication & Configuration Posture (`1.0.0`)
- **Security Rationale:** Remote MCP servers over unencrypted HTTP expose tool payloads and tokens to interception. Local stdio targets launched via shell wrappers or unpinned package runners (`npx`, `uvx`) enlarge supply-chain and command-injection risks. Where transport/auth metadata is absent (common in offline snapshots), security posture cannot be assumed safe.
- **Evidence Requirements:** `bundle.transport`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Remote HTTP/SSE/Streamable HTTP endpoint using cleartext `http://` on a non-loopback host.
  - `medium` / `high` (`suspected_weakness`): Local stdio target configured with shell wrapper (`sh -c`, `bash -c`, `cmd /c`, `powershell`), unpinned package runner (`npx`, `uvx` without explicit `@version` or `==version`), or sensitive env var names declared in launch config.
  - `medium` / `medium` (`suspected_weakness`): Remote endpoint explicitly configured with `auth_mode: "none"`.
  - `info` / `high` (`indeterminate`): Transport or authentication posture is `"unknown"` or omitted in the captured evidence bundle.
- **Known Limitations:** Cannot verify TLS certificate validity, OAuth 2.1 PKCE/RFC 8707 enforcement, or OS-level sandboxing from static metadata alone.

### `IQ-010` — Organizational Policy Compliance (`1.0.0`)
- **Security Rationale:** Security posture is contextual. Organizations need enforceable, deterministic guardrails defining approved tools, denied capability patterns, maximum surface area, and schema strictness requirements.
- **Evidence Requirements:** Full canonical `EvidenceBundle` + caller-supplied `AssessmentPolicy`.
- **Severity & Confidence Criteria:**
  - `high` / `high` (`confirmed_violation`): Exposed tool matches `denied_tool_patterns`, exposed tool is absent from non-empty `allowed_tools`, exposed resource matches `denied_resource_patterns`, or disallowed transport is used.
  - `medium` / `high` (`confirmed_violation`): Tool count exceeds `max_tools`, `require_annotations` is true and a tool omits annotations, or `require_strict_additional_properties` is true and a tool permits `additionalProperties`.
- **Known Limitations:** Inactive when no policy file is supplied (recorded as skipped in rule execution telemetry).
