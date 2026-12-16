# INQUISITOR — Architectural Decision Records (ADRs)

This document records significant technical and security decisions made during the development of INQUISITOR, along with their rationale, alternatives considered, and reversibility.

---

## ADR-001: Python 3.12+ with Minimal Runtime Dependencies
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Implement INQUISITOR in Python 3.12+ using a `src/` layout, with runtime dependencies limited to `pydantic`, `jsonschema`, and the official `mcp` Python SDK. Use standard library `argparse`, `html`, `hashlib`, `json`, and `pathlib` for CLI, reporting, and fingerprinting.
- **Rationale:** Minimizes supply chain exposure, speeds up installation on Windows/Linux/macOS, guarantees predictable deterministic behavior, and leverages the official MCP SDK for protocol-accurate discovery without re-implementing JSON-RPC framing.
- **Reversibility:** High. CLI can later adopt `typer`/`rich` if interactive UX demands grow, without affecting core models or rule engines.

## ADR-002: Apache License 2.0 *(Superseded by ADR-015)*
- **Date:** 2026-12-15
- **Status:** Superseded by ADR-015 (MIT License)
- **Decision:** License the project under Apache License 2.0.
- **Rationale:** Standard permissive license for enterprise open-source security tooling (aligned with peers such as Snyk Agent Scan and Cisco MCP Scanner), provides explicit patent grant protection, and is compatible with MIT-licensed dependencies.
- **Reversibility:** High prior to public publication.

## ADR-003: Zero-LLM Deterministic Core Engine
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** All Phase I security rules, baseline generation, schema diffing, and reporting execute 100% locally and deterministically without LLM calls, GPUs, or external APIs.
- **Rationale:** Reproducibility and auditability are foundational for security regression gates. Non-deterministic model judgments complicate CI gating and inflate false confidence. Optional model-assisted interpretation may be added in a future phase strictly as an opt-in layer that never mutates deterministic findings.
- **Reversibility:** Foundational invariant.

## ADR-004: Explicit Four-State Epistemic Classification
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Every `Finding` explicitly carries both an `epistemic_class` (`confirmed_violation`, `suspected_weakness`, `informational`, `indeterminate`) and a `verification_status` (`verified`, `needs_review`, `indeterminate`), independent of `severity` and `confidence`.
- **Rationale:** Directly observable protocol/schema violations (e.g., invalid JSON Schema, embedded AWS key, unencrypted remote HTTP) must not be conflated with heuristic risks (e.g., unconstrained string input) or unverifiable gaps (e.g., missing auth metadata in an offline snapshot).
- **Reversibility:** Medium (part of versioned `inquisitor.assessment/v1` schema).

## ADR-005: Canonical JSON + SHA-256 Fingerprinting Excluding Volatile Metadata
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Compute deterministic SHA-256 fingerprints over canonical JSON (`sort_keys=True`, compact separators, ASCII-escaped) of normalized server identity, protocol version, capabilities, sorted tools, sorted resources/templates, and sorted prompts — explicitly excluding volatile capture timestamps and local file paths.
- **Rationale:** Ensures two captures of the exact same server surface produce identical hashes regardless of JSON key ordering or list ordering returned by the server, eliminating noisy diffs while preserving every security-relevant semantic difference.
- **Reversibility:** Medium (versioned via `fingerprint_algorithm: "inquisitor-canonical-sha256-v1"`).

## ADR-006: Approved Target Manifest Required for Local Discovery
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** `inquisitor discover --target <id>` resolves targets exclusively from an explicitly supplied or project-default approved target manifest JSON file (`approved_targets.json`), launches processes with `shell=False` and a minimal allowlisted environment dictionary, enforces RPC timeouts, and never invokes `tools/call`.
- **Rationale:** Launching an arbitrary stdio MCP server is equivalent to arbitrary local code execution. Requiring an explicit allowlist prevents accidental execution of untrusted servers while enabling reproducible local discovery against controlled reference servers.
- **Reversibility:** High.

## ADR-007: Self-Contained, Zero-JavaScript HTML Reports with Strict Escaping and CSP
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Generate single-file HTML assessment and comparison reports using inline CSS, zero external CDN dependencies, zero JavaScript, a strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none';">`, and strict `html.escape(..., quote=True)` on all dynamic values.
- **Rationale:** Assessed MCP metadata is untrusted and frequently contains adversarial payloads. Eliminating JavaScript and external network loads prevents XSS and data exfiltration when security analysts open reports locally.
- **Reversibility:** High.

## ADR-008: Versioned Data Contracts for External Governance Interoperability
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Version all serialized JSON artifacts (`inquisitor.evidence/v1`, `inquisitor.baseline/v1`, `inquisitor.assessment/v1`, `inquisitor.comparison/v1`, `inquisitor.config_audit/v1`, `inquisitor.fleet/v1`) and keep zero code or runtime coupling to external authorization engines.
- **Rationale:** Satisfies strict project independence while enabling future downstream policy export or runtime authorization integration cleanly via stable JSON contracts.
- **Reversibility:** Foundational invariant.

## ADR-009: HTTPS-Only Approved Streamable HTTP Discovery with Disabled Redirects
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Require `https://` for all remote Streamable HTTP approved targets, disable HTTP redirects (`follow_redirects=False`), permit cleartext `http://` only when BOTH `allow_insecure_loopback=true` AND hostname is strictly loopback (`127.0.0.1`, `localhost`, `::1`), and keep OAuth metadata inspection strictly read-only (`GET /.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`).
- **Rationale:** Prevents SSRF redirect pivoting to internal metadata services, prevents credential leakage over plaintext networks, and enables deterministic offline-capable local loopback integration testing without external network calls.
- **Reversibility:** High.

## ADR-010: Strict Secret Redaction in Offline MCP Client Config Audits
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Never persist or echo literal secret values from `env`, `headers`, `args`, or URL query parameters in `ConfigAuditReport` JSON, Terminal, HTML, or SARIF outputs; record only key names and redacted summaries.
- **Rationale:** Prevents security audit artifacts themselves from becoming secondary credential leaks when uploaded to CI systems or shared with teams.
- **Reversibility:** Foundational security invariant.

## ADR-011: Mandatory Double Opt-In for Controlled Behavioral Verification
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Behavioral verification (`inquisitor verify-behavior`) refuses execution unless BOTH (a) the approved target manifest explicitly sets `allow_behavioral_verification: true` AND (b) the operator passes `--i-authorize-behavioral-testing` at invocation time. Probes are restricted to harmless schema-boundary inputs, error inspection, and mid-session `tools/list` drift comparison.

## ADR-012: Fail-Closed Container Isolation & DNS-Resolution SSRF Guard (Phase VI)
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Introduce explicit `ExecutionProfile` (`offline`, `trusted_local`, `isolated_container`, `unsupported`) and raise `IsolationUnavailableError` whenever required container isolation (`podman`/`docker`) cannot be established—never falling back silently to an unrestricted subprocess. Validate resolved IPv4/IPv6/IPv4-mapped-IPv6 addresses, reject alternate numeric IP encodings, and disable ambient proxy environment variables (`trust_env=False`).
- **Reversibility:** High.

## ADR-013: Role- & Policy-Aware Capability Graphs Supplementing Flat Fleet Rules (Phase VIII)
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Model MCP fleets via versioned `inquisitor.capability_graph/v1` and `inquisitor.graph_diff/v1` contracts incorporating optional `DeploymentContext` (`agent_roles`, `server_trust_domains`, `resource_classifications`, `destination_policies`) rather than replacing flat fleet rules (`IQ-101`–`IQ-104`). Every path explicitly disclaims observed disclosure in favor of bounded potential reachability.
- **Reversibility:** Medium (exported Draft 2020-12 JSON Schemas).

## ADR-014: Out-of-Band Digest Authenticity, Scoped Expiring Suppressions, and 5-State Coverage Gates (Phase IX)
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Separate baseline representation integrity from authenticity by requiring an externally retained SHA-256 trust anchor (`--expected-digest`) plus monotonic `baseline_sequence` and `approval_digest`. Reject broad wildcard suppressions (`*`, `all`, `any`), preserve suppressed findings visibly as `suppressed_not_resolved`, and return distinct exit code `4` (`incomplete`) when mandatory assessment coverage is missing.
- **Reversibility:** Medium (versioned `inquisitor.suppressions/v1`, `inquisitor.gate_result/v1`).

## ADR-015: MIT License Adoption, Socket-Bound SSRF Pinning, and Experimental Container Restriction (`v0.5.0rc2`)
- **Date:** 2026-12-15
- **Status:** Accepted (Supersedes ADR-002)
- **Decision:**
  1. Adopt the standard unmodified **MIT License** (`Copyright (c) 2026 Colby Parker`) for INQUISITOR prior to initial public GitHub release.
  2. Eliminate the DNS-rebinding TOCTOU window in `http_discovery.py` via `ValidatedAsyncNetworkBackend` (single-resolution TCP binding to validated IP while preserving original-hostname TLS SNI/cert verification) and run OAuth metadata probes through a separate unauthenticated, byte-bounded HTTP client so hostile servers cannot capture target Bearer tokens.
  3. Restrict live container execution (`run_bounded_isolated_command`) behind explicit `allow_experimental_unverified=False` default until exercised on a Linux Docker/Podman host.
- **Reversibility:** High for implementation guards; MIT license finalized for public release.

## ADR-016: Project Rename to Capispect (`v0.6.0rc1`) and Standing Phase Zero Doctrine
- **Date:** 2026-12-16
- **Status:** Accepted
- **Decision:**
  1. Rename the project from **INQUISITOR** (`inquisitor-mcp`, `IQ-*`, `inquisitor.*`) to **Capispect** (`capispect`, `CS-*`, `capispect.*`) in `v0.6.0rc1` after identifying pre-existing ecosystem naming conflicts, including an existing `inquisitor-mcp` distribution on PyPI (clearance documented in `docs/NAME_CLEARANCE.md`).
  2. Preserve all prior Git history, research tags, frozen benchmark corpora, and historical measurements unmodified, and provide explicit read-compatibility helpers (`src/capispect/compat.py`) for legacy `inquisitor.*/v1` artifacts and `IQ-XXX` aliases.
  3. Establish a permanent **Phase Zero Doctrine** in `AGENTS.md` requiring pre-implementation name/registry clearance, prior-art survey, and build-vs-extend evaluation before future major extensions or public projects.
- **Reversibility:** Low post-public-release (intentional canonical namespace stabilization).
- **Rationale:** Prevents accidental invocation of `tools/call` on production or read-only discovery targets while enabling deterministic verification of runtime schema enforcement and live rug-pull behavior on isolated test servers.
- **Reversibility:** Foundational security invariant.

## ADR-012: Pure AST Source Analysis Without Target Imports
- **Date:** 2026-12-15
- **Status:** Accepted
- **Decision:** Implement static Python source analysis strictly via stdlib `ast.parse()` rather than dynamic `importlib` introspection.
- **Rationale:** Importing untrusted MCP server Python files executes top-level module code immediately. Pure AST inspection guarantees zero code execution while detecting annotation-vs-implementation contradictions (`IQ-301`) and dangerous sinks (`IQ-302`–`IQ-305`).
- **Reversibility:** Foundational security invariant.

---

## ADR-017: Optional Ed25519 Baseline Signing & TUF-Inspired External Rollback State (`CAPISPECT-002` Phase IV)
- **Decision:** Add domain-separated Ed25519 baseline signatures (`cryptography` library, `capispect.signature.ed25519.v1`) verified against `TrustRootConfig` plus an external `TrustedBaselineState` (`capispect.trusted_state/v1`), while preserving backward-compatible external SHA-256 digest anchoring.
- **Rationale:** Phase I reconciliation and TUF literature confirmed that neither internal SHA-256 hashes nor a valid signature alone prevent historical rollback or equivocation without externally anchored latest-sequence state.

## ADR-018: Epistemically Isolated External Evidence Ingestion & Correlation (`CAPISPECT-002` Phase V)
- **Decision:** Introduce `capispect.external_evidence/v1` and `capispect.correlation/v1` supporting SARIF 2.1.0 plus MCPRadar, Cisco MCP Scanner, and MCP Aegis JSON adapters, strictly capping imported findings at `suspected_weakness`/`informational`/`indeterminate` (`verification_status=needs_review`) and barring imported data from modifying policies, approvals, or suppressions.
- **Rationale:** Enables Capispect to complement stronger SAST, endpoint, and functional QA tools without sacrificing deterministic offline trust boundaries or inflating unverified observations into confirmed violations.

## ADR-019: Isolated Counterfactual Simulation Reusing Production Graph Engine (`CAPISPECT-002` Phase VI)
- **Decision:** Implement `capispect simulate` (`src/capispect/simulation/`) by applying declarative `CounterfactualProposal` operations to deep-copied baseline bundles and `DeploymentContext`, then invoking production `build_capability_graph()` and `compare_capability_graphs()`.
- **Rationale:** Guarantees semantic parity between live graph diffing and pre-merge counterfactual simulation while preventing mutation of observed state and avoiding maintenance drift of a parallel graph engine.
