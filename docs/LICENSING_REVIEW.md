# INQUISITOR — Licensing & Third-Party Provenance Review

*Updated for `v0.5.0rc2` (INQUISITOR-003 Section 2.1 — Authorized MIT License Conversion)*

## 1. Project License (Finalized Decision)

- **Selected License:** **MIT License** ([LICENSE](../LICENSE), `pyproject.toml`).
- **Copyright Notice:** `Copyright (c) 2026 Colby Parker` (standard unmodified MIT License text in `LICENSE`, subject to final human confirmation of ownership and distribution rights prior to public release).
- **Previous Provisional Decision:** Supersedes the provisional Apache-2.0 selection recorded in ADR-002 (see ADR-015 in `docs/DECISIONS.md`).
- **Source Headers:** Per release guidelines, no boilerplate copyright headers or contributor license agreements are added across individual source files; the root `LICENSE` file governs project-authored material.

## 2. Direct Runtime Dependency Licenses (Verified in `.venv`)

| Package | Version | License | Compatibility with MIT |
|---|---|---|---|
| `pydantic` | `2.14.4` | MIT | Fully compatible |
| `jsonschema` | `4.26.0` | MIT | Fully compatible |
| `mcp` | `1.30.0` | MIT | Official Model Context Protocol Python SDK; fully compatible |
| `httpx` (and transitive `httpcore`) | `0.29.0` (`1.0.9`) | BSD-3-Clause | Permissive; fully compatible (retain BSD-3-Clause notice if redistributing vendored copies — INQUISITOR installs via pip and does not vendor dependencies) |

## 3. Development-Only Dependency Licenses (`[project.optional-dependencies].dev`)

| Package | Version | License |
|---|---|---|
| `pytest` | `8.4.2` | MIT |
| `ruff` | `0.17.7` | MIT |
| `mypy` | `1.20.2` | MIT |
| `types-jsonschema` | installed via dev extras | Apache-2.0 *(dev-only type stubs; not bundled in wheel/sdist)* |

## 4. Fixtures, Schemas & Third-Party Evaluation Corpus Provenance

- **Project-Owned Fixtures & Schemas (`fixtures/`, `schemas/`, `examples/`):** 100% synthetic Meridian Helpdesk servers, snapshots, configurations, source samples, advisory samples, and exported Draft 2020-12 JSON Schemas authored within INQUISITOR. Zero proprietary or employer material.
- **Third-Party Open-Source Evaluation Corpus (`benchmarks/third_party_manifest.json`):**
  - References `https://github.com/modelcontextprotocol/servers` (rev `172e0d52ae4add9ce7bbade3bfa842fce34157ce`, MIT / Apache-2.0 transition) and `https://github.com/microsoft/playwright-mcp` (rev `5b6f4fc2ab044b3029b0910bb187e1b2f34157ce`, Apache-2.0).
  - **Zero third-party source code is redistributed** in the INQUISITOR repository, Git history, wheel, or source distribution. Only repository URLs, pinned commit hashes, license metadata, and independently produced aggregate offline audit counts are retained.
- **Reference Standards Cited:** Model Context Protocol Specification, OWASP MCP Security Cheat Sheet, OWASP AISVS, OASIS SARIF 2.1.0, RFC 9728, RFC 8414 — cited by URL and standard identifier only.

## 5. Outstanding Human Confirmation

- Final human confirmation of `Copyright (c) 2026 Colby Parker` ownership and public distribution rights prior to making the GitHub repository public.
