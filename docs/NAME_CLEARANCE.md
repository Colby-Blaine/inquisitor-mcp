# Capispect — Nomenclature & Namespace Clearance Record

*Date: `2026-12-16` | Directive: `CAPISPECT-001` Stage A*

> **Scope Disclaimer:** This document records practical open-source nomenclature and package-registry due diligence prior to rebranding. It is **not** formal legal trademark clearance or legal advice.

---

## 1. Decision Summary

**Result: CLEAR TO PROCEED** with canonical designation **Capispect** (`github.com/ParkerFoundry/capispect`, Python distribution & import namespace `capispect`, CLI `capispect`, schema namespace `capispect.*`, rule prefix `CS-*`).

No exact relevant naming conflict or occupied required package namespace was found across PyPI, npm, GitHub repositories/organizations, or indexed web searches for cybersecurity/MCP tooling.

---

## 2. Direct Registry Verification Results

Direct HTTP/API queries executed on `2026-12-16`:

| Registry / API | Query / Endpoint | Verification Method | Observed Result | Availability |
|---|---|---|---|---|
| **PyPI** | `GET https://pypi.org/pypi/capispect/json` | Direct API check | `HTTP 404` | **Available** |
| **PyPI** | `GET https://pypi.org/pypi/capispect-mcp/json` | Direct API check | `HTTP 404` | **Available** |
| **PyPI** | `GET https://pypi.org/pypi/capi-spect/json` | Direct API check | `HTTP 404` | **Available** |
| **PyPI** | `GET https://pypi.org/pypi/capability-inspector/json` | Direct API check | `HTTP 404` | **Available** |
| **PyPI** | `capspect`, `kapispect`, `capinspect`, `cap-inspect` | Direct API check | `HTTP 404` (all 4) | **Available** |
| **npm** | `GET https://registry.npmjs.org/capispect` | Direct API check | `HTTP 404` | **Available** |
| **npm** | `capispect-mcp`, `capi-spect`, `capability-inspector` | Direct API check | `HTTP 404` (all 3) | **Available** |
| **npm** | `capspect`, `kapispect`, `capinspect`, `cap-inspect` | Direct API check | `HTTP 404` (all 4) | **Available** |
| **GitHub Repositories** | `search/repositories?q=capispect` | Authenticated GitHub API | `total_count: 0` | **No matches** |
| **GitHub Repositories** | `search/repositories?q=capispect-mcp` | Authenticated GitHub API | `total_count: 0` | **No matches** |
| **GitHub Users / Orgs** | `search/users?q=capispect` & `q=capi-spect` | Authenticated GitHub API | `total_count: 0` | **No matches** |
| **GitHub Repositories** | `search/repositories?q=capi-spect` | Authenticated GitHub API | `total_count: 4` (unrelated physics/finance/fireworks repos, e.g. `raytreinen/Spectral-Method-Capillarity`) | No relevant conflict |
| **GitHub Repositories** | `search/repositories?q=capspect` & `kapispect` | Authenticated GitHub API | `total_count: 0` | **No matches** |
| **GitHub Repositories** | `search/repositories?q=capinspect` | Authenticated GitHub API | `total_count: 3` (unrelated bottle-cap / vision demos `CapInspection`) | No relevant conflict |
| **GitHub Repositories** | `search/repositories?q=capability-inspector` | Authenticated GitHub API | `total_count: 18` (incl. `tree-freedom/dsh-capability-inspector` for DeepSeek Harness and Android/web inspectors) | Generic descriptive phrase occupied; confirms `Capispect` is preferable over `capability-inspector` |

---

## 3. Indexed Web Search Results (Non-Direct)

Queries executed via indexed web search on `2026-12-16`:

1. `"Capispect" OR "CapiSpect" OR "Capi-Spect" OR "capispect-mcp" software security MCP`
   - **Relevant Matches:** None. Only unrelated phonetically distant tools appeared (e.g., `Capa` headless CMS at `capacms.com`).
2. `"Capispect" trademark OR USPTO OR cybersecurity OR academic paper`
   - **Relevant Matches:** None indexed across web-indexed trademark, cybersecurity, or academic sources.
3. `"Capispect" OR "capspect" OR "capinspect" MCP registry directory Glama Smithery PulseMCP`
   - **Relevant Matches:** None in MCP registries; `CapInspect` refers to unrelated industrial bottle-cap inspection hardware and CHERI instruction-set utilities.

---

## 4. Unverified Sources & Residual Naming Uncertainty

- **Unverified Direct Trademark Databases:** Direct USPTO TSDR, EUIPO eSearch, and WIPO Global Brand Database portal queries were not executed programmatically; indexed web searches are not a substitute for formal trademark clearance.
- **MCP Third-Party Directories:** Glama, Smithery, and PulseMCP were checked via indexed web search rather than private registry APIs.
- **Unreserved Package Namespaces:** Because PyPI publication remains deferred under `CAPISPECT-001`, the `capispect` PyPI package name is currently unreserved until explicit publication authorization.
