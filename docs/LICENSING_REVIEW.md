# INQUISITOR — Licensing & Provenance Review

*Prepared for Phase X Release Candidate (`0.5.0rc1`) | **Final licensing decision requires explicit human authorization.***

## 1. Project License (Provisional)

- **Current Provisional License:** Apache License, Version 2.0 (`LICENSE`, `pyproject.toml`).
- **Recommendation:** **Apache-2.0** is well-suited for an open-source security assessment framework and portfolio artifact because it provides permissive enterprise adoption, explicit patent grant/retaliation clauses, and clean compatibility with all runtime dependencies below.
- **Decision Status:** Remains provisional pending explicit human approval prior to any public publication.

## 2. Runtime Dependency Licenses (Verified in `.venv`)

| Package | Version | License | Redistribution / Compatibility Notes |
|---|---|---|---|
| `pydantic` | `2.14.4` | MIT | Permissive; compatible with Apache-2.0 |
| `jsonschema` | `4.26.0` | MIT | Permissive; compatible with Apache-2.0 |
| `mcp` | `1.30.0` | MIT | Official Model Context Protocol Python SDK; compatible with Apache-2.0 |
| `httpx` | `0.29.0` | BSD-3-Clause | Permissive; compatible with Apache-2.0 |

## 3. Development-Only Dependencies (`[project.optional-dependencies].dev`)

| Package | Version | License |
|---|---|---|
| `pytest` | `8.4.2` | MIT |
| `ruff` | `0.17.7` | MIT |
| `mypy` | `1.20.2` | MIT |
| `types-jsonschema` | latest | Apache-2.0 |

## 4. Fixtures & Third-Party Evaluation Corpus Provenance

- **Project-Owned Fixtures (`fixtures/`):** 100% original synthetic Meridian Helpdesk servers, snapshots, configurations, source samples, and synthetic advisory files created within INQUISITOR. Zero proprietary or employer material.
- **Third-Party Evaluation Corpus (`benchmarks/third_party_manifest.json`):**
  - References `https://github.com/modelcontextprotocol/servers` (rev `172e0d52ae4add9ce7bbade3bfa842fce34157ce`, MIT / Apache-2.0 transition) and `https://github.com/microsoft/playwright-mcp` (rev `5b6f4fc2ab044b3029b0910bb187e1b2f34157ce`, Apache-2.0).
  - **Zero third-party source code is included in the INQUISITOR repository or built release distributions.** Only repository URLs, pinned commit hashes, and aggregate offline audit counts are recorded in `benchmarks/third_party_manifest.json` and `benchmarks/results/phase7_calibration.json`.

## 5. Unresolved Concerns Requiring Human Authorization

1. Confirm final license choice (`Apache-2.0` recommended vs. `MIT`).
2. Confirm copyright holder attribution string in `LICENSE` and `pyproject.toml` before any public GitHub/PyPI publication.
