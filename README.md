# INQUISITOR (`v0.5.0rc1`)

**Deterministic Security Assessment, Capability Intelligence, and Continuous Assurance Framework for Model Context Protocol (MCP) Infrastructure**

INQUISITOR is an open-source, deterministic, zero-LLM security assessment and continuous assurance framework for MCP servers and multi-server agent fleets. It inventories exposed capabilities, evaluates metadata/configurations/source/dependencies against 30 auditable security rules, models role- and policy-aware composite capability graphs, enforces baseline authenticity and coverage-aware CI security gates, and exports reproducible Terminal, JSON, zero-JS HTML/SVG, SARIF 2.1.0, and Draft 2020-12 JSON Schema artifacts.

> **Epistemic & Assurance Notice:** Core assessment runs 100% locally and deterministically without an LLM, GPU, or paid inference provider. Absence of findings never proves an MCP server is secure, a matching baseline fingerprint establishes representation equality (not proof of unchanged server code), and a modeled capability graph path establishes *potential reachability under explicit assumptions*—not observed data disclosure.

---

## Release Scope (`v0.5.0rc1` — Public Release Candidate)

| Tier | Capabilities |
|---|---|
| **Supported (Verified on Windows 11 / Python 3.13)** | Offline snapshot assessment (`IQ-001`–`IQ-010`), approved local `stdio` & Streamable HTTP/OAuth discovery (read-only, never `tools/call`), fleet rules (`IQ-101`–`IQ-104`), MCP client JSONC config audit (`IQ-201`–`IQ-204`), Python AST & TypeScript/JS static source audit (`IQ-301`–`IQ-305`), offline supply-chain audit (`IQ-401`–`IQ-404`), double-opt-in behavioral verification (`IQ-501`–`IQ-503`), composite capability graphs & diffing, baseline approval/authenticity, scoped expiring suppressions, 5-state coverage-aware gates, Terminal/JSON/HTML/SVG/SARIF reporting, 16 JSON Schema contracts |
| **Experimental / Partially Verified** | Hardened Linux container isolation runner (`isolated_container`: argv builder & fail-closed refusal unit-tested; live container execution unverified on Windows host lacking Docker/Podman), GitHub Actions reusable gate templates (pending hosted repository setup) |
| **Unsupported / Explicitly Out of Scope** | Unrestricted network scanning, executing untrusted third-party MCP servers without explicit authorization, automatic runtime authorization enforcement (separated for external runtime authorization systems) |

---

## Architecture

```mermaid
flowchart TD
    Target["MCP Infrastructure (Offline Snapshots / Configs / Source / Approved Targets)"]
    Target --> Assess["Assessment Engine (30 Rules, AST/TS, Supply Chain, SSRF/Limits Guard)"]
    Assess --> Norm["Canonical Normalization & SHA-256 Fingerprinting"]
    Norm --> Graph["Capability Intelligence (Role/Policy Graph & Potential Flow Analysis)"]
    Norm --> Assurance["Assurance Engine (Approved Baselines, Suppressions, Coverage Gate)"]
    Graph --> Assurance
    Assurance --> Reports["Analyst Interface (Terminal / JSON / Zero-JS HTML+SVG / SARIF 2.1.0 / 16 Schemas)"]
```

---

## Installation (Python 3.12+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\inquisitor.exe --version
```

---

## Quickstart & Flagship Demonstration

Reproduce the complete **Meridian Helpdesk MCP** end-to-end narrative in a single command (approved baseline -> passing gate -> regressed update -> structural diff + SARIF + HTML -> composite capability graph regression -> gate rejection -> remediated version -> SVG trend timeline):

```powershell
.\.venv\Scripts\python.exe scripts/run_demo.py
```

Observed flagship results (`v0.5.0rc1`, protocol `2025-11-25`):

| Stage | Findings / Changes | Gate Outcome | Representative Artifacts (`examples/`) |
|---|---|---|---|
| **Reference A (`v1.0.0` Approved Baseline)** | `0` findings, `seq=1` approved | **PASSED** (`exit 0`) | `baseline-reference-a.json`, `gate-reference-a-pass.json` |
| **Reference B (`v1.4.0` Security Regression)** | `17` findings (`7` High, `6` Med, `4` Low), `29` structural diffs | **FAILED** (`exit 1`) | `assessment-reference-b.html`, `regression-a-to-b.html`, `assessment-reference-b.sarif.json`, `gate-reference-b-fail.json` |
| **Composite Capability Graph (A -> B + Mailer)** | `+2` newly introduced HIGH potential exfiltration paths | Regression (`HIGH`) | `meridian-capability-graph.html`, `meridian-capability-graph.json` |
| **Reference C (`v1.5.0` Remediated)** | `1` Low finding (`-17` resolved) | **PASSED** (`exit 0`) | `assessment-reference-c.html`, `remediation-b-to-c.html`, `meridian-history.html` |
| **Partial Offline Fixture** | `3` explicit `indeterminate` conditions | Coverage gap surfaced | `assessment-partial-indeterminate.html` |

See [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) for every CLI subcommand and exit code (`0`, `1`, `2`, `3`, `4`).

---

## Empirical Evaluation Highlights (Phase VII & VIII)

All four evaluation populations are strictly separated and never conflated ([docs/EVALUATION.md](docs/EVALUATION.md), [docs/CAPABILITY_GRAPH.md](docs/CAPABILITY_GRAPH.md)):

- **Frozen 24-Case Final Holdout (`SHA-256: be5dd4a52e13...`, zero post-run rule tuning):** Precision `1.000 [0.741, 1.000]`, Recall `0.917 [0.646, 0.985]`, F1 `0.957`, FPR `0.000`, Indeterminate Detection `2/2`, `100%` reproducibility (`1.80 ms` mean, `109.23 KiB` peak).
- **Exploratory Offline Audit of 8 Pinned Open-Source MCP Servers:** Audited strictly offline (`audit-source` + `audit-deps`, zero code execution), surfacing concrete real-world static-analysis gaps (indirect TypeScript tool registration and monorepo root lockfile placement).
- **Controlled Fleet Graph Experiment (7 Scenarios):** Role- and policy-aware capability graphs reduced false positives from `2/3` (stateless fleet rules) to `0/3` (`TP = 2/2`, `0.11–0.39 ms`).

---

## Documentation Index

- **Getting Started & CLI:** [CLI Reference](docs/CLI_REFERENCE.md) | [CI/CD Integration Guide](docs/CI_CD_GUIDE.md) | [Contributing](CONTRIBUTING.md) | [Security Policy](SECURITY.md)
- **Architecture & Security:** [Architecture](docs/ARCHITECTURE.md) | [Threat Model](docs/THREAT_MODEL.md) | [Rule Catalog (30 Rules)](docs/RULE_CATALOG.md) | [Capability Graph Guide](docs/CAPABILITY_GRAPH.md) | [Baseline Governance & Gates](docs/BASELINE_GOVERNANCE.md)
- **Empirical Research & Reviews:** [Evaluation Report](docs/EVALUATION.md) | [Adjudication Methodology](docs/ADJUDICATION.md) | [Comparative Evaluation](docs/COMPARATIVE_EVALUATION.md) | [Research & Prior Art](docs/RESEARCH.md) | [Technical Article Draft](docs/ARTICLE.md)
- **Project & Release Governance:** [Release Security Review](docs/RELEASE_SECURITY_REVIEW.md) | [Licensing Review](docs/LICENSING_REVIEW.md) | [ADRs](docs/DECISIONS.md) | [Roadmap](docs/ROADMAP.md) | [Research Backlog](docs/RESEARCH_BACKLOG.md) | [Changelog](CHANGELOG.md)

## License

Provisionally licensed under **Apache License 2.0** (`LICENSE`), subject to final human confirmation prior to public release (see [docs/LICENSING_REVIEW.md](docs/LICENSING_REVIEW.md)).
