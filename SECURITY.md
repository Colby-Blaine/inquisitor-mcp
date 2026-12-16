# Security Policy

## Scope

Capispect is itself a security-sensitive application that parses untrusted MCP server declarations, local configurations, source code, dependency manifests, and protocol responses. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete 8-subsystem trust-boundary and self-protection threat model.

## Supported Versions

| Version | Status | Security Fixes |
|---|---|---|
| `0.6.0rc1` | Experimental Release Candidate (Capispect) | Active development |
| `0.5.0rc3` | Historical Release Candidate (formerly INQUISITOR) | Superseded |
| `0.5.0rc2` | Historical Release Candidate | Superseded |
| `0.5.0rc1` | Historical Release Candidate | Superseded |
| `< 0.5.0rc1` | Research baselines | Superseded |

## Reporting a Vulnerability

**Do not open public issues for suspected security vulnerabilities in Capispect** (such as HTML/SVG report injection, SSRF bypasses in `network_guard.py`, OAuth token handling defects, container isolation bypasses, ReDoS vectors, or credential leakage).

Until an official GitHub Security Advisories workflow is enabled on the published repository:
1. Report vulnerability details privately to the project maintainer rather than posting exploit payloads publicly.
2. Include reproduction steps using strictly synthetic fixtures (never real credentials or third-party production servers).
3. Describe the affected component, trust boundary violated, and expected vs. observed behavior.

## Known Bounded Limitations (Not Silent Guarantees)

- **Local subprocesses are not sandboxes:** `execution_profile: trusted_local` runs an explicitly approved local process with a sanitized environment and `shell=False`, but does **not** provide OS-level containment.
- **Experimental container isolation:** `isolated_container` is restricted by default (`allow_experimental_unverified=False`) because Docker/Podman/WSL2 were unavailable on the Windows release validation host; live Linux verification remains pending.
- **Pattern-based secret redaction:** Centralized redaction (`src/capispect/redaction.py`) catches common high-confidence credential patterns (AWS, GitHub, API keys, PEM blocks, Bearer headers) across HTML, SVG, SARIF, Terminal, and stderr outputs, but **cannot guarantee removal of arbitrary unstructured confidential data**. Treat raw captured `EvidenceBundle` artifacts as sensitive.
- **Epistemic boundary:** Absence of findings never proves an MCP server is secure.
