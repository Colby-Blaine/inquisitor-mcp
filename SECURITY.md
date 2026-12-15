# Security Policy

## Scope

INQUISITOR is itself a security-sensitive application that parses untrusted MCP server declarations, local configurations, source code, dependency manifests, and protocol responses. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete 8-subsystem trust-boundary and self-protection threat model.

## Supported Versions

| Version | Status | Security Fixes |
|---|---|---|
| `0.5.0rc1` | Release Candidate (Pre-1.0) | Active development |
| `< 0.5.0rc1` | Research baselines | Superseded |

## Reporting a Vulnerability

**Do not open public issues for suspected security vulnerabilities in INQUISITOR** (such as HTML/SVG report injection, SSRF bypasses in `network_guard.py`, container isolation bypasses, ReDoS vectors, or credential leakage).

Until an official public repository and security contact mailbox are published:
1. Record vulnerability details privately for the project maintainer rather than posting exploit payloads publicly.
2. Include reproduction steps using strictly synthetic fixtures (never real credentials or third-party production servers).
3. Describe the affected component, trust boundary violated, and expected vs. observed behavior.

## Known Bounded Limitations (Not Silent Guarantees)

- Local `stdio` subprocess execution (`execution_profile: trusted_local`) is **not** a security sandbox; run untrusted servers only inside isolated environments (`isolated_container` where Podman/Docker is available) or inspect offline snapshots.
- Live container execution has not yet been exercised on this Windows development host (no local Docker/Podman runtime installed); fail-closed refusal and hardened container argument generation are verified via unit tests.
- Absence of findings never proves an MCP server is secure.
