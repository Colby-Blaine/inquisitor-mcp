# INQUISITOR CI/CD Integration Guide

*Status: Workflow templates implemented in `.github/workflows/`; hosted GitHub Actions execution remains pending until a remote repository is explicitly authorized and configured.*

## Reusable Security Gate Workflow

[`.github/workflows/inquisitor-security-gate.yml`](../.github/workflows/inquisitor-security-gate.yml) provides a reusable `workflow_call` / `workflow_dispatch` gate that runs strictly **offline** against PR snapshots and source files.

### Example Caller Workflow

```yaml
name: MCP Assurance Gate
on:
  pull_request:
    paths:
      - "mcp/**"

permissions: {}

jobs:
  inquisitor:
    uses: ./.github/workflows/inquisitor-security-gate.yml
    permissions:
      contents: read
      security-events: write
    with:
      snapshot_path: "mcp/server-snapshot.json"
      baseline_path: "mcp/approved-baseline.json"
      expected_baseline_digest: "${{ vars.MERIDIAN_APPROVED_BASELINE_DIGEST }}"
      gate_policy_path: "mcp/gate-policy.json"
      suppressions_path: "mcp/suppressions.json"
      source_path: "mcp/src"
      fail_on: "high"
```

## Security Controls Required on Hosted Platforms

1. **Out-of-Band Baseline Trust Anchor:** Store `expected_baseline_digest` in a protected GitHub Repository/Environment Variable (or check out the baseline directly from the protected default branch) so an untrusted PR cannot approve its own baseline edits.
2. **Trusted Scanner & Action Pinning:** When running against untrusted pull requests, install INQUISITOR from a pinned released wheel (verified by SHA-256 checksum) rather than running `pip install .` from an untrusted PR head, and pin third-party GitHub Actions (`actions/checkout`, `actions/setup-python`, `github/codeql-action/upload-sarif`) to full 40-character commit SHAs.
3. **Branch Protection & `CODEOWNERS`:** Require security-team review for edits to `.github/workflows/`, baseline files, gate policies, and suppression manifests.
4. **Offline PR Default:** Never run `inquisitor discover` or `inquisitor verify-behavior` against untrusted pull-request server code inside privileged CI runners.
5. **Least-Privilege Permissions:** Keep top-level `permissions: {}`, `persist-credentials: false`, and pass workflow inputs via `env:` variables rather than raw shell interpolation.
