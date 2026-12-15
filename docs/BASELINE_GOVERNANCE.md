# INQUISITOR — Baseline Governance, Coverage Gates & Suppression Lifecycle

*Phase IX — Vigilance | Schemas: `inquisitor.baseline/v1`, `inquisitor.suppressions/v1`, `inquisitor.gate_result/v1`*

---

## 1. Representation Integrity vs. Baseline Authenticity

A SHA-256 fingerprint inside a JSON file proves **representation integrity** (that the embedded evidence matches its hash), **not authenticity** (that an authorized reviewer approved it). Any untrusted pull request could edit both a snapshot and a co-located baseline JSON and recompute its hashes.

INQUISITOR therefore separates five distinct baseline properties in `src/inquisitor/baselines/governance.py`:

1. **Representation Integrity (`integrity_ok`):** Re-normalizes embedded `EvidenceBundle` and verifies `surface_fingerprint` and `baseline_fingerprint`.
2. **Lifecycle & Approval Binding (`approval_binding_ok`):** Distinguishes `candidate`, `approved`, `superseded`, and `invalid` states and binds `baseline_fingerprint`, `baseline_sequence`, `approved_by`, `approved_at`, `policy_digest`, and `supersedes_baseline_fingerprint` via canonical `approval_digest`.
3. **External Trust Anchor (`external_digest_ok`):** Verifies the baseline against an independently retained `--expected-digest` (e.g., from a protected Git branch/tag, CI repository variable, or signed release manifest). Without an external trust anchor, a self-modified baseline in an untrusted changeset cannot prove authenticity.
4. **Rollback Resistance (`rollback_check_ok`):** Verifies monotonic `baseline_sequence >= min_sequence`.
5. **Freshness (`freshness_ok`):** Optional `--max-age-days` ceiling against `approved_at`.

### Lifecycle Flow

```text
Observed Snapshot
       |
       v
inquisitor baseline create   --> lifecycle_status = "candidate" (seq = 1)
       |
       v  [Security Assessment & Human Review]
inquisitor baseline approve  --> lifecycle_status = "approved" (bound approval_digest & policy_digest)
       |
       v  [Retain approval_digest in protected ref / CI variable]
inquisitor gate --baseline ... --expected-baseline-digest <digest> --require-approved-baseline
```

---

## 2. Coverage-Aware Security Gate (`inquisitor gate`)

Unlike naive severity-only scanners that silently exit `0` when evidence is missing, `inquisitor gate` evaluates explicit coverage requirements (`GatePolicy`) and returns five distinct structured states:

| Gate State | Exit Code | Meaning |
|---|---:|---|
| `passed` | `0` | Coverage complete, baseline authentic (if required), zero threshold/regression/suppression violations |
| `failed` | `1` | Active findings met/exceeded `fail_on_severity`, regression violated policy, or expired suppressions present |
| `invalid` | `2` | Baseline integrity/authenticity/approval/rollback/freshness failed, or malformed suppression/input |
| `operational_error` | `3` | Runtime/collection/I/O execution error |
| `incomplete` | `4` | Mandatory assessment evidence missing (`tools` uncollected, missing protocol version, missing transport, required rule not executed, or prohibited `indeterminate` count) |

Priority order when multiple issues occur: `INVALID` > `INCOMPLETE` > `FAILED` > `PASSED`.

---

## 3. Finding Suppression Governance (`inquisitor.suppressions/v1`)

Accepted risks MUST be declared in a versioned `SuppressionManifest` requiring:
- Exact `rule_id`, exact `target_id`, and exact `component_name` (wildcards like `*`, `all`, `any` are **hard-rejected** so a suppression cannot silently hide unrelated newly introduced weaknesses).
- Non-trivial `justification` (>= 12 chars), `approved_by`, `created_at`, and mandatory `expires_at`.
- Optional `finding_id` and `baseline_fingerprint` pins.

Governance invariants:
- Suppressed findings **always remain visible** in `GateEvaluationResult.suppressed_findings` with `status: "suppressed_not_resolved"` — they are never misrepresented as resolved.
- Expired suppressions **never take effect** and fail the gate by default (`fail_on_expired_suppressions: true`).

---

## 4. CI/CD Trust Boundaries & Pending Hosted Controls

The reusable workflow [`.github/workflows/inquisitor-security-gate.yml`](../.github/workflows/inquisitor-security-gate.yml) enforces:
- Top-level `permissions: {}` with job-level least privilege (`contents: read`, `security-events: write`) and `persist-credentials: false`.
- Environment-variable parameter passing (`env:`) to prevent shell-interpolation injection from workflow inputs.
- Strictly **offline** assessment on untrusted pull requests (never executes target MCP server code).

**External Controls Required (Pending Hosted Repository):**
Because no hosted GitHub repository is currently configured, the following platform controls are **documented requirements, NOT active verified controls**:
- Branch protection on default branch requiring status checks from the trusted workflow.
- `CODEOWNERS` requiring security-team review on `.github/workflows/`, baseline files, gate policies, and suppression manifests.
- Retaining `expected_baseline_digest` in a protected GitHub Environment/Repository Variable or fetching the baseline directly from the protected default branch rather than the PR head commit.
