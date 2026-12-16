# Cryptographic Assurance & TUF-Inspired Rollback Governance

**Campaign:** `CAPISPECT-002` (Phase IV — Section 6)  
**Date:** `2026-12-16`  
**Implementation:** `src/capispect/baselines/signing.py`, `src/capispect/baselines/governance.py`, `src/capispect/gates/evaluator.py`  
**Contracts:** `schemas/capispect.baseline.v1.schema.json`, `schemas/capispect.trust_root.v1.schema.json`, `schemas/capispect.trusted_state.v1.schema.json`

---

## 1. Explicit Separation of Security Properties

Inspired by The Update Framework (TUF) and in-toto attestations, Capispect explicitly separates six distinct governance properties rather than conflating a signature with currency or safety:

| Property | Mechanism | Threat Mitigated | What It Does NOT Prove Alone |
|---|---|---|---|
| **1. Representation Integrity** | Canonical JSON + SHA-256 (`surface_fingerprint`, `baseline_fingerprint`) | Accidental corruption or naive payload editing | Does not prevent an attacker with repo write access from recomputing hashes |
| **2. Approval Binding** | `approval_digest` over `approved_by`, `approved_at`, `policy_digest`, `baseline_sequence`, `supersedes_baseline_fingerprint` | Silent metadata edits post-approval | Self-computable without an external trust anchor |
| **3. Authenticity (Asymmetric)** | Optional **Ed25519** signature (`cryptography` library) with domain separation `capispect.signature.ed25519.v1` verified against external `TrustRootConfig` | Unauthorized PR/branch forgery of approved baselines | **Does not prove currency or prevent replay of an older validly signed baseline** |
| **4. Approval Authority** | `TrustedKeyEntry.allowed_signers` checked against both `signature.signer_identity` and `baseline.approved_by` | Misuse of a valid key by an unauthorized identity | Requires key custody outside the PR environment |
| **5. Freshness** | `SignatureEnvelope.expires_at`, `TrustedKeyEntry.not_after`, `max_age_days`, and `<= 300s` future clock-skew check | Freeze attacks serving indefinite stale approvals | Requires accurate verifier clock |
| **6. Ordering & Rollback Resistance** | External `TrustedBaselineState` (`latest_sequence`, `latest_baseline_fingerprint`) | Replay of historical validly signed baselines, same-sequence equivocation, and unchained sequence jumps | Requires storing `TrustedBaselineState` outside the untrusted PR changeset |

Backward compatibility is fully preserved: deployments that do not configure Ed25519 keys continue using external SHA-256 digest anchoring (`--expected-baseline-digest`).

---

## 2. Canonical Signed Payload & Domain Separation

Signatures never sign raw JSON bytes (avoiding whitespace/key-ordering malleability) and always prefix a fixed domain separator:

```text
capispect.signature.ed25519.v1\n<canonical_sorted_json_payload>
```

Bound fields: `artifact_type` (`"security_baseline"`), `schema_version`, `baseline_id`, `target_id`, `baseline_fingerprint`, `surface_fingerprint`, `approval_digest`, `lifecycle_status`, `approved_by`, `approved_at`, `baseline_sequence`, `policy_digest`, `supersedes_baseline_fingerprint`, `key_id` (`ed25519:<sha256(raw_pub)[:16]>`), `signer_identity`, `signed_at`, and `expires_at`.

---

## 3. CLI Workflow & Key Rotation

```powershell
# 1. Generate Ed25519 keypair + external TrustRootConfig (keep private key outside repo!)
capispect baseline keygen --private-key-out sec.pem --public-key-out sec.pub.pem \
    --trust-root-out trust_root.json --allowed-signers "sec-lead@example.org"

# 2. Approve & sign a baseline with optional expiration
capispect baseline approve baseline.json --approved-by "sec-lead@example.org" --policy policy.json
capispect baseline sign baseline.json --private-key sec.pem \
    --signer "sec-lead@example.org" --expires-at "2027-03-01T00:00:00+00:00"

# 3. Verify against external trust root + external trusted rollback state
capispect baseline verify baseline.json \
    --trust-root trust_root.json --trusted-state trusted_state.json \
    --require-signature --require-trusted-state

# 4. Enforce in continuous assurance gate
capispect gate --snapshot observed.json --baseline baseline.json \
    --trust-root trust_root.json --trusted-state trusted_state.json \
    --require-approved-baseline --require-signature
```

**Key Rotation:** Add the new `TrustedKeyEntry` (with `not_after`) to `TrustRootConfig` before retiring the previous key; mark compromised or retired keys with `"revoked": true` to immediately fail verification on old signatures.

---

## 4. Security Verification Matrix (`tests/security/test_cryptographic_assurance.py`)

All 10 adversarial governance attack cases are covered by automated regression tests:

1. Tampered signed payload (`approved_by` / metadata mutation) — **rejected**.
2. Wrong Ed25519 verification key — **rejected**.
3. Valid key with unauthorized `signer_identity` / `approved_by` — **rejected**.
4. Expired signature (`expires_at`) and future-dated baseline (`>300s` skew) — **rejected**.
5. Replayed validly signed historical `seq=1` baseline against `latest_sequence=2` — **rejected**.
6. Same-sequence equivocation (`seq=2` alternate branch) & unchained `seq=3` jump — **rejected**.
7. Assessment policy substitution (`policy_digest` mismatch) — **rejected**.
8. Missing trust anchors under `require_baseline_signature` / `require_trusted_state` — **GateState.INVALID (exit 2)**.
9. Unsupported signature version (`rsa-v0`) & wrong signature domain — **rejected**.
10. Key rotation & revoked key rejection + end-to-end CLI `keygen`/`sign`/`verify` roundtrip — **verified**.
