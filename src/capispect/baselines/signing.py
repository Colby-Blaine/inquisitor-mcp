"""Optional Ed25519 cryptographic signing, external trust-root verification, and
TUF-inspired trusted rollback/freshness state for Capispect assurance artifacts.

Security properties explicitly separated:
- **Integrity:** Canonical SHA-256 fingerprints (`surface_fingerprint`, `baseline_fingerprint`).
- **Authenticity:** Ed25519 signature over a domain-separated canonical payload
  verified against an externally maintained ``TrustRootConfig``.
- **Approval authority:** Bound ``approved_by`` / ``signer_identity`` checked against
  the trusted key's ``allowed_signers`` policy.
- **Freshness:** Explicit ``expires_at`` on the signed envelope plus optional
  ``max_age_days`` and future-clock-skew rejection.
- **Ordering & Rollback Resistance:** Verified strictly against an externally
  maintained ``TrustedBaselineState`` recording the latest authorized sequence
  number and baseline fingerprint (a valid signature alone never proves currency).
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field

from capispect import TRUST_ROOT_SCHEMA_VERSION, TRUSTED_STATE_SCHEMA_VERSION
from capispect.models.baseline import SecurityBaseline, SignatureEnvelope

SIGNATURE_VERSION = "ed25519-v1"
SIGNATURE_DOMAIN = "capispect.signature.ed25519.v1"
ARTIFACT_TYPE_BASELINE = "security_baseline"
MAX_FUTURE_CLOCK_SKEW_SECONDS = 300


class TrustedKeyEntry(BaseModel):
    """Single Ed25519 verification key in an external TrustRootConfig."""

    model_config = ConfigDict(extra="forbid")

    key_id: str
    public_key_pem: str
    allowed_signers: list[str] = Field(default_factory=list)
    revoked: bool = False
    not_after: str | None = None
    notes: str | None = None


class TrustRootConfig(BaseModel):
    """Externally managed trust root authorizing Ed25519 baseline signing keys."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = TRUST_ROOT_SCHEMA_VERSION
    trusted_keys: list[TrustedKeyEntry] = Field(default_factory=list)
    require_signature: bool = True


class TrustedBaselineState(BaseModel):
    """Externally stored TUF-inspired state establishing the latest authorized baseline.

    A valid signature proves an artifact was authorized at some point in time; it
    cannot alone prevent an attacker from replaying an older validly signed baseline.
    Retaining ``TrustedBaselineState`` outside the PR changeset (e.g. protected CI
    artifact, GitHub Environment variable, or signed release ledger) closes the
    rollback and freeze-attack gap.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = TRUSTED_STATE_SCHEMA_VERSION
    target_id: str
    latest_sequence: int = Field(ge=1)
    latest_baseline_fingerprint: str
    latest_approved_at: str | None = None
    max_age_days: int | None = Field(default=None, ge=1)
    allow_rollback: bool = False


def compute_ed25519_key_id(public_key_pem: str) -> str:
    """Compute a deterministic key identifier from an Ed25519 public key PEM."""
    pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Public key is not an Ed25519 key.")
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"


def generate_ed25519_keypair() -> tuple[str, str, str]:
    """Generate an Ed25519 keypair returning ``(private_pem, public_pem, key_id)``."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv_pem, pub_pem, compute_ed25519_key_id(pub_pem)


def build_canonical_signed_payload(
    baseline: SecurityBaseline,
    *,
    key_id: str,
    signer_identity: str,
    signed_at: str,
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Build the canonical payload dictionary bound by an Ed25519 baseline signature."""
    return {
        "artifact_type": ARTIFACT_TYPE_BASELINE,
        "schema_version": baseline.schema_version,
        "baseline_id": baseline.baseline_id,
        "target_id": baseline.evidence.target_id,
        "baseline_fingerprint": baseline.baseline_fingerprint,
        "surface_fingerprint": baseline.surface_fingerprint,
        "approval_digest": baseline.approval_digest,
        "lifecycle_status": baseline.lifecycle_status.value,
        "approved_by": baseline.approved_by,
        "approved_at": baseline.approved_at,
        "baseline_sequence": baseline.baseline_sequence,
        "policy_digest": baseline.policy_digest,
        "supersedes_baseline_fingerprint": baseline.supersedes_baseline_fingerprint,
        "key_id": key_id,
        "signer_identity": signer_identity,
        "signed_at": signed_at,
        "expires_at": expires_at,
    }


def _domain_separated_bytes(payload: dict[str, Any], domain: str = SIGNATURE_DOMAIN) -> bytes:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{domain}\n".encode() + canonical.encode("utf-8")


def _parse_iso_utc(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def sign_baseline(
    baseline: SecurityBaseline,
    private_key_pem: str,
    *,
    signer_identity: str,
    signed_at: str | None = None,
    expires_at: str | None = None,
) -> SecurityBaseline:
    """Attach an Ed25519 ``SignatureEnvelope`` to an approved SecurityBaseline."""
    if not signer_identity.strip():
        raise ValueError("signer_identity must be non-empty.")
    if baseline.approval_digest is None or not baseline.approved_by:
        raise ValueError("Only approved baselines with approval_digest may be signed.")

    priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Private key must be an Ed25519 key.")

    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    key_id = compute_ed25519_key_id(pub_pem)
    ts = signed_at or datetime.now(UTC).isoformat()

    payload = build_canonical_signed_payload(
        baseline,
        key_id=key_id,
        signer_identity=signer_identity.strip(),
        signed_at=ts,
        expires_at=expires_at,
    )
    msg_bytes = _domain_separated_bytes(payload, SIGNATURE_DOMAIN)
    payload_sha256 = hashlib.sha256(msg_bytes).hexdigest()
    sig_bytes = priv.sign(msg_bytes)

    envelope = SignatureEnvelope(
        version=SIGNATURE_VERSION,
        domain=SIGNATURE_DOMAIN,
        artifact_type=ARTIFACT_TYPE_BASELINE,
        schema_version=baseline.schema_version,
        key_id=key_id,
        signer_identity=signer_identity.strip(),
        signed_at=ts,
        expires_at=expires_at,
        payload_sha256=payload_sha256,
        signature_b64=base64.b64encode(sig_bytes).decode("ascii"),
    )
    return baseline.model_copy(update={"signature": envelope})


def verify_baseline_signature(
    baseline: SecurityBaseline,
    trust_root: TrustRootConfig,
    *,
    now: datetime | None = None,
) -> tuple[bool, list[str]]:
    """Verify an Ed25519 baseline signature against an external ``TrustRootConfig``."""
    reasons: list[str] = []
    env = baseline.signature
    if env is None:
        return (False, ["Baseline has no cryptographic signature envelope."])

    if env.version != SIGNATURE_VERSION:
        reasons.append(
            f"Unsupported signature version '{env.version}' (expected '{SIGNATURE_VERSION}')."
        )
    if env.domain != SIGNATURE_DOMAIN:
        reasons.append(f"Signature domain mismatch '{env.domain}' (expected '{SIGNATURE_DOMAIN}').")
    if env.artifact_type != ARTIFACT_TYPE_BASELINE:
        reasons.append(
            f"Artifact type mismatch '{env.artifact_type}' (expected '{ARTIFACT_TYPE_BASELINE}')."
        )
    if env.schema_version != baseline.schema_version:
        reasons.append(
            f"Signature schema_version '{env.schema_version}' does not match baseline "
            f"'{baseline.schema_version}'."
        )
    if reasons:
        return (False, reasons)

    ref_now = now or datetime.now(UTC)

    # Timestamp & expiration checks
    signed_dt = _parse_iso_utc(env.signed_at)
    if signed_dt is None:
        return (False, ["Signature envelope has unparseable signed_at timestamp."])
    if signed_dt - ref_now > timedelta(seconds=MAX_FUTURE_CLOCK_SKEW_SECONDS):
        return (
            False,
            ["Signature signed_at timestamp is in the future beyond allowed clock skew."],
        )

    if env.expires_at is not None:
        exp_dt = _parse_iso_utc(env.expires_at)
        if exp_dt is None:
            return (False, ["Signature envelope has unparseable expires_at timestamp."])
        if ref_now > exp_dt:
            return (False, [f"Baseline signature expired at {env.expires_at}."])

    # Lookup trusted key
    matched_key: TrustedKeyEntry | None = None
    for entry in trust_root.trusted_keys:
        if entry.key_id == env.key_id:
            matched_key = entry
            break
    if matched_key is None:
        return (False, [f"Signing key '{env.key_id}' is not present in trusted_keys."])
    if matched_key.revoked:
        return (False, [f"Signing key '{env.key_id}' has been revoked in trust root."])
    if matched_key.not_after is not None:
        key_exp = _parse_iso_utc(matched_key.not_after)
        if key_exp is None or ref_now > key_exp:
            return (False, [f"Signing key '{env.key_id}' expired after {matched_key.not_after}."])

    # Verify derived key_id matches PEM (prevents key-id spoofing in trust root)
    try:
        derived_kid = compute_ed25519_key_id(matched_key.public_key_pem)
    except ValueError as exc:
        return (False, [f"Invalid trusted public key PEM for '{env.key_id}': {exc}"])
    if derived_kid != matched_key.key_id:
        return (
            False,
            [
                f"Trusted key PEM digest '{derived_kid}' mismatches key_id '{matched_key.key_id}'."
            ],
        )

    # Approval authority check
    if matched_key.allowed_signers:
        allowed = set(matched_key.allowed_signers)
        if env.signer_identity not in allowed:
            return (
                False,
                [
                    f"Signer '{env.signer_identity}' is not authorized for key '{env.key_id}'."
                ],
            )
        if baseline.approved_by and baseline.approved_by not in allowed:
            return (
                False,
                [f"Approver '{baseline.approved_by}' is not authorized for key '{env.key_id}'."],
            )

    # Recompute canonical payload and verify Ed25519 signature
    payload = build_canonical_signed_payload(
        baseline,
        key_id=env.key_id,
        signer_identity=env.signer_identity,
        signed_at=env.signed_at,
        expires_at=env.expires_at,
    )
    msg_bytes = _domain_separated_bytes(payload, env.domain)
    computed_sha = hashlib.sha256(msg_bytes).hexdigest()
    if computed_sha != env.payload_sha256:
        return (
            False,
            ["Signed payload digest mismatch: baseline metadata was altered after signing."],
        )

    try:
        sig_bytes = base64.b64decode(env.signature_b64, validate=True)
        pub = serialization.load_pem_public_key(matched_key.public_key_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return (False, ["Loaded trust-root key is not an Ed25519 public key."])
        pub.verify(sig_bytes, msg_bytes)
    except (ValueError, InvalidSignature):
        return (False, ["Cryptographic Ed25519 signature verification failed."])

    return (True, [])


def verify_trusted_state(
    baseline: SecurityBaseline,
    trusted_state: TrustedBaselineState,
    *,
    now: datetime | None = None,
) -> tuple[bool, bool, list[str]]:
    """Verify baseline ordering, rollback resistance, and freshness against external state.

    Returns ``(rollback_ok, freshness_ok, reasons)``.
    """
    reasons: list[str] = []
    rollback_ok = True
    freshness_ok = True

    if baseline.evidence.target_id != trusted_state.target_id:
        rollback_ok = False
        reasons.append(
            f"Trusted state target_id '{trusted_state.target_id}' does not match "
            f"baseline target '{baseline.evidence.target_id}'."
        )

    if not trusted_state.allow_rollback:
        if baseline.baseline_sequence < trusted_state.latest_sequence:
            rollback_ok = False
            reasons.append(
                f"Rollback rejected: baseline sequence {baseline.baseline_sequence} "
                f"< trusted latest_sequence {trusted_state.latest_sequence}."
            )
        elif baseline.baseline_sequence == trusted_state.latest_sequence:
            if baseline.baseline_fingerprint != trusted_state.latest_baseline_fingerprint:
                rollback_ok = False
                reasons.append(
                    "Equivocation / branch swap rejected: baseline sequence equals "
                    f"trusted latest_sequence ({trusted_state.latest_sequence}) but "
                    "fingerprint does not match latest_baseline_fingerprint."
                )
        else:
            # Advancing sequence must chain from trusted latest_baseline_fingerprint
            if (
                baseline.supersedes_baseline_fingerprint
                != trusted_state.latest_baseline_fingerprint
            ):
                rollback_ok = False
                reasons.append(
                    "History chain mismatch: advancing baseline sequence "
                    f"({baseline.baseline_sequence} > {trusted_state.latest_sequence}) "
                    "must supersede trusted latest_baseline_fingerprint."
                )

    if trusted_state.max_age_days is not None:
        ref_now = now or datetime.now(UTC)
        ref_ts = _parse_iso_utc(baseline.approved_at or baseline.created_at)
        if ref_ts is None:
            freshness_ok = False
            reasons.append("Unable to parse baseline timestamp against trusted_state.max_age_days.")
        elif ref_now - ref_ts > timedelta(days=trusted_state.max_age_days):
            freshness_ok = False
            reasons.append(
                f"Baseline exceeds trusted_state max age ({trusted_state.max_age_days} day(s))."
            )

    return (rollback_ok, freshness_ok, reasons)
