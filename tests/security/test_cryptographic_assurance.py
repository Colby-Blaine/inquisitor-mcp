"""Phase IV Cryptographic Assurance & Governance Security Tests.

Covers all 10 adversarial governance cases specified in CAPISPECT-002 Section 6.3:
1. Tampered signed payloads
2. Incorrect verification keys
3. Untrusted signing identities
4. Expired approvals & signature expiry
5. Replayed signed baselines
6. Internally consistent historical rollback attempts
7. Policy substitutions
8. Missing trust anchors
9. Unsupported signature versions & domain mismatches
10. Key rotation & key revocation
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path

from capispect.baselines.governance import approve_baseline, verify_baseline_authenticity
from capispect.baselines.manager import create_baseline, save_baseline
from capispect.baselines.signing import (
    TrustedBaselineState,
    TrustedKeyEntry,
    TrustRootConfig,
    generate_ed25519_keypair,
    sign_baseline,
)
from capispect.cli.main import main as cli_main
from capispect.gates.evaluator import GatePolicy, GateState, evaluate_security_gate
from capispect.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from capispect.models.policy import AssessmentPolicy


def _make_bundle(version: str = "1.0.0", tool_name: str = "read_docs") -> EvidenceBundle:
    return EvidenceBundle(
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-16T00:00:00+00:00",
        target_id="srv-auth",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name="srv-auth", version=version),
        transport=TransportMetadata(transport_type=TransportType.STDIO),
        capabilities=ServerCapabilities(tools={}),
        collection_status=CapabilitySurfaceStatus(
            tools=SurfaceStatus.COLLECTED,
            resources=SurfaceStatus.COLLECTED,
            prompts=SurfaceStatus.COLLECTED,
        ),
        tools=[ToolEvidence(name=tool_name, description="Read public docs safely.")],
    )


def _setup_signed(
    *,
    version: str = "1.0.0",
    signer: str = "sec-lead@example.org",
    allowed: list[str] | None = None,
    expires_at: str | None = None,
    policy: AssessmentPolicy | None = None,
) -> tuple[object, TrustRootConfig, str, str, str]:
    priv, pub, kid = generate_ed25519_keypair()
    base = approve_baseline(
        create_baseline(_make_bundle(version=version)),
        approved_by=signer,
        policy=policy,
        approved_at="2026-12-16T00:00:00+00:00",
    )
    signed = sign_baseline(
        base,
        priv,
        signer_identity=signer,
        signed_at="2026-12-16T00:01:00+00:00",
        expires_at=expires_at,
    )
    trust_root = TrustRootConfig(
        trusted_keys=[
            TrustedKeyEntry(
                key_id=kid,
                public_key_pem=pub,
                allowed_signers=allowed if allowed is not None else [signer],
            )
        ]
    )
    return signed, trust_root, priv, pub, kid


def test_valid_signed_baseline_and_trusted_state_passes() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, trust_root, _, _, _ = _setup_signed(expires_at="2027-01-15T00:00:00+00:00")
    state = TrustedBaselineState(
        target_id="srv-auth",
        latest_sequence=1,
        latest_baseline_fingerprint=signed.baseline_fingerprint,  # type: ignore[attr-defined]
        max_age_days=30,
    )
    res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        trust_root=trust_root,
        trusted_state=state,
        require_signature=True,
        require_trusted_state=True,
        now=now,
    )
    assert res.valid
    assert res.signature_ok is True
    assert res.rollback_check_ok is True
    assert res.freshness_ok is True


def test_1_tampered_signed_payload_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, trust_root, _, _, _ = _setup_signed()
    tampered = copy.deepcopy(signed)
    tampered.notes = "tampered note"  # type: ignore[attr-defined]
    # Also tamper with signed field (approved_by)
    tampered.approved_by = "attacker@evil.invalid"  # type: ignore[attr-defined]
    res = verify_baseline_authenticity(
        tampered,  # type: ignore[arg-type]
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res.valid
    assert res.signature_ok is False


def test_2_incorrect_verification_key_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, _, _, _, _ = _setup_signed()
    _, other_pub, other_kid = generate_ed25519_keypair()
    wrong_root = TrustRootConfig(
        trusted_keys=[TrustedKeyEntry(key_id=other_kid, public_key_pem=other_pub)]
    )
    res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        trust_root=wrong_root,
        require_signature=True,
        now=now,
    )
    assert not res.valid
    assert res.signature_ok is False


def test_3_untrusted_signing_identity_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, trust_root, _, _, _ = _setup_signed(
        signer="rogue-dev@example.org",
        allowed=["security-lead@example.org"],
    )
    res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res.valid
    assert res.signature_ok is False
    assert any("not authorized" in r for r in res.reasons)


def test_4_expired_signature_and_stale_approval_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, trust_root, _, _, _ = _setup_signed(expires_at="2026-12-01T00:00:00+00:00")
    res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res.valid
    assert res.signature_ok is False
    assert any("expired" in r.lower() for r in res.reasons)

    # Future timestamp beyond clock skew also fails freshness
    future_res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        now=datetime(2026, 12, 15, 0, 0, tzinfo=UTC),
    )
    assert not future_res.valid
    assert future_res.freshness_ok is False


def test_5_and_6_replayed_and_internally_consistent_historical_rollback_rejected() -> None:
    """Even a validly signed historical v1 baseline is rejected against v2 TrustedBaselineState."""
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    priv, pub, kid = generate_ed25519_keypair()
    trust_root = TrustRootConfig(
        trusted_keys=[TrustedKeyEntry(key_id=kid, public_key_pem=pub, allowed_signers=["sec"])]
    )

    v1 = sign_baseline(
        approve_baseline(
            create_baseline(_make_bundle("1.0.0", "tool_a")),
            approved_by="sec",
            approved_at="2026-12-16T00:00:00+00:00",
        ),
        priv,
        signer_identity="sec",
        signed_at="2026-12-16T00:01:00+00:00",
    )
    v2 = sign_baseline(
        approve_baseline(
            create_baseline(_make_bundle("2.0.0", "tool_b")),
            approved_by="sec",
            previous_baseline=v1,
            approved_at="2026-12-16T00:10:00+00:00",
        ),
        priv,
        signer_identity="sec",
        signed_at="2026-12-16T00:11:00+00:00",
    )

    # External state records v2 as the latest authorized baseline
    trusted_state = TrustedBaselineState(
        target_id="srv-auth",
        latest_sequence=v2.baseline_sequence,
        latest_baseline_fingerprint=v2.baseline_fingerprint,
    )

    # Validly signed v1 passes signature alone, yet MUST fail rollback verification
    res_replay = verify_baseline_authenticity(
        v1,
        trust_root=trust_root,
        trusted_state=trusted_state,
        require_signature=True,
        require_trusted_state=True,
        now=now,
    )
    assert not res_replay.valid
    assert res_replay.signature_ok is True
    assert res_replay.rollback_check_ok is False

    # Same-sequence equivocation / alternate signed branch at seq=2 MUST fail
    v2_alt = sign_baseline(
        approve_baseline(
            create_baseline(_make_bundle("2.0.0-evil", "tool_evil")),
            approved_by="sec",
            previous_baseline=v1,
            approved_at="2026-12-16T00:12:00+00:00",
        ),
        priv,
        signer_identity="sec",
        signed_at="2026-12-16T00:12:30+00:00",
    )
    res_equiv = verify_baseline_authenticity(
        v2_alt,
        trust_root=trust_root,
        trusted_state=trusted_state,
        require_signature=True,
        now=now,
    )
    assert not res_equiv.valid
    assert res_equiv.rollback_check_ok is False

    # Unchained seq=3 (wrong supersedes_baseline_fingerprint) MUST fail
    v3_unchained = sign_baseline(
        approve_baseline(
            create_baseline(_make_bundle("3.0.0", "tool_c")),
            approved_by="sec",
            previous_baseline=v2_alt,  # chains from untrusted branch, not trusted v2!
            approved_at="2026-12-16T00:15:00+00:00",
        ),
        priv,
        signer_identity="sec",
        signed_at="2026-12-16T00:15:30+00:00",
    )
    res_chain = verify_baseline_authenticity(
        v3_unchained,
        trust_root=trust_root,
        trusted_state=trusted_state,
        require_signature=True,
        now=now,
    )
    assert not res_chain.valid
    assert res_chain.rollback_check_ok is False


def test_7_policy_substitution_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    pol_a = AssessmentPolicy(max_tools=10)
    pol_b = AssessmentPolicy(max_tools=999)
    signed, trust_root, _, _, _ = _setup_signed(policy=pol_a)
    res = verify_baseline_authenticity(
        signed,  # type: ignore[arg-type]
        expected_policy=pol_b,
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res.valid
    assert res.policy_binding_ok is False


def test_8_missing_trust_anchors_fail_closed_in_gate() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, _, _, _, _ = _setup_signed()
    gate = evaluate_security_gate(
        _make_bundle(),
        baseline=signed,  # type: ignore[arg-type]
        gate_policy=GatePolicy(
            require_approved_baseline=True,
            require_baseline_signature=True,
            require_trusted_state=True,
        ),
        now=now,
    )
    assert gate.state == GateState.INVALID
    assert gate.exit_code == 2


def test_9_unsupported_signature_version_and_domain_mismatch_rejected() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    signed, trust_root, _, _, _ = _setup_signed()
    bad_ver = copy.deepcopy(signed)
    bad_ver.signature.version = "rsa-v0"  # type: ignore[attr-defined]
    res1 = verify_baseline_authenticity(
        bad_ver,  # type: ignore[arg-type]
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res1.valid

    bad_dom = copy.deepcopy(signed)
    bad_dom.signature.domain = "wrong.domain.v1"  # type: ignore[attr-defined]
    res2 = verify_baseline_authenticity(
        bad_dom,  # type: ignore[arg-type]
        trust_root=trust_root,
        require_signature=True,
        now=now,
    )
    assert not res2.valid


def test_10_key_rotation_and_revocation() -> None:
    now = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)
    priv1, pub1, kid1 = generate_ed25519_keypair()
    priv2, pub2, kid2 = generate_ed25519_keypair()

    base = approve_baseline(
        create_baseline(_make_bundle()),
        approved_by="sec-lead",
        approved_at="2026-12-16T00:00:00+00:00",
    )
    signed_old = sign_baseline(
        base, priv1, signer_identity="sec-lead", signed_at="2026-12-16T00:01:00+00:00"
    )
    signed_new = sign_baseline(
        base, priv2, signer_identity="sec-lead", signed_at="2026-12-16T00:02:00+00:00"
    )

    # Rotation window: old key revoked, new key active
    rotated_root = TrustRootConfig(
        trusted_keys=[
            TrustedKeyEntry(key_id=kid1, public_key_pem=pub1, revoked=True),
            TrustedKeyEntry(
                key_id=kid2,
                public_key_pem=pub2,
                not_after=(now + timedelta(days=90)).isoformat(),
            ),
        ]
    )
    assert not verify_baseline_authenticity(
        signed_old, trust_root=rotated_root, require_signature=True, now=now
    ).valid
    assert verify_baseline_authenticity(
        signed_new, trust_root=rotated_root, require_signature=True, now=now
    ).valid


def test_cli_keygen_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv = tmp_path / "key.pem"
    pub = tmp_path / "key.pub.pem"
    root_path = tmp_path / "trust_root.json"
    base_path = tmp_path / "baseline.json"

    assert (
        cli_main(
            [
                "baseline",
                "keygen",
                "--private-key-out",
                str(priv),
                "--public-key-out",
                str(pub),
                "--trust-root-out",
                str(root_path),
                "--allowed-signers",
                "sec-lead",
            ]
        )
        == 0
    )

    b = approve_baseline(create_baseline(_make_bundle()), approved_by="sec-lead")
    save_baseline(b, base_path)

    assert (
        cli_main(
            [
                "baseline",
                "sign",
                str(base_path),
                "--private-key",
                str(priv),
                "--signer",
                "sec-lead",
            ]
        )
        == 0
    )

    assert (
        cli_main(
            [
                "baseline",
                "verify",
                str(base_path),
                "--trust-root",
                str(root_path),
                "--require-signature",
            ]
        )
        == 0
    )
