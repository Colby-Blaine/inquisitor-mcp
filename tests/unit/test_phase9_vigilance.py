"""End-to-end tests for Phase IX continuous assurance, baseline governance, and suppressions."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from inquisitor.baselines import (
    approve_baseline,
    create_baseline,
    save_baseline,
    supersede_baseline,
    verify_baseline_authenticity,
)
from inquisitor.cli.main import (
    EXIT_INCOMPLETE_COVERAGE,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_THRESHOLD_OR_POLICY_FAIL,
    main,
)
from inquisitor.collectors.offline import load_offline_snapshot
from inquisitor.gates import GatePolicy, GateState, evaluate_security_gate
from inquisitor.models.baseline import BaselineStatus
from inquisitor.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    TransportMetadata,
    TransportType,
)
from inquisitor.models.finding import Severity
from inquisitor.models.policy import AssessmentPolicy
from inquisitor.policies import SuppressionEntry, SuppressionManifest

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "snapshots"


def test_baseline_approval_authenticity_rollback_and_freshness() -> None:
    snap_a = load_offline_snapshot(FIXTURES / "reference-a.json")
    pol = AssessmentPolicy(policy_name="corp-v1")

    candidate = create_baseline(snap_a, baseline_id="meridian-v1", policy=pol)
    assert candidate.lifecycle_status == BaselineStatus.CANDIDATE

    # Candidate must fail when require_approved=True
    res_cand = verify_baseline_authenticity(candidate, require_approved=True)
    assert not res_cand.valid
    assert not res_cand.approval_binding_ok

    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    approved_v1 = approve_baseline(
        candidate,
        approved_by="sec-lead@meridian.example",
        policy=pol,
        approved_at=now.isoformat(),
    )
    assert approved_v1.lifecycle_status == BaselineStatus.APPROVED
    assert approved_v1.baseline_sequence == 1
    assert approved_v1.approval_digest is not None

    # Valid with external digest trust anchor
    res_ok = verify_baseline_authenticity(
        approved_v1,
        expected_digest=approved_v1.approval_digest,
        expected_policy=pol,
        min_sequence=1,
        max_age_days=30,
        now=now + timedelta(days=5),
    )
    assert res_ok.valid and res_ok.external_digest_ok is True

    # Self-modified PR attack: wrong external digest MUST fail authenticity
    res_bad_pin = verify_baseline_authenticity(
        approved_v1,
        expected_digest="0" * 64,
        require_approved=True,
    )
    assert not res_bad_pin.valid
    assert res_bad_pin.external_digest_ok is False

    # Monotonic sequencing & rollback detection
    approved_v2 = approve_baseline(
        candidate,
        approved_by="sec-lead@meridian.example",
        policy=pol,
        previous_baseline=approved_v1,
        approved_at=now.isoformat(),
    )
    assert approved_v2.baseline_sequence == 2
    res_rollback = verify_baseline_authenticity(approved_v1, min_sequence=2)
    assert not res_rollback.valid and not res_rollback.rollback_check_ok

    # Staleness / freshness enforcement
    res_stale = verify_baseline_authenticity(
        approved_v1, max_age_days=7, now=now + timedelta(days=10)
    )
    assert not res_stale.valid and not res_stale.freshness_ok

    # Superseded baseline is rejected as active approved baseline
    sup = supersede_baseline(approved_v1)
    assert sup.lifecycle_status == BaselineStatus.SUPERSEDED
    assert not verify_baseline_authenticity(sup, require_approved=True).valid


def test_suppression_rejects_wildcards_preserves_visibility_and_enforces_expiry() -> None:
    with pytest.raises(ValidationError):
        SuppressionEntry(
            suppression_id="SUP-BAD",
            rule_id="*",
            target_id="reference-b",
            component_name="tool:run_diagnostics_sql",
            justification="Wildcard attempt must fail validation",
            approved_by="sec-reviewer",
            created_at="2026-12-01T00:00:00+00:00",
            expires_at="2027-01-01T00:00:00+00:00",
        )

    snap_b = load_offline_snapshot(FIXTURES / "reference-b.json")
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)

    base_gate = evaluate_security_gate(
        snap_b,
        gate_policy=GatePolicy(fail_on_severity=Severity.MEDIUM),
        now=now,
    )
    assert base_gate.state == GateState.FAILED

    # Suppress all active medium+ findings cleanly with unexpired scoped entries
    from inquisitor.rules import run_assessment

    rep_b = run_assessment(snap_b)
    entries = [
        SuppressionEntry(
            suppression_id=f"SUP-{idx}",
            rule_id=f.rule_id,
            finding_id=f.finding_id,
            target_id=snap_b.target_id,
            component_name=f"{f.affected_component.component_type.value}:{f.affected_component.name}",
            justification="Reviewed accepted operational risk with compensating controls.",
            approved_by="sec-architect",
            created_at=(now - timedelta(days=1)).isoformat(),
            expires_at=(now + timedelta(days=30)).isoformat(),
        )
        for idx, f in enumerate(rep_b.findings)
        if f.severity.rank >= Severity.MEDIUM.rank
    ]
    manifest = SuppressionManifest(entries=entries)

    res_sup = evaluate_security_gate(
        snap_b,
        gate_policy=GatePolicy(fail_on_severity=Severity.MEDIUM),
        suppressions=manifest,
        now=now,
    )
    assert res_sup.state == GateState.PASSED
    assert len(res_sup.suppressed_findings) == len(entries)
    assert all(s.status == "suppressed_not_resolved" for s in res_sup.suppressed_findings)

    # Advance clock past expiration -> suppression MUST NOT stay active
    res_expired = evaluate_security_gate(
        snap_b,
        gate_policy=GatePolicy(fail_on_severity=Severity.MEDIUM),
        suppressions=manifest,
        now=now + timedelta(days=45),
    )
    assert res_expired.state == GateState.FAILED
    assert len(res_expired.expired_suppression_ids) == len(entries)


def test_coverage_aware_gate_distinguishes_incomplete_from_passed() -> None:
    incomplete_bundle = EvidenceBundle(
        target_id="incomplete-srv",
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-15T00:00:00+00:00",
        protocol_version=None,
        server_identity=ServerIdentity(name="incomplete-srv", version="1.0.0"),
        capabilities=ServerCapabilities(tools={}),
        transport=TransportMetadata(transport_type=TransportType.UNKNOWN),
        collection_status=CapabilitySurfaceStatus(
            tools=SurfaceStatus.NOT_COLLECTED,
            resources=SurfaceStatus.NOT_COLLECTED,
            resource_templates=SurfaceStatus.NOT_COLLECTED,
            prompts=SurfaceStatus.NOT_COLLECTED,
        ),
    )
    res = evaluate_security_gate(
        incomplete_bundle,
        gate_policy=GatePolicy(
            require_tools_collected=True,
            require_protocol_version=True,
            require_transport_metadata=True,
            require_zero_indeterminate=True,
        ),
    )
    assert res.state == GateState.INCOMPLETE
    assert res.exit_code == EXIT_INCOMPLETE_COVERAGE
    assert any(not c.satisfied for c in res.coverage_checks)


def test_cli_full_continuous_assurance_lifecycle(tmp_path: Path) -> None:
    base_path = tmp_path / "meridian-a.baseline.json"
    gate_out = tmp_path / "gate.json"

    # 1. Create candidate baseline from Reference A
    snap_a = load_offline_snapshot(FIXTURES / "reference-a.json")
    save_baseline(create_baseline(snap_a, baseline_id="meridian-a"), base_path)

    # 2. Approve baseline via CLI
    rc_app = main(
        [
            "baseline",
            "approve",
            str(base_path),
            "--approved-by",
            "security-team",
            "--format",
            "json",
        ]
    )
    assert rc_app == EXIT_OK
    approved_data = json.loads(base_path.read_text(encoding="utf-8"))
    approval_digest = approved_data["approval_digest"]

    # 3. Verify baseline with external digest pin
    rc_ver = main(
        [
            "baseline",
            "verify",
            str(base_path),
            "--expected-digest",
            approval_digest,
        ]
    )
    assert rc_ver == EXIT_OK

    # 4. Gate passes on Reference A with valid trusted baseline
    rc_pass = main(
        [
            "gate",
            "--snapshot",
            str(FIXTURES / "reference-a.json"),
            "--baseline",
            str(base_path),
            "--expected-baseline-digest",
            approval_digest,
            "--require-approved-baseline",
            "--format",
            "json",
            "--output",
            str(gate_out),
        ]
    )
    assert rc_pass == EXIT_OK

    # 5. Gate FAILS (exit 1) on Reference B regression
    rc_reg = main(
        [
            "gate",
            "--snapshot",
            str(FIXTURES / "reference-b.json"),
            "--baseline",
            str(base_path),
            "--expected-baseline-digest",
            approval_digest,
            "--require-approved-baseline",
        ]
    )
    assert rc_reg == EXIT_THRESHOLD_OR_POLICY_FAIL

    # 6. Gate returns INVALID (exit 2) when baseline digest pin does not match
    rc_inv = main(
        [
            "gate",
            "--snapshot",
            str(FIXTURES / "reference-a.json"),
            "--baseline",
            str(base_path),
            "--expected-baseline-digest",
            "f" * 64,
            "--require-approved-baseline",
        ]
    )
    assert rc_inv == EXIT_INVALID_INPUT
