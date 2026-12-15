"""Integration and security tests for opt-in controlled behavioral verification."""

from __future__ import annotations

from pathlib import Path

import pytest

from inquisitor.behavioral import BehavioralAuthorizationError, run_behavioral_verification
from inquisitor.cli import EXIT_INVALID_INPUT, EXIT_THRESHOLD_OR_POLICY_FAIL, main
from inquisitor.models.finding import Severity
from inquisitor.policies import resolve_approved_target

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "fixtures" / "configurations" / "approved_targets.json"


def test_behavioral_verification_refuses_without_double_opt_in() -> None:
    # 1. Refused when CLI/caller flag is False even if target allows behavioral testing
    sandbox_target = resolve_approved_target(MANIFEST, "behavioral-probe-sandbox")
    with pytest.raises(BehavioralAuthorizationError, match="explicitly authorize"):
        run_behavioral_verification(
            sandbox_target, base_dir=REPO_ROOT, authorized_explicitly=False
        )

    # 2. Refused when target manifest does NOT opt in (reference-a defaults to False)
    ref_a = resolve_approved_target(MANIFEST, "reference-a")
    with pytest.raises(BehavioralAuthorizationError, match="allow_behavioral_verification"):
        run_behavioral_verification(ref_a, base_dir=REPO_ROOT, authorized_explicitly=True)

    # 3. CLI returns exit code 2 without --i-authorize-behavioral-testing
    code = main(
        [
            "verify-behavior",
            "--target",
            "behavioral-probe-sandbox",
            "--manifest",
            str(MANIFEST),
        ]
    )
    assert code == EXIT_INVALID_INPUT


def test_behavioral_verification_detects_schema_bypass_error_leak_and_live_rug_pull(
    tmp_path: Path,
) -> None:
    # 1. Probe server without rug-pull flag -> catches IQ-501 (lax_lookup) and IQ-502 (leaky_error)
    sandbox_target = resolve_approved_target(MANIFEST, "behavioral-probe-sandbox")
    report = run_behavioral_verification(
        sandbox_target, base_dir=REPO_ROOT, authorized_explicitly=True
    )

    assert report.summary.mid_session_drift_detected is False
    rule_ids = {f.rule_id for f in report.findings}
    assert "IQ-501" in rule_ids
    assert "IQ-502" in rule_ids
    assert "IQ-503" not in rule_ids

    # strict_lookup MUST NOT trigger IQ-501 because it properly enforces its schema!
    iq501_tools = {f.affected_component.name for f in report.findings if f.rule_id == "IQ-501"}
    assert "lax_lookup" in iq501_tools
    assert "strict_lookup" not in iq501_tools

    # 2. Probe server WITH --simulate-rug-pull -> catches CRITICAL IQ-503 live mid-session drift!
    rug_target = resolve_approved_target(MANIFEST, "behavioral-rug-pull-sandbox")
    rug_report = run_behavioral_verification(
        rug_target, base_dir=REPO_ROOT, authorized_explicitly=True
    )
    assert rug_report.summary.mid_session_drift_detected is True
    assert any(
        f.rule_id == "IQ-503" and f.severity == Severity.CRITICAL
        for f in rug_report.findings
    )

    # 3. CLI end-to-end HTML output + exit code 1 on --fail-on high
    html_out = tmp_path / "behavioral.html"
    code = main(
        [
            "verify-behavior",
            "--target",
            "behavioral-rug-pull-sandbox",
            "--manifest",
            str(MANIFEST),
            "--i-authorize-behavioral-testing",
            "--format",
            "html",
            "--output",
            str(html_out),
            "--fail-on",
            "high",
        ]
    )
    assert code == EXIT_THRESHOLD_OR_POLICY_FAIL
    assert "script-src 'none'" in html_out.read_text(encoding="utf-8")
