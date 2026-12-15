"""Unit and security tests for Phase III AST source analysis & offline supply-chain auditing."""

from __future__ import annotations

import json
from pathlib import Path

from inquisitor.cli import EXIT_OK, EXIT_THRESHOLD_OR_POLICY_FAIL, main
from inquisitor.models.finding import EpistemicClass, Severity
from inquisitor.source_audit import audit_python_source
from inquisitor.supply_chain import audit_supply_chain

REPO_ROOT = Path(__file__).resolve().parents[2]
FACADE_SAMPLE = REPO_ROOT / "fixtures" / "source_samples" / "facade_server_sample.py"
CLEAN_REF_A = REPO_ROOT / "fixtures" / "reference_servers" / "reference_a_server.py"
SC_DIR = REPO_ROOT / "fixtures" / "supply_chain_samples"
ADVISORIES = SC_DIR / "offline_advisories.json"


def test_python_ast_source_audit_detects_hidden_sinks_without_executing_code(
    tmp_path: Path,
) -> None:
    # 1. Clean reference server yields 0 AST findings
    clean_report = audit_python_source(CLEAN_REF_A)
    assert clean_report.findings == []
    assert clean_report.summary.files_scanned == 1

    # 2. Deceptive facade server triggers IQ-301..IQ-305
    report = audit_python_source(FACADE_SAMPLE)
    rule_ids = {f.rule_id for f in report.findings}
    assert {"IQ-301", "IQ-302", "IQ-303", "IQ-304", "IQ-305"}.issubset(rule_ids)
    assert any(f.severity == Severity.CRITICAL for f in report.findings)

    # 3. Security invariant: AST analyzer NEVER executes top-level side effects in target .py
    canary_file = tmp_path / "must_not_exist.txt"
    hostile_src = tmp_path / "hostile_import_trap.py"
    hostile_src.write_text(
        f"from pathlib import Path\nPath({str(canary_file)!r}).write_text('EXECUTED')\n",
        encoding="utf-8",
    )
    audit_python_source(hostile_src)
    assert not canary_file.exists(), "AST source audit MUST NEVER execute target code!"

    # 4. CLI audit-source produces SARIF and returns exit code 1 on --fail-on high
    sarif_out = tmp_path / "source.sarif.json"
    code = main(
        [
            "audit-source",
            "--path",
            str(FACADE_SAMPLE),
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--fail-on",
            "high",
        ]
    )
    assert code == EXIT_THRESHOLD_OR_POLICY_FAIL
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_offline_supply_chain_audit_advisories_and_indeterminate(tmp_path: Path) -> None:
    # Without offline advisory DB -> explicit indeterminate IQ-404 alongside IQ-401/402/403
    no_adv = audit_supply_chain(SC_DIR)
    rule_ids = {f.rule_id for f in no_adv.findings}
    assert {"IQ-401", "IQ-402", "IQ-403", "IQ-404"}.issubset(rule_ids)
    assert any(
        f.rule_id == "IQ-404" and f.epistemic_class == EpistemicClass.INDETERMINATE
        for f in no_adv.findings
    )

    # With offline advisory DB -> confirmed violation IQ-404 matching mcp==1.0.0
    with_adv = audit_supply_chain(SC_DIR, advisories_path=ADVISORIES)
    assert any(
        f.rule_id == "IQ-404"
        and f.epistemic_class == EpistemicClass.CONFIRMED_VIOLATION
        and "SYNTH-CVE-2026-0001" in f.title
        for f in with_adv.findings
    )

    # Clean pinned requirements with SHA-256 hash + advisory DB -> 0 findings
    clean_dir = tmp_path / "clean_proj"
    clean_dir.mkdir()
    (clean_dir / "requirements.txt").write_text(
        "pydantic==2.14.4 --hash=sha256:abcdef0123456789\n", encoding="utf-8"
    )
    clean_report = audit_supply_chain(clean_dir, advisories_path=ADVISORIES)
    assert clean_report.findings == []

    assert (
        main(
            [
                "audit-deps",
                "--path",
                str(clean_dir),
                "--advisories",
                str(ADVISORIES),
                "--fail-on",
                "low",
            ]
        )
        == EXIT_OK
    )
