"""INQUISITOR Command-Line Interface.

Exit codes:
  0 — Success (no threshold or policy violations).
  1 — Security findings exceeded --fail-on threshold or regression policy failed.
  2 — Invalid CLI arguments, schema/input validation error, unapproved target,
      or baseline integrity error.
  3 — Execution or collection runtime error (e.g., discovery timeout, I/O error).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from inquisitor import (
    ASSESSMENT_SCHEMA_VERSION,
    COMPARISON_SCHEMA_VERSION,
    CONFIG_AUDIT_SCHEMA_VERSION,
    FLEET_ASSESSMENT_SCHEMA_VERSION,
    __version__,
)
from inquisitor.baselines import (
    BaselineIntegrityError,
    compare_against_baseline,
    create_baseline,
    load_baseline_or_snapshot,
    save_baseline,
)
from inquisitor.collectors import (
    CollectorError,
    InvalidSnapshotError,
    discover_approved_target,
    load_offline_snapshot,
)
from inquisitor.config_audit import CONFIG_AUDIT_RULES, ConfigAuditReport, audit_mcp_config
from inquisitor.models.baseline import BaselineComparison
from inquisitor.models.finding import Finding, Severity
from inquisitor.models.policy import AssessmentPolicy, RegressionPolicy
from inquisitor.models.report import AssessmentReport
from inquisitor.policies import (
    PolicyLoadError,
    load_assessment_policy,
    load_regression_policy,
    resolve_approved_target,
)
from inquisitor.reporting import (
    render_assessment_html,
    render_assessment_sarif,
    render_assessment_terminal,
    render_baseline_terminal,
    render_comparison_html,
    render_comparison_sarif,
    render_comparison_terminal,
    render_config_audit_html,
    render_config_audit_terminal,
    render_findings_sarif,
    render_fleet_html,
    render_fleet_terminal,
    render_json,
    render_rule_describe_terminal,
    render_rules_list_terminal,
)
from inquisitor.rules import (
    CROSS_SERVER_RULES,
    FleetAssessmentReport,
    get_rule_metadata_by_id,
    list_rule_metadata,
    run_assessment,
    run_fleet_assessment,
)

EXIT_OK = 0
EXIT_THRESHOLD_OR_POLICY_FAIL = 1
EXIT_INVALID_INPUT = 2
EXIT_EXECUTION_ERROR = 3

DEFAULT_APPROVED_TARGETS_MANIFEST = Path("fixtures/configurations/approved_targets.json")
_REPORT_FORMATS = ("terminal", "json", "html", "sarif")


def _write_or_print(content: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)


def _exceeds_severity_threshold(findings: list[Finding], threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return any(f.severity.rank >= threshold.rank for f in findings)


def _render_assessment(report: AssessmentReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_assessment_html(report)
    if fmt == "sarif":
        return render_assessment_sarif(report)
    return render_assessment_terminal(report)


def _render_comparison(comparison: BaselineComparison, fmt: str) -> str:
    if fmt == "json":
        return render_json(comparison)
    if fmt == "html":
        return render_comparison_html(comparison)
    if fmt == "sarif":
        return render_comparison_sarif(comparison)
    return render_comparison_terminal(comparison)


def _render_config_audit(report: ConfigAuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_config_audit_html(report)
    if fmt == "sarif":
        return render_findings_sarif(
            report.findings,
            artifact_uri=report.config_path,
            rules_metadata=list(CONFIG_AUDIT_RULES),
            run_properties={
                "schema_version": report.schema_version,
                "detected_format": report.detected_format,
                "server_count": report.summary.server_count,
            },
        )
    return render_config_audit_terminal(report)


def _render_fleet(report: FleetAssessmentReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_fleet_html(report)
    if fmt == "sarif":
        return render_findings_sarif(
            report.findings,
            artifact_uri="mcp-fleet-inventory.json",
            rules_metadata=list(CROSS_SERVER_RULES),
            run_properties={
                "schema_version": report.schema_version,
                "server_count": report.summary.server_count,
                "servers": [s.target_id for s in report.servers],
            },
        )
    return render_fleet_terminal(report)


def _cmd_scan(args: argparse.Namespace) -> int:
    bundle = load_offline_snapshot(Path(args.snapshot))
    policy: AssessmentPolicy | None = (
        load_assessment_policy(Path(args.policy)) if args.policy else None
    )
    selected_rules: set[str] | None = (
        {r.strip() for r in args.rules.split(",") if r.strip()} if args.rules else None
    )

    report = run_assessment(bundle, policy=policy, selected_rule_ids=selected_rules)
    rendered = _render_assessment(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)

    threshold = (
        Severity(args.fail_on)
        if args.fail_on
        else (policy.fail_on_severity if policy is not None else None)
    )
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_discover(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest) if args.manifest else DEFAULT_APPROVED_TARGETS_MANIFEST
    target = resolve_approved_target(manifest_path, args.target)
    base_dir = Path.cwd()
    bundle = discover_approved_target(target, base_dir=base_dir)

    if args.scan:
        policy = load_assessment_policy(Path(args.policy)) if args.policy else None
        report = run_assessment(bundle, policy=policy)
        rendered = _render_assessment(report, args.format)
        _write_or_print(rendered, Path(args.output) if args.output else None)
        threshold = (
            Severity(args.fail_on)
            if args.fail_on
            else (policy.fail_on_severity if policy is not None else None)
        )
        return (
            EXIT_THRESHOLD_OR_POLICY_FAIL
            if _exceeds_severity_threshold(report.findings, threshold)
            else EXIT_OK
        )

    rendered = render_json(bundle)
    output_path = Path(args.output) if args.output else None
    _write_or_print(rendered, output_path)
    if output_path is not None:
        sys.stderr.write(
            f"Discovered approved target '{target.target_id}' "
            f"(fingerprint: {bundle.canonical_fingerprint}) -> {output_path}\n"
        )
    return EXIT_OK


def _cmd_audit_config(args: argparse.Namespace) -> int:
    report = audit_mcp_config(Path(args.config))
    rendered = _render_config_audit(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    threshold = Severity(args.fail_on) if args.fail_on else None
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_scan_fleet(args: argparse.Namespace) -> int:
    snapshot_paths: list[Path] = [Path(p) for p in (args.snapshots or [])]
    if args.snapshot_dir:
        sdir = Path(args.snapshot_dir)
        if not sdir.exists() or not sdir.is_dir():
            raise InvalidSnapshotError(f"Snapshot directory not found: {sdir}")
        snapshot_paths.extend(sorted(sdir.glob("*.json")))

    if len(snapshot_paths) < 2:
        raise InvalidSnapshotError(
            "Fleet assessment requires at least 2 snapshot files (--snapshots or --snapshot-dir)."
        )

    bundles = [load_offline_snapshot(p) for p in snapshot_paths]
    report = run_fleet_assessment(bundles)
    rendered = _render_fleet(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)

    threshold = Severity(args.fail_on) if args.fail_on else None
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_baseline_create(args: argparse.Namespace) -> int:
    bundle = load_offline_snapshot(Path(args.snapshot))
    policy = load_assessment_policy(Path(args.policy)) if args.policy else None
    baseline = create_baseline(
        bundle,
        baseline_id=args.baseline_id,
        approved_by=args.approved_by,
        notes=args.notes,
        policy=policy,
    )
    if args.output:
        save_baseline(baseline, Path(args.output))
        sys.stdout.write(render_baseline_terminal(baseline))
        sys.stdout.write(f"Saved baseline to {args.output}\n")
    else:
        if args.format == "json":
            sys.stdout.write(render_json(baseline))
        else:
            sys.stdout.write(render_baseline_terminal(baseline))
    return EXIT_OK


def _cmd_baseline_compare(args: argparse.Namespace) -> int:
    assessment_policy = (
        load_assessment_policy(Path(args.assessment_policy)) if args.assessment_policy else None
    )
    regression_policy: RegressionPolicy | None = (
        load_regression_policy(Path(args.policy)) if args.policy else None
    )

    baseline = load_baseline_or_snapshot(Path(args.baseline), policy=assessment_policy)
    current_bundle = load_offline_snapshot(Path(args.current))
    comparison = compare_against_baseline(
        baseline,
        current_bundle,
        regression_policy=regression_policy,
        assessment_policy=assessment_policy,
    )

    rendered = _render_comparison(comparison, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    return EXIT_OK if comparison.summary.policy_passed else EXIT_THRESHOLD_OR_POLICY_FAIL


def _cmd_report(args: argparse.Namespace) -> int:
    artifact_path = Path(args.artifact)
    if not artifact_path.exists() or not artifact_path.is_file():
        raise InvalidSnapshotError(f"Report artifact not found: {artifact_path}")
    try:
        raw: Any = json.loads(artifact_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid JSON artifact {artifact_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise InvalidSnapshotError(f"Artifact root must be a JSON object: {artifact_path}")

    schema_version = raw.get("schema_version")
    output_path = Path(args.output) if args.output else None

    try:
        if schema_version == ASSESSMENT_SCHEMA_VERSION:
            report = AssessmentReport.model_validate(raw)
            _write_or_print(_render_assessment(report, args.format), output_path)
            return EXIT_OK
        if schema_version == COMPARISON_SCHEMA_VERSION:
            comparison = BaselineComparison.model_validate(raw)
            _write_or_print(_render_comparison(comparison, args.format), output_path)
            return EXIT_OK
        if schema_version == CONFIG_AUDIT_SCHEMA_VERSION:
            cfg_report = ConfigAuditReport.model_validate(raw)
            _write_or_print(_render_config_audit(cfg_report, args.format), output_path)
            return EXIT_OK
        if schema_version == FLEET_ASSESSMENT_SCHEMA_VERSION:
            fleet_report = FleetAssessmentReport.model_validate(raw)
            _write_or_print(_render_fleet(fleet_report, args.format), output_path)
            return EXIT_OK
    except ValidationError as exc:
        raise InvalidSnapshotError(f"Artifact validation failed: {exc}") from exc

    raise InvalidSnapshotError(
        f"Unsupported artifact schema_version {schema_version!r}; expected one of "
        f"{ASSESSMENT_SCHEMA_VERSION!r}, {COMPARISON_SCHEMA_VERSION!r}, "
        f"{CONFIG_AUDIT_SCHEMA_VERSION!r}, or {FLEET_ASSESSMENT_SCHEMA_VERSION!r}."
    )


def _cmd_rules_list(args: argparse.Namespace) -> int:
    rules = list_rule_metadata(include_extended=True)
    if args.format == "json":
        sys.stdout.write(render_json({"rules": [r.model_dump(mode="json") for r in rules]}))
    else:
        sys.stdout.write(render_rules_list_terminal(rules))
    return EXIT_OK


def _cmd_rules_describe(args: argparse.Namespace) -> int:
    meta = get_rule_metadata_by_id(args.rule_id)
    if meta is None:
        sys.stderr.write(f"Error: Unknown rule ID '{args.rule_id}'.\n")
        return EXIT_INVALID_INPUT
    if args.format == "json":
        sys.stdout.write(render_json(meta))
    else:
        sys.stdout.write(render_rule_describe_terminal(meta))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the INQUISITOR CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="inquisitor",
        description="INQUISITOR — Deterministic MCP Security Assessment & Regression Framework",
    )
    parser.add_argument("--version", action="version", version=f"inquisitor {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = subparsers.add_parser("scan", help="Run deterministic offline security assessment")
    p_scan.add_argument("--snapshot", required=True, help="Path to MCP snapshot or baseline JSON")
    p_scan.add_argument("--policy", help="Optional AssessmentPolicy JSON file for IQ-010")
    p_scan.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Output report format (default: terminal)",
    )
    p_scan.add_argument("--output", help="Write report output to file instead of stdout")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        help="Return exit code 1 if any finding is at or above this severity",
    )
    p_scan.add_argument("--rules", help="Comma-separated rule IDs to run (e.g. IQ-001,IQ-003)")
    p_scan.set_defaults(handler=_cmd_scan)

    # discover
    p_disc = subparsers.add_parser(
        "discover",
        help="Perform read-only MCP discovery against an explicitly approved target",
    )
    p_disc.add_argument("--target", required=True, help="Approved target ID from manifest")
    p_disc.add_argument(
        "--manifest",
        help=f"Path to approved targets JSON (default: {DEFAULT_APPROVED_TARGETS_MANIFEST})",
    )
    p_disc.add_argument("--output", help="Write discovered snapshot or scan report to file")
    p_disc.add_argument(
        "--scan",
        action="store_true",
        help="Immediately run security assessment rules on discovered evidence",
    )
    p_disc.add_argument("--policy", help="Optional AssessmentPolicy JSON (with --scan)")
    p_disc.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Report format when --scan is enabled (default: terminal)",
    )
    p_disc.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        help="Fail threshold when --scan is enabled",
    )
    p_disc.set_defaults(handler=_cmd_discover)

    # audit-config
    p_cfg = subparsers.add_parser(
        "audit-config",
        help="Audit an MCP client configuration file strictly offline (zero execution)",
    )
    p_cfg.add_argument("--config", required=True, help="Path to MCP client JSON configuration")
    p_cfg.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Output report format (default: terminal)",
    )
    p_cfg.add_argument("--output", help="Write audit report to file")
    p_cfg.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        help="Return exit code 1 if any finding is at or above this severity",
    )
    p_cfg.set_defaults(handler=_cmd_audit_config)

    # scan-fleet
    p_fleet = subparsers.add_parser(
        "scan-fleet",
        help="Analyze 2+ snapshots offline for cross-server collisions, shadowing, and toxic flows",
    )
    p_fleet.add_argument("--snapshots", nargs="+", help="Paths to 2+ MCP snapshot JSON files")
    p_fleet.add_argument("--snapshot-dir", help="Directory containing snapshot *.json files")
    p_fleet.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Output report format (default: terminal)",
    )
    p_fleet.add_argument("--output", help="Write fleet report to file")
    p_fleet.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        help="Return exit code 1 if any finding is at or above this severity",
    )
    p_fleet.set_defaults(handler=_cmd_scan_fleet)

    # baseline
    p_base = subparsers.add_parser("baseline", help="Create or compare security baselines")
    base_sub = p_base.add_subparsers(dest="baseline_command", required=True)

    p_bcreate = base_sub.add_parser("create", help="Create a fingerprinted security baseline")
    p_bcreate.add_argument("--snapshot", required=True, help="Path to normalized/raw snapshot JSON")
    p_bcreate.add_argument("--output", help="Path to write SecurityBaseline JSON file")
    p_bcreate.add_argument("--baseline-id", help="Explicit baseline identifier")
    p_bcreate.add_argument("--approved-by", help="Approver name or role")
    p_bcreate.add_argument("--notes", help="Optional approval notes")
    p_bcreate.add_argument("--policy", help="Optional AssessmentPolicy JSON")
    p_bcreate.add_argument(
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Stdout format when --output is not given",
    )
    p_bcreate.set_defaults(handler=_cmd_baseline_create)

    p_bcomp = base_sub.add_parser(
        "compare", help="Compare an approved baseline (or snapshot) against a new snapshot"
    )
    p_bcomp.add_argument("baseline", help="Path to baseline JSON or reference snapshot A")
    p_bcomp.add_argument("current", help="Path to newly captured snapshot B")
    p_bcomp.add_argument("--policy", help="Optional RegressionPolicy JSON file")
    p_bcomp.add_argument("--assessment-policy", help="Optional AssessmentPolicy JSON for IQ-010")
    p_bcomp.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="terminal",
        help="Comparison output format (default: terminal)",
    )
    p_bcomp.add_argument("--output", help="Write comparison report to file")
    p_bcomp.set_defaults(handler=_cmd_baseline_compare)

    # report
    p_rep = subparsers.add_parser(
        "report", help="Render an existing assessment, comparison, config, or fleet JSON artifact"
    )
    p_rep.add_argument("artifact", help="Path to saved INQUISITOR JSON artifact")
    p_rep.add_argument(
        "--format",
        choices=_REPORT_FORMATS,
        default="html",
        help="Target output format (default: html)",
    )
    p_rep.add_argument("--output", help="Write rendered report to file")
    p_rep.set_defaults(handler=_cmd_report)

    # rules
    p_rules = subparsers.add_parser("rules", help="Inspect built-in security rules")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)

    p_rlist = rules_sub.add_parser("list", help="List all implemented security rules")
    p_rlist.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_rlist.set_defaults(handler=_cmd_rules_list)

    p_rdesc = rules_sub.add_parser("describe", help="Show detailed documentation for a rule")
    p_rdesc.add_argument("rule_id", help="Rule identifier (e.g. IQ-001, IQ-102, IQ-201)")
    p_rdesc.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_rdesc.set_defaults(handler=_cmd_rules_describe)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a structured exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID_INPUT
        return EXIT_OK if code == 0 else EXIT_INVALID_INPUT

    try:
        handler = args.handler
        return int(handler(args))
    except (InvalidSnapshotError, PolicyLoadError, BaselineIntegrityError) as exc:
        sys.stderr.write(f"Input/Validation Error: {exc}\n")
        return EXIT_INVALID_INPUT
    except (CollectorError, OSError) as exc:
        sys.stderr.write(f"Execution Error: {exc}\n")
        return EXIT_EXECUTION_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
