"""Capispect Command-Line Interface.

Exit codes:
  0 — Success (no threshold or policy violations).
  1 — Security findings exceeded threshold or regression/suppression gate failed.
  2 — Invalid CLI arguments, schema/input validation error, unapproved target,
      missing behavioral authorization, or baseline integrity/authenticity error.
  3 — Execution or collection runtime error (e.g., discovery timeout, I/O error).
  4 — Incomplete assessment coverage (mandatory evidence missing; never silent pass).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from capispect import (
    ASSESSMENT_SCHEMA_VERSION,
    BEHAVIORAL_SCHEMA_VERSION,
    CAPABILITY_GRAPH_SCHEMA_VERSION,
    COMPARISON_SCHEMA_VERSION,
    CONFIG_AUDIT_SCHEMA_VERSION,
    FLEET_ASSESSMENT_SCHEMA_VERSION,
    HISTORY_SCHEMA_VERSION,
    SOURCE_AUDIT_SCHEMA_VERSION,
    SUPPLY_CHAIN_SCHEMA_VERSION,
    __version__,
)
from capispect.baselines import (
    BaselineIntegrityError,
    approve_baseline,
    compare_against_baseline,
    create_baseline,
    load_baseline_or_snapshot,
    save_baseline,
    verify_baseline_authenticity,
)
from capispect.baselines.signing import (
    TrustedBaselineState,
    TrustedKeyEntry,
    TrustRootConfig,
    generate_ed25519_keypair,
    sign_baseline,
)
from capispect.behavioral import (
    BEHAVIORAL_RULES,
    BehavioralAuthorizationError,
    BehavioralVerificationReport,
    run_behavioral_verification,
)
from capispect.collectors import (
    CollectorError,
    InvalidSnapshotError,
    discover_approved_target,
    load_offline_snapshot,
)
from capispect.compat import normalize_schema_version
from capispect.config_audit import CONFIG_AUDIT_RULES, ConfigAuditReport, audit_mcp_config
from capispect.execution import IsolationUnavailableError
from capispect.external import (
    ExternalEvidenceBundle,
    ExternalIngestionError,
    ExternalSourceFormat,
    correlate_evidence,
    ingest_external_file,
)
from capispect.gates import GateEvaluationResult, GatePolicy, evaluate_security_gate
from capispect.graph import (
    CapabilityGraph,
    CapabilityGraphDiff,
    DeploymentContext,
    GraphChangeSignificance,
    build_capability_graph,
    compare_capability_graphs,
    render_capability_graph_html,
)
from capispect.limits import DEFAULT_LIMITS, ResourceLimitExceededError, validate_json_depth
from capispect.models.baseline import BaselineComparison
from capispect.models.finding import Finding, Severity
from capispect.models.policy import AssessmentPolicy, RegressionPolicy
from capispect.models.report import AssessmentReport
from capispect.policies import (
    PolicyLoadError,
    SuppressionValidationError,
    export_policy_recommendations,
    load_assessment_policy,
    load_regression_policy,
    load_suppression_manifest,
    resolve_approved_target,
)
from capispect.redaction import redact_sensitive_text
from capispect.reporting import (
    AssessmentHistoryReport,
    build_history_from_paths,
    render_assessment_html,
    render_assessment_sarif,
    render_assessment_terminal,
    render_baseline_terminal,
    render_comparison_html,
    render_comparison_sarif,
    render_comparison_terminal,
    render_config_audit_html,
    render_config_audit_terminal,
    render_findings_html,
    render_findings_sarif,
    render_findings_terminal,
    render_fleet_html,
    render_fleet_terminal,
    render_history_html,
    render_history_terminal,
    render_json,
    render_rule_describe_terminal,
    render_rules_list_terminal,
    sanitize_terminal_text,
)
from capispect.rules import (
    CROSS_SERVER_RULES,
    FleetAssessmentReport,
    get_rule_metadata_by_id,
    list_rule_metadata,
    run_assessment,
    run_fleet_assessment,
)
from capispect.schemas import export_all_schemas
from capispect.simulation import (
    CounterfactualError,
    CounterfactualProposal,
    render_simulation_terminal,
    simulate_counterfactual,
)
from capispect.source_audit import (
    SOURCE_AUDIT_RULES,
    SourceAuditReport,
    audit_python_source,
)
from capispect.supply_chain import (
    SUPPLY_CHAIN_RULES,
    SupplyChainReport,
    audit_supply_chain,
)
from capispect.synthesis import (
    SolverBackend,
    SolverUnavailableError,
    SynthesisConstraints,
    render_synthesis_terminal,
    synthesize_policies,
)

EXIT_OK = 0
EXIT_THRESHOLD_OR_POLICY_FAIL = 1
EXIT_INVALID_INPUT = 2
EXIT_EXECUTION_ERROR = 3
EXIT_INCOMPLETE_COVERAGE = 4

DEFAULT_APPROVED_TARGETS_MANIFEST = Path("fixtures/configurations/approved_targets.json")
_REPORT_FORMATS = ("terminal", "json", "html", "sarif")


def _write_or_print(content: str, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
    else:
        try:
            sys.stdout.write(content)
        except UnicodeEncodeError:
            enc = sys.stdout.encoding or "utf-8"
            safe = content.encode(enc, errors="replace").decode(enc, errors="replace")
            sys.stdout.write(safe)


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


def _render_source_audit(report: SourceAuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_findings_sarif(
            report.findings,
            artifact_uri=report.target_path,
            rules_metadata=list(SOURCE_AUDIT_RULES),
            run_properties={
                "schema_version": report.schema_version,
                "files_scanned": report.summary.files_scanned,
                "correlated_snapshot_id": report.correlated_snapshot_id,
            },
        )
    meta_rows = [
        ("Target Path", report.target_path),
        ("Files Scanned", str(report.summary.files_scanned)),
        ("Tool Handlers", str(report.summary.tool_handlers_detected)),
        ("Snapshot Link", report.correlated_snapshot_id or "(none)"),
    ]
    if fmt == "html":
        return render_findings_html(
            title="Capispect — Static Python AST Source Audit",
            subtitle=f"Target: {report.target_path} | Generated: {report.generated_at}",
            metadata_rows=meta_rows,
            findings=report.findings,
            by_severity=report.summary.by_severity,
            disclaimer=report.assurance_disclaimer,
            footer_note=f"Capispect v{report.inquisitor_version} — Offline Python AST Analyzer.",
        )
    return render_findings_terminal(
        banner="Capispect -- STATIC PYTHON & TS/JS SOURCE AUDIT REPORT",
        metadata_rows=meta_rows,
        findings=report.findings,
        by_severity=report.summary.by_severity,
        disclaimer=report.assurance_disclaimer,
    )


def _render_supply_chain(report: SupplyChainReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_findings_sarif(
            report.findings,
            artifact_uri=report.target_path,
            rules_metadata=list(SUPPLY_CHAIN_RULES),
            run_properties={
                "schema_version": report.schema_version,
                "dependency_count": report.summary.dependency_count,
                "advisory_source": report.advisory_source,
            },
        )
    meta_rows = [
        ("Target Path", report.target_path),
        (
            "Dependencies",
            f"{report.summary.dependency_count} ({report.summary.unpinned_count} unpinned)",
        ),
        ("Lockfiles", ", ".join(report.summary.lockfiles_detected) or "(none)"),
        ("Advisory DB", report.advisory_source or "(none -- indeterminate)"),
    ]
    if fmt == "html":
        return render_findings_html(
            title="Capispect — Offline Supply-Chain & Dependency Audit",
            subtitle=f"Target: {report.target_path} | Generated: {report.generated_at}",
            metadata_rows=meta_rows,
            findings=report.findings,
            by_severity=report.summary.by_severity,
            disclaimer=report.assurance_disclaimer,
            footer_note=f"Capispect v{report.inquisitor_version} — Offline Supply-Chain Auditor.",
        )
    return render_findings_terminal(
        banner="Capispect -- OFFLINE SUPPLY-CHAIN AUDIT REPORT",
        metadata_rows=meta_rows,
        findings=report.findings,
        by_severity=report.summary.by_severity,
        disclaimer=report.assurance_disclaimer,
    )


def _render_behavioral(report: BehavioralVerificationReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_findings_sarif(
            report.findings,
            artifact_uri=f"behavioral:{report.target_id}",
            rules_metadata=list(BEHAVIORAL_RULES),
            run_properties={
                "schema_version": report.schema_version,
                "target_id": report.target_id,
                "probes_executed": report.summary.probes_executed,
                "mid_session_drift_detected": report.summary.mid_session_drift_detected,
            },
        )
    meta_rows = [
        ("Target ID", report.target_id),
        ("Probes Run", str(report.summary.probes_executed)),
        ("Initial Hash", f"{report.initial_tools_hash[:16]}..."),
        ("Post-Probe Hash", f"{report.post_probe_tools_hash[:16]}..."),
        ("Mid-Session Drift", "YES" if report.summary.mid_session_drift_detected else "NO"),
    ]
    if fmt == "html":
        return render_findings_html(
            title="Capispect — Controlled Behavioral Verification Report",
            subtitle=f"Target: {report.target_id} | Generated: {report.generated_at}",
            metadata_rows=meta_rows,
            findings=report.findings,
            by_severity=report.summary.by_severity,
            disclaimer=report.assurance_disclaimer,
            footer_note=(
                f"Capispect v{report.inquisitor_version} — Authorized Behavioral Verification."
            ),
        )
    return render_findings_terminal(
        banner="Capispect -- CONTROLLED BEHAVIORAL VERIFICATION REPORT",
        metadata_rows=meta_rows,
        findings=report.findings,
        by_severity=report.summary.by_severity,
        disclaimer=report.assurance_disclaimer,
    )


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
    bundle = discover_approved_target(
        target,
        base_dir=base_dir,
        require_isolation=bool(getattr(args, "require_isolation", False)),
    )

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


def _cmd_audit_source(args: argparse.Namespace) -> int:
    snapshot = load_offline_snapshot(Path(args.snapshot)) if args.snapshot else None
    report = audit_python_source(Path(args.path), snapshot=snapshot)
    rendered = _render_source_audit(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    threshold = Severity(args.fail_on) if args.fail_on else None
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_audit_deps(args: argparse.Namespace) -> int:
    advisories = Path(args.advisories) if args.advisories else None
    report = audit_supply_chain(Path(args.path), advisories_path=advisories)
    rendered = _render_supply_chain(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    threshold = Severity(args.fail_on) if args.fail_on else None
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_export_policy(args: argparse.Namespace) -> int:
    bundle = load_offline_snapshot(Path(args.snapshot))
    policy = load_assessment_policy(Path(args.policy)) if args.policy else None
    report = run_assessment(bundle, policy=policy)
    recommendation = export_policy_recommendations(report)
    rendered = render_json(recommendation)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    return EXIT_OK


def _cmd_verify_behavior(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest) if args.manifest else DEFAULT_APPROVED_TARGETS_MANIFEST
    target = resolve_approved_target(manifest_path, args.target)
    report = run_behavioral_verification(
        target,
        base_dir=Path.cwd(),
        authorized_explicitly=bool(args.i_authorize_behavioral_testing),
    )
    rendered = _render_behavioral(report, args.format)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    threshold = Severity(args.fail_on) if args.fail_on else None
    return (
        EXIT_THRESHOLD_OR_POLICY_FAIL
        if _exceeds_severity_threshold(report.findings, threshold)
        else EXIT_OK
    )


def _cmd_history(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.artifacts]
    if len(paths) < 2:
        raise InvalidSnapshotError("History timeline requires at least 2 snapshot/report files.")
    policy = load_assessment_policy(Path(args.policy)) if args.policy else None
    history = build_history_from_paths(paths, policy=policy)
    if args.format == "json":
        rendered = render_json(history)
    elif args.format == "html":
        rendered = render_history_html(history)
    else:
        rendered = render_history_terminal(history)
    _write_or_print(rendered, Path(args.output) if args.output else None)
    return EXIT_OK


def _cmd_schemas_export(args: argparse.Namespace) -> int:
    out_dir = Path(args.output_dir)
    written = export_all_schemas(out_dir)
    for path in written:
        sys.stdout.write(f"Exported {path}\n")
    return EXIT_OK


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

    schema_version = normalize_schema_version(raw.get("schema_version"))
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
        if schema_version == SOURCE_AUDIT_SCHEMA_VERSION:
            src_report = SourceAuditReport.model_validate(raw)
            _write_or_print(_render_source_audit(src_report, args.format), output_path)
            return EXIT_OK
        if schema_version == SUPPLY_CHAIN_SCHEMA_VERSION:
            sc_report = SupplyChainReport.model_validate(raw)
            _write_or_print(_render_supply_chain(sc_report, args.format), output_path)
            return EXIT_OK
        if schema_version == BEHAVIORAL_SCHEMA_VERSION:
            beh_report = BehavioralVerificationReport.model_validate(raw)
            _write_or_print(_render_behavioral(beh_report, args.format), output_path)
            return EXIT_OK
        if schema_version == HISTORY_SCHEMA_VERSION:
            hist_report = AssessmentHistoryReport.model_validate(raw)
            if args.format == "json":
                _write_or_print(render_json(hist_report), output_path)
            elif args.format == "html":
                _write_or_print(render_history_html(hist_report), output_path)
            else:
                _write_or_print(render_history_terminal(hist_report), output_path)
            return EXIT_OK
        if schema_version == CAPABILITY_GRAPH_SCHEMA_VERSION:
            graph_obj = CapabilityGraph.model_validate(raw)
            if args.format == "json":
                _write_or_print(render_json(graph_obj), output_path)
            elif args.format == "html":
                _write_or_print(render_capability_graph_html(graph_obj), output_path)
            else:
                _write_or_print(_render_graph_terminal(graph_obj), output_path)
            return EXIT_OK
    except ValidationError as exc:
        raise InvalidSnapshotError(f"Artifact validation failed: {exc}") from exc

    raise InvalidSnapshotError(f"Unsupported artifact schema_version {schema_version!r}.")


def _load_bounded_json(path: Path) -> Any:
    """Read and parse a JSON file enforcing configured size and nesting-depth bounds."""
    if not path.exists() or not path.is_file():
        raise InvalidSnapshotError(f"JSON file not found: {path}")
    size = path.stat().st_size
    if size > DEFAULT_LIMITS.max_input_bytes:
        raise ResourceLimitExceededError(
            f"JSON file exceeds size limit ({size} > {DEFAULT_LIMITS.max_input_bytes} bytes): "
            f"{path}"
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid JSON in {path}: {exc}") from exc
    validate_json_depth(raw, max_depth=DEFAULT_LIMITS.max_json_depth)
    return raw


def _render_graph_terminal(
    graph: CapabilityGraph,
    diff: CapabilityGraphDiff | None = None,
) -> str:
    lines = [
        "=== Capispect Composite Capability Graph ===",
        f"Fingerprint:  {graph.graph_fingerprint[:16]}",
        f"Servers:      {graph.summary.server_count} | Roles: {graph.summary.role_count}",
        f"Nodes/Edges:  {graph.summary.node_count}/{graph.summary.edge_count} "
        f"(uncertain edges: {graph.summary.uncertain_edge_count})",
        f"Paths:        {graph.summary.potential_path_count} "
        f"(unconstrained high/crit: {graph.summary.unconstrained_high_or_critical_paths})",
        f"Unknowns:     {graph.summary.unknown_relationship_count}",
    ]
    if diff is not None:
        lines.append(f"Regression:   {sanitize_terminal_text(diff.summary)}")
        for reg in diff.regressions:
            lines.append(
                f"  - [{reg.significance.value.upper()}] "
                f"({sanitize_terminal_text(reg.agent_role)}) "
                f"{sanitize_terminal_text(reg.explanation)}"
            )
    for path in graph.potential_paths:
        lines.append(
            f"  [{path.severity.value.upper()}] {path.path_id} "
            f"(role={sanitize_terminal_text(path.agent_role)}, "
            f"policy={sanitize_terminal_text(path.policy_status)}): "
            f"{sanitize_terminal_text(path.title)}"
        )
    lines.append("")
    return "\n".join(lines)


def _cmd_graph_build(args: argparse.Namespace) -> int:
    bundles = [load_offline_snapshot(Path(p)) for p in args.snapshots]
    ctx: DeploymentContext | None = None
    if args.deployment_context:
        raw_ctx = _load_bounded_json(Path(args.deployment_context))
        try:
            ctx = DeploymentContext.model_validate(raw_ctx)
        except ValidationError as exc:
            raise InvalidSnapshotError(f"Invalid deployment context: {exc}") from exc
    graph = build_capability_graph(bundles, deployment_context=ctx)
    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(graph), out)
    elif args.format == "html":
        _write_or_print(render_capability_graph_html(graph), out)
    else:
        _write_or_print(_render_graph_terminal(graph), out)
    if args.fail_on_high_risk and graph.summary.unconstrained_high_or_critical_paths > 0:
        return EXIT_THRESHOLD_OR_POLICY_FAIL
    return EXIT_OK


def _cmd_graph_compare(args: argparse.Namespace) -> int:
    try:
        base_graph = CapabilityGraph.model_validate(_load_bounded_json(Path(args.baseline)))
        curr_graph = CapabilityGraph.model_validate(_load_bounded_json(Path(args.current)))
    except ValidationError as exc:
        raise InvalidSnapshotError(f"Invalid capability graph JSON: {exc}") from exc
    diff = compare_capability_graphs(base_graph, curr_graph)
    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(diff), out)
    elif args.format == "html":
        _write_or_print(render_capability_graph_html(curr_graph, diff=diff), out)
    else:
        _write_or_print(_render_graph_terminal(curr_graph, diff=diff), out)
    if args.fail_on_regression and diff.highest_significance in {
        GraphChangeSignificance.HIGH,
        GraphChangeSignificance.CRITICAL,
    }:
        return EXIT_THRESHOLD_OR_POLICY_FAIL
    return EXIT_OK


def _render_gate_terminal(res: GateEvaluationResult) -> str:
    lines = [
        "=== Capispect Coverage-Aware Security Gate ===",
        f"Target:      {sanitize_terminal_text(res.target_id)}",
        f"Gate State:  {res.state.value.upper()} (exit {res.exit_code})",
        f"Fingerprint: {res.evidence_fingerprint[:16]}",
        f"Findings:    active={res.active_findings_count}, "
        f"exceeding={res.actionable_findings_exceeding_threshold}, "
        f"indeterminate={res.indeterminate_findings_count}, "
        f"suppressed={len(res.suppressed_findings)}",
    ]
    if res.baseline_authenticity is not None:
        ba = res.baseline_authenticity
        lines.append(
            f"Baseline:    valid={ba.valid}, status={ba.lifecycle_status.value}, "
            f"seq={ba.baseline_sequence}, ext_pin={ba.external_digest_ok}"
        )
    for chk in res.coverage_checks:
        mark = "OK" if chk.satisfied else "MISSING"
        lines.append(
            f"  [COV:{mark}] {sanitize_terminal_text(chk.requirement)}: "
            f"{sanitize_terminal_text(chk.detail)}"
        )
    for sup in res.suppressed_findings:
        lines.append(
            f"  [SUPPRESSED] {sup.finding_id} ({sup.rule_id} on "
            f"{sanitize_terminal_text(sup.component_name)}) "
            f"via {sanitize_terminal_text(sup.suppression_id)} by "
            f"{sanitize_terminal_text(sup.approved_by)} (expires {sup.expires_at})"
        )
    for reason in res.reasons:
        lines.append(f"  * {sanitize_terminal_text(reason)}")
    lines.append("")
    return "\n".join(lines)


def _cmd_baseline_approve(args: argparse.Namespace) -> int:
    baseline = load_baseline_or_snapshot(Path(args.baseline))
    policy = load_assessment_policy(Path(args.policy)) if args.policy else None
    prev = (
        load_baseline_or_snapshot(Path(args.previous_baseline))
        if args.previous_baseline
        else None
    )
    approved = approve_baseline(
        baseline,
        approved_by=args.approved_by,
        policy=policy,
        previous_baseline=prev,
        notes=args.notes,
    )
    out = Path(args.output) if args.output else Path(args.baseline)
    save_baseline(approved, out)
    if args.format == "json":
        sys.stdout.write(render_json(approved))
    else:
        sys.stdout.write(
            sanitize_terminal_text(
                f"Approved baseline '{approved.baseline_id}' (seq={approved.baseline_sequence}, "
                f"approved_by={approved.approved_by}, approval_digest={approved.approval_digest})"
            )
            + "\n"
        )
    return EXIT_OK


def _cmd_baseline_keygen(args: argparse.Namespace) -> int:
    priv_pem, pub_pem, key_id = generate_ed25519_keypair()
    priv_path = Path(args.private_key_out)
    pub_path = Path(args.public_key_out)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_text(priv_pem, encoding="utf-8", newline="\n")
    pub_path.write_text(pub_pem, encoding="utf-8", newline="\n")
    if args.trust_root_out:
        signers = [s.strip() for s in (args.allowed_signers or "").split(",") if s.strip()]
        root = TrustRootConfig(
            trusted_keys=[
                TrustedKeyEntry(
                    key_id=key_id,
                    public_key_pem=pub_pem,
                    allowed_signers=signers,
                )
            ]
        )
        Path(args.trust_root_out).write_text(render_json(root), encoding="utf-8", newline="\n")
    sys.stdout.write(
        f"Generated Ed25519 keypair: key_id={key_id} private={priv_path} public={pub_path}\n"
    )
    return EXIT_OK


def _cmd_baseline_sign(args: argparse.Namespace) -> int:
    baseline = load_baseline_or_snapshot(Path(args.baseline), verify_integrity=True)
    priv_pem = Path(args.private_key).read_text(encoding="utf-8")
    signed = sign_baseline(
        baseline,
        priv_pem,
        signer_identity=args.signer,
        expires_at=args.expires_at,
    )
    out = Path(args.output) if args.output else Path(args.baseline)
    save_baseline(signed, out)
    if args.format == "json":
        sys.stdout.write(render_json(signed))
    else:
        assert signed.signature is not None
        sys.stdout.write(
            sanitize_terminal_text(
                f"Signed baseline '{signed.baseline_id}' with key_id={signed.signature.key_id} "
                f"signer={signed.signature.signer_identity}"
            )
            + "\n"
        )
    return EXIT_OK


def _load_trust_root(path: str | None) -> TrustRootConfig | None:
    if not path:
        return None
    try:
        return TrustRootConfig.model_validate(_load_bounded_json(Path(path)))
    except (InvalidSnapshotError, ValidationError) as exc:
        raise PolicyLoadError(f"Invalid trust root config: {exc}") from exc


def _load_trusted_state(path: str | None) -> TrustedBaselineState | None:
    if not path:
        return None
    try:
        return TrustedBaselineState.model_validate(_load_bounded_json(Path(path)))
    except (InvalidSnapshotError, ValidationError) as exc:
        raise PolicyLoadError(f"Invalid trusted baseline state: {exc}") from exc


def _cmd_baseline_verify(args: argparse.Namespace) -> int:
    baseline = load_baseline_or_snapshot(Path(args.baseline), verify_integrity=False)
    policy = load_assessment_policy(Path(args.policy)) if args.policy else None
    trust_root = _load_trust_root(args.trust_root)
    trusted_state = _load_trusted_state(args.trusted_state)
    res = verify_baseline_authenticity(
        baseline,
        expected_digest=args.expected_digest,
        expected_policy=policy,
        trust_root=trust_root,
        trusted_state=trusted_state,
        require_signature=args.require_signature,
        require_trusted_state=args.require_trusted_state,
        min_sequence=args.min_sequence,
        max_age_days=args.max_age_days,
        require_approved=not args.allow_candidate,
    )
    if args.format == "json":
        sys.stdout.write(render_json(res))
    else:
        status = "VALID" if res.valid else "INVALID"
        sys.stdout.write(
            sanitize_terminal_text(
                f"Baseline authenticity: {status} (lifecycle={res.lifecycle_status.value}, "
                f"seq={res.baseline_sequence}, integrity={res.integrity_ok}, "
                f"approval={res.approval_binding_ok}, ext_pin={res.external_digest_ok}, "
                f"sig={res.signature_ok}, rollback_ok={res.rollback_check_ok})"
            )
            + "\n"
        )
        for reason in res.reasons:
            sys.stdout.write(f"  - {sanitize_terminal_text(reason)}\n")
    return EXIT_OK if res.valid else EXIT_INVALID_INPUT


def _cmd_gate(args: argparse.Namespace) -> int:
    bundle = load_offline_snapshot(Path(args.snapshot))
    gp = GatePolicy()
    if args.gate_policy:
        try:
            gp = GatePolicy.model_validate(_load_bounded_json(Path(args.gate_policy)))
        except (InvalidSnapshotError, ValidationError) as exc:
            raise PolicyLoadError(f"Invalid gate policy: {exc}") from exc
    if args.fail_on:
        gp = gp.model_copy(update={"fail_on_severity": Severity(args.fail_on)})
    if args.require_approved_baseline:
        gp = gp.model_copy(update={"require_approved_baseline": True})
    if args.require_signature:
        gp = gp.model_copy(update={"require_baseline_signature": True})
    if args.min_sequence is not None:
        gp = gp.model_copy(update={"min_baseline_sequence": args.min_sequence})
    if args.max_age_days is not None:
        gp = gp.model_copy(update={"max_baseline_age_days": args.max_age_days})

    a_pol = (
        load_assessment_policy(Path(args.assessment_policy)) if args.assessment_policy else None
    )
    r_pol = (
        load_regression_policy(Path(args.regression_policy)) if args.regression_policy else None
    )
    base = (
        load_baseline_or_snapshot(Path(args.baseline), verify_integrity=False)
        if args.baseline
        else None
    )
    trust_root = _load_trust_root(args.trust_root)
    trusted_state = _load_trusted_state(args.trusted_state)
    sup = load_suppression_manifest(Path(args.suppressions)) if args.suppressions else None

    result = evaluate_security_gate(
        bundle,
        gate_policy=gp,
        assessment_policy=a_pol,
        regression_policy=r_pol,
        baseline=base,
        expected_baseline_digest=args.expected_baseline_digest,
        trust_root=trust_root,
        trusted_state=trusted_state,
        suppressions=sup,
    )
    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(result), out)
    else:
        _write_or_print(_render_gate_terminal(result), out)
    return result.exit_code


def _cmd_ingest(args: argparse.Namespace) -> int:
    fmt_map = {
        "sarif": ExternalSourceFormat.SARIF_2_1_0,
        "mcpradar": ExternalSourceFormat.MCPRADAR_JSON,
        "cisco": ExternalSourceFormat.CISCO_MCP_SCANNER_JSON,
        "mcp-aegis": ExternalSourceFormat.MCP_AEGIS_JSON,
    }
    try:
        bundle = ingest_external_file(
            Path(args.input_file),
            fmt_map[args.source_format],
            default_target_id=args.target_id,
        )
    except ExternalIngestionError as exc:
        raise InvalidSnapshotError(str(exc)) from exc
    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(bundle), out)
    else:
        lines = [
            f"Ingested evidence from '{bundle.source_tool}' ({bundle.source_format.value}):",
            f"  observations={len(bundle.observations)} duplicates={bundle.duplicate_count}",
        ]
        for lim in bundle.coverage_limitations:
            lines.append(f"  limitation: {sanitize_terminal_text(lim)}")
        _write_or_print("\n".join(lines) + "\n", out)
    return EXIT_OK


def _cmd_correlate(args: argparse.Namespace) -> int:
    reports = [
        AssessmentReport.model_validate(_load_bounded_json(Path(p))) for p in args.assessments
    ]
    externals = [
        ExternalEvidenceBundle.model_validate(_load_bounded_json(Path(p)))
        for p in args.externals
    ]
    graph = (
        CapabilityGraph.model_validate(_load_bounded_json(Path(args.graph)))
        if args.graph
        else None
    )
    ctx = (
        DeploymentContext.model_validate(_load_bounded_json(Path(args.deployment_context)))
        if args.deployment_context
        else None
    )
    corr = correlate_evidence(reports, externals, capability_graph=graph, deployment_context=ctx)
    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(corr), out)
    else:
        lines = [
            f"Evidence correlation: native={corr.summary.total_native_findings} "
            f"external={corr.summary.total_external_observations}",
            f"  relations={corr.summary.by_relation}",
        ]
        _write_or_print("\n".join(lines) + "\n", out)
    return EXIT_OK


def _cmd_simulate(args: argparse.Namespace) -> int:
    bundles = [load_offline_snapshot(Path(p)) for p in args.baselines]
    ctx = (
        DeploymentContext.model_validate(_load_bounded_json(Path(args.deployment_context)))
        if args.deployment_context
        else None
    )
    try:
        proposal = CounterfactualProposal.model_validate(_load_bounded_json(Path(args.changes)))
        report = simulate_counterfactual(bundles, proposal, deployment_context=ctx)
    except (ValidationError, CounterfactualError) as exc:
        raise InvalidSnapshotError(f"Invalid counterfactual proposal: {exc}") from exc

    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(report), out)
    else:
        _write_or_print(render_simulation_terminal(report), out)
    if args.fail_on_regression:
        return report.exit_code
    return EXIT_OK


def _cmd_synthesize(args: argparse.Namespace) -> int:
    bundles = [load_offline_snapshot(Path(p)) for p in args.baselines]
    ctx = (
        DeploymentContext.model_validate(_load_bounded_json(Path(args.deployment_context)))
        if args.deployment_context
        else None
    )
    try:
        constraints = (
            SynthesisConstraints.model_validate(_load_bounded_json(Path(args.constraints)))
            if args.constraints
            else SynthesisConstraints()
        )
    except ValidationError as exc:
        raise InvalidSnapshotError(f"Invalid synthesis constraints: {exc}") from exc

    updates: dict[str, Any] = {}
    if args.solver:
        updates["solver_backend"] = SolverBackend(args.solver)
    if args.max_candidates is not None:
        updates["max_candidates"] = int(args.max_candidates)
    if args.min_severity:
        updates["min_path_severity"] = Severity(args.min_severity)
    if updates:
        constraints = constraints.model_copy(update=updates)

    report = synthesize_policies(
        bundles,
        deployment_context=ctx,
        constraints=constraints,
    )

    if args.emit_proposal and report.plans:
        _write_or_print(render_json(report.plans[0].proposal), Path(args.emit_proposal))

    out = Path(args.output) if args.output else None
    if args.format == "json":
        _write_or_print(render_json(report), out)
    else:
        _write_or_print(render_synthesis_terminal(report), out)
    if args.fail_on_unsat:
        return report.exit_code
    return EXIT_OK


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
    """Build the Capispect CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="capispect",
        description="Capispect — Deterministic MCP Security Assessment & Regression Framework",
    )
    parser.add_argument("--version", action="version", version=f"capispect {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = subparsers.add_parser("scan", help="Run deterministic offline security assessment")
    p_scan.add_argument("--snapshot", required=True, help="Path to MCP snapshot or baseline JSON")
    p_scan.add_argument("--policy", help="Optional AssessmentPolicy JSON file for CS-010")
    p_scan.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_scan.add_argument("--output", help="Write report output to file instead of stdout")
    p_scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_scan.add_argument("--rules", help="Comma-separated rule IDs to run (e.g. CS-001,CS-003)")
    p_scan.set_defaults(handler=_cmd_scan)

    # discover
    p_disc = subparsers.add_parser(
        "discover",
        help="Perform read-only MCP discovery against an explicitly approved target",
    )
    p_disc.add_argument("--target", required=True, help="Approved target ID from manifest")
    p_disc.add_argument("--manifest", help=f"Default: {DEFAULT_APPROVED_TARGETS_MANIFEST}")
    p_disc.add_argument("--output", help="Write discovered snapshot or scan report to file")
    p_disc.add_argument("--scan", action="store_true", help="Run assessment rules immediately")
    p_disc.add_argument(
        "--require-isolation",
        action="store_true",
        help="Require isolated container execution (fail closed if unavailable)",
    )
    p_disc.add_argument("--policy", help="Optional AssessmentPolicy JSON (with --scan)")
    p_disc.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_disc.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_disc.set_defaults(handler=_cmd_discover)

    # audit-config
    p_cfg = subparsers.add_parser(
        "audit-config",
        help="Audit an MCP client configuration file strictly offline (zero execution)",
    )
    p_cfg.add_argument("--config", required=True, help="Path to MCP client JSON configuration")
    p_cfg.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_cfg.add_argument("--output", help="Write audit report to file")
    p_cfg.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_cfg.set_defaults(handler=_cmd_audit_config)

    # scan-fleet
    p_fleet = subparsers.add_parser(
        "scan-fleet",
        help="Analyze 2+ snapshots offline for cross-server collisions, shadowing, and toxic flows",
    )
    p_fleet.add_argument("--snapshots", nargs="+", help="Paths to 2+ MCP snapshot JSON files")
    p_fleet.add_argument("--snapshot-dir", help="Directory containing snapshot *.json files")
    p_fleet.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_fleet.add_argument("--output", help="Write fleet report to file")
    p_fleet.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_fleet.set_defaults(handler=_cmd_scan_fleet)

    # audit-source
    p_src = subparsers.add_parser(
        "audit-source",
        help="Statically analyze Python MCP server source code via AST (zero code execution)",
    )
    p_src.add_argument("--path", required=True, help="Python file or directory to analyze")
    p_src.add_argument("--snapshot", help="Optional EvidenceBundle JSON to cross-check annotations")
    p_src.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_src.add_argument("--output", help="Write source audit report to file")
    p_src.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_src.set_defaults(handler=_cmd_audit_source)

    # audit-deps
    p_deps = subparsers.add_parser(
        "audit-deps",
        help="Audit MCP server dependency manifests and lockfiles strictly offline",
    )
    p_deps.add_argument("--path", required=True, help="Manifest file or project directory")
    p_deps.add_argument("--advisories", help="Optional offline vulnerability advisory JSON file")
    p_deps.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_deps.add_argument("--output", help="Write supply-chain report to file")
    p_deps.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_deps.set_defaults(handler=_cmd_audit_deps)

    # export-policy
    p_exp = subparsers.add_parser(
        "export-policy",
        help="Export versioned least-privilege policy recommendations JSON (external governance)",
    )
    p_exp.add_argument("--snapshot", required=True, help="Snapshot, baseline, or assessment JSON")
    p_exp.add_argument("--policy", help="Optional AssessmentPolicy JSON")
    p_exp.add_argument("--output", help="Write policy recommendation JSON to file")
    p_exp.set_defaults(handler=_cmd_export_policy)

    # verify-behavior
    p_beh = subparsers.add_parser(
        "verify-behavior",
        help="Run explicitly authorized behavioral schema/drift probes on isolated test targets",
    )
    p_beh.add_argument("--target", required=True, help="Approved target ID from manifest")
    p_beh.add_argument("--manifest", help=f"Default: {DEFAULT_APPROVED_TARGETS_MANIFEST}")
    p_beh.add_argument(
        "--i-authorize-behavioral-testing",
        action="store_true",
        help="Explicit authorization flag required alongside target manifest opt-in",
    )
    p_beh.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_beh.add_argument("--output", help="Write behavioral verification report to file")
    p_beh.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_beh.set_defaults(handler=_cmd_verify_behavior)

    # history
    p_hist = subparsers.add_parser(
        "history",
        help="Build chronological security trend report from ordered snapshots/reports",
    )
    p_hist.add_argument(
        "--artifacts",
        nargs="+",
        required=True,
        help="Ordered paths to 2+ snapshots, baselines, or assessment reports",
    )
    p_hist.add_argument("--policy", help="Optional AssessmentPolicy JSON")
    p_hist.add_argument("--format", choices=("terminal", "json", "html"), default="terminal")
    p_hist.add_argument("--output", help="Write history timeline report to file")
    p_hist.set_defaults(handler=_cmd_history)

    # graph
    p_graph = subparsers.add_parser(
        "graph", help="Build or compare composite capability graphs across MCP fleets"
    )
    graph_sub = p_graph.add_subparsers(dest="graph_command", required=True)

    p_gbuild = graph_sub.add_parser(
        "build", help="Build a deterministic composite capability graph from snapshots"
    )
    p_gbuild.add_argument(
        "--snapshots",
        nargs="+",
        required=True,
        help="One or more MCP snapshot JSON files",
    )
    p_gbuild.add_argument(
        "--deployment-context",
        help="Optional DeploymentContext JSON specifying agent roles, trust domains, and policies",
    )
    p_gbuild.add_argument("--format", choices=("terminal", "json", "html"), default="terminal")
    p_gbuild.add_argument("--output", help="Write capability graph output to file")
    p_gbuild.add_argument(
        "--fail-on-high-risk",
        action="store_true",
        help="Exit 1 if unconstrained high/critical composite paths are modeled",
    )
    p_gbuild.set_defaults(handler=_cmd_graph_build)

    p_gcomp = graph_sub.add_parser(
        "compare", help="Detect composite capability regressions between two saved graphs"
    )
    p_gcomp.add_argument("baseline", help="Baseline capability graph JSON")
    p_gcomp.add_argument("current", help="Current capability graph JSON")
    p_gcomp.add_argument("--format", choices=("terminal", "json", "html"), default="terminal")
    p_gcomp.add_argument("--output", help="Write comparison report to file")
    p_gcomp.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 if a HIGH or CRITICAL composite graph regression is detected",
    )
    p_gcomp.set_defaults(handler=_cmd_graph_compare)

    # schemas
    p_sch = subparsers.add_parser("schemas", help="Export versioned JSON Schema contracts")
    sch_sub = p_sch.add_subparsers(dest="schemas_command", required=True)
    p_sexp = sch_sub.add_parser("export", help="Export Draft 2020-12 JSON Schemas for all models")
    p_sexp.add_argument(
        "--output-dir", default="schemas", help="Target directory (default: schemas)"
    )
    p_sexp.set_defaults(handler=_cmd_schemas_export)

    # baseline
    p_base = subparsers.add_parser("baseline", help="Create or compare security baselines")
    base_sub = p_base.add_subparsers(dest="baseline_command", required=True)

    p_bcreate = base_sub.add_parser("create", help="Create a fingerprinted security baseline")
    p_bcreate.add_argument("--snapshot", required=True)
    p_bcreate.add_argument("--output")
    p_bcreate.add_argument("--baseline-id")
    p_bcreate.add_argument("--approved-by")
    p_bcreate.add_argument("--notes")
    p_bcreate.add_argument("--policy")
    p_bcreate.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_bcreate.set_defaults(handler=_cmd_baseline_create)

    p_bcomp = base_sub.add_parser(
        "compare", help="Compare an approved baseline (or snapshot) against a new snapshot"
    )
    p_bcomp.add_argument("baseline")
    p_bcomp.add_argument("current")
    p_bcomp.add_argument("--policy")
    p_bcomp.add_argument("--assessment-policy")
    p_bcomp.add_argument("--format", choices=_REPORT_FORMATS, default="terminal")
    p_bcomp.add_argument("--output")
    p_bcomp.set_defaults(handler=_cmd_baseline_compare)

    p_bapp = base_sub.add_parser(
        "approve", help="Transition a candidate baseline into an approved trusted baseline"
    )
    p_bapp.add_argument("baseline", help="Path to candidate SecurityBaseline JSON")
    p_bapp.add_argument("--approved-by", required=True, help="Approver identity")
    p_bapp.add_argument("--previous-baseline", help="Previous approved baseline for sequencing")
    p_bapp.add_argument("--policy", help="Optional AssessmentPolicy JSON to bind by digest")
    p_bapp.add_argument("--notes", help="Optional approval notes")
    p_bapp.add_argument("--output", help="Output path (defaults to overwriting baseline path)")
    p_bapp.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_bapp.set_defaults(handler=_cmd_baseline_approve)

    p_bkey = base_sub.add_parser(
        "keygen", help="Generate an Ed25519 keypair and optional TrustRootConfig JSON"
    )
    p_bkey.add_argument("--private-key-out", required=True, help="Output PEM file for private key")
    p_bkey.add_argument("--public-key-out", required=True, help="Output PEM file for public key")
    p_bkey.add_argument("--trust-root-out", help="Optional capispect.trust_root/v1 JSON output")
    p_bkey.add_argument("--allowed-signers", help="Comma-separated authorized signer identities")
    p_bkey.set_defaults(handler=_cmd_baseline_keygen)

    p_bsign = base_sub.add_parser(
        "sign", help="Attach a domain-separated Ed25519 signature to an approved baseline"
    )
    p_bsign.add_argument("baseline", help="Path to approved SecurityBaseline JSON")
    p_bsign.add_argument("--private-key", required=True, help="Path to Ed25519 private key PEM")
    p_bsign.add_argument("--signer", required=True, help="Signer identity bound into signature")
    p_bsign.add_argument("--expires-at", help="Optional ISO-8601 expiration timestamp")
    p_bsign.add_argument("--output", help="Output path (defaults to overwriting baseline path)")
    p_bsign.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_bsign.set_defaults(handler=_cmd_baseline_sign)

    p_bver = base_sub.add_parser(
        "verify",
        help="Verify baseline integrity, approval binding, Ed25519 signature, and rollback state",
    )
    p_bver.add_argument("baseline", help="Path to SecurityBaseline JSON")
    p_bver.add_argument(
        "--expected-digest",
        help="Externally retained SHA-256 baseline_fingerprint or approval_digest trust anchor",
    )
    p_bver.add_argument("--trust-root", help="External capispect.trust_root/v1 JSON")
    p_bver.add_argument("--trusted-state", help="External capispect.trusted_state/v1 JSON")
    p_bver.add_argument("--require-signature", action="store_true")
    p_bver.add_argument("--require-trusted-state", action="store_true")
    p_bver.add_argument("--policy", help="Expected AssessmentPolicy JSON")
    p_bver.add_argument("--min-sequence", type=int, default=1)
    p_bver.add_argument("--max-age-days", type=int)
    p_bver.add_argument("--allow-candidate", action="store_true")
    p_bver.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_bver.set_defaults(handler=_cmd_baseline_verify)

    # gate
    p_gate = subparsers.add_parser(
        "gate",
        help="Run coverage-aware continuous security gate (exit 0/1/2/3/4)",
    )
    p_gate.add_argument("--snapshot", required=True, help="Observed MCP snapshot JSON")
    p_gate.add_argument("--gate-policy", help="Optional GatePolicy JSON")
    p_gate.add_argument("--assessment-policy", help="Optional AssessmentPolicy JSON")
    p_gate.add_argument("--regression-policy", help="Optional RegressionPolicy JSON")
    p_gate.add_argument("--baseline", help="Optional SecurityBaseline JSON")
    p_gate.add_argument(
        "--expected-baseline-digest",
        help="Externally retained SHA-256 digest authenticating the baseline",
    )
    p_gate.add_argument("--trust-root", help="External capispect.trust_root/v1 JSON")
    p_gate.add_argument("--trusted-state", help="External capispect.trusted_state/v1 JSON")
    p_gate.add_argument("--require-signature", action="store_true")
    p_gate.add_argument("--min-sequence", type=int)
    p_gate.add_argument("--max-age-days", type=int)
    p_gate.add_argument("--suppressions", help="Optional capispect.suppressions/v1 JSON")
    p_gate.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p_gate.add_argument("--require-approved-baseline", action="store_true")
    p_gate.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_gate.add_argument("--output", help="Write gate evaluation result to file")
    p_gate.set_defaults(handler=_cmd_gate)

    # report
    p_rep = subparsers.add_parser(
        "report", help="Render any saved Capispect JSON report artifact"
    )
    p_rep.add_argument("artifact")
    p_rep.add_argument("--format", choices=_REPORT_FORMATS, default="html")
    p_rep.add_argument("--output")
    p_rep.set_defaults(handler=_cmd_report)

    # ingest
    p_ing = subparsers.add_parser(
        "ingest",
        help="Ingest external SARIF 2.1.0 or scanner JSON into capispect.external_evidence/v1",
    )
    p_ing.add_argument("input_file", help="Path to untrusted external SARIF/JSON file")
    p_ing.add_argument(
        "--source-format",
        required=True,
        choices=("sarif", "mcpradar", "cisco", "mcp-aegis"),
    )
    p_ing.add_argument("--target-id", default="external:unknown")
    p_ing.add_argument("--format", choices=("terminal", "json"), default="json")
    p_ing.add_argument("--output", help="Write capispect.external_evidence/v1 JSON to file")
    p_ing.set_defaults(handler=_cmd_ingest)

    # correlate
    p_corr = subparsers.add_parser(
        "correlate",
        help="Correlate native Capispect assessments and graphs with ingested external evidence",
    )
    p_corr.add_argument("--assessments", nargs="+", required=True, help="AssessmentReport JSON(s)")
    p_corr.add_argument(
        "--externals", nargs="+", required=True, help="ExternalEvidenceBundle JSON file(s)"
    )
    p_corr.add_argument("--graph", help="Optional CapabilityGraph JSON")
    p_corr.add_argument("--deployment-context", help="Optional DeploymentContext JSON")
    p_corr.add_argument("--format", choices=("terminal", "json"), default="json")
    p_corr.add_argument("--output", help="Write capispect.correlation/v1 JSON to file")
    p_corr.set_defaults(handler=_cmd_correlate)

    # simulate (Phase VI counterfactual analysis)
    p_sim = subparsers.add_parser(
        "simulate",
        help="Simulate hypothetical deployment changes against approved snapshots/baselines",
    )
    p_sim.add_argument(
        "--baselines",
        nargs="+",
        required=True,
        help="One or more approved SecurityBaseline or EvidenceBundle snapshot JSON files",
    )
    p_sim.add_argument(
        "--changes",
        required=True,
        help="CounterfactualProposal JSON (capispect.counterfactual_proposal/v1)",
    )
    p_sim.add_argument("--deployment-context", help="Optional DeploymentContext JSON")
    p_sim.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_sim.add_argument("--output", help="Write CounterfactualImpactReport to file")
    p_sim.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Return simulation exit code (1 on regression/review, 4 on insufficient coverage)",
    )
    p_sim.set_defaults(handler=_cmd_simulate)

    # synthesize (advisory two-tier policy synthesis)
    p_synth = subparsers.add_parser(
        "synthesize",
        help="Synthesize ranked, closed-loop verified advisory remediation proposals",
    )
    p_synth.add_argument(
        "--baselines",
        nargs="+",
        required=True,
        help="One or more SecurityBaseline or EvidenceBundle snapshot JSON files",
    )
    p_synth.add_argument("--deployment-context", help="Optional DeploymentContext JSON")
    p_synth.add_argument(
        "--constraints",
        help="Optional SynthesisConstraints JSON (capispect.synthesis_constraints/v1)",
    )
    p_synth.add_argument(
        "--solver",
        choices=("auto", "builtin_hitting_set", "z3_maxsat"),
        help="Solver backend (default: auto)",
    )
    p_synth.add_argument(
        "--max-candidates",
        type=int,
        help="Maximum ranked advisory plans to return (1..20)",
    )
    p_synth.add_argument(
        "--min-severity",
        choices=("critical", "high", "medium", "low", "info"),
        help="Minimum unconstrained path severity treated as prohibited (default: medium)",
    )
    p_synth.add_argument(
        "--emit-proposal",
        help="Write the top-ranked CounterfactualProposal JSON to file for `capispect simulate`",
    )
    p_synth.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_synth.add_argument("--output", help="Write SynthesisReport to file")
    p_synth.add_argument(
        "--fail-on-unsat",
        action="store_true",
        help="Return synthesis exit code (0=ok, 1=unsat/limit, 4=insufficient_coverage)",
    )
    p_synth.set_defaults(handler=_cmd_synthesize)

    # rules
    p_rules = subparsers.add_parser("rules", help="Inspect built-in security rules")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)

    p_rlist = rules_sub.add_parser("list", help="List all implemented security rules")
    p_rlist.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_rlist.set_defaults(handler=_cmd_rules_list)

    p_rdesc = rules_sub.add_parser("describe", help="Show detailed documentation for a rule")
    p_rdesc.add_argument("rule_id")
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
    except (
        InvalidSnapshotError,
        PolicyLoadError,
        BaselineIntegrityError,
        BehavioralAuthorizationError,
        ResourceLimitExceededError,
        SuppressionValidationError,
    ) as exc:
        sys.stderr.write(f"Input/Authorization Error: {redact_sensitive_text(str(exc))}\n")
        return EXIT_INVALID_INPUT
    except (CollectorError, IsolationUnavailableError, SolverUnavailableError, OSError) as exc:
        sys.stderr.write(f"Execution Error: {redact_sensitive_text(str(exc))}\n")
        return EXIT_EXECUTION_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
