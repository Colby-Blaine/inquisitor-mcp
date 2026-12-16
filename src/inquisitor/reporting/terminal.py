"""Human-readable, control-character-safe terminal reporter.

Security invariant: All server-supplied strings pass through
``sanitize_terminal_text`` to strip ANSI escape sequences and non-printable
control characters before being emitted to a terminal.
"""

from __future__ import annotations

import re

from inquisitor.config_audit import ConfigAuditReport
from inquisitor.models.baseline import BaselineComparison, SecurityBaseline
from inquisitor.models.finding import Finding
from inquisitor.models.report import AssessmentReport
from inquisitor.redaction import redact_sensitive_text
from inquisitor.rules.base import RuleMetadata
from inquisitor.rules.cross_server import FleetAssessmentReport

# Strip ANSI CSI and OSC escape sequences as well as raw C0/C1 control characters
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize_terminal_text(value: str | None) -> str:
    """Strip ANSI escape sequences/control chars and redact high-confidence secret literals."""
    if value is None:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", redact_sensitive_text(value))
    cleaned = _CONTROL_CHAR_RE.sub(" ", cleaned)
    return cleaned


def render_assessment_terminal(report: AssessmentReport) -> str:
    """Format an AssessmentReport for safe, readable terminal output."""
    lines: list[str] = []
    ev = report.evidence
    s = report.summary

    lines.append("=" * 78)
    lines.append("INQUISITOR -- MCP SECURITY ASSESSMENT REPORT")
    lines.append("=" * 78)
    lines.append(f"Target ID      : {sanitize_terminal_text(report.target_id)}")
    lines.append(
        f"Server         : {sanitize_terminal_text(ev.server_identity.name)} "
        f"(version: {sanitize_terminal_text(ev.server_identity.version or 'unspecified')})"
    )
    lines.append(f"Protocol       : {sanitize_terminal_text(ev.protocol_version or 'unspecified')}")
    lines.append(f"Mode           : {report.collection_mode.value}")
    lines.append(f"Transport      : {ev.transport.transport_type.value}")
    lines.append(
        f"Fingerprint    : {report.evidence_fingerprint[:16]}... ({report.fingerprint_algorithm})"
    )
    if report.policy_name:
        lines.append(f"Policy         : {sanitize_terminal_text(report.policy_name)}")
    lines.append(
        f"Inventory      : {s.tool_count} tool(s), {s.resource_count} resource(s), "
        f"{s.resource_template_count} template(s), {s.prompt_count} prompt(s)"
    )
    lines.append("-" * 78)
    lines.append(
        "Findings       : "
        f"CRITICAL={s.by_severity.get('critical', 0)}  "
        f"HIGH={s.by_severity.get('high', 0)}  "
        f"MEDIUM={s.by_severity.get('medium', 0)}  "
        f"LOW={s.by_severity.get('low', 0)}  "
        f"INFO={s.by_severity.get('info', 0)}  "
        f"(Total: {s.total_findings}, Indeterminate: {s.indeterminate_count})"
    )
    lines.append("-" * 78)

    if not report.findings:
        lines.append("No findings reported by active rules.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.append(
                f"[{idx}] {f.severity.value.upper():<8} | {f.rule_id} | "
                f"{f.epistemic_class.value} ({f.verification_status.value})"
            )
            lines.append(f"    Title      : {sanitize_terminal_text(f.title)}")
            lines.append(
                f"    Component  : {f.affected_component.component_type.value}:"
                f"{sanitize_terminal_text(f.affected_component.name)}"
                + (
                    f" ({sanitize_terminal_text(f.affected_component.field)})"
                    if f.affected_component.field
                    else ""
                )
            )
            lines.append(f"    Finding ID : {f.finding_id} | Confidence: {f.confidence.value}")
            for item in f.evidence:
                lines.append(
                    f"    Evidence   : [{sanitize_terminal_text(item.location)}] "
                    f"{sanitize_terminal_text(item.summary)}"
                )
                if item.excerpt:
                    lines.append(f"      Excerpt  : {sanitize_terminal_text(item.excerpt)}")
            lines.append(f"    Remediation: {sanitize_terminal_text(f.recommended_remediation)}")
            lines.append("")

    lines.append("-" * 78)
    lines.append(f"Note: {report.assurance_disclaimer}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def render_comparison_terminal(comparison: BaselineComparison) -> str:
    """Format a BaselineComparison for safe, readable terminal output."""
    lines: list[str] = []
    s = comparison.summary

    lines.append("=" * 78)
    lines.append("INQUISITOR -- SECURITY BASELINE REGRESSION COMPARISON")
    lines.append("=" * 78)
    lines.append(f"Baseline ID    : {sanitize_terminal_text(comparison.baseline_id)}")
    lines.append(f"Current Target : {sanitize_terminal_text(comparison.current_target_id)}")
    lines.append(f"Baseline Hash  : {comparison.baseline_fingerprint[:16]}...")
    lines.append(f"Current Hash   : {comparison.current_fingerprint[:16]}...")
    surface_state = (
        "YES (identical metadata)" if comparison.fingerprint_matched else "NO (drift detected)"
    )
    lines.append(f"Surface Match  : {surface_state}")
    policy_verdict = "PASS" if s.policy_passed else "FAIL"
    lines.append(
        f"Policy         : {sanitize_terminal_text(comparison.policy_name)} -> {policy_verdict}"
    )
    lines.append(
        f"Delta Summary  : +{s.tools_added}/-{s.tools_removed}/~{s.tools_modified} tools | "
        f"+{s.resources_added}/-{s.resources_removed} resources | "
        f"+{s.new_findings_count} new / -{s.resolved_findings_count} resolved findings"
    )
    lines.append("-" * 78)

    if comparison.policy_violations:
        lines.append("POLICY VIOLATIONS:")
        for v in comparison.policy_violations:
            lines.append(
                f"  [FAIL] {sanitize_terminal_text(v.policy_rule)}: "
                f"{sanitize_terminal_text(v.message)}"
            )
        lines.append("-" * 78)

    if not comparison.changes:
        lines.append("No differences detected between baseline and current capture.")
    else:
        lines.append(f"DETECTED CHANGES ({len(comparison.changes)}):")
        for idx, c in enumerate(comparison.changes, start=1):
            lines.append(
                f"  [{idx}] {c.significance.value.upper():<8} | {c.category.value} | "
                f"{c.component_type}:{sanitize_terminal_text(c.component_name)}"
            )
            lines.append(f"      Summary  : {sanitize_terminal_text(c.summary)}")
            lines.append(f"      Rationale: {sanitize_terminal_text(c.security_rationale)}")
            if c.indeterminate_details:
                lines.append(f"      Uncertain: {sanitize_terminal_text(c.indeterminate_details)}")

    lines.append("-" * 78)
    lines.append(f"Note: {comparison.assurance_disclaimer}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def render_baseline_terminal(baseline: SecurityBaseline) -> str:
    """Format a summary of a newly created SecurityBaseline."""
    lines = [
        "=" * 78,
        "INQUISITOR -- SECURITY BASELINE CREATED",
        "=" * 78,
        f"Baseline ID    : {sanitize_terminal_text(baseline.baseline_id)}",
        f"Server         : {sanitize_terminal_text(baseline.evidence.server_identity.name)} "
        f"({sanitize_terminal_text(baseline.evidence.server_identity.version or 'unspecified')})",
        f"Surface Hash   : {baseline.surface_fingerprint}",
        f"Baseline Hash  : {baseline.baseline_fingerprint}",
        f"Algorithm      : {baseline.fingerprint_algorithm}",
        f"Tools / Res    : {len(baseline.evidence.tools)} tool(s), "
        f"{len(baseline.evidence.resources)} resource(s), "
        f"{len(baseline.evidence.prompts)} prompt(s)",
        f"Recorded Finds : {len(baseline.findings)}",
        "-" * 78,
        f"Note: {baseline.assurance_disclaimer}",
        "=" * 78,
    ]
    return "\n".join(lines) + "\n"


def render_rules_list_terminal(rules: list[RuleMetadata]) -> str:
    """Render a tabular summary of all registered security rules."""
    lines = [
        f"{'RULE ID':<10} {'VERSION':<9} {'CATEGORY':<26} TITLE",
        "-" * 78,
    ]
    for r in rules:
        lines.append(f"{r.rule_id:<10} {r.version:<9} {r.category:<26} {r.title}")
    return "\n".join(lines) + "\n"


def render_rule_describe_terminal(rule: RuleMetadata) -> str:
    """Render detailed catalog documentation for a single security rule."""
    lines = [
        "=" * 78,
        f"{rule.rule_id} (v{rule.version}) -- {rule.title}",
        "=" * 78,
        f"Category             : {rule.category}",
        f"Rationale            : {rule.rationale}",
        "Evidence Requirements:",
        *[f"  - {req}" for req in rule.evidence_requirements],
        f"Severity Criteria    : {rule.severity_criteria}",
        f"Known Limitations    : {rule.limitations}",
        "References:",
        *[f"  - {ref.title}: {ref.url}" for ref in rule.references],
        "=" * 78,
    ]
    return "\n".join(lines) + "\n"


def render_config_audit_terminal(report: ConfigAuditReport) -> str:
    """Format an offline MCP client configuration audit report for safe terminal output."""
    s = report.summary
    lines = [
        "=" * 78,
        "INQUISITOR -- OFFLINE MCP CONFIGURATION AUDIT REPORT",
        "=" * 78,
        f"Config File    : {sanitize_terminal_text(report.config_path)}",
        f"Detected Format: {sanitize_terminal_text(report.detected_format)}",
        f"Servers        : {s.server_count} total "
        f"({s.active_server_count} active, {s.disabled_server_count} disabled)",
        "-" * 78,
        (
            "Findings       : "
            f"CRITICAL={s.by_severity.get('critical', 0)}  "
            f"HIGH={s.by_severity.get('high', 0)}  "
            f"MEDIUM={s.by_severity.get('medium', 0)}  "
            f"LOW={s.by_severity.get('low', 0)}  "
            f"INFO={s.by_severity.get('info', 0)}  "
            f"(Total: {s.total_findings}, Indeterminate: {s.indeterminate_count})"
        ),
        "-" * 78,
    ]
    if not report.findings:
        lines.append("No configuration findings reported.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.append(
                f"[{idx}] {f.severity.value.upper():<8} | {f.rule_id} | "
                f"{f.epistemic_class.value} ({f.verification_status.value})"
            )
            lines.append(f"    Title      : {sanitize_terminal_text(f.title)}")
            for item in f.evidence:
                lines.append(
                    f"    Evidence   : [{sanitize_terminal_text(item.location)}] "
                    f"{sanitize_terminal_text(item.summary)}"
                )
            lines.append(f"    Remediation: {sanitize_terminal_text(f.recommended_remediation)}")
            lines.append("")
    lines.append("-" * 78)
    lines.append(f"Note: {report.assurance_disclaimer}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def render_fleet_terminal(report: FleetAssessmentReport) -> str:
    """Format a cross-server fleet assessment report for safe terminal output."""
    s = report.summary
    lines = [
        "=" * 78,
        "INQUISITOR -- CROSS-SERVER FLEET SECURITY REPORT",
        "=" * 78,
        f"Servers        : {s.server_count} server(s) | "
        f"{s.total_tools} total tool(s) | {s.total_resources} total resource(s)",
    ]
    for srv in report.servers:
        lines.append(
            f"  - {sanitize_terminal_text(srv.target_id)} "
            f"({sanitize_terminal_text(srv.server_name)}@"
            f"{sanitize_terminal_text(srv.server_version or 'unspecified')}) "
            f"[{srv.tool_count} tools, {srv.resource_count} resources]"
        )
    lines.extend(
        [
            "-" * 78,
            (
                "Findings       : "
                f"CRITICAL={s.by_severity.get('critical', 0)}  "
                f"HIGH={s.by_severity.get('high', 0)}  "
                f"MEDIUM={s.by_severity.get('medium', 0)}  "
                f"LOW={s.by_severity.get('low', 0)}  "
                f"INFO={s.by_severity.get('info', 0)}  "
                f"(Total: {s.total_findings})"
            ),
            "-" * 78,
        ]
    )
    if not report.findings:
        lines.append("No cross-server collisions, shadowing, or toxic flows detected.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.append(
                f"[{idx}] {f.severity.value.upper():<8} | {f.rule_id} | "
                f"{f.epistemic_class.value} ({f.verification_status.value})"
            )
            lines.append(f"    Title      : {sanitize_terminal_text(f.title)}")
            for item in f.evidence:
                lines.append(
                    f"    Evidence   : [{sanitize_terminal_text(item.location)}] "
                    f"{sanitize_terminal_text(item.summary)}"
                )
            lines.append(f"    Remediation: {sanitize_terminal_text(f.recommended_remediation)}")
            lines.append("")
    lines.append("-" * 78)
    lines.append(f"Note: {report.assurance_disclaimer}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def render_findings_terminal(
    *,
    banner: str,
    metadata_rows: list[tuple[str, str]],
    findings: list[Finding],
    by_severity: dict[str, int],
    disclaimer: str,
) -> str:
    """Generic ANSI-safe terminal renderer for Phase III audit reports."""
    lines = ["=" * 78, banner, "=" * 78]
    for label, val in metadata_rows:
        lines.append(f"{label:<15}: {sanitize_terminal_text(val)}")
    lines.extend(
        [
            "-" * 78,
            (
                "Findings       : "
                f"CRITICAL={by_severity.get('critical', 0)}  "
                f"HIGH={by_severity.get('high', 0)}  "
                f"MEDIUM={by_severity.get('medium', 0)}  "
                f"LOW={by_severity.get('low', 0)}  "
                f"INFO={by_severity.get('info', 0)}  "
                f"(Total: {len(findings)})"
            ),
            "-" * 78,
        ]
    )
    if not findings:
        lines.append("No findings reported.")
    else:
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"[{idx}] {f.severity.value.upper():<8} | {f.rule_id} | "
                f"{f.epistemic_class.value} ({f.verification_status.value})"
            )
            lines.append(f"    Title      : {sanitize_terminal_text(f.title)}")
            for item in f.evidence:
                lines.append(
                    f"    Evidence   : [{sanitize_terminal_text(item.location)}] "
                    f"{sanitize_terminal_text(item.summary)}"
                )
            lines.append(f"    Remediation: {sanitize_terminal_text(f.recommended_remediation)}")
            lines.append("")
    lines.append("-" * 78)
    lines.append(f"Note: {disclaimer}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"
