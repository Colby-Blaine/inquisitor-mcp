"""Assessment and regression reporting renderers (Terminal, JSON, HTML)."""

from inquisitor.reporting.history_reporter import (
    AssessmentHistoryReport,
    HistoryPoint,
    build_assessment_history,
    build_history_from_paths,
    render_history_html,
    render_history_terminal,
)
from inquisitor.reporting.html_reporter import (
    render_assessment_html,
    render_comparison_html,
    render_config_audit_html,
    render_findings_html,
    render_fleet_html,
)
from inquisitor.reporting.json_reporter import render_json
from inquisitor.reporting.sarif_reporter import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_findings_sarif_dict,
    render_assessment_sarif,
    render_comparison_sarif,
    render_findings_sarif,
)
from inquisitor.reporting.terminal import (
    render_assessment_terminal,
    render_baseline_terminal,
    render_comparison_terminal,
    render_config_audit_terminal,
    render_findings_terminal,
    render_fleet_terminal,
    render_rule_describe_terminal,
    render_rules_list_terminal,
    sanitize_terminal_text,
)

__all__ = [
    "AssessmentHistoryReport",
    "HistoryPoint",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "build_assessment_history",
    "build_findings_sarif_dict",
    "build_history_from_paths",
    "render_assessment_html",
    "render_assessment_sarif",
    "render_assessment_terminal",
    "render_baseline_terminal",
    "render_comparison_html",
    "render_comparison_sarif",
    "render_comparison_terminal",
    "render_config_audit_html",
    "render_config_audit_terminal",
    "render_findings_html",
    "render_findings_sarif",
    "render_findings_terminal",
    "render_fleet_html",
    "render_fleet_terminal",
    "render_history_html",
    "render_history_terminal",
    "render_json",
    "render_rule_describe_terminal",
    "render_rules_list_terminal",
    "sanitize_terminal_text",
]
