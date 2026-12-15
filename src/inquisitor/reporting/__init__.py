"""Assessment and regression reporting renderers (Terminal, JSON, HTML)."""

from inquisitor.reporting.html_reporter import render_assessment_html, render_comparison_html
from inquisitor.reporting.json_reporter import render_json
from inquisitor.reporting.terminal import (
    render_assessment_terminal,
    render_baseline_terminal,
    render_comparison_terminal,
    render_rule_describe_terminal,
    render_rules_list_terminal,
    sanitize_terminal_text,
)

__all__ = [
    "render_assessment_html",
    "render_assessment_terminal",
    "render_baseline_terminal",
    "render_comparison_html",
    "render_comparison_terminal",
    "render_json",
    "render_rule_describe_terminal",
    "render_rules_list_terminal",
    "sanitize_terminal_text",
]
