"""Assessment history tracking and zero-JavaScript HTML trend visualization.

Tracks security posture across an ordered sequence of MCP server snapshots,
baselines, or assessment reports (e.g., v1.0.0 -> v1.4.0 -> v1.5.0). Renders
strictly escaped, zero-JavaScript HTML with pure inline SVG trend sparklines
and CSS severity distribution bars under strict CSP.
"""

from __future__ import annotations

import html
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from capispect import ASSURANCE_DISCLAIMER, HISTORY_SCHEMA_VERSION, __version__
from capispect.collectors import load_offline_snapshot
from capispect.models.policy import AssessmentPolicy
from capispect.models.report import AssessmentReport
from capispect.redaction import redact_sensitive_text
from capispect.reporting.html_reporter import _CSP_HEADER, _CSS
from capispect.reporting.terminal import sanitize_terminal_text
from capispect.rules import run_assessment


class HistoryPoint(BaseModel):
    """Single point in an assessment timeline."""

    model_config = ConfigDict(extra="forbid")

    index: int
    label: str
    target_id: str
    server_name: str
    server_version: str | None = None
    evidence_fingerprint: str
    fingerprint_changed_from_prev: bool = False
    tool_count: int = 0
    resource_count: int = 0
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    indeterminate: int = 0
    new_findings_vs_prev: int = 0
    resolved_findings_vs_prev: int = 0


class AssessmentHistoryReport(BaseModel):
    """Versioned timeline report tracking security posture evolution across versions."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = HISTORY_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    point_count: int
    points: list[HistoryPoint] = Field(default_factory=list)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def build_assessment_history(
    reports: list[AssessmentReport],
    *,
    labels: list[str] | None = None,
) -> AssessmentHistoryReport:
    """Build a chronological AssessmentHistoryReport from ordered AssessmentReports."""
    points: list[HistoryPoint] = []
    prev_fp: str | None = None
    prev_finding_ids: set[str] | None = None

    for idx, report in enumerate(reports):
        s = report.summary
        curr_ids = {f.finding_id for f in report.findings}
        if prev_finding_ids is None:
            new_cnt = 0
            res_cnt = 0
            fp_changed = False
        else:
            new_cnt = len(curr_ids - prev_finding_ids)
            res_cnt = len(prev_finding_ids - curr_ids)
            fp_changed = report.evidence_fingerprint != prev_fp

        default_label = (
            f"{report.target_id} ({report.evidence.server_identity.version})"
            if report.evidence.server_identity.version
            else report.target_id
        )
        label = labels[idx] if (labels and idx < len(labels)) else default_label

        points.append(
            HistoryPoint(
                index=idx + 1,
                label=label,
                target_id=report.target_id,
                server_name=report.evidence.server_identity.name,
                server_version=report.evidence.server_identity.version,
                evidence_fingerprint=report.evidence_fingerprint,
                fingerprint_changed_from_prev=fp_changed,
                tool_count=s.tool_count,
                resource_count=s.resource_count + s.resource_template_count,
                total_findings=s.total_findings,
                critical=s.by_severity.get("critical", 0),
                high=s.by_severity.get("high", 0),
                medium=s.by_severity.get("medium", 0),
                low=s.by_severity.get("low", 0),
                info=s.by_severity.get("info", 0),
                indeterminate=s.indeterminate_count,
                new_findings_vs_prev=new_cnt,
                resolved_findings_vs_prev=res_cnt,
            )
        )
        prev_fp = report.evidence_fingerprint
        prev_finding_ids = curr_ids

    return AssessmentHistoryReport(
        generated_at=datetime.now(UTC).isoformat(),
        point_count=len(points),
        points=points,
    )


def build_history_from_paths(
    paths: list[Path],
    *,
    policy: AssessmentPolicy | None = None,
) -> AssessmentHistoryReport:
    """Load snapshots/baselines/reports from paths and compute chronological history."""
    reports: list[AssessmentReport] = []
    labels: list[str] = []
    for path in paths:
        bundle = load_offline_snapshot(path)
        report = run_assessment(bundle, policy=policy)
        reports.append(report)
        ver = bundle.server_identity.version
        labels.append(f"{path.stem} (v{ver})" if ver else path.stem)
    return build_assessment_history(reports, labels=labels)


def render_history_terminal(history: AssessmentHistoryReport) -> str:
    """Format an AssessmentHistoryReport as an ANSI-safe terminal timeline table."""
    lines = [
        "=" * 92,
        "Capispect -- ASSESSMENT HISTORY & SECURITY TREND TIMELINE",
        "=" * 92,
        f"{'#':<3} {'VERSION / LABEL':<28} {'TOOLS':<6} {'TOTAL':<6} "
        f"{'C/H/M/L':<13} {'DELTA':<11} {'DRIFT':<6} FINGERPRINT",
        "-" * 92,
    ]
    for p in history.points:
        chml = f"{p.critical}/{p.high}/{p.medium}/{p.low}"
        delta = (
            "baseline"
            if p.index == 1
            else f"+{p.new_findings_vs_prev}/-{p.resolved_findings_vs_prev}"
        )
        drift = "-" if p.index == 1 else ("YES" if p.fingerprint_changed_from_prev else "no")
        lines.append(
            f"{p.index:<3} {sanitize_terminal_text(p.label)[:27]:<28} "
            f"{p.tool_count:<6} {p.total_findings:<6} {chml:<13} "
            f"{delta:<11} {drift:<6} {p.evidence_fingerprint[:12]}..."
        )
    lines.extend(["-" * 92, f"Note: {history.assurance_disclaimer}", "=" * 92])
    return "\n".join(lines) + "\n"


def _esc(val: Any) -> str:
    return html.escape(redact_sensitive_text(str(val)), quote=True)


def _build_svg_trend_chart(points: list[HistoryPoint]) -> str:
    """Build a self-contained inline SVG trend line chart (zero JavaScript)."""
    width, height = 760, 210
    pad_l, pad_r, pad_t, pad_b = 52, 24, 24, 42
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    max_val = max((p.total_findings for p in points), default=1)
    max_y = max(max_val, 1)

    n = len(points)
    xs = [
        pad_l + (plot_w * i / max(n - 1, 1)) if n > 1 else pad_l + plot_w / 2
        for i in range(n)
    ]

    def _y(val: int) -> float:
        return pad_t + plot_h - (val / max_y) * plot_h

    total_pts = " ".join(f"{xs[i]:.1f},{_y(p.total_findings):.1f}" for i, p in enumerate(points))
    high_pts = " ".join(
        f"{xs[i]:.1f},{_y(p.critical + p.high):.1f}" for i, p in enumerate(points)
    )

    circles = []
    x_labels = []
    for i, p in enumerate(points):
        cy_t = _y(p.total_findings)
        cy_h = _y(p.critical + p.high)
        circles.append(
            f'<circle cx="{xs[i]:.1f}" cy="{cy_t:.1f}" r="5" fill="#38bdf8" />'
            f'<text x="{xs[i]:.1f}" y="{cy_t - 9:.1f}" fill="#e2e8f0" font-size="11" '
            f'text-anchor="middle">{p.total_findings}</text>'
            f'<circle cx="{xs[i]:.1f}" cy="{cy_h:.1f}" r="4" fill="#f97316" />'
        )
        x_labels.append(
            f'<text x="{xs[i]:.1f}" y="{height - 14}" fill="#94a3b8" font-size="11" '
            f'text-anchor="middle">{_esc(p.label[:22])}</text>'
        )

    return f"""
<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" role="img"
     aria-label="Security findings trend chart">
  <rect x="0" y="0" width="{width}" height="{height}" rx="8" fill="#0f172a" stroke="#334155" />
  <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + plot_h}" stroke="#475569" />
  <line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{width - pad_r}" y2="{pad_t + plot_h}" stroke="#475569" />
  <text x="{pad_l - 8}" y="{pad_t + 4}" fill="#94a3b8" font-size="11" text-anchor="end">{max_y}</text>
  <text x="{pad_l - 8}" y="{pad_t + plot_h + 4}" fill="#94a3b8" font-size="11" text-anchor="end">0</text>
  <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{total_pts}" />
  <polyline fill="none" stroke="#f97316" stroke-width="2" stroke-dasharray="5,4" points="{high_pts}" />
  {''.join(circles)}
  {''.join(x_labels)}
</svg>
<div style="font-size:0.8rem;color:#94a3b8;margin-top:0.4rem;">
  <span style="color:#38bdf8;">&#9632;</span> Total Findings &nbsp;&nbsp;
  <span style="color:#f97316;">&#9632;</span> Critical + High Findings
</div>
"""


def render_history_html(history: AssessmentHistoryReport) -> str:
    """Render a self-contained, zero-JS HTML timeline visualization with inline SVG."""
    svg_chart = _build_svg_trend_chart(history.points)
    max_total = max((p.total_findings for p in history.points), default=1) or 1

    rows = []
    for p in history.points:
        bar_w = int(round((p.total_findings / max_total) * 100)) if p.total_findings else 0
        delta_str = (
            "baseline"
            if p.index == 1
            else f"+{p.new_findings_vs_prev} / -{p.resolved_findings_vs_prev}"
        )
        drift_badge = (
            '<span class="pill">initial</span>'
            if p.index == 1
            else (
                '<span class="badge sev-medium">DRIFT</span>'
                if p.fingerprint_changed_from_prev
                else '<span class="badge status-pass">MATCH</span>'
            )
        )
        rows.append(
            "<tr>"
            f"<td>{p.index}</td>"
            f"<td class='mono'>{_esc(p.label)}</td>"
            f"<td>{p.tool_count} / {p.resource_count}</td>"
            f"<td><strong>{p.total_findings}</strong> "
            f"<div style='background:#0f172a;border:1px solid #334155;height:8px;border-radius:4px;margin-top:4px;'>"
            f"<div style='background:#38bdf8;height:100%;width:{bar_w}%;border-radius:4px;'></div></div></td>"
            f"<td class='mono'>{p.critical} / {p.high} / {p.medium} / {p.low} / {p.indeterminate}</td>"
            f"<td class='mono'>{_esc(delta_str)}</td>"
            f"<td>{drift_badge}</td>"
            f"<td class='mono'>{_esc(p.evidence_fingerprint[:14])}...</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>Capispect — Assessment History &amp; Trend Report</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Capispect — Security Assessment History &amp; Trend Timeline</h1>
    <div class="subtitle">Snapshots Analyzed: {history.point_count}
      &nbsp;|&nbsp; Generated: {_esc(history.generated_at)}
      &nbsp;|&nbsp; Schema: <span class="mono">{_esc(history.schema_version)}</span></div>
  </header>
  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(history.assurance_disclaimer)}</div>
  <h2>Findings Trend Over Time</h2>
  <div class="card">{svg_chart}</div>
  <h2>Chronological Snapshot Progression</h2>
  <table class="data-table">
    <thead>
      <tr>
        <th>#</th><th>Label / Version</th><th>Tools / Res</th><th>Total</th>
        <th>Crit / High / Med / Low / Indet</th><th>Delta</th><th>Surface</th><th>Fingerprint</th>
      </tr>
    </thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
  <footer>Generated by Capispect v{_esc(history.inquisitor_version)} — Zero-JavaScript Assessment History Visualizer.</footer>
</div>
</body>
</html>
"""
