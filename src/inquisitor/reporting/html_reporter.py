"""Self-contained, zero-JavaScript HTML reporter with strict escaping and CSP.

Security invariants:
1. Every dynamic value interpolated into HTML is escaped with
   ``html.escape(value, quote=True)``.
2. Emits a strict Content Security Policy disallowing scripts, external assets,
   and network requests (``default-src 'none'; style-src 'unsafe-inline';``).
3. Uses native HTML ``<details>/<summary>`` for interactivity — zero JavaScript.
"""

from __future__ import annotations

import html
import json
from typing import Any

from inquisitor.config_audit import ConfigAuditReport
from inquisitor.models.baseline import BaselineComparison
from inquisitor.models.finding import Finding
from inquisitor.models.report import AssessmentReport
from inquisitor.redaction import redact_sensitive_text
from inquisitor.rules.cross_server import FleetAssessmentReport

_CSP_HEADER = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
    "script-src 'none'; connect-src 'none'; form-action 'none';"
)

_CSS = """
:root {
  --bg: #0f172a;
  --panel: #1e293b;
  --panel-alt: #162033;
  --border: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --crit: #ef4444;
  --high: #f97316;
  --med: #eab308;
  --low: #38bdf8;
  --info: #94a3b8;
  --ok: #22c55e;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 2rem; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.5;
}
.container { max-width: 1120px; margin: 0 auto; }
header { border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.5rem; }
h1 { margin: 0 0 0.25rem 0; font-size: 1.75rem; letter-spacing: 0.02em; }
h2 { margin: 2rem 0 0.75rem 0; font-size: 1.2rem; border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }
.subtitle { color: var(--muted); font-size: 0.92rem; }
.disclaimer {
  background: #172554; border: 1px solid #1d4ed8; border-radius: 8px;
  padding: 0.85rem 1rem; margin: 1rem 0 1.5rem 0; font-size: 0.88rem; color: #dbeafe;
}
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.75rem; margin-bottom: 1.5rem; }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  padding: 0.9rem 1rem;
}
.card .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.card .value { font-size: 1.5rem; font-weight: 700; margin-top: 0.2rem; }
.meta-table, .data-table {
  width: 100%; border-collapse: collapse; background: var(--panel);
  border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.88rem;
}
.meta-table th, .meta-table td, .data-table th, .data-table td {
  text-align: left; padding: 0.55rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top;
}
.meta-table th, .data-table th { background: var(--panel-alt); color: var(--muted); font-weight: 600; }
.badge {
  display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px;
  font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
}
.sev-critical { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--crit); }
.sev-high { background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid var(--high); }
.sev-medium { background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid var(--med); }
.sev-low { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; border: 1px solid var(--low); }
.sev-info { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; border: 1px solid var(--info); }
.status-pass { background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid var(--ok); }
.status-fail { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--crit); }
.pill {
  display: inline-block; padding: 0.12rem 0.45rem; border-radius: 4px;
  font-size: 0.75rem; background: #0f172a; border: 1px solid var(--border); color: var(--muted);
}
details.finding {
  background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  margin-bottom: 0.75rem; padding: 0.75rem 1rem;
}
details.finding summary { cursor: pointer; font-weight: 600; list-style: none; }
details.finding summary::-webkit-details-marker { display: none; }
.finding-body { margin-top: 0.75rem; padding-top: 0.75rem; border-top: 1px solid var(--border); font-size: 0.88rem; }
pre.code {
  background: #020617; border: 1px solid var(--border); border-radius: 6px;
  padding: 0.65rem; overflow-x: auto; font-size: 0.8rem; color: #cbd5e1; white-space: pre-wrap; word-break: break-word;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
footer { margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.8rem; }
"""


def _esc(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(redact_sensitive_text(str(value)), quote=True)


def _sev_badge(severity: str) -> str:
    sev = severity.lower()
    css = f"sev-{sev}" if sev in {"critical", "high", "medium", "low", "info"} else "sev-info"
    return f'<span class="badge {css}">{_esc(sev)}</span>'


def _render_finding_card(f: Finding) -> str:
    ev_rows = []
    for item in f.evidence:
        excerpt_html = f'<pre class="code">{_esc(item.excerpt)}</pre>' if item.excerpt else ""
        ev_rows.append(
            f"<li><span class='mono'>[{_esc(item.location)}]</span> "
            f"{_esc(item.summary)}{excerpt_html}</li>"
        )
    refs_html = "".join(
        f"<li>{_esc(ref.title)} (<span class='mono'>{_esc(ref.url)}</span>)</li>"
        for ref in f.references
    )
    field_part = f" ({_esc(f.affected_component.field)})" if f.affected_component.field else ""
    return f"""
<details class="finding" open>
  <summary>
    {_sev_badge(f.severity.value)}
    <span class="pill">{_esc(f.rule_id)}</span>
    <span class="pill">{_esc(f.epistemic_class.value)}</span>
    <span class="pill">{_esc(f.verification_status.value)}</span>
    &nbsp;{_esc(f.title)}
  </summary>
  <div class="finding-body">
    <p><strong>Finding ID:</strong> <span class="mono">{_esc(f.finding_id)}</span>
       &nbsp;|&nbsp; <strong>Confidence:</strong> {_esc(f.confidence.value)}
       &nbsp;|&nbsp; <strong>Component:</strong>
       <span class="mono">{_esc(f.affected_component.component_type.value)}:{_esc(f.affected_component.name)}{field_part}</span></p>
    <p><strong>Supporting Evidence:</strong></p>
    <ul>{"".join(ev_rows)}</ul>
    <p><strong>Security Implications:</strong> {_esc(f.security_implications)}</p>
    <p><strong>Recommended Remediation:</strong> {_esc(f.recommended_remediation)}</p>
    <p><strong>Known Limitations:</strong> {_esc(f.limitations)}</p>
    {f"<p><strong>References:</strong></p><ul>{refs_html}</ul>" if refs_html else ""}
  </div>
</details>
"""


def render_assessment_html(report: AssessmentReport) -> str:
    """Render a self-contained, strictly escaped HTML assessment report."""
    ev = report.evidence
    s = report.summary

    tool_rows = []
    for tool in ev.tools:
        ann = tool.annotations
        ann_text = (
            f"readOnly={ann.read_only_hint}, destructive={ann.destructive_hint}, "
            f"idempotent={ann.idempotent_hint}, openWorld={ann.open_world_hint}"
            if ann is not None
            else "(omitted)"
        )
        tool_rows.append(
            "<tr>"
            f"<td class='mono'>{_esc(tool.name)}</td>"
            f"<td>{_esc(tool.description or '(none)')}</td>"
            f"<td class='mono'>{_esc(ann_text)}</td>"
            "</tr>"
        )

    res_rows = [
        f"<tr><td class='mono'>{_esc(r.uri)}</td><td>{_esc(r.name)}</td><td>{_esc(r.description or '')}</td></tr>"
        for r in ev.resources
    ] + [
        f"<tr><td class='mono'>{_esc(rt.uri_template)} (template)</td><td>{_esc(rt.name)}</td><td>{_esc(rt.description or '')}</td></tr>"
        for rt in ev.resource_templates
    ]

    rule_rows = [
        "<tr>"
        f"<td class='mono'>{_esc(r.rule_id)}</td>"
        f"<td>{_esc(r.rule_version)}</td>"
        f"<td>{_esc(r.status.value)}</td>"
        f"<td>{r.finding_count}</td>"
        f"<td>{r.duration_ms:.3f} ms</td>"
        f"<td>{_esc(r.notes or '')}</td>"
        "</tr>"
        for r in report.rule_executions
    ]

    findings_html = (
        "".join(_render_finding_card(f) for f in report.findings)
        if report.findings
        else "<p>No findings were raised by the active deterministic rules.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>INQUISITOR Assessment Report — {_esc(report.target_id)}</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>INQUISITOR — MCP Security Assessment Report</h1>
    <div class="subtitle">Target: <span class="mono">{_esc(report.target_id)}</span>
      &nbsp;|&nbsp; Generated: {_esc(report.generated_at)}
      &nbsp;|&nbsp; Schema: <span class="mono">{_esc(report.schema_version)}</span></div>
  </header>

  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(report.assurance_disclaimer)}</div>

  <div class="grid">
    <div class="card"><div class="label">Critical</div><div class="value">{s.by_severity.get("critical", 0)}</div></div>
    <div class="card"><div class="label">High</div><div class="value">{s.by_severity.get("high", 0)}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value">{s.by_severity.get("medium", 0)}</div></div>
    <div class="card"><div class="label">Low</div><div class="value">{s.by_severity.get("low", 0)}</div></div>
    <div class="card"><div class="label">Indeterminate</div><div class="value">{s.indeterminate_count}</div></div>
    <div class="card"><div class="label">Tools / Resources</div><div class="value">{s.tool_count} / {s.resource_count + s.resource_template_count}</div></div>
  </div>

  <h2>Target &amp; Evidence Metadata</h2>
  <table class="meta-table">
    <tr><th>Server Identity</th><td>{_esc(ev.server_identity.name)} (version: {_esc(ev.server_identity.version or "unspecified")})</td></tr>
    <tr><th>Protocol Version</th><td class="mono">{_esc(ev.protocol_version or "unspecified")}</td></tr>
    <tr><th>Collection Mode</th><td class="mono">{_esc(report.collection_mode.value)}</td></tr>
    <tr><th>Transport / Auth</th><td class="mono">{_esc(ev.transport.transport_type.value)} / {_esc(ev.transport.auth_mode.value)}</td></tr>
    <tr><th>Canonical Fingerprint</th><td class="mono">{_esc(report.evidence_fingerprint)} ({_esc(report.fingerprint_algorithm)})</td></tr>
    <tr><th>Surface Collection Status</th><td class="mono">tools={_esc(ev.collection_status.tools.value)}, resources={_esc(ev.collection_status.resources.value)}, templates={_esc(ev.collection_status.resource_templates.value)}, prompts={_esc(ev.collection_status.prompts.value)}</td></tr>
    {f'<tr><th>Policy Evaluated</th><td class="mono">{_esc(report.policy_name)}</td></tr>' if report.policy_name else ""}
  </table>

  <h2>Security Findings ({s.total_findings})</h2>
  {findings_html}

  <h2>Exposed Tool Inventory ({len(ev.tools)})</h2>
  <table class="data-table">
    <thead><tr><th>Tool Name</th><th>Description (Untrusted Server Metadata)</th><th>Declared Annotations</th></tr></thead>
    <tbody>{"".join(tool_rows) if tool_rows else '<tr><td colspan="3">No tools enumerated.</td></tr>'}</tbody>
  </table>

  <h2>Exposed Resources &amp; Templates ({len(ev.resources) + len(ev.resource_templates)})</h2>
  <table class="data-table">
    <thead><tr><th>URI / Template</th><th>Name</th><th>Description</th></tr></thead>
    <tbody>{"".join(res_rows) if res_rows else '<tr><td colspan="3">No resources enumerated.</td></tr>'}</tbody>
  </table>

  <h2>Rule Execution Telemetry</h2>
  <table class="data-table">
    <thead><tr><th>Rule ID</th><th>Version</th><th>Status</th><th>Findings</th><th>Duration</th><th>Notes</th></tr></thead>
    <tbody>{"".join(rule_rows)}</tbody>
  </table>

  <footer>Generated by INQUISITOR v{_esc(report.inquisitor_version)} — Deterministic Offline-Capable MCP Security Assessment Framework. All server-provided text is strictly HTML-escaped.</footer>
</div>
</body>
</html>
"""


def render_comparison_html(comparison: BaselineComparison) -> str:
    """Render a self-contained, strictly escaped HTML baseline comparison report."""
    s = comparison.summary
    policy_badge = (
        '<span class="badge status-pass">POLICY PASS</span>'
        if s.policy_passed
        else '<span class="badge status-fail">POLICY FAIL</span>'
    )

    violation_rows = "".join(
        f"<li><strong>{_esc(v.policy_rule)}:</strong> {_esc(v.message)}</li>"
        for v in comparison.policy_violations
    )
    violations_section = (
        f"<h2>Regression Policy Violations ({len(comparison.policy_violations)})</h2>"
        f"<div class='card'><ul>{violation_rows}</ul></div>"
        if comparison.policy_violations
        else ""
    )

    change_rows = []
    for c in comparison.changes:
        before_json = (
            f"<pre class='code'>{_esc(json.dumps(c.before, indent=2, sort_keys=True))}</pre>"
            if c.before is not None
            else "<span class='pill'>none</span>"
        )
        after_json = (
            f"<pre class='code'>{_esc(json.dumps(c.after, indent=2, sort_keys=True))}</pre>"
            if c.after is not None
            else "<span class='pill'>none</span>"
        )
        indet_html = (
            f"<p><strong>Indeterminate Scope:</strong> {_esc(c.indeterminate_details)}</p>"
            if c.indeterminate_details
            else ""
        )
        change_rows.append(
            f"""
<details class="finding" open>
  <summary>
    {_sev_badge(c.significance.value)}
    <span class="pill">{_esc(c.category.value)}</span>
    <span class="mono">{_esc(c.component_type)}:{_esc(c.component_name)}</span>
    &nbsp;— {_esc(c.summary)}
  </summary>
  <div class="finding-body">
    <p><strong>Security Rationale:</strong> {_esc(c.security_rationale)}</p>
    {indet_html}
    <table class="data-table">
      <thead><tr><th>Baseline (Before)</th><th>Current (After)</th></tr></thead>
      <tbody><tr><td>{before_json}</td><td>{after_json}</td></tr></tbody>
    </table>
  </div>
</details>
"""
        )

    changes_html = (
        "".join(change_rows)
        if change_rows
        else "<p>No differences detected between the approved baseline and current capture.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>INQUISITOR Regression Report — {_esc(comparison.baseline_id)} vs {_esc(comparison.current_target_id)}</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>INQUISITOR — Security Regression Comparison {policy_badge}</h1>
    <div class="subtitle">Baseline: <span class="mono">{_esc(comparison.baseline_id)}</span>
      &nbsp;vs&nbsp; Current: <span class="mono">{_esc(comparison.current_target_id)}</span>
      &nbsp;|&nbsp; Compared: {_esc(comparison.compared_at)}</div>
  </header>

  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(comparison.assurance_disclaimer)}</div>

  <div class="grid">
    <div class="card"><div class="label">Total Changes</div><div class="value">{s.total_changes}</div></div>
    <div class="card"><div class="label">Tools (+ / - / ~)</div><div class="value">+{s.tools_added} / -{s.tools_removed} / ~{s.tools_modified}</div></div>
    <div class="card"><div class="label">Resources (+ / -)</div><div class="value">+{s.resources_added} / -{s.resources_removed}</div></div>
    <div class="card"><div class="label">New Findings</div><div class="value">{s.new_findings_count}</div></div>
    <div class="card"><div class="label">Resolved Findings</div><div class="value">{s.resolved_findings_count}</div></div>
  </div>

  <table class="meta-table">
    <tr><th>Baseline Fingerprint</th><td class="mono">{_esc(comparison.baseline_fingerprint)}</td></tr>
    <tr><th>Current Fingerprint</th><td class="mono">{_esc(comparison.current_fingerprint)}</td></tr>
    <tr><th>Fingerprint Match</th><td class="mono">{"YES (identical captured metadata)" if comparison.fingerprint_matched else "NO (drift detected)"}</td></tr>
    <tr><th>Regression Policy</th><td class="mono">{_esc(comparison.policy_name)}</td></tr>
  </table>

  {violations_section}

  <h2>Detected Changes ({len(comparison.changes)})</h2>
  {changes_html}

  <footer>Generated by INQUISITOR — Deterministic MCP Security Regression Engine. All server-provided text is strictly HTML-escaped.</footer>
</div>
</body>
</html>
"""


def render_config_audit_html(report: ConfigAuditReport) -> str:
    """Render a self-contained, strictly escaped HTML config audit report."""
    s = report.summary
    server_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_esc(srv.server_name)}</td>"
        f"<td class='mono'>{_esc(srv.transport_type.value)}</td>"
        f"<td>{'disabled' if srv.disabled else 'active'}</td>"
        f"<td class='mono'>{_esc(srv.command or srv.endpoint_url or '(unknown)')}</td>"
        f"<td class='mono'>{_esc(', '.join(srv.env_keys) or '(none)')}</td>"
        "</tr>"
        for srv in report.servers
    )
    findings_html = (
        "".join(_render_finding_card(f) for f in report.findings)
        if report.findings
        else "<p>No configuration findings were raised.</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>INQUISITOR Config Audit — {_esc(report.config_path)}</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>INQUISITOR — Offline MCP Configuration Audit</h1>
    <div class="subtitle">Config: <span class="mono">{_esc(report.config_path)}</span>
      &nbsp;|&nbsp; Format: <span class="mono">{_esc(report.detected_format)}</span>
      &nbsp;|&nbsp; Generated: {_esc(report.generated_at)}</div>
  </header>
  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(report.assurance_disclaimer)}</div>
  <div class="grid">
    <div class="card"><div class="label">Servers</div><div class="value">{s.server_count}</div></div>
    <div class="card"><div class="label">Critical</div><div class="value">{s.by_severity.get('critical', 0)}</div></div>
    <div class="card"><div class="label">High</div><div class="value">{s.by_severity.get('high', 0)}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value">{s.by_severity.get('medium', 0)}</div></div>
    <div class="card"><div class="label">Indeterminate</div><div class="value">{s.indeterminate_count}</div></div>
  </div>
  <h2>Configured Servers ({s.server_count})</h2>
  <table class="data-table">
    <thead><tr><th>Server Name</th><th>Transport</th><th>Status</th><th>Command / Endpoint</th><th>Env Keys (Values Redacted)</th></tr></thead>
    <tbody>{server_rows or '<tr><td colspan="5">No servers configured.</td></tr>'}</tbody>
  </table>
  <h2>Configuration Findings ({s.total_findings})</h2>
  {findings_html}
  <footer>Generated by INQUISITOR v{_esc(report.inquisitor_version)} — Offline MCP Configuration Auditor. All untrusted config strings are strictly HTML-escaped and secret values redacted.</footer>
</div>
</body>
</html>
"""


def render_fleet_html(report: FleetAssessmentReport) -> str:
    """Render a self-contained, strictly escaped HTML cross-server fleet report."""
    s = report.summary
    srv_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_esc(srv.target_id)}</td>"
        f"<td>{_esc(srv.server_name)} ({_esc(srv.server_version or 'unspecified')})</td>"
        f"<td>{srv.tool_count}</td>"
        f"<td>{srv.resource_count}</td>"
        f"<td class='mono'>{_esc(srv.canonical_fingerprint[:16])}...</td>"
        "</tr>"
        for srv in report.servers
    )
    findings_html = (
        "".join(_render_finding_card(f) for f in report.findings)
        if report.findings
        else "<p>No cross-server collisions, shadowing, or toxic flows detected.</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>INQUISITOR Fleet Security Report ({s.server_count} Servers)</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>INQUISITOR — Cross-Server Fleet Security Report</h1>
    <div class="subtitle">Servers Analyzed: {s.server_count}
      &nbsp;|&nbsp; Generated: {_esc(report.generated_at)}
      &nbsp;|&nbsp; Schema: <span class="mono">{_esc(report.schema_version)}</span></div>
  </header>
  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(report.assurance_disclaimer)}</div>
  <div class="grid">
    <div class="card"><div class="label">Servers</div><div class="value">{s.server_count}</div></div>
    <div class="card"><div class="label">Total Tools</div><div class="value">{s.total_tools}</div></div>
    <div class="card"><div class="label">Critical</div><div class="value">{s.by_severity.get('critical', 0)}</div></div>
    <div class="card"><div class="label">High</div><div class="value">{s.by_severity.get('high', 0)}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value">{s.by_severity.get('medium', 0)}</div></div>
  </div>
  <h2>Participating MCP Servers ({s.server_count})</h2>
  <table class="data-table">
    <thead><tr><th>Target ID</th><th>Server Identity</th><th>Tools</th><th>Resources</th><th>Fingerprint</th></tr></thead>
    <tbody>{srv_rows}</tbody>
  </table>
  <h2>Cross-Server Findings ({s.total_findings})</h2>
  {findings_html}
  <footer>Generated by INQUISITOR v{_esc(report.inquisitor_version)} — Deterministic Cross-Server Capability &amp; Shadowing Analyzer.</footer>
</div>
</body>
</html>
"""


def render_findings_html(
    *,
    title: str,
    subtitle: str,
    metadata_rows: list[tuple[str, str]],
    findings: list[Finding],
    by_severity: dict[str, int],
    disclaimer: str,
    footer_note: str,
) -> str:
    """Generic self-contained, strictly escaped HTML renderer for Phase III reports."""
    meta_html = "".join(
        f"<tr><th>{_esc(k)}</th><td class='mono'>{_esc(v)}</td></tr>"
        for k, v in metadata_rows
    )
    findings_html = (
        "".join(_render_finding_card(f) for f in findings)
        if findings
        else "<p>No findings were raised by the active deterministic rules.</p>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{_CSP_HEADER}">
  <title>{_esc(title)}</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{_esc(title)}</h1>
    <div class="subtitle">{_esc(subtitle)}</div>
  </header>
  <div class="disclaimer"><strong>Assurance Boundary:</strong> {_esc(disclaimer)}</div>
  <div class="grid">
    <div class="card"><div class="label">Critical</div><div class="value">{by_severity.get('critical', 0)}</div></div>
    <div class="card"><div class="label">High</div><div class="value">{by_severity.get('high', 0)}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value">{by_severity.get('medium', 0)}</div></div>
    <div class="card"><div class="label">Low</div><div class="value">{by_severity.get('low', 0)}</div></div>
    <div class="card"><div class="label">Info</div><div class="value">{by_severity.get('info', 0)}</div></div>
  </div>
  <h2>Audit Metadata</h2>
  <table class="meta-table">{meta_html}</table>
  <h2>Findings ({len(findings)})</h2>
  {findings_html}
  <footer>{_esc(footer_note)}</footer>
</div>
</body>
</html>
"""
