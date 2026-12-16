"""Self-contained static SVG + HTML capability graph visualizer.

Security invariants:
- ZERO embedded JavaScript (strict CSP ``script-src 'none'``).
- Every single node label, trust domain, assumption, evidence excerpt, and path
  title is strictly escaped via ``html.escape(..., quote=True)``.
- Uncertain inferred relationships are rendered with dashed strokes and explicit
  legend indicators so analysts never confuse heuristic reachability with proof.
"""

from __future__ import annotations

import html

from inquisitor.graph.models import (
    CapabilityGraph,
    CapabilityGraphDiff,
    GraphNode,
    NodeKind,
)
from inquisitor.redaction import redact_sensitive_text


def _esc(val: object) -> str:
    return html.escape(redact_sensitive_text(str(val)), quote=True)


_COLUMN_FOR_KIND: dict[NodeKind, int] = {
    NodeKind.DATA_SOURCE: 0,
    NodeKind.RESOURCE: 0,
    NodeKind.RESOURCE_TEMPLATE: 0,
    NodeKind.SERVER: 1,
    NodeKind.TOOL: 2,
    NodeKind.AGENT_ROLE: 3,
    NodeKind.DESTINATION: 4,
    NodeKind.EXECUTION_SURFACE: 4,
    NodeKind.TRUST_DOMAIN: 1,
    NodeKind.POLICY_BOUNDARY: 4,
}

_COLOR_FOR_KIND: dict[NodeKind, tuple[str, str]] = {
    NodeKind.DATA_SOURCE: ("#fef2f2", "#b91c1c"),
    NodeKind.RESOURCE: ("#fff7ed", "#c2410c"),
    NodeKind.RESOURCE_TEMPLATE: ("#fff7ed", "#c2410c"),
    NodeKind.SERVER: ("#eff6ff", "#1d4ed8"),
    NodeKind.TOOL: ("#f0fdf4", "#15803d"),
    NodeKind.AGENT_ROLE: ("#f5f3ff", "#6d28d9"),
    NodeKind.DESTINATION: ("#fefce8", "#a16207"),
    NodeKind.EXECUTION_SURFACE: ("#fdf2f8", "#be185d"),
    NodeKind.TRUST_DOMAIN: ("#f1f5f9", "#475569"),
    NodeKind.POLICY_BOUNDARY: ("#ecfeff", "#0e7490"),
}


def render_capability_graph_svg(
    graph: CapabilityGraph,
    *,
    diff: CapabilityGraphDiff | None = None,
) -> str:
    """Render a deterministic static inline SVG representing the capability graph."""
    vis_nodes = [n for n in graph.nodes if n.kind != NodeKind.TRUST_DOMAIN]
    columns: dict[int, list[GraphNode]] = {i: [] for i in range(5)}
    for n in vis_nodes:
        columns[_COLUMN_FOR_KIND.get(n.kind, 2)].append(n)

    col_titles = [
        "Sources & Resources",
        "MCP Servers",
        "Tools",
        "Agent Roles",
        "Destinations & Exec",
    ]
    col_x = [30, 260, 490, 720, 950]
    box_w = 190
    box_h = 46
    row_gap = 66
    max_rows = max((len(c) for c in columns.values()), default=1)
    svg_w = 1180
    svg_h = max(260, 80 + max_rows * row_gap + 40)

    positions: dict[str, tuple[int, int]] = {}
    for col_idx, col_nodes in columns.items():
        for row_idx, node in enumerate(col_nodes):
            x = col_x[col_idx]
            y = 64 + row_idx * row_gap
            positions[node.node_id] = (x, y)

    risky_edge_ids = {eid for p in graph.potential_paths for eid in p.edge_ids}
    new_path_edge_ids = (
        {eid for p in diff.new_risky_paths for eid in p.edge_ids}
        if diff is not None
        else set()
    )

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" '
        f'width="100%" role="img" aria-label="INQUISITOR Capability Graph" '
        f'style="background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;">',
        "<defs>"
        '<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b"/></marker>'
        '<marker id="arrow-risk" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#dc2626"/></marker>'
        "</defs>",
    ]

    # Column headers
    for idx, title in enumerate(col_titles):
        parts.append(
            f'<text x="{col_x[idx] + box_w // 2}" y="32" text-anchor="middle" '
            f'font-family="Segoe UI,Arial,sans-serif" font-size="12" font-weight="700" '
            f'fill="#334155">{_esc(title)}</text>'
        )

    # Edges
    for edge in graph.edges:
        if edge.source_id not in positions or edge.target_id not in positions:
            continue
        sx, sy = positions[edge.source_id]
        tx, ty = positions[edge.target_id]
        x1 = sx + box_w if tx >= sx else sx
        y1 = sy + box_h // 2
        x2 = tx if tx >= sx else tx + box_w
        y2 = ty + box_h // 2

        is_new = edge.edge_id in new_path_edge_ids
        is_risk = edge.edge_id in risky_edge_ids
        stroke = "#dc2626" if (is_new or is_risk) else "#94a3b8"
        width = "2.5" if is_new else ("2.0" if is_risk else "1.2")
        dash = ' stroke-dasharray="5,4"' if edge.is_uncertain else ""
        marker = "url(#arrow-risk)" if (is_new or is_risk) else "url(#arrow)"
        mx = (x1 + x2) // 2
        parts.append(
            f'<path d="M {x1} {y1} C {mx} {y1}, {mx} {y2}, {x2} {y2}" '
            f'fill="none" stroke="{stroke}" stroke-width="{width}"{dash} '
            f'marker-end="{marker}"><title>{_esc(edge.kind.value)}'
            f'{" (uncertain)" if edge.is_uncertain else ""}</title></path>'
        )

    # Nodes
    for node in vis_nodes:
        x, y = positions[node.node_id]
        fill, border = _COLOR_FOR_KIND.get(node.kind, ("#f8fafc", "#475569"))
        label_short = node.label if len(node.label) <= 24 else node.label[:21] + "..."
        sub = f"{node.kind.value} | {node.trust_domain}"
        if len(sub) > 28:
            sub = sub[:25] + "..."
        parts.append(
            f'<g><rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="6" '
            f'fill="{fill}" stroke="{border}" stroke-width="1.5"/>'
            f'<text x="{x + 10}" y="{y + 19}" font-family="Segoe UI,Arial,sans-serif" '
            f'font-size="11.5" font-weight="600" fill="#0f172a">{_esc(label_short)}</text>'
            f'<text x="{x + 10}" y="{y + 35}" font-family="Segoe UI,Arial,sans-serif" '
            f'font-size="9.5" fill="#475569">{_esc(sub)}</text>'
            f"<title>{_esc(node.node_id)} (cls={_esc(node.classification.value)}, "
            f"conf={_esc(node.confidence.value)})</title></g>"
        )

    parts.append("</svg>")
    return "\n".join(parts)


def render_capability_graph_html(
    graph: CapabilityGraph,
    *,
    diff: CapabilityGraphDiff | None = None,
) -> str:
    """Render a self-contained, strictly escaped HTML capability graph report."""
    svg = render_capability_graph_svg(graph, diff=diff)

    diff_block = ""
    if diff is not None:
        reg_rows = "".join(
            f"<li><strong>{_esc(r.significance.value.upper())}</strong> "
            f"[{_esc(r.change_type)}] (role: <code>{_esc(r.agent_role)}</code>): "
            f"{_esc(r.explanation)}</li>"
            for r in diff.regressions
        ) or "<li>No new composite regressions detected.</li>"
        diff_block = (
            "<section class='card'>"
            "<h2>Composite Capability Regression Comparison</h2>"
            f"<p><strong>Summary:</strong> {_esc(diff.summary)}</p>"
            f"<p><strong>Baseline Fingerprint:</strong> "
            f"<code>{_esc(diff.baseline_fingerprint[:16])}</code> &rarr; "
            f"<strong>Current:</strong> <code>{_esc(diff.current_fingerprint[:16])}</code></p>"
            f"<ul>{reg_rows}</ul>"
            "</section>"
        )

    path_rows = []
    for p in graph.potential_paths:
        assumptions_html = "".join(f"<li>{_esc(a)}</li>" for a in p.required_assumptions)
        ev_html = "".join(
            f"<li><code>{_esc(e.source_server)}/{_esc(e.source_component)}</code> "
            f"({_esc(e.basis.value)}): {_esc(e.excerpt)}</li>"
            for e in p.supporting_evidence[:5]
        )
        path_rows.append(
            "<tr>"
            f"<td><code>{_esc(p.path_id)}</code></td>"
            f"<td><span class='badge sev-{_esc(p.severity.value)}'>"
            f"{_esc(p.severity.value.upper())}</span></td>"
            f"<td>{_esc(p.agent_role)}</td>"
            f"<td><strong>{_esc(p.title)}</strong><br/>"
            f"<small>Servers: {_esc(', '.join(p.participating_servers))} | "
            f"Policy: <code>{_esc(p.policy_status)}</code> | "
            f"Confidence: {_esc(p.confidence.value)}</small>"
            f"<details><summary>Evidence &amp; Assumptions</summary>"
            f"<p><em>{_esc(p.reachability_disclaimer)}</em></p>"
            f"<strong>Evidence:</strong><ul>{ev_html}</ul>"
            f"<strong>Required Assumptions:</strong><ul>{assumptions_html}</ul>"
            f"<strong>Remediation:</strong> {_esc(p.remediation)}</details></td>"
            "</tr>"
        )

    unknown_html = (
        "".join(f"<li>{_esc(u)}</li>" for u in graph.unknown_relationships)
        or "<li>None recorded.</li>"
    )

    ctx_label = _esc(
        "Yes" if graph.deployment_context_supplied else "No (Conservative Shared Default)"
    )
    empty_row = (
        '<tr><td colspan="4">'
        "No security-relevant composite paths modeled under current assumptions."
        "</td></tr>"
    )
    tbody_html = "".join(path_rows) or empty_row
    s = graph.summary

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;"/>
<title>INQUISITOR Composite Capability Graph</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; margin: 24px;
         background: #f8fafc; color: #0f172a; }}
  h1, h2 {{ margin-top: 0; color: #0f172a; }}
  .card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 8px;
          padding: 16px 20px; margin-bottom: 18px; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 12px 0; }}
  .stat {{ background: #f1f5f9; border-radius: 6px; padding: 10px 14px; min-width: 130px; }}
  .stat strong {{ display: block; font-size: 1.25rem; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 0.78rem;
           font-weight: 700; color: #fff; }}
  .sev-critical {{ background: #991b1b; }}
  .sev-high {{ background: #dc2626; }}
  .sev-medium {{ background: #d97706; }}
  .sev-low {{ background: #2563eb; }}
  .sev-info {{ background: #475569; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px;
           text-align: left; vertical-align: top; }}
  th {{ background: #f8fafc; }}
  .disclaimer {{ background: #fffbeb; border-left: 4px solid #d97706;
                padding: 10px 14px; font-size: 0.88rem; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 0.85em; }}
</style>
</head>
<body>
  <div class="card">
    <h1>INQUISITOR -- Composite Capability Graph</h1>
    <p>Schema: <code>{_esc(graph.schema_version)}</code> |
       Fingerprint: <code>{_esc(graph.graph_fingerprint[:16])}</code> |
       Explicit Deployment Context: <strong>{ctx_label}</strong></p>
    <div class="stats">
      <div class="stat"><span>Servers</span><strong>{s.server_count}</strong></div>
      <div class="stat"><span>Agent Roles</span><strong>{s.role_count}</strong></div>
      <div class="stat"><span>Nodes / Edges</span>
        <strong>{s.node_count} / {s.edge_count}</strong></div>
      <div class="stat"><span>Uncertain Edges</span>
        <strong>{s.uncertain_edge_count}</strong></div>
      <div class="stat"><span>Potential Paths</span>
        <strong>{s.potential_path_count}</strong></div>
      <div class="stat"><span>Unknown Links</span>
        <strong>{s.unknown_relationship_count}</strong></div>
    </div>
    <div class="disclaimer">
      <strong>Epistemic Notice:</strong> Dashed edges denote heuristic/uncertain relationships.
      Reported paths establish <em>potential capability reachability</em> under stated assumptions,
      not confirmed data disclosure. {_esc(graph.assurance_disclaimer)}
    </div>
  </div>

  {diff_block}

  <div class="card">
    <h2>Capability Topology Diagram</h2>
    {svg}
  </div>

  <div class="card">
    <h2>Potential Composite Information-Flow Paths ({len(graph.potential_paths)})</h2>
    <table>
      <thead>
        <tr>
          <th>Path ID</th><th>Severity</th><th>Agent Role</th>
          <th>Details &amp; Supporting Evidence</th>
        </tr>
      </thead>
      <tbody>{tbody_html}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Explicitly Unknown / Ambiguous Relationships ({len(graph.unknown_relationships)})</h2>
    <ul>{unknown_html}</ul>
  </div>
</body>
</html>
"""
