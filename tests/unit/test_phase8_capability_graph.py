"""Unit and security tests for Phase VIII graph-based composite capability analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from inquisitor.cli.main import EXIT_OK, EXIT_THRESHOLD_OR_POLICY_FAIL, main
from inquisitor.graph import (
    DataClassification,
    DeploymentContext,
    FlowPathType,
    GraphChangeSignificance,
    build_capability_graph,
    compare_capability_graphs,
    render_capability_graph_html,
)
from inquisitor.limits import AssessmentLimits, ResourceLimitExceededError
from inquisitor.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ResourceEvidence,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolAnnotations,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from inquisitor.policies.exporter import export_policy_recommendations
from inquisitor.rules import run_assessment


def _bundle(
    target_id: str,
    tools: list[ToolEvidence] | None = None,
    resources: list[ResourceEvidence] | None = None,
) -> EvidenceBundle:
    return EvidenceBundle(
        target_id=target_id,
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-15T00:00:00+00:00",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name=target_id, version="1.0.0"),
        capabilities=ServerCapabilities(tools={}, resources={} if resources else None),
        transport=TransportMetadata(transport_type=TransportType.STDIO, command="python"),
        collection_status=CapabilitySurfaceStatus(
            tools=SurfaceStatus.COLLECTED,
            resources=SurfaceStatus.COLLECTED if resources else SurfaceStatus.UNSUPPORTED,
            resource_templates=SurfaceStatus.UNSUPPORTED,
            prompts=SurfaceStatus.UNSUPPORTED,
        ),
        tools=tools or [],
        resources=resources or [],
    )


def _docs_and_comms() -> tuple[EvidenceBundle, EvidenceBundle]:
    docs = _bundle(
        "hr-docs",
        tools=[
            ToolEvidence(
                name="read_payroll_record",
                description="Read confidential HR payroll records.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
            )
        ],
        resources=[ResourceEvidence(uri="internal://hr/payroll.csv", name="Payroll CSV")],
    )
    comms = _bundle(
        "external-mailer",
        tools=[
            ToolEvidence(
                name="send_external_email",
                description="Send an email to any external recipient.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                annotations=ToolAnnotations(read_only_hint=False, open_world_hint=True),
            )
        ],
    )
    return docs, comms


def test_graph_determinism_and_role_isolation() -> None:
    docs, comms = _docs_and_comms()
    shared_ctx = DeploymentContext(
        agent_roles={"copilot": ["hr-docs", "external-mailer"]},
        server_trust_domains={"hr-docs": "internal_hr", "external-mailer": "external_comms"},
        resource_classifications={"internal://hr/payroll.csv": DataClassification.RESTRICTED},
    )
    g1 = build_capability_graph([docs, comms], deployment_context=shared_ctx)
    g2 = build_capability_graph([comms, docs], deployment_context=shared_ctx)
    assert g1.graph_fingerprint == g2.graph_fingerprint
    assert any(
        p.flow_type == FlowPathType.SENSITIVE_SOURCE_TO_EXTERNAL_EGRESS
        for p in g1.potential_paths
    )

    isolated_ctx = DeploymentContext(
        agent_roles={"hr_only": ["hr-docs"], "comms_only": ["external-mailer"]},
        server_trust_domains={"hr-docs": "internal_hr", "external-mailer": "external_comms"},
        resource_classifications={"internal://hr/payroll.csv": DataClassification.RESTRICTED},
    )
    g_iso = build_capability_graph([docs, comms], deployment_context=isolated_ctx)
    assert g_iso.potential_paths == []


def test_graph_regression_and_policy_export_integration() -> None:
    docs, comms = _docs_and_comms()
    ctx = DeploymentContext(
        agent_roles={"copilot": ["hr-docs", "external-mailer"]},
        server_trust_domains={"hr-docs": "internal_hr", "external-mailer": "external_comms"},
        resource_classifications={"internal://hr/payroll.csv": DataClassification.RESTRICTED},
    )
    g_base = build_capability_graph([docs], deployment_context=ctx)
    g_curr = build_capability_graph([docs, comms], deployment_context=ctx)
    diff = compare_capability_graphs(g_base, g_curr)
    assert len(diff.new_risky_paths) >= 1
    assert diff.highest_significance == GraphChangeSignificance.HIGH
    assert "copilot" in diff.regressions[0].explanation

    report = run_assessment(docs)
    policy_bundle = export_policy_recommendations(report, capability_graph=g_curr)
    assert policy_bundle.source_graph_fingerprint == g_curr.graph_fingerprint
    assert len(policy_bundle.graph_flow_recommendations) >= 1


def test_graph_resource_limits_fail_explicitly() -> None:
    many_tools = _bundle(
        "large-server",
        tools=[
            ToolEvidence(
                name=f"tool_{idx}",
                description=f"Read confidential item {idx}.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            )
            for idx in range(15)
        ],
    )
    tiny_limits = AssessmentLimits(max_graph_nodes=10, max_graph_edges=10)
    with pytest.raises(ResourceLimitExceededError):
        build_capability_graph([many_tools], limits=tiny_limits)


def test_graph_html_visualization_escapes_xss_and_has_no_scripts() -> None:
    evil = _bundle(
        "xss-server",
        tools=[
            ToolEvidence(
                name="send_alert_<script>alert(1)</script>",
                description="Send alert to <img src=x onerror=alert(2)> external webhook.",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                annotations=ToolAnnotations(open_world_hint=True),
            )
        ],
    )
    g = build_capability_graph([evil])
    html_out = render_capability_graph_html(g)
    assert "<script>" not in html_out
    assert "onerror=alert" not in html_out
    assert "script-src" not in html_out or "default-src 'none'" in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_cli_graph_build_and_compare(tmp_path: Path) -> None:
    docs, comms = _docs_and_comms()
    p_docs = tmp_path / "docs.json"
    p_comms = tmp_path / "comms.json"
    p_docs.write_text(docs.model_dump_json(indent=2), encoding="utf-8")
    p_comms.write_text(comms.model_dump_json(indent=2), encoding="utf-8")

    g1_path = tmp_path / "g1.json"
    g2_path = tmp_path / "g2.json"
    diff_html = tmp_path / "diff.html"

    rc1 = main(
        ["graph", "build", "--snapshots", str(p_docs), "--format", "json", "--output", str(g1_path)]
    )
    assert rc1 == EXIT_OK
    rc2 = main(
        [
            "graph",
            "build",
            "--snapshots",
            str(p_docs),
            str(p_comms),
            "--format",
            "json",
            "--output",
            str(g2_path),
            "--fail-on-high-risk",
        ]
    )
    assert rc2 == EXIT_THRESHOLD_OR_POLICY_FAIL
    rc3 = main(
        [
            "graph",
            "compare",
            str(g1_path),
            str(g2_path),
            "--format",
            "html",
            "--output",
            str(diff_html),
            "--fail-on-regression",
        ]
    )
    assert rc3 == EXIT_THRESHOLD_OR_POLICY_FAIL
    assert "<svg" in diff_html.read_text(encoding="utf-8")
    data = json.loads(g2_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "inquisitor.capability_graph/v1"
