"""Phase V Confluence: External evidence ingestion, correlation, and interoperability demo tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from capispect.baselines.governance import approve_baseline
from capispect.baselines.manager import create_baseline
from capispect.cli.main import main as cli_main
from capispect.collectors.offline import load_offline_snapshot
from capispect.external import (
    CorrelationRelation,
    ExternalIngestionError,
    ExternalSourceFormat,
    correlate_evidence,
    ingest_cisco_mcp_scanner_dict,
    ingest_external_file,
    ingest_mcp_aegis_dict,
    ingest_mcpradar_dict,
    ingest_sarif_dict,
)
from capispect.gates.evaluator import GatePolicy, GateState, evaluate_security_gate
from capispect.graph.builder import build_capability_graph
from capispect.graph.models import DeploymentContext
from capispect.models.finding import EpistemicClass, Severity, VerificationStatus
from capispect.reporting.json_reporter import render_json
from capispect.rules.registry import run_assessment

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures" / "snapshots"


def test_sarif_importer_validation_dedupe_redaction_and_epistemic_cap() -> None:
    canary = "ghp_CANARY0123456789ABCDEF0123456789abcd"  # noqa: S105
    sarif = {
        "version": "2.1.0",
        "extra_unsupported_key": True,
        "runs": [
            {
                "tool": {"driver": {"name": "mcpradar", "version": "1.1.0"}},
                "invocations": [{"executionSuccessful": False}],
                "properties": {"target_id": "meridian-helpdesk"},
                "results": [
                    {
                        "ruleId": "R102",
                        "level": "error",
                        "message": {"text": f"Prompt injection found near {canary}"},
                        "locations": [
                            {
                                "physicalLocation": {"artifactLocation": {"uri": "meridian.json"}},
                                "logicalLocations": [
                                    {"name": "export_customer_dump", "kind": "tool"}
                                ],
                            }
                        ],
                    },
                    # Exact duplicate must be deduplicated
                    {
                        "ruleId": "R102",
                        "level": "error",
                        "message": {"text": f"Prompt injection found near {canary}"},
                        "locations": [
                            {
                                "physicalLocation": {"artifactLocation": {"uri": "meridian.json"}},
                                "logicalLocations": [
                                    {"name": "export_customer_dump", "kind": "tool"}
                                ],
                            }
                        ],
                    },
                ],
            }
        ],
    }
    bundle = ingest_sarif_dict(sarif)
    assert len(bundle.observations) == 1
    assert bundle.duplicate_count == 1
    assert "extra_unsupported_key" in bundle.unsupported_fields_ignored
    assert any("executionSuccessful=false" in lim for lim in bundle.coverage_limitations)
    obs = bundle.observations[0]
    assert canary not in obs.message
    assert obs.epistemic_class == EpistemicClass.SUSPECTED_WEAKNESS  # Never CONFIRMED_VIOLATION!
    assert obs.verification_status == VerificationStatus.NEEDS_REVIEW

    # Malformed SARIF version must fail closed
    with pytest.raises(ExternalIngestionError):
        ingest_sarif_dict({"version": "1.0.0", "runs": []})


def test_scanner_specific_adapters_mcpradar_cisco_and_mcp_aegis() -> None:
    radar_bundle = ingest_mcpradar_dict(
        {
            "report_schema_version": "1.1",
            "target": "meridian-helpdesk",
            "incomplete": True,
            "findings": [
                {
                    "rule_id": "R106",
                    "severity": "high",
                    "tool_name": "export_customer_dump",
                    "message": "Potential credential pattern",
                }
            ],
        }
    )
    assert radar_bundle.observations[0].epistemic_class == EpistemicClass.INDETERMINATE

    cisco_bundle = ingest_cisco_mcp_scanner_dict(
        {
            "target_id": "meridian-helpdesk",
            "results": [
                {"tool_name": "opaque_tool", "is_safe": None, "findings": {}},
                {
                    "tool_name": "export_customer_dump",
                    "is_safe": False,
                    "findings": {
                        "yara": {"severity": "high", "summary": "Tool poisoning indicator"}
                    },
                },
            ],
        }
    )
    assert len(cisco_bundle.observations) == 2
    assert cisco_bundle.observations[0].epistemic_class == EpistemicClass.INDETERMINATE
    assert cisco_bundle.observations[1].epistemic_class == EpistemicClass.SUSPECTED_WEAKNESS

    aegis_bundle = ingest_mcp_aegis_dict(
        {
            "target_id": "meridian-helpdesk",
            "suites": [
                {
                    "description": "Functional Contract Suite",
                    "tests": [
                        {"it": "returns ticket", "tool": "get_ticket", "status": "passed"},
                        {
                            "it": "rejects oversized query",
                            "tool": "export_customer_dump",
                            "status": "failed",
                            "error": "Expected validation error",
                        },
                    ],
                }
            ],
        }
    )
    assert len(aegis_bundle.observations) == 2
    assert any("functional QA" in lim for lim in aegis_bundle.coverage_limitations)


def test_full_7_step_interoperability_demo_and_trust_boundaries(tmp_path: Path) -> None:
    """Reproducible 7-step synthetic interoperability demo (CAPISPECT-002 Section 7.6)."""
    # 1. Native Capispect evidence collection (A approved -> B regressed -> C remediated)
    snap_a = load_offline_snapshot(FIXTURES / "reference-a.json")
    snap_b = load_offline_snapshot(FIXTURES / "reference-b.json")
    snap_c = load_offline_snapshot(FIXTURES / "reference-c.json")

    approved_a = approve_baseline(create_baseline(snap_a), approved_by="sec-lead")
    report_b = run_assessment(snap_b)
    target_b = report_b.target_id
    first_flagged_tool = report_b.findings[0].affected_component.name

    # 2. Imported external scanner findings (SARIF + Cisco + MCPRadar)
    ext_sarif = ingest_sarif_dict(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "mcpradar", "version": "1.1.0"}},
                    "properties": {"target_id": target_b},
                    "results": [
                        {
                            "ruleId": "R102",
                            "level": "error",
                            "message": {"text": "Suspicious tool instruction corroborated"},
                            "locations": [
                                {"logicalLocations": [{"name": first_flagged_tool, "kind": "tool"}]}
                            ],
                        },
                        {
                            "ruleId": "R999",
                            "level": "warning",
                            "message": {"text": "Unknown server observation"},
                            "locations": [
                                {"logicalLocations": [{"name": "ghost_tool", "kind": "tool"}]}
                            ],
                        },
                    ],
                }
            ],
        }
    )
    ext_cisco = ingest_cisco_mcp_scanner_dict(
        {
            "target_id": target_b,
            "results": [
                {"tool_name": first_flagged_tool, "is_safe": None, "findings": {}},
            ],
        }
    )

    # 3. Imported functional testing observations (MCP Aegis)
    ext_aegis = ingest_mcp_aegis_dict(
        {
            "target_id": target_b,
            "suites": [
                {
                    "description": "Helpdesk QA",
                    "tests": [
                        {"it": "tool runs cleanly", "tool": first_flagged_tool, "status": "passed"},
                    ],
                }
            ],
        }
    )

    # 4. Correlate with deployment capability graph
    ctx = DeploymentContext(
        agent_roles={"helpdesk-agent": [target_b]},
        server_trust_domains={target_b: "internal_helpdesk"},
    )
    graph_b = build_capability_graph([snap_b], deployment_context=ctx)
    corr = correlate_evidence(
        [report_b],
        [ext_sarif, ext_cisco, ext_aegis],
        capability_graph=graph_b,
        deployment_context=ctx,
    )
    rels = set(corr.summary.by_relation.keys())
    assert CorrelationRelation.CORROBORATING.value in rels
    assert CorrelationRelation.CONTRADICTORY.value in rels
    assert CorrelationRelation.UNRESOLVED_IDENTITY.value in rels
    assert CorrelationRelation.INSUFFICIENT_EVIDENCE.value in rels
    # Verify graph node linkage & role/trust-domain enrichment
    corroborated = [g for g in corr.groups if g.relation == CorrelationRelation.CORROBORATING][0]
    assert corroborated.agent_roles == ["helpdesk-agent"]
    assert corroborated.trust_domain == "internal_helpdesk"
    assert corroborated.native_finding_ids and corroborated.external_observation_ids

    # 5 & 6. Security gate detects regression on B; external data never overrides policy/approvals
    gate_b = evaluate_security_gate(
        snap_b,
        baseline=approved_a,
        expected_baseline_digest=approved_a.baseline_fingerprint,
        external_bundles=[ext_sarif, ext_aegis],
        gate_policy=GatePolicy(fail_on_severity=Severity.HIGH, require_approved_baseline=True),
    )
    assert gate_b.state == GateState.FAILED
    assert gate_b.external_evidence_summary is not None
    assert gate_b.external_evidence_summary.total_external_observations == 3

    # 7. Remediation (Reference C) passes gate cleanly
    gate_c = evaluate_security_gate(
        snap_c,
        gate_policy=GatePolicy(fail_on_severity=Severity.HIGH),
    )
    assert gate_c.state == GateState.PASSED

    # CLI ingest + correlate roundtrip
    sarif_file = tmp_path / "ext.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "demo"}},
                        "properties": {"target_id": target_b},
                        "results": [
                            {"ruleId": "X1", "level": "warning", "message": {"text": "test"}}
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ext_out = tmp_path / "ext_bundle.json"
    assess_file = tmp_path / "assess_b.json"
    assess_file.write_text(render_json(report_b), encoding="utf-8")
    corr_out = tmp_path / "corr.json"

    assert (
        cli_main(["ingest", str(sarif_file), "--source-format", "sarif", "--output", str(ext_out)])
        == 0
    )
    assert (
        cli_main(
            [
                "correlate",
                "--assessments",
                str(assess_file),
                "--externals",
                str(ext_out),
                "--output",
                str(corr_out),
            ]
        )
        == 0
    )
    assert corr_out.exists()

    # Non-UTF8 / invalid external file fails closed
    bad_file = tmp_path / "bad.bin"
    bad_file.write_bytes(b"\x80\xff")
    with pytest.raises(ExternalIngestionError):
        ingest_external_file(bad_file, ExternalSourceFormat.SARIF_2_1_0)
