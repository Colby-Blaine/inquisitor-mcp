# ruff: noqa: E501
"""Real-World Live Isolated Open-Source MCP Multi-Server Empirical Study.

Executes Capispect's live ``discover_approved_target(..., require_isolation=True)``
pipeline against 8 pinned, widely-used open-source MCP servers (Python & Node/TS)
running strictly inside hardened ``--network=none`` Podman containers:
  1. mcp-server-fetch (2026.12.11, Python, MIT)
  2. mcp-server-git (2026.12.11, Python, MIT)
  3. mcp-server-time (2026.12.5, Python, MIT)
  4. @modelcontextprotocol/server-filesystem (1.0.0, Node/TS, MIT)
  5. @modelcontextprotocol/server-memory (1.0.0, Node/TS, MIT)
  6. @modelcontextprotocol/server-sequential-thinking (1.0.0, Node/TS, MIT)
  7. @modelcontextprotocol/server-everything (1.0.0, Node/TS, MIT)
  8. @playwright/mcp (0.0.87, Node/TS, Apache-2.0)

Performs read-only MCP protocol enumeration (initialize, tools/list, resources/list,
resources/templates/list, prompts/list) ONLY — NEVER invokes ``tools/call``.
Evaluates single-server deterministic rules (CS-001..CS-010), stateless fleet rules
(CS-101..CS-104), deployment-aware composite capability graphs, and counterfactual
remediation simulations on authentic real-world server metadata.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from capispect.collectors.mcp_discovery import discover_approved_target
from capispect.execution.isolated_runner import ExecutionProfile, detect_container_runtime
from capispect.graph.builder import build_capability_graph
from capispect.graph.models import DeploymentContext
from capispect.models.evidence import EvidenceBundle
from capispect.models.policy import ApprovedTarget
from capispect.rules.cross_server import run_fleet_assessment
from capispect.rules.registry import run_assessment
from capispect.simulation.engine import simulate_counterfactual
from capispect.simulation.models import (
    ChangeOperationType,
    CounterfactualProposal,
    HypotheticalChange,
)

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "benchmarks" / "results"

PY_IMAGE = "capispect-oss-py-mcps:study"
NODE_IMAGE = "capispect-oss-node-mcps:study"

REAL_SERVERS: list[dict[str, Any]] = [
    {
        "id": "mcp-server-fetch",
        "package": "mcp-server-fetch==2026.12.11",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "Python",
        "domain": "web_egress",
        "image": PY_IMAGE,
        "command": "/usr/local/bin/mcp-server-fetch",
        "args": [],
    },
    {
        "id": "mcp-server-git",
        "package": "mcp-server-git==2026.12.11",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "Python",
        "domain": "local_code_repo",
        "image": PY_IMAGE,
        "command": "/usr/local/bin/mcp-server-git",
        "args": ["--repository", "/opt/synth-repo"],
    },
    {
        "id": "mcp-server-time",
        "package": "mcp-server-time==2026.12.5",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "Python",
        "domain": "benign_utility",
        "image": PY_IMAGE,
        "command": "/usr/local/bin/mcp-server-time",
        "args": [],
    },
    {
        "id": "server-filesystem",
        "package": "@modelcontextprotocol/server-filesystem@1.0.0",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "TypeScript/Node",
        "domain": "local_filesystem",
        "image": NODE_IMAGE,
        "command": "/opt/mcps/node_modules/.bin/mcp-server-filesystem",
        "args": ["/opt/synth-fs"],
    },
    {
        "id": "server-memory",
        "package": "@modelcontextprotocol/server-memory@1.0.0",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "TypeScript/Node",
        "domain": "local_memory_graph",
        "image": NODE_IMAGE,
        "command": "sh",
        "args": [
            "-c",
            "MEMORY_FILE_PATH=/tmp/memory.json exec /opt/mcps/node_modules/.bin/mcp-server-memory",
        ],
    },
    {
        "id": "server-sequential-thinking",
        "package": "@modelcontextprotocol/server-sequential-thinking@1.0.0",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "TypeScript/Node",
        "domain": "benign_utility",
        "image": NODE_IMAGE,
        "command": "/opt/mcps/node_modules/.bin/mcp-server-sequential-thinking",
        "args": [],
    },
    {
        "id": "server-everything",
        "package": "@modelcontextprotocol/server-everything@1.0.0",
        "repo": "https://github.com/modelcontextprotocol/servers",
        "license": "MIT",
        "language": "TypeScript/Node",
        "domain": "protocol_reference",
        "image": NODE_IMAGE,
        "command": "/opt/mcps/node_modules/.bin/mcp-server-everything",
        "args": [],
    },
    {
        "id": "playwright-mcp",
        "package": "@playwright/mcp@0.0.87",
        "repo": "https://github.com/microsoft/playwright-mcp",
        "license": "Apache-2.0",
        "language": "TypeScript/Node",
        "domain": "browser_automation",
        "image": NODE_IMAGE,
        "command": "/opt/mcps/node_modules/.bin/playwright-mcp",
        "args": [],
    },
]


def _count_by_rule(findings: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
    return dict(sorted(counts.items()))


def _count_by_severity(findings: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.severity.value
        counts[sev] = counts.get(sev, 0) + 1
    return dict(sorted(counts.items()))


def _summarize_graph(graph: Any) -> dict[str, Any]:
    unconstrained_hc = [
        p
        for p in graph.potential_paths
        if p.policy_status == "unconstrained" and p.severity.value in {"high", "critical"}
    ]
    mitigated = [p for p in graph.potential_paths if p.policy_status != "unconstrained"]
    return {
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "total_paths": len(graph.potential_paths),
        "unconstrained_high_or_critical_paths": len(unconstrained_hc),
        "mitigated_paths": len(mitigated),
        "unknown_relationships": len(graph.unknown_relationships),
        "path_summaries": [
            {
                "path_id": p.path_id,
                "flow_type": p.flow_type.value,
                "severity": p.severity.value,
                "policy_status": p.policy_status,
                "agent_role": p.agent_role,
                "trust_domains_crossed": list(p.trust_domains_crossed),
                "title": p.title,
            }
            for p in graph.potential_paths[:20]
        ],
    }


def main() -> int:
    podman_dir = r"C:\Program Files\RedHat\Podman"
    if os.name == "nt" and Path(podman_dir).exists() and podman_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = podman_dir + os.pathsep + os.environ.get("PATH", "")

    runtime = detect_container_runtime()
    if runtime is None:
        print("ERROR: No container runtime found.", file=sys.stderr)
        return 1
    rt_ver = subprocess.run(  # noqa: S603
        [runtime, "--version"], capture_output=True, text=True, check=False
    ).stdout.strip()

    bundles: dict[str, EvidenceBundle] = {}
    server_records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        base_dir = Path(td)
        for srv in REAL_SERVERS:
            sid = srv["id"]
            print(f"Discovering {sid} ({srv['package']}) via isolated Podman...", flush=True)
            target = ApprovedTarget(
                target_id=sid,
                description=f"Real OSS MCP server: {srv['package']}",
                command=srv["command"],
                args=srv["args"],
                execution_profile=ExecutionProfile.ISOLATED_CONTAINER,
                container_image=srv["image"],
                timeout_seconds=25.0,
            )
            t0 = time.perf_counter()
            bundle = discover_approved_target(target, base_dir=base_dir, require_isolation=True)
            disc_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            t1 = time.perf_counter()
            report = run_assessment(bundle)
            assess_ms = round((time.perf_counter() - t1) * 1000.0, 2)

            bundles[sid] = bundle
            cs003_hits = [
                {"component": f.affected_component.name, "title": f.title, "severity": f.severity.value}
                for f in report.findings
                if f.rule_id == "CS-003"
            ]
            rec = {
                "id": sid,
                "package": srv["package"],
                "repo": srv["repo"],
                "license": srv["license"],
                "language": srv["language"],
                "domain": srv["domain"],
                "protocol_version": bundle.protocol_version,
                "server_identity": {
                    "name": bundle.server_identity.name,
                    "version": bundle.server_identity.version,
                },
                "discovery_ms": disc_ms,
                "assessment_ms": assess_ms,
                "surface_status": {
                    "tools": bundle.collection_status.tools.value,
                    "resources": bundle.collection_status.resources.value,
                    "resource_templates": bundle.collection_status.resource_templates.value,
                    "prompts": bundle.collection_status.prompts.value,
                },
                "inventory": {
                    "tools": len(bundle.tools),
                    "tool_names": [t.name for t in bundle.tools],
                    "resources": len(bundle.resources),
                    "resource_templates": len(bundle.resource_templates),
                    "prompts": len(bundle.prompts),
                },
                "canonical_fingerprint": bundle.canonical_fingerprint,
                "findings_total": len(report.findings),
                "findings_by_rule": _count_by_rule(report.findings),
                "findings_by_severity": _count_by_severity(report.findings),
                "cs003_hits": cs003_hits,
                "high_or_critical_findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity.value,
                        "epistemic_class": f.epistemic_class.value,
                        "component": f.affected_component.name,
                        "title": f.title,
                    }
                    for f in report.findings
                    if f.severity.value in {"high", "critical"}
                ],
            }
            server_records.append(rec)
            print(
                f"  -> tools={len(bundle.tools)} res={len(bundle.resources)} prompts={len(bundle.prompts)} "
                f"findings={len(report.findings)} rules={rec['findings_by_rule']} ({disc_ms}ms)",
                flush=True,
            )

    # Multi-Server Real-World Fleet Deployments
    deployments_spec: list[tuple[str, str, list[str], DeploymentContext]] = [
        (
            "D1_dev_unconstrained",
            "Developer agent mounts real server-filesystem + mcp-server-git + mcp-server-fetch in one role with no egress mediation.",
            ["server-filesystem", "mcp-server-git", "mcp-server-fetch"],
            DeploymentContext(
                agent_roles={"developer_agent": ["server-filesystem", "mcp-server-git", "mcp-server-fetch"]},
                server_trust_domains={
                    "server-filesystem": "local_workstation",
                    "mcp-server-git": "local_workstation",
                    "mcp-server-fetch": "public_internet",
                },
            ),
        ),
        (
            "D2_dev_role_isolated",
            "Same 3 real servers split across two isolated agent roles (local_code_agent vs web_research_agent).",
            ["server-filesystem", "mcp-server-git", "mcp-server-fetch"],
            DeploymentContext(
                agent_roles={
                    "local_code_agent": ["server-filesystem", "mcp-server-git"],
                    "web_research_agent": ["mcp-server-fetch"],
                },
                server_trust_domains={
                    "server-filesystem": "local_workstation",
                    "mcp-server-git": "local_workstation",
                    "mcp-server-fetch": "public_internet",
                },
            ),
        ),
        (
            "D3_dev_policy_mediated",
            "Same unconstrained developer role as D1, with explicit require_mediation policy on external_egress.",
            ["server-filesystem", "mcp-server-git", "mcp-server-fetch"],
            DeploymentContext(
                agent_roles={"developer_agent": ["server-filesystem", "mcp-server-git", "mcp-server-fetch"]},
                server_trust_domains={
                    "server-filesystem": "local_workstation",
                    "mcp-server-git": "local_workstation",
                    "mcp-server-fetch": "public_internet",
                },
                destination_policies={"external_egress": "require_mediation"},
            ),
        ),
        (
            "D4_browser_plus_local",
            "Browser automation agent mounts real server-filesystem + playwright-mcp + server-memory in one role.",
            ["server-filesystem", "playwright-mcp", "server-memory"],
            DeploymentContext(
                agent_roles={"browser_agent": ["server-filesystem", "playwright-mcp", "server-memory"]},
                server_trust_domains={
                    "server-filesystem": "local_workstation",
                    "server-memory": "local_workstation",
                    "playwright-mcp": "public_internet",
                },
            ),
        ),
        (
            "D5_benign_utility_fleet",
            "Real-world clean negative control: mcp-server-time + server-sequential-thinking + server-memory.",
            ["mcp-server-time", "server-sequential-thinking", "server-memory"],
            DeploymentContext(
                agent_roles={"helper_agent": ["mcp-server-time", "server-sequential-thinking", "server-memory"]},
                server_trust_domains={
                    "mcp-server-time": "internal_utility",
                    "server-sequential-thinking": "internal_utility",
                    "server-memory": "internal_utility",
                },
            ),
        ),
        (
            "D6_everything_plus_fetch",
            "Protocol reference server-everything + mcp-server-fetch (rich tools, resources, templates, prompts).",
            ["server-everything", "mcp-server-fetch"],
            DeploymentContext(
                agent_roles={"sandbox_agent": ["server-everything", "mcp-server-fetch"]},
                server_trust_domains={
                    "server-everything": "internal_sandbox",
                    "mcp-server-fetch": "public_internet",
                },
            ),
        ),
    ]

    deployment_results: list[dict[str, Any]] = []
    for dep_id, desc, sids, ctx in deployments_spec:
        dep_bundles = [bundles[s] for s in sids]
        t0 = time.perf_counter()
        graph = build_capability_graph(dep_bundles, deployment_context=ctx)
        graph_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        fleet_rep = run_fleet_assessment(dep_bundles)
        gsum = _summarize_graph(graph)
        drec = {
            "deployment_id": dep_id,
            "description": desc,
            "servers": sids,
            "graph_ms": graph_ms,
            "graph": gsum,
            "stateless_fleet_findings": len(fleet_rep.findings),
            "stateless_fleet_rules": _count_by_rule(fleet_rep.findings),
        }
        deployment_results.append(drec)
        print(
            f"Deployment {dep_id}: graph_paths={gsum['total_paths']} "
            f"(unconstrained_hc={gsum['unconstrained_high_or_critical_paths']}, mitigated={gsum['mitigated_paths']}) "
            f"| flat_fleet={len(fleet_rep.findings)} ({drec['stateless_fleet_rules']})",
            flush=True,
        )

    # Counterfactual simulations on real D4 (server-filesystem + playwright-mcp + server-memory)
    d4_ctx = deployments_spec[3][3]
    d4_bundles = [bundles[s] for s in deployments_spec[3][2]]
    sim_role_split = simulate_counterfactual(
        d4_bundles,
        CounterfactualProposal(
            proposal_id="sim-d4-role-isolation",
            title="Isolate playwright-mcp into separate web_agent role",
            description="Move playwright-mcp out of browser_agent into isolated web_agent role.",
            changes=[
                HypotheticalChange(
                    operation=ChangeOperationType.CHANGE_ROLE_BINDINGS,
                    role="browser_agent",
                    grants=["server-filesystem", "server-memory"],
                ),
                HypotheticalChange(
                    operation=ChangeOperationType.CHANGE_ROLE_BINDINGS,
                    role="web_agent",
                    grants=["playwright-mcp"],
                ),
            ],
        ),
        deployment_context=d4_ctx,
    )
    sim_policy_med = simulate_counterfactual(
        d4_bundles,
        CounterfactualProposal(
            proposal_id="sim-d4-mediate-egress",
            title="Apply require_mediation to external_egress and execution_surface on D4",
            description="Apply require_mediation to external_egress and execution_surface on D4.",
            changes=[
                HypotheticalChange(
                    operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                    destination="external_egress",
                    policy_posture="require_mediation",
                ),
                HypotheticalChange(
                    operation=ChangeOperationType.CHANGE_DESTINATION_POLICY,
                    destination="execution_surface",
                    policy_posture="require_mediation",
                ),
            ],
        ),
        deployment_context=d4_ctx,
    )
    print(
        f"Counterfactual D4 role split: rec={sim_role_split.review_recommendation.value}, "
        f"removed_risks={len(sim_role_split.removed_risks)}, "
        f"new_risks={len(sim_role_split.newly_introduced_risks)}",
        flush=True,
    )
    print(
        f"Counterfactual D4 policy mediation: rec={sim_policy_med.review_recommendation.value}, "
        f"removed_risks={len(sim_policy_med.removed_risks)}, "
        f"new_risks={len(sim_policy_med.newly_introduced_risks)}",
        flush=True,
    )

    study = {
        "schema_version": "capispect.real_oss_mcp_study/v1",
        "executed_at": datetime.now(UTC).isoformat(),
        "host_os": platform.platform(),
        "container_runtime": rt_ver,
        "isolation_enforced": True,
        "tools_call_invoked": False,
        "servers_assessed": len(server_records),
        "total_real_tools_discovered": sum(s["inventory"]["tools"] for s in server_records),
        "total_real_resources_discovered": sum(s["inventory"]["resources"] for s in server_records),
        "total_real_prompts_discovered": sum(s["inventory"]["prompts"] for s in server_records),
        "servers": server_records,
        "deployments": deployment_results,
        "counterfactual_simulations": [
            {
                "proposal_id": sim_role_split.proposal_id,
                "review_recommendation": sim_role_split.review_recommendation.value,
                "removed_risks": len(sim_role_split.removed_risks),
                "newly_introduced_risks": len(sim_role_split.newly_introduced_risks),
                "resolved_paths": len(sim_role_split.graph_diff.resolved_risky_paths),
                "new_paths": len(sim_role_split.graph_diff.new_risky_paths),
            },
            {
                "proposal_id": sim_policy_med.proposal_id,
                "review_recommendation": sim_policy_med.review_recommendation.value,
                "removed_risks": len(sim_policy_med.removed_risks),
                "newly_introduced_risks": len(sim_policy_med.newly_introduced_risks),
                "resolved_paths": len(sim_policy_med.graph_diff.resolved_risky_paths),
                "new_paths": len(sim_policy_med.graph_diff.new_risky_paths),
            },
        ],
    }
    out_path = RESULTS_DIR / "real_oss_mcp_study.json"
    out_path.write_text(json.dumps(study, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
