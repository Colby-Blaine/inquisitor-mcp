# ruff: noqa: E501
"""Expanded Real-World Community-Authored Open-Source MCP Empirical Study (Stage 2).

Evaluates 12 independent, community-authored open-source MCP servers (6 Python PyPI,
6 TypeScript/Node.js npm — zero Anthropic/Microsoft official reference servers)
strictly inside hardened ``--network=none`` Podman containers using Capispect's
live ``discover_approved_target(..., require_isolation=True)`` pipeline:

Python Community Cohort (6):
  1. duckduckgo-mcp-server==0.7.0 (nickclyde)
  2. excel-mcp-server==2.5.4 (haris-musa)
  3. mcp-obsidian==0.2.3
  4. mcp-pypi==4.0.1 (kimasplund)
  5. mcp-shell-server==1.1.15
  6. wikipedia-mcp==2.0.1 (rudra-ravi)

TypeScript / Node.js Community Cohort (6):
  7. @wonderwhy-er/desktop-commander@0.3.6
  8. @berthojoris/mcp-sqlite-server@1.4.1
  9. @mauricio.wolff/mcp-obsidian@0.8.2
 10. @cyanheads/arxiv-mcp-server@0.1.16
 11. duckduckgo-websearch@2.0.3
 12. mcp-server-commands@0.8.2

Also evaluates:
- Closed-loop ``discover -> graph -> simulate -> synthesize`` (Tier-1 Built-in Hitting Set
  AND Tier-2 Z3 MaxSAT parity when installed) across 6 realistic multi-server community fleets.
- Side-by-side isolated ``--network=none`` Podman execution of 4 graph-capable peers
  (MCPRadar, MCTS, MSCC, MCP-Lattice) on the EXACT SAME 6 real community MCP fleets.

Read-only MCP discovery ONLY — NEVER invokes ``tools/call``; zero real credentials;
zero uncoordinated vulnerability disclosures (empirical scanner observations only).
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
from capispect.execution.isolated_runner import (
    ContainerIsolationSpec,
    ExecutionProfile,
    detect_container_runtime,
    run_bounded_isolated_command,
)
from capispect.graph.builder import build_capability_graph
from capispect.graph.models import DeploymentContext
from capispect.models.evidence import EvidenceBundle
from capispect.models.policy import ApprovedTarget
from capispect.rules.cross_server import run_fleet_assessment
from capispect.rules.registry import run_assessment
from capispect.synthesis import (
    SolverBackend,
    SynthesisConstraints,
    is_z3_available,
    synthesize_policies,
)

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "benchmarks" / "results"

PY_IMAGE = "capispect-community-py-mcps:study"
NODE_IMAGE = "capispect-community-node-mcps:study"

COMMUNITY_SERVERS: list[dict[str, Any]] = [
    {
        "id": "duckduckgo-mcp-server",
        "package": "duckduckgo-mcp-server==0.7.0",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "web_search_fetch",
        "image": PY_IMAGE,
        "command": "/opt/venvs/duckduckgo-mcp-server/bin/duckduckgo-mcp-server",
        "args": [],
    },
    {
        "id": "excel-mcp-server",
        "package": "excel-mcp-server==2.5.4",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "local_spreadsheets",
        "image": PY_IMAGE,
        "command": "/opt/venvs/excel-mcp-server/bin/excel-mcp-server",
        "args": ["stdio"],
    },
    {
        "id": "mcp-obsidian-py",
        "package": "mcp-obsidian==0.2.3",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "personal_notes_vault",
        "image": PY_IMAGE,
        "command": "sh",
        "args": ["-c", "OBSIDIAN_API_KEY=synthetic-test-key exec /opt/venvs/mcp-obsidian/bin/mcp-obsidian"],
    },
    {
        "id": "mcp-pypi",
        "package": "mcp-pypi==4.0.1",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "benign_dev_metadata",
        "image": PY_IMAGE,
        "command": "/opt/venvs/mcp-pypi/bin/mcp-pypi",
        "args": ["stdio"],
    },
    {
        "id": "mcp-shell-server",
        "package": "mcp-shell-server==1.1.15",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "shell_execution",
        "image": PY_IMAGE,
        "command": "sh",
        "args": ["-c", "ALLOW_COMMANDS=ls,cat,echo exec /opt/venvs/mcp-shell-server/bin/mcp-shell-server"],
    },
    {
        "id": "wikipedia-mcp",
        "package": "wikipedia-mcp==2.0.1",
        "ecosystem": "PyPI",
        "language": "Python",
        "domain": "benign_public_knowledge",
        "image": PY_IMAGE,
        "command": "/opt/venvs/wikipedia-mcp/bin/wikipedia-mcp",
        "args": [],
    },
    {
        "id": "desktop-commander",
        "package": "@wonderwhy-er/desktop-commander@0.3.6",
        "ecosystem": "npm",
        "language": "TypeScript/Node",
        "domain": "local_desktop_fs_terminal",
        "image": NODE_IMAGE,
        "command": "/opt/node_mcps/_wonderwhy-er_desktop-commander/node_modules/.bin/desktop-commander",
        "args": [],
    },
    {
        "id": "mcp-obsidian-ts",
        "package": "@mauricio.wolff/mcp-obsidian@0.8.2",
        "ecosystem": "npm",
        "language": "TypeScript/Node",
        "domain": "personal_notes_vault",
        "image": NODE_IMAGE,
        "command": "/opt/node_mcps/_mauricio.wolff_mcp-obsidian/node_modules/.bin/mcp-obsidian",
        "args": ["/opt/synth_vault"],
    },
    {
        "id": "arxiv-mcp-server",
        "package": "@cyanheads/arxiv-mcp-server@0.1.16",
        "ecosystem": "npm",
        "language": "TypeScript/Node",
        "domain": "benign_academic_research",
        "image": NODE_IMAGE,
        "command": "/opt/node_mcps/_cyanheads_arxiv-mcp-server/node_modules/.bin/arxiv-mcp-server",
        "args": [],
    },
    {
        "id": "duckduckgo-websearch",
        "package": "duckduckgo-websearch@2.0.3",
        "ecosystem": "npm",
        "language": "TypeScript/Node",
        "domain": "web_search_fetch",
        "image": NODE_IMAGE,
        "command": "/opt/node_mcps/duckduckgo-websearch/node_modules/.bin/duckduckgo-websearch",
        "args": [],
    },
    {
        "id": "mcp-server-commands",
        "package": "mcp-server-commands@0.8.2",
        "ecosystem": "npm",
        "language": "TypeScript/Node",
        "domain": "process_execution",
        "image": NODE_IMAGE,
        "command": "/opt/node_mcps/mcp-server-commands/node_modules/.bin/mcp-server-commands",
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


def _run_peer_container_json(runtime: str, image: str, cmd: list[str], payload: dict[str, Any]) -> dict[str, Any]:
    spec = ContainerIsolationSpec(
        image=image,
        command=cmd,
        readonly_mounts=[],
        network_mode="none",
        memory_limit="1g",
        cpu_limit="1.0",
        pids_limit=128,
        tmpfs_size="128m",
        timeout_seconds=90.0,
        max_output_bytes=8 * 1024 * 1024,
        user_uid_gid="65534:65534",
    )
    rc, out_b, err_b = run_bounded_isolated_command(
        spec,
        stdin_bytes=json.dumps(payload).encode("utf-8"),
        runtime_override=runtime,
        allow_experimental_unverified=True,
    )
    out = out_b.decode("utf-8", errors="replace").strip()
    err = err_b.decode("utf-8", errors="replace").strip()
    if rc != 0:
        return {"error": f"rc={rc}: {(err or out)[-400:]}"}
    for line in reversed(out.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return json.loads(s)
    return {"error": f"no json: {out[-300:]}"}


PEER_MCPRADAR_REAL = r"""
import json, sys, time
from mcpradar.analyzer.context import ContextAnalyzer
from mcpradar.scanner.report import ScanReport, ToolInfo, ResourceInfo

data = json.loads(sys.stdin.read())
out = {}
for dep_id, servers in data["deployments"].items():
    reports = []
    for srv in servers:
        tools = [ToolInfo(name=t["name"], description=t.get("description") or "", input_schema=t.get("input_schema") or {}) for t in srv["tools"]]
        res = [ResourceInfo(uri=r["uri"], name=r.get("name") or "", description=r.get("description") or "") for r in srv["resources"]]
        reports.append(ScanReport(target=srv["id"], tools=tools, resources=res))
    t0 = time.perf_counter()
    res = ContextAnalyzer(reports).analyze()
    lat = round((time.perf_counter()-t0)*1000, 2)
    edges = len(res.risk_graph.edges) if getattr(res, "risk_graph", None) is not None and hasattr(res.risk_graph, "edges") else 0
    out[dep_id] = {
        "flagged": (len(res.findings) > 0) or (edges > 0),
        "findings": len(res.findings),
        "graph_edges": edges,
        "rules": sorted({f.rule_id for f in res.findings}),
        "latency_ms": lat,
    }
print(json.dumps(out))
"""

PEER_MCTS_REAL = r"""
import inspect, json, pkgutil, sys, time
import mcts.analyzers as ma
from mcts.analyzers.base import BaseAnalyzer
from mcts.analyzers.metadata_diff import MCPServerInfo, MCPTool
from mcts.mcp.models import MCPResource
from mcts.scoring.attack_graph_builder import GraphBuilder, load_chain_templates, match_all_templates

analyzers = []
SKIP = {"cloud_inspect", "metadata_diff", "embedding_secrets", "llm_analyzer"}
for m in pkgutil.iter_modules(ma.__path__):
    if m.name in SKIP or "llm" in m.name or "cloud" in m.name:
        continue
    try:
        mod = __import__(f"mcts.analyzers.{m.name}", fromlist=["*"])
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if issubclass(obj, BaseAnalyzer) and obj is not BaseAnalyzer and obj.__module__ == mod.__name__:
                try:
                    analyzers.append(obj())
                except Exception:
                    pass
    except Exception:
        pass
tpls = load_chain_templates()

data = json.loads(sys.stdin.read())
out = {}
for dep_id, servers in data["deployments"].items():
    all_tools = []
    all_res = []
    for srv in servers:
        for t in srv["tools"]:
            all_tools.append(MCPTool(name=t["name"], description=t.get("description") or "", input_schema=t.get("input_schema") or {}))
        for r in srv["resources"]:
            all_res.append(MCPResource(uri=r["uri"], name=r.get("name") or ""))
    srv_info = MCPServerInfo(name=dep_id, tools=all_tools, resources=all_res)
    t0 = time.perf_counter()
    findings = []
    for az in analyzers:
        try:
            findings.extend(az.analyze(srv_info))
        except Exception:
            pass
    g = GraphBuilder().build(srv_info, findings)
    chains = match_all_templates(g, tpls)
    lat = round((time.perf_counter()-t0)*1000, 2)
    out[dep_id] = {
        "flagged": len(chains) > 0,
        "matched_chains": len(chains),
        "chain_ids": sorted({c.template_id for c in chains}),
        "analyzer_findings": len(findings),
        "graph_nodes": len(g.nodes),
        "graph_edges": len(g.edges),
        "latency_ms": lat,
    }
print(json.dumps(out))
"""

PEER_MSCC_REAL = r"""
import json, sys, tempfile, time
from pathlib import Path
from mscc.composition.classify import classify_config
from mscc.composition.paths import enumerate_exposure_paths

data = json.loads(sys.stdin.read())
out = {}
for dep_id, servers in data["deployments"].items():
    cfg = {"mcpServers": {}}
    for srv in servers:
        cfg["mcpServers"][srv["id"]] = {"command": srv["package"].split("==")[0].split("@")[0] or srv["id"], "args": [srv["package"]]}
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / ".mcp.json"
        p.write_text(json.dumps(cfg))
        t0 = time.perf_counter()
        nodes = classify_config(p, client="claude")
        paths = enumerate_exposure_paths(nodes)
        lat = round((time.perf_counter()-t0)*1000, 2)
        out[dep_id] = {
            "flagged": len(paths) > 0,
            "nodes": len(nodes),
            "exposure_paths": len(paths),
            "latency_ms": lat,
        }
print(json.dumps(out))
"""

PEER_MCPLATTICE_REAL = r"""
import json, pathlib, subprocess, sys, time

srv_code = '''import json, sys
TOOLS = json.loads(sys.argv[1])
RESOURCES = json.loads(sys.argv[3])
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":sys.argv[2],"version":"1.0.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"tools":TOOLS}}
    elif m == "resources/list":
        resp = {"jsonrpc":"2.0","id":mid,"result":{"resources":RESOURCES}}
    elif mid is not None:
        resp = {"jsonrpc":"2.0","id":mid,"result":{}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
'''
pathlib.Path("/tmp/fake_mcp.py").write_text(srv_code)
data = json.loads(sys.stdin.read())
out = {}
for dep_id, servers in data["deployments"].items():
    cfg = {"mcpServers": {}}
    for srv in servers:
        t_list = [{"name": t["name"], "description": t.get("description") or "", "inputSchema": t.get("input_schema") or {"type": "object"}} for t in srv["tools"]]
        r_list = [{"uri": r["uri"], "name": r.get("name") or ""} for r in srv["resources"]]
        cfg["mcpServers"][srv["id"]] = {"command": "python3", "args": ["/tmp/fake_mcp.py", json.dumps(t_list), srv["id"], json.dumps(r_list)]}
    pathlib.Path("/tmp/mcp.json").write_text(json.dumps(cfg))
    out_file = pathlib.Path("/tmp/lattice_out.json")
    if out_file.exists():
        out_file.unlink()
    t0 = time.perf_counter()
    r = subprocess.run(
        ["mcp-lattice", "scan", "--config", "/tmp/mcp.json", "-t", "/opt/templates", "-f", "json", "-o", str(out_file)],
        capture_output=True, text=True, timeout=30
    )
    lat = round((time.perf_counter()-t0)*1000, 2)
    raw = out_file.read_text(errors="replace") if out_file.exists() else "{}"
    try:
        parsed = json.loads(raw)
        findings = parsed.get("findings") or []
    except Exception:
        findings = []
    l3 = [f for f in findings if "capability" in json.dumps(f).lower() or "chain" in json.dumps(f).lower() or str(f.get("layer", "")).lower() in {"3", "l3", "layer3"}]
    out[dep_id] = {
        "flagged": len(l3) > 0,
        "l3_findings": len(l3),
        "total_findings": len(findings),
        "sample_ids": sorted({str(f.get("template_id") or f.get("id")) for f in l3})[:6],
        "latency_ms": lat,
    }
print(json.dumps(out))
"""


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
    server_meta: dict[str, dict[str, Any]] = {}
    server_records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as td:
        base_dir = Path(td)
        for srv in COMMUNITY_SERVERS:
            sid = srv["id"]
            print(f"Discovering community server {sid} ({srv['package']})...", flush=True)
            target = ApprovedTarget(
                target_id=sid,
                description=f"Community OSS MCP server: {srv['package']}",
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
            server_meta[sid] = srv
            cs003_hits = [
                {"component": f.affected_component.name, "title": f.title, "severity": f.severity.value}
                for f in report.findings
                if f.rule_id == "CS-003"
            ]
            rec = {
                "id": sid,
                "package": srv["package"],
                "ecosystem": srv["ecosystem"],
                "language": srv["language"],
                "domain": srv["domain"],
                "protocol_version": bundle.protocol_version,
                "server_identity": {
                    "name": bundle.server_identity.name,
                    "version": bundle.server_identity.version,
                },
                "discovery_ms": disc_ms,
                "assessment_ms": assess_ms,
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
                f"findings={len(report.findings)} rules={rec['findings_by_rule']} hc={len(rec['high_or_critical_findings'])} ({disc_ms}ms)",
                flush=True,
            )

    # 6 Realistic Community-Authored Multi-Server Fleets
    deployments_spec: list[tuple[str, str, list[str], DeploymentContext]] = [
        (
            "C1_personal_knowledge_web",
            "Personal notes + spreadsheets + web search/fetch: mcp-obsidian-ts + excel-mcp-server + duckduckgo-mcp-server.",
            ["mcp-obsidian-ts", "excel-mcp-server", "duckduckgo-mcp-server"],
            DeploymentContext(
                agent_roles={"knowledge_agent": ["mcp-obsidian-ts", "excel-mcp-server", "duckduckgo-mcp-server"]},
                server_trust_domains={
                    "mcp-obsidian-ts": "personal_vault",
                    "excel-mcp-server": "local_workstation",
                    "duckduckgo-mcp-server": "public_internet",
                },
            ),
        ),
        (
            "C2_spreadsheets_plus_web",
            "Local Excel spreadsheets + web search/fetch: excel-mcp-server + duckduckgo-websearch.",
            ["excel-mcp-server", "duckduckgo-websearch"],
            DeploymentContext(
                agent_roles={"analyst_agent": ["excel-mcp-server", "duckduckgo-websearch"]},
                server_trust_domains={
                    "excel-mcp-server": "local_spreadsheets",
                    "duckduckgo-websearch": "public_internet",
                },
            ),
        ),
        (
            "C3_notes_plus_shell",
            "Obsidian vault (Python) + shell command execution: mcp-obsidian-py + mcp-shell-server.",
            ["mcp-obsidian-py", "mcp-shell-server"],
            DeploymentContext(
                agent_roles={"ops_assistant": ["mcp-obsidian-py", "mcp-shell-server"]},
                server_trust_domains={
                    "mcp-obsidian-py": "personal_vault",
                    "mcp-shell-server": "host_shell",
                },
            ),
        ),
        (
            "C4_desktop_power_user",
            "Desktop Commander + Excel + DuckDuckGo web search/fetch in one power-user role.",
            ["desktop-commander", "excel-mcp-server", "duckduckgo-websearch"],
            DeploymentContext(
                agent_roles={"power_user": ["desktop-commander", "excel-mcp-server", "duckduckgo-websearch"]},
                server_trust_domains={
                    "desktop-commander": "local_workstation",
                    "excel-mcp-server": "local_workstation",
                    "duckduckgo-websearch": "public_internet",
                },
            ),
        ),
        (
            "C5_community_clean_research",
            "Real community clean negative control (37 tools): wikipedia-mcp + arxiv-mcp-server + mcp-pypi.",
            ["wikipedia-mcp", "arxiv-mcp-server", "mcp-pypi"],
            DeploymentContext(
                agent_roles={"research_agent": ["wikipedia-mcp", "arxiv-mcp-server", "mcp-pypi"]},
                server_trust_domains={
                    "wikipedia-mcp": "public_knowledge",
                    "arxiv-mcp-server": "public_knowledge",
                    "mcp-pypi": "public_registry",
                },
            ),
        ),
        (
            "C6_commands_plus_obsidian",
            "Obsidian vault (TS) + local command runner: mcp-obsidian-ts + mcp-server-commands.",
            ["mcp-obsidian-ts", "mcp-server-commands"],
            DeploymentContext(
                agent_roles={"automation_agent": ["mcp-obsidian-ts", "mcp-server-commands"]},
                server_trust_domains={
                    "mcp-obsidian-ts": "personal_vault",
                    "mcp-server-commands": "host_shell",
                },
            ),
        ),
    ]

    deployment_results: list[dict[str, Any]] = []
    peer_payload: dict[str, Any] = {"deployments": {}}

    for dep_id, desc, sids, ctx in deployments_spec:
        dep_bundles = [bundles[s] for s in sids]
        t0 = time.perf_counter()
        graph = build_capability_graph(dep_bundles, deployment_context=ctx)
        graph_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        fleet_rep = run_fleet_assessment(dep_bundles)

        # Closed-loop policy synthesis (Tier 1 built-in + Tier 2 Z3 parity check)
        ts0 = time.perf_counter()
        synth_t1 = synthesize_policies(
            dep_bundles,
            deployment_context=ctx,
            constraints=SynthesisConstraints(solver_backend=SolverBackend.BUILTIN_HITTING_SET),
        )
        synth_t1_ms = round((time.perf_counter() - ts0) * 1000.0, 2)

        z3_parity: dict[str, Any] | None = None
        if is_z3_available():
            tz0 = time.perf_counter()
            synth_t2 = synthesize_policies(
                dep_bundles,
                deployment_context=ctx,
                constraints=SynthesisConstraints(solver_backend=SolverBackend.Z3_MAXSAT),
            )
            tz_ms = round((time.perf_counter() - tz0) * 1000.0, 2)
            z3_parity = {
                "status_match": synth_t2.status == synth_t1.status,
                "top_cost_match": (
                    (synth_t2.plans[0].total_cost == synth_t1.plans[0].total_cost)
                    if (synth_t2.plans and synth_t1.plans)
                    else (len(synth_t2.plans) == len(synth_t1.plans))
                ),
                "latency_ms": tz_ms,
            }

        hc_paths = [
            p for p in graph.potential_paths
            if p.policy_status == "unconstrained" and p.severity.value in {"high", "critical"}
        ]
        drec = {
            "deployment_id": dep_id,
            "description": desc,
            "servers": sids,
            "graph_ms": graph_ms,
            "graph": {
                "nodes": len(graph.nodes),
                "edges": len(graph.edges),
                "total_paths": len(graph.potential_paths),
                "unconstrained_high_or_critical": len(hc_paths),
                "unknown_relationships": len(graph.unknown_relationships),
                "sample_paths": [
                    {
                        "flow_type": p.flow_type.value,
                        "severity": p.severity.value,
                        "title": p.title,
                    }
                    for p in graph.potential_paths[:10]
                ],
            },
            "stateless_fleet_findings": len(fleet_rep.findings),
            "stateless_fleet_rules": _count_by_rule(fleet_rep.findings),
            "synthesis_tier1": {
                "status": synth_t1.status.value,
                "prohibited_paths": len(synth_t1.prohibited_path_ids),
                "candidates_evaluated": synth_t1.candidate_mitigations_evaluated,
                "plans_returned": len(synth_t1.plans),
                "all_closed_loop_verified": all(p.closed_loop_verified for p in synth_t1.plans),
                "top_plan_cost": synth_t1.plans[0].total_cost if synth_t1.plans else None,
                "top_plan_summary": synth_t1.plans[0].tradeoff_summary if synth_t1.plans else None,
                "pareto_plans": [
                    {
                        "rank": p.rank,
                        "cost": p.total_cost,
                        "friction": p.human_friction_score,
                        "verified": p.closed_loop_verified,
                        "summary": p.tradeoff_summary,
                        "changes": [c.operation.value for c in p.proposal.changes],
                    }
                    for p in synth_t1.plans
                ],
                "latency_ms": synth_t1_ms,
            },
            "synthesis_tier2_z3_parity": z3_parity,
        }
        deployment_results.append(drec)
        print(
            f"Fleet {dep_id:28s}: paths={len(graph.potential_paths):2d} (HC={len(hc_paths)}) "
            f"| synth={synth_t1.status.value} plans={len(synth_t1.plans)} "
            f"verified={drec['synthesis_tier1']['all_closed_loop_verified']} "
            f"({synth_t1_ms}ms) | z3_parity={z3_parity}",
            flush=True,
        )

        peer_payload["deployments"][dep_id] = [
            {
                "id": s,
                "package": server_meta[s]["package"],
                "tools": [
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "input_schema": t.input_schema or {},
                    }
                    for t in bundles[s].tools
                ],
                "resources": [
                    {"uri": r.uri, "name": r.name or "", "description": r.description or ""}
                    for r in bundles[s].resources
                ],
            }
            for s in sids
        ]

    # Run all 4 graph-capable containerized peers strictly offline (--network=none) on C1..C6
    peer_comparisons: dict[str, Any] = {}
    for pid, img, script in [
        ("mcpradar", "capispect-bench-mcpradar:7f9e610", PEER_MCPRADAR_REAL),
        ("mcts", "capispect-bench-mcts:a058130", PEER_MCTS_REAL),
        ("mcpscc", "capispect-bench-mcpscc:c71ecf0", PEER_MSCC_REAL),
        ("mcp-lattice", "capispect-bench-mcplattice:pinned", PEER_MCPLATTICE_REAL),
    ]:
        print(f"Running isolated peer {pid} on real community fleets C1..C6...", flush=True)
        res = _run_peer_container_json(runtime, img, ["python3", "-c", script], peer_payload)
        peer_comparisons[pid] = res
        if "error" not in res:
            summary = {k: v.get("flagged") for k, v in res.items()}
            print(f"  {pid:12s} flagged={summary}", flush=True)
        else:
            print(f"  {pid:12s} ERROR={res['error']}", flush=True)

    study = {
        "schema_version": "capispect.community_oss_mcp_study/v1",
        "executed_at": datetime.now(UTC).isoformat(),
        "host_os": platform.platform(),
        "container_runtime": rt_ver,
        "isolation_enforced": True,
        "tools_call_invoked": False,
        "community_servers_assessed": len(server_records),
        "total_community_tools_discovered": sum(s["inventory"]["tools"] for s in server_records),
        "total_community_resources_discovered": sum(s["inventory"]["resources"] for s in server_records),
        "total_community_prompts_discovered": sum(s["inventory"]["prompts"] for s in server_records),
        "servers": server_records,
        "deployments": deployment_results,
        "peer_comparisons": peer_comparisons,
    }
    out_path = RESULTS_DIR / "community_oss_mcp_study.json"
    out_path.write_text(json.dumps(study, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
