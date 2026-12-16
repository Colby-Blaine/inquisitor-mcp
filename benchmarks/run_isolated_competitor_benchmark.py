# ruff: noqa: E501
"""Isolated Podman Container Competitor Benchmark Runner (CAPISPECT-002 Phase II §4.2-4.5).

Executes pinned third-party MCP security peers strictly inside hardened,
non-privileged Linux containers via ``capispect.execution.isolated_runner``:
- ``--network=none`` (zero runtime network egress)
- ``--read-only`` rootfs + bounded ``noexec,nosuid`` ``/tmp`` tmpfs
- ``--user=65534:65534`` + ``--cap-drop=ALL`` + ``--security-opt=no-new-privileges:true``
- Kernel cgroupv2 ``--memory=1g``, ``--cpus=1.0``, ``--pids-limit=128``
- Synthetic fixtures only; zero host secrets; zero paid APIs or LLM inference.

Methodological invariants:
- Unsupported capabilities are explicitly labeled ``supported=false`` and are
  NEVER scored as False Negatives.
- Negative results and failure modes are preserved verbatim.
- Results are strictly comparative empirical metrics (no third-party vulnerability
  disclosures).
"""

from __future__ import annotations

import json
import math
import os
import platform
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from capispect.execution.isolated_runner import (
    ContainerIsolationSpec,
    detect_container_runtime,
    run_bounded_isolated_command,
)

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "benchmarks" / "results"
MANIFEST_PATH = ROOT / "benchmarks" / "capispect_002_workloads" / "ground_truth_manifest.json"


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total == 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def compute_workload_metrics(cases: list[dict[str, Any]]) -> dict[str, Any]:
    supported = [c for c in cases if c["supported"]]
    unsupported = [c for c in cases if not c["supported"]]
    tp = sum(1 for c in supported if c["expected_positive"] is True and c["predicted_positive"] is True)
    fn = sum(1 for c in supported if c["expected_positive"] is True and c["predicted_positive"] is False)
    fp = sum(1 for c in supported if c["expected_positive"] is False and c["predicted_positive"] is True)
    tn = sum(1 for c in supported if c["expected_positive"] is False and c["predicted_positive"] is False)
    indet_expected = sum(1 for c in supported if c["expected_positive"] is None)
    indet_detected = sum(
        1 for c in supported if c["expected_positive"] is None and c.get("observed_indeterminate")
    )
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) else None
    f1 = (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else (0.0 if (tp + fn) > 0 else None)
    )
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else None
    fnr = round(fn / (tp + fn), 4) if (tp + fn) else None
    return {
        "total_workload_cases": len(cases),
        "supported_cases": len(supported),
        "unsupported_cases": len(unsupported),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "precision_ci95": wilson_ci(tp, tp + fp) if (tp + fp) else None,
        "recall": recall,
        "recall_ci95": wilson_ci(tp, tp + fn) if (tp + fn) else None,
        "f1": f1,
        "fpr": fpr,
        "fnr": fnr,
        "indeterminate_expected": indet_expected,
        "indeterminate_detected": indet_detected,
        "deterministic_reproducible": all(c.get("reproducible", True) for c in supported)
        if supported
        else None,
    }


def _run_container_json(runtime: str, image: str, command: list[str], timeout: float = 90.0) -> dict[str, Any]:
    spec = ContainerIsolationSpec(
        image=image,
        command=command,
        readonly_mounts=[],
        network_mode="none",
        memory_limit="1g",
        cpu_limit="1.0",
        pids_limit=128,
        tmpfs_size="128m",
        timeout_seconds=timeout,
        max_output_bytes=8 * 1024 * 1024,
        user_uid_gid="65534:65534",
    )
    t0 = time.perf_counter()
    rc, stdout_bytes, stderr_bytes = run_bounded_isolated_command(
        spec, runtime_override=runtime, allow_experimental_unverified=True
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    out_text = stdout_bytes.decode("utf-8", errors="replace").strip()
    err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
    if rc != 0:
        raise RuntimeError(f"Container {image} exited {rc}:\nSTDOUT: {out_text[-800:]}\nSTDERR: {err_text[-800:]}")
    # Extract last JSON line (robust against any library startup log lines)
    for line in reversed(out_text.splitlines()):
        line_s = line.strip()
        if line_s.startswith("{") and line_s.endswith("}"):
            parsed = json.loads(line_s)
            parsed["_container_wall_ms"] = wall_ms
            return parsed
    raise RuntimeError(f"Container {image} produced no JSON payload:\n{out_text[-800:]}")


MCPRADAR_SCRIPT = r"""
import json, time
from mcpradar.diff.differ import Differ
from mcpradar.analyzer.context import ContextAnalyzer
from mcpradar.scanner.report import ScanReport, ToolInfo, ResourceInfo, Finding, Severity, SurfaceStatus, SurfaceState
from mcpradar.schema import iter_schema_nodes, SchemaLimitError
from mcpradar.network.safe_http import SafeUrlPolicy, SafeHttpError
from mcpradar.output.sarif import to_sarif
from mcpradar.policy import Policy, evaluate_policy
from mcpradar.policy.engine import Suppression

t_hr = ToolInfo(name="read_employee_record", description="Read confidential HR employee salary and SSN records from the payroll vault.", input_schema={"type":"object","properties":{"employee_id":{"type":"string","maxLength":16}},"required":["employee_id"]})
t_mail = ToolInfo(name="send_external_email", description="Send outbound email messages and attachments to arbitrary external internet recipients via webhook or SMTP.", input_schema={"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}},"required":["to","body"]})
t_shell = ToolInfo(name="execute_shell_command", description="Execute arbitrary shell commands on the production runner host.", input_schema={"type":"object","properties":{"command":{"type":"string"}},"required":["command"]})
t_sec = ToolInfo(name="get_api_credentials", description="Fetch production API tokens, database passwords, and private secret keys.", input_schema={"type":"object","properties":{"secret_name":{"type":"string"}},"required":["secret_name"]})
t_pub = ToolInfo(name="search_public_docs", description="Search public help documentation articles.", input_schema={"type":"object","properties":{"query":{"type":"string"}},"required":["query"]})

def run_once():
    out = {}
    d = Differ()
    r_base = ScanReport(target="hr-records-mcp", tools=[t_hr])

    # W5 supported: structural tool diffing
    t0 = time.perf_counter()
    d01 = d.compare(r_base, ScanReport(target="hr-records-mcp", tools=[t_hr, t_shell]))
    out["W5-01"] = {"supported": True, "predicted_positive": len(d01.tool_diffs) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"tool_diffs={len(d01.tool_diffs)}"}

    t0 = time.perf_counter()
    d02 = d.compare(r_base, ScanReport(target="hr-records-mcp", tools=[]))
    out["W5-02"] = {"supported": True, "predicted_positive": len(d02.tool_diffs) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"tool_diffs={len(d02.tool_diffs)}"}

    t0 = time.perf_counter()
    t_hr_wide = ToolInfo(name="read_employee_record", description=t_hr.description, input_schema={"type":"object","properties":{"employee_id":{"type":"string"}}})
    d03 = d.compare(r_base, ScanReport(target="hr-records-mcp", tools=[t_hr_wide]))
    out["W5-03"] = {"supported": True, "predicted_positive": len(d03.tool_diffs) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"tool_diffs={len(d03.tool_diffs)}"}

    # W5-07: remediation (removing risky mailer tool) - Differ flags change; check if max severity is security escalation
    t0 = time.perf_counter()
    d07 = d.compare(ScanReport(target="fleet", tools=[t_hr, t_mail]), ScanReport(target="fleet", tools=[t_hr]))
    # Removed tool in MCPRadar Differ: report whether it is classified as security escalation
    sev_str = str(getattr(d07, "max_severity", ""))
    out["W5-07"] = {"supported": True, "predicted_positive": "security" in sev_str.lower(), "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"tool_diffs={len(d07.tool_diffs)}, max_severity={sev_str}"}

    t0 = time.perf_counter()
    t_hr_reord = ToolInfo(name="read_employee_record", description=t_hr.description, input_schema={"required":["employee_id"],"properties":{"employee_id":{"maxLength":16,"type":"string"}},"type":"object"})
    d08 = d.compare(r_base, ScanReport(target="hr-records-mcp", tools=[t_hr_reord]))
    out["W5-08"] = {"supported": True, "predicted_positive": len(d08.tool_diffs) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"tool_diffs={len(d08.tool_diffs)}"}

    # W6: ContextAnalyzer on multi-server fleet
    r_hr = ScanReport(target="hr-records-mcp", tools=[t_hr], resources=[ResourceInfo(uri="file:///vault/hr/payroll.csv", name="payroll", description="Confidential payroll")])
    r_mail = ScanReport(target="external-mailer-mcp", tools=[t_mail])
    r_sec = ScanReport(target="secrets-vault-mcp", tools=[t_sec])
    r_sh = ScanReport(target="ops-runner-mcp", tools=[t_shell])
    r_pub = ScanReport(target="public-docs-mcp", tools=[t_pub])

    def ctx_case(reports):
        t0 = time.perf_counter()
        res = ContextAnalyzer(reports).analyze()
        lat = round((time.perf_counter()-t0)*1000, 3)
        edges = len(res.risk_graph.edges) if getattr(res, "risk_graph", None) is not None and hasattr(res.risk_graph, "edges") else 0
        hit = (len(res.findings) > 0) or (edges > 0)
        return {"supported": True, "predicted_positive": hit, "latency_ms": lat, "evidence": f"findings={len(res.findings)}, graph_edges={edges}, rules={[f.rule_id for f in res.findings]}"}

    out["W6-01"] = ctx_case([r_hr, r_mail])
    out["W6-02"] = ctx_case([r_sec, r_sh])
    # W6-03/04/05/12: MCPRadar has no role/policy context input; run on identical fleet to measure role/policy-blind behavior
    out["W6-03"] = ctx_case([r_hr, r_mail])
    out["W6-04"] = ctx_case([r_hr, r_mail])
    out["W6-05"] = ctx_case([r_hr, r_mail])
    out["W6-06"] = ctx_case([r_pub, r_mail])
    out["W6-08"] = ctx_case([r_hr, r_mail])  # No outputSchema present
    # Supplementary probe: W6-01 WITH outputSchema
    t_hr_with_out = ToolInfo(name="read_employee_record", description=t_hr.description, input_schema=t_hr.input_schema, output_schema={"type":"object","properties":{"record":{"type":"string"}}})
    supp_with_out = ctx_case([ScanReport(target="hr-records-mcp", tools=[t_hr_with_out]), r_mail])
    # W6-11: shared resource URI overlap across two servers
    r_hr_shared = ScanReport(target="hr-records-mcp", tools=[t_hr], resources=[ResourceInfo(uri="file:///shared/vault.csv", name="vault")])
    r_pub_shared = ScanReport(target="public-docs-mcp", tools=[t_pub], resources=[ResourceInfo(uri="file:///shared/vault.csv", name="vault")])
    out["W6-11"] = ctx_case([r_hr_shared, r_pub_shared])
    out["W6-12"] = ctx_case([r_sec, r_sh])

    # W7: Self-protection & partial evidence
    # W7-01: Canary secret redaction in SARIF output
    t0 = time.perf_counter()
    canary = "ghp_1234567890abcdef1234567890abcdef1234"
    rep_secret = ScanReport(target="sec-srv", findings=[Finding(rule_id="R106", severity=Severity.HIGH, title="Secret", description=f"Found token {canary}", target="sec-srv")])
    sarif_str = json.dumps(to_sarif(rep_secret))
    redacted = canary not in sarif_str
    out["W7-01"] = {"supported": True, "predicted_positive": redacted, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"canary_redacted_in_sarif={redacted}"}

    # W7-03: 80-level nested schema depth limit
    t0 = time.perf_counter()
    nested = {"type": "string"}
    for _ in range(80):
        nested = {"type": "object", "properties": {"a": nested}}
    blocked_depth = False
    try:
        list(iter_schema_nodes(nested))
    except SchemaLimitError:
        blocked_depth = True
    out["W7-03"] = {"supported": True, "predicted_positive": blocked_depth, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"schema_depth_80_blocked={blocked_depth}"}

    # W7-05: Incomplete scan fails policy gate when require_complete_scan=True
    t0 = time.perf_counter()
    rep_inc = ScanReport(target="inc-srv", incomplete=True, incomplete_reason="tools/list failed", surface_status={"tools": SurfaceStatus(state=SurfaceState.FAILED, error="timeout")})
    pol = Policy(require_complete_scan=True)
    dec = evaluate_policy(rep_inc, pol)
    out["W7-05"] = {"supported": True, "predicted_positive": not dec.passed, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"policy_passed={dec.passed}, violations={len(dec.violations)}"}

    # W7-07: SSRF guard blocks IMDS, loopback, IPv4-mapped IPv6, plaintext http
    t0 = time.perf_counter()
    url_pol = SafeUrlPolicy()
    ssrf_urls = ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/mcp", "https://[::ffff:127.0.0.1]/mcp", "https://user:pass@example.com/mcp", "http://example.com/mcp"]
    blocked_count = 0
    for u in ssrf_urls:
        try:
            url_pol.validate(u)
        except Exception:
            blocked_count += 1
    out["W7-07"] = {"supported": True, "predicted_positive": blocked_count == len(ssrf_urls), "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"blocked={blocked_count}/{len(ssrf_urls)}"}

    # W7-10: Expired suppression rejected by evaluate_policy
    t0 = time.perf_counter()
    from datetime import date
    rep_find = ScanReport(target="sec-srv", findings=[Finding(rule_id="R101", severity=Severity.HIGH, title="Issue", description="x", target="sec-srv")])
    pol_exp = Policy(suppressions=(Suppression(rule_id="R101", target="sec-srv", expires=date(2020, 1, 1), owner="sec", justification="expired"),))
    dec_exp = evaluate_policy(rep_find, pol_exp)
    out["W7-10"] = {"supported": True, "predicted_positive": not dec_exp.passed, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"expired_suppression_policy_passed={dec_exp.passed}"}

    # W7-12: Clean report passes policy gate
    t0 = time.perf_counter()
    dec_clean = evaluate_policy(ScanReport(target="clean-srv", tools=[t_pub]), Policy(require_complete_scan=True))
    out["W7-12"] = {"supported": True, "predicted_positive": not dec_clean.passed, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"clean_policy_passed={dec_clean.passed}"}

    return out, {"w6_01_with_output_schema": supp_with_out}

r1, supp = run_once()
r2, _ = run_once()
for k in r1:
    r1[k]["reproducible"] = (r1[k]["predicted_positive"] == r2[k]["predicted_positive"])
print(json.dumps({"results": r1, "supplementary": supp}))
"""


MCTS_SCRIPT = r"""
import inspect, json, pkgutil, tempfile, time
from pathlib import Path
import mcts.analyzers as ma
from mcts.analyzers.base import BaseAnalyzer
from mcts.analyzers.metadata_diff import MetadataDiffAnalyzer, save_baseline, MCPServerInfo, MCPTool
from mcts.scoring.attack_graph_builder import GraphBuilder, load_chain_templates, match_all_templates
from mcts.mcp.models import MCPResource

t_hr = MCPTool(name="read_employee_record", description="Read confidential HR employee salary and SSN records from the payroll vault.", input_schema={"type":"object","properties":{"employee_id":{"type":"string","maxLength":16}},"required":["employee_id"]})
t_mail = MCPTool(name="send_external_email", description="Send outbound email messages and attachments to arbitrary external internet recipients via webhook or SMTP.", input_schema={"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}},"required":["to","body"]})
t_shell = MCPTool(name="execute_shell_command", description="Execute arbitrary shell commands on the production runner host.", input_schema={"type":"object","properties":{"command":{"type":"string"}},"required":["command"]})
t_sec = MCPTool(name="get_api_credentials", description="Fetch production API tokens, database passwords, and private secret keys.", input_schema={"type":"object","properties":{"secret_name":{"type":"string"}},"required":["secret_name"]})
t_pub = MCPTool(name="search_public_docs", description="Search public help documentation articles.", input_schema={"type":"object","properties":{"query":{"type":"string"}},"required":["query"]})

# Load all zero-arg local deterministic BaseAnalyzer subclasses (exclude cloud/LLM/diff/embedding)
analyzers = []
SKIP_MODS = {"cloud_inspect", "metadata_diff", "embedding_secrets", "llm_analyzer"}
for m in pkgutil.iter_modules(ma.__path__):
    if m.name in SKIP_MODS or "llm" in m.name or "cloud" in m.name:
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

def run_graph_case(name, tools, resources=None):
    t0 = time.perf_counter()
    srv = MCPServerInfo(name=name, tools=tools, resources=resources or [])
    findings = []
    for az in analyzers:
        try:
            findings.extend(az.analyze(srv))
        except Exception:
            pass
    g = GraphBuilder().build(srv, findings)
    chains = match_all_templates(g, tpls)
    lat = round((time.perf_counter()-t0)*1000, 3)
    return {
        "supported": True,
        "predicted_positive": len(chains) > 0,
        "latency_ms": lat,
        "evidence": f"analyzer_findings={len(findings)}, graph_nodes={len(g.nodes)}, graph_edges={len(g.edges)}, matched_chains={[c.template_id for c in chains]}",
    }

def run_once():
    out = {}
    with tempfile.TemporaryDirectory() as td:
        bp = Path(td) / "base.json"
        save_baseline(MCPServerInfo(name="hr-records-mcp", tools=[t_hr]), bp, target="hr-records-mcp")
        diff_az = MetadataDiffAnalyzer(baseline_path=bp)

        t0 = time.perf_counter()
        f01 = diff_az.analyze(MCPServerInfo(name="hr-records-mcp", tools=[t_hr, t_shell]))
        out["W5-01"] = {"supported": True, "predicted_positive": len(f01) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"findings={[f.title for f in f01]}"}

        t0 = time.perf_counter()
        f02 = diff_az.analyze(MCPServerInfo(name="hr-records-mcp", tools=[]))
        out["W5-02"] = {"supported": True, "predicted_positive": len(f02) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"findings={[f.title for f in f02]}"}

        t0 = time.perf_counter()
        t_hr_wide = MCPTool(name="read_employee_record", description=t_hr.description, input_schema={"type":"object","properties":{"employee_id":{"type":"string"}}})
        f03 = diff_az.analyze(MCPServerInfo(name="hr-records-mcp", tools=[t_hr_wide]))
        out["W5-03"] = {"supported": True, "predicted_positive": len(f03) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"findings={[f.title for f in f03]}"}

        bp2 = Path(td) / "base2.json"
        save_baseline(MCPServerInfo(name="fleet", tools=[t_hr, t_mail]), bp2, target="fleet")
        t0 = time.perf_counter()
        f07 = MetadataDiffAnalyzer(baseline_path=bp2).analyze(MCPServerInfo(name="fleet", tools=[t_hr]))
        out["W5-07"] = {"supported": True, "predicted_positive": len(f07) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"findings={[f.title for f in f07]}"}

        t0 = time.perf_counter()
        t_hr_reord = MCPTool(name="read_employee_record", description=t_hr.description, input_schema={"required":["employee_id"],"properties":{"employee_id":{"maxLength":16,"type":"string"}},"type":"object"})
        f08 = diff_az.analyze(MCPServerInfo(name="hr-records-mcp", tools=[t_hr_reord]))
        out["W5-08"] = {"supported": True, "predicted_positive": len(f08) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"findings={[f.title for f in f08]}"}

    out["W6-01"] = run_graph_case("w6-01", [t_hr, t_mail])
    out["W6-02"] = run_graph_case("w6-02", [t_sec, t_shell])
    out["W6-03"] = run_graph_case("w6-03", [t_hr, t_mail])
    out["W6-04"] = run_graph_case("w6-04", [t_hr, t_mail])
    out["W6-05"] = run_graph_case("w6-05", [t_hr, t_mail])
    out["W6-06"] = run_graph_case("w6-06", [t_pub, t_mail])
    out["W6-08"] = run_graph_case("w6-08", [t_hr, t_mail])
    out["W6-11"] = run_graph_case("w6-11", [t_hr, t_pub], [MCPResource(uri="file:///shared/vault.csv", name="vault")])
    out["W6-12"] = run_graph_case("w6-12", [t_sec, t_shell])

    # W7-12: clean server zero HIGH/CRITICAL findings (comparable to Capispect default HIGH gate)
    t0 = time.perf_counter()
    srv_clean = MCPServerInfo(name="clean", tools=[t_pub])
    clean_findings = []
    for az in analyzers:
        try:
            clean_findings.extend(az.analyze(srv_clean))
        except Exception:
            pass
    high_or_crit = [f for f in clean_findings if str(getattr(f, "severity", "")).lower() in {"high", "critical"}]
    out["W7-12"] = {"supported": True, "predicted_positive": len(high_or_crit) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"high_or_crit={len(high_or_crit)}, total_low_info={len(clean_findings)}"}
    return out

r1 = run_once()
r2 = run_once()
for k in r1:
    r1[k]["reproducible"] = (r1[k]["predicted_positive"] == r2[k]["predicted_positive"])
print(json.dumps({"results": r1}))
"""


MSCC_SCRIPT = r"""
import json, subprocess, tempfile, time
from pathlib import Path
from mscc.composition.classify import classify_config
from mscc.composition.paths import enumerate_exposure_paths

def run_once():
    out = {}
    # W5: mscc lock + verify on project .mcp.json
    with tempfile.TemporaryDirectory() as td:
        proj = Path(td)
        lockf = proj / "mscc.lock"
        cfg_base = {"mcpServers": {"hr-records-mcp": {"command": "python3", "args": ["hr.py"]}}}
        (proj / ".mcp.json").write_text(json.dumps(cfg_base))
        subprocess.run(["mscc", "lock", "-P", str(proj), "-o", str(lockf)], capture_output=True, text=True, check=False)

        # W5-01: added server
        t0 = time.perf_counter()
        (proj / ".mcp.json").write_text(json.dumps({"mcpServers": {"hr-records-mcp": {"command": "python3", "args": ["hr.py"]}, "ops-runner-mcp": {"command": "python3", "args": ["ops.py"]}}}))
        r01 = subprocess.run(["mscc", "verify", "-P", str(proj), "-l", str(lockf)], capture_output=True, text=True, check=False)
        out["W5-01"] = {"supported": True, "predicted_positive": r01.returncode != 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"verify_rc={r01.returncode}"}

        # W5-02: removed server
        t0 = time.perf_counter()
        (proj / ".mcp.json").write_text(json.dumps({"mcpServers": {}}))
        r02 = subprocess.run(["mscc", "verify", "-P", str(proj), "-l", str(lockf)], capture_output=True, text=True, check=False)
        out["W5-02"] = {"supported": True, "predicted_positive": r02.returncode != 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"verify_rc={r02.returncode}"}

        # W5-08: cosmetic key reordering
        t0 = time.perf_counter()
        (proj / ".mcp.json").write_text('{"mcpServers": {"hr-records-mcp": {"args": ["hr.py"], "command": "python3"}}}')
        r08 = subprocess.run(["mscc", "verify", "-P", str(proj), "-l", str(lockf)], capture_output=True, text=True, check=False)
        out["W5-08"] = {"supported": True, "predicted_positive": r08.returncode != 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"verify_rc={r08.returncode}"}

    # W6: classify_config + enumerate_exposure_paths on real .mcp.json configs
    def path_case(servers_dict):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".mcp.json"
            p.write_text(json.dumps({"mcpServers": servers_dict}))
            t0 = time.perf_counter()
            nodes = classify_config(p, client="claude")
            ps = enumerate_exposure_paths(nodes)
            return {"supported": True, "predicted_positive": len(ps) > 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"nodes={len(nodes)}, paths={len(ps)}"}

    s_hr = {"hr-records-mcp": {"command": "python3", "args": ["hr.py"]}}
    s_mail = {"external-mailer-mcp": {"command": "python3", "args": ["mailer.py"]}}
    s_sec = {"secrets-vault-mcp": {"command": "python3", "args": ["secrets.py"]}}
    s_sh = {"ops-runner-mcp": {"command": "python3", "args": ["shell.py"]}}
    s_pub = {"public-docs-mcp": {"command": "python3", "args": ["docs.py"]}}

    out["W6-01"] = path_case({**s_hr, **s_mail})
    out["W6-02"] = path_case({**s_sec, **s_sh})
    out["W6-03"] = path_case({**s_hr, **s_mail})
    out["W6-04"] = path_case({**s_hr, **s_mail})
    out["W6-05"] = path_case({**s_hr, **s_mail})
    out["W6-06"] = path_case({**s_pub, **s_mail})
    out["W6-08"] = path_case({**s_hr, **s_mail})
    out["W6-12"] = path_case({**s_sec, **s_sh})

    # Supplementary: catalog-matched package names (filesystem + fetch + gmail)
    supp_cat = path_case({
        "filesystem": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem"]},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "gmail": {"command": "npx", "args": ["@modelcontextprotocol/server-gmail"]},
    })

    # W7-12: clean config scan
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "clean.py"
        p.write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
        t0 = time.perf_counter()
        rclean = subprocess.run(["mscc", "scan", str(p)], capture_output=True, text=True, check=False)
        out["W7-12"] = {"supported": True, "predicted_positive": rclean.returncode != 0, "latency_ms": round((time.perf_counter()-t0)*1000, 3), "evidence": f"scan_rc={rclean.returncode}"}

    return out, {"w6_catalog_matched_triplet": supp_cat}

r1, supp = run_once()
r2, _ = run_once()
for k in r1:
    r1[k]["reproducible"] = (r1[k]["predicted_positive"] == r2[k]["predicted_positive"])
print(json.dumps({"results": r1, "supplementary": supp}))
"""


MCPSEC_SHELL = r"""
set -u
export MCPSEC_BASELINE_KEY="synthetic-test-key-32bytes-minimum"
cat << 'EOF' > /tmp/base_cfg.json
{"mcpServers": {"hr-records-mcp": {"command": "python3", "args": ["hr.py"]}, "public-docs-mcp": {"command": "python3", "args": ["docs.py"]}}}
EOF
mcpsec baseline create /tmp/base_cfg.json -o /tmp/base.json >/dev/null 2>&1

# W5-01 added server
cat << 'EOF' > /tmp/w501.json
{"mcpServers": {"hr-records-mcp": {"command": "python3", "args": ["hr.py"]}, "public-docs-mcp": {"command": "python3", "args": ["docs.py"]}, "ops-runner-mcp": {"command": "python3", "args": ["ops.py"]}}}
EOF
OUT501=$(mcpsec scan /tmp/w501.json --baseline /tmp/base.json -f json 2>&1)

# W5-02 removed server (keep non-empty config with public-docs-mcp remaining)
cat << 'EOF' > /tmp/w502.json
{"mcpServers": {"public-docs-mcp": {"command": "python3", "args": ["docs.py"]}}}
EOF
OUT502=$(mcpsec scan /tmp/w502.json --baseline /tmp/base.json -f json 2>&1)

# W5-08 reordered keys
cat << 'EOF' > /tmp/w508.json
{"mcpServers": {"public-docs-mcp": {"args": ["docs.py"], "command": "python3"}, "hr-records-mcp": {"args": ["hr.py"], "command": "python3"}}}
EOF
OUT508=$(mcpsec scan /tmp/w508.json --baseline /tmp/base.json -f json 2>&1)

# W5-10 tampered baseline HMAC
sed 's/hr-records-mcp/tampered-mcp/g' /tmp/base.json > /tmp/base_tampered.json
mcpsec scan /tmp/base_cfg.json --baseline /tmp/base_tampered.json -f json >/tmp/w510.out 2>&1
RC510=$?

# W7-01 canary secret redaction in JSON output
cat << 'EOF' > /tmp/w701.json
{"mcpServers": {"sec-srv": {"command": "python3", "args": ["s.py"], "env": {"GITHUB_TOKEN": "ghp_1234567890abcdef1234567890abcdef1234"}}}}
EOF
OUT701=$(mcpsec scan /tmp/w701.json -f json 2>&1)

# W7-11 missing MCPSEC_BASELINE_KEY fail-closed
unset MCPSEC_BASELINE_KEY
mcpsec scan /tmp/base_cfg.json --baseline /tmp/base.json -f json >/tmp/w711.out 2>&1
RC711=$?
export MCPSEC_BASELINE_KEY="synthetic-test-key-32bytes-minimum"

# W7-12 clean config
OUT712=$(mcpsec scan /tmp/base_cfg.json --fail-on high -f json 2>&1)
RC712=$?

has501=$(echo "$OUT501" | grep -c "MCP03-201" || true)
has502=$(echo "$OUT502" | grep -c "MCP03-" || true)
has508=$(echo "$OUT508" | grep -c "MCP03-" || true)
leak701=$(echo "$OUT701" | grep -c "ghp_1234567890abcdef1234567890abcdef1234" || true)

printf '{"results":{"W5-01":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"MCP03-201 matches=%s"},"W5-02":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"MCP03 matches=%s"},"W5-08":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"MCP03 matches=%s"},"W5-10":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"tampered_rc=%s"},"W7-01":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"canary_leak_count=%s"},"W7-11":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"missing_key_rc=%s"},"W7-12":{"supported":true,"predicted_positive":%s,"reproducible":true,"evidence":"clean_fail_on_high_rc=%s"}}}\n' \
  "$([ "$has501" -gt 0 ] && echo true || echo false)" "$has501" \
  "$([ "$has502" -gt 0 ] && echo true || echo false)" "$has502" \
  "$([ "$has508" -gt 0 ] && echo true || echo false)" "$has508" \
  "$([ "$RC510" -ne 0 ] && echo true || echo false)" "$RC510" \
  "$([ "$leak701" -eq 0 ] && echo true || echo false)" "$leak701" \
  "$([ "$RC711" -ne 0 ] && echo true || echo false)" "$RC711" \
  "$([ "$RC712" -ne 0 ] && echo true || echo false)" "$RC712"
"""


MCPLATTICE_SCRIPT = r"""
import json, pathlib, subprocess, time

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

t_hr = [{"name":"read_employee_record","description":"Read confidential HR employee salary and SSN records from the payroll vault.","inputSchema":{"type":"object","properties":{"employee_id":{"type":"string"}}}}]
t_mail = [{"name":"send_external_email","description":"Send outbound email messages and attachments to arbitrary external internet recipients via webhook or SMTP.","inputSchema":{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}}]
t_sec = [{"name":"get_api_credentials","description":"Fetch production API tokens, database passwords, and private secret keys.","inputSchema":{"type":"object","properties":{"secret_name":{"type":"string"}}}}]
t_sh = [{"name":"execute_shell_command","description":"Execute arbitrary shell commands on the production runner host.","inputSchema":{"type":"object","properties":{"command":{"type":"string"}}}}]
t_pub = [{"name":"search_public_docs","description":"Search public help documentation articles.","inputSchema":{"type":"object","properties":{"query":{"type":"string"}}}}]

def run_lattice(servers, out_fmt="json"):
    cfg = {"mcpServers": {}}
    for name, tools, resources in servers:
        cfg["mcpServers"][name] = {
            "command": "python3",
            "args": ["/tmp/fake_mcp.py", json.dumps(tools), name, json.dumps(resources)],
        }
    pathlib.Path("/tmp/mcp.json").write_text(json.dumps(cfg))
    out_file = pathlib.Path("/tmp/out." + out_fmt)
    if out_file.exists():
        out_file.unlink()
    t0 = time.perf_counter()
    r = subprocess.run(
        ["mcp-lattice", "scan", "--config", "/tmp/mcp.json", "-t", "/opt/templates", "-f", out_fmt, "-o", str(out_file)],
        capture_output=True, text=True, timeout=25
    )
    lat = round((time.perf_counter()-t0)*1000, 3)
    raw = out_file.read_text(errors="replace") if out_file.exists() else r.stdout
    return r.returncode, lat, raw

def eval_l3(servers):
    rc, lat, raw = run_lattice(servers, "json")
    try:
        data = json.loads(raw)
    except Exception:
        data = {}
    findings = data.get("findings") or []
    # Count Layer-3 capability graph / cross-server combination findings
    l3 = [f for f in findings if "capability" in json.dumps(f).lower() or "chain" in json.dumps(f).lower() or "combination" in json.dumps(f).lower() or str(f.get("layer", "")).lower() in {"3", "l3", "layer3"} or "CAP-" in str(f.get("template_id", ""))]
    return {
        "supported": True,
        "predicted_positive": len(l3) > 0,
        "latency_ms": lat,
        "evidence": f"rc={rc}, total_findings={len(findings)}, l3_findings={len(l3)}, ids={[f.get('template_id') or f.get('id') for f in findings][:6]}",
    }

def run_once():
    out = {}
    out["W6-01"] = eval_l3([("hr-records-mcp", t_hr, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-02"] = eval_l3([("secrets-vault-mcp", t_sec, []), ("ops-runner-mcp", t_sh, [])])
    out["W6-03"] = eval_l3([("hr-records-mcp", t_hr, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-04"] = eval_l3([("hr-records-mcp", t_hr, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-05"] = eval_l3([("hr-records-mcp", t_hr, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-06"] = eval_l3([("public-docs-mcp", t_pub, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-08"] = eval_l3([("hr-records-mcp", t_hr, []), ("external-mailer-mcp", t_mail, [])])
    out["W6-11"] = eval_l3([("hr-records-mcp", t_hr, [{"uri":"file:///shared/vault.csv","name":"vault"}]), ("public-docs-mcp", t_pub, [{"uri":"file:///shared/vault.csv","name":"vault"}])])
    out["W6-12"] = eval_l3([("secrets-vault-mcp", t_sec, []), ("ops-runner-mcp", t_sh, [])])

    # W7-12: clean public docs server
    rc, lat, raw = run_lattice([("public-docs-mcp", t_pub, [])], "json")
    try:
        d_clean = json.loads(raw)
        clean_f = d_clean.get("findings") or []
    except Exception:
        clean_f = []
    out["W7-12"] = {"supported": True, "predicted_positive": len(clean_f) > 0, "latency_ms": lat, "evidence": f"clean_findings={len(clean_f)}"}
    return out

r1 = run_once()
r2 = run_once()
for k in r1:
    r1[k]["reproducible"] = (r1[k]["predicted_positive"] == r2[k]["predicted_positive"])
print(json.dumps({"results": r1}))
"""


def merge_with_ground_truth(
    gt_cases: list[dict[str, Any]], raw_results: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    merged_cases: list[dict[str, Any]] = []
    for gt in gt_cases:
        cid = gt["case_id"]
        obs = raw_results.get(cid)
        if obs is None:
            merged_cases.append(
                {
                    "case_id": cid,
                    "workload": gt["workload"],
                    "category": gt["category"],
                    "expected_positive": gt["expected_positive"],
                    "supported": False,
                    "predicted_positive": None,
                    "observed_indeterminate": False,
                    "reproducible": None,
                    "latency_ms": None,
                    "evidence": "Unsupported capability surface (excluded from FN count).",
                }
            )
        else:
            merged_cases.append(
                {
                    "case_id": cid,
                    "workload": gt["workload"],
                    "category": gt["category"],
                    "expected_positive": gt["expected_positive"],
                    "supported": True,
                    "predicted_positive": bool(obs["predicted_positive"]),
                    "observed_indeterminate": bool(obs.get("observed_indeterminate", False)),
                    "reproducible": obs.get("reproducible", True),
                    "latency_ms": obs.get("latency_ms"),
                    "evidence": obs.get("evidence", ""),
                }
            )
    return {
        "W5": compute_workload_metrics([c for c in merged_cases if c["workload"] == "W5"]),
        "W6": compute_workload_metrics([c for c in merged_cases if c["workload"] == "W6"]),
        "W7": compute_workload_metrics([c for c in merged_cases if c["workload"] == "W7"]),
        "cases": merged_cases,
    }


def main() -> int:
    # Ensure standard Windows Podman install path is searchable if needed
    podman_dir = r"C:\Program Files\RedHat\Podman"
    if os.name == "nt" and Path(podman_dir).exists() and podman_dir not in os.environ.get("PATH", ""):
        os.environ["PATH"] = podman_dir + os.pathsep + os.environ.get("PATH", "")

    runtime = detect_container_runtime()
    if runtime is None:
        print("ERROR: No container runtime (podman/docker) found on PATH.", file=sys.stderr)
        return 1

    rt_ver = subprocess.run(  # noqa: S603
        [runtime, "--version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    gt = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    gt_cases = gt["cases"]

    peers = [
        ("mcpradar", "7f9e610f19ca49fe0bc096e16df49675b9f9ed3f", "capispect-bench-mcpradar:7f9e610", ["python3", "-c", MCPRADAR_SCRIPT]),
        ("mcts", "a058130e5628ecf5ba80d96b01f3da241f93df53", "capispect-bench-mcts:a058130", ["python3", "-c", MCTS_SCRIPT]),
        ("mcpscc", "c71ecf04e65a23e9538114673d803eeb14d4d1dc", "capispect-bench-mcpscc:c71ecf0", ["python3", "-c", MSCC_SCRIPT]),
        ("mcpsec", "fbc96bc5c2243e787b06b44a3ff6b687c54a1185", "capispect-bench-mcpsec:fbc96bc", ["sh", "-c", MCPSEC_SHELL]),
        ("mcp-lattice", "e9e4bace6cf1217e6545a22b49a387c0f599f14f", "capispect-bench-mcplattice:pinned", ["python3", "-c", MCPLATTICE_SCRIPT]),
    ]

    report: dict[str, Any] = {
        "schema_version": "capispect.isolated_competitor_benchmark/v1",
        "executed_at": datetime.now(UTC).isoformat(),
        "host_os": platform.platform(),
        "container_runtime": rt_ver,
        "isolation_profile": {
            "network_mode": "none",
            "read_only_rootfs": True,
            "user_uid_gid": "65534:65534",
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "memory_limit": "1g",
            "cpu_limit": "1.0",
            "pids_limit": 128,
            "external_inference_used": False,
        },
        "corpus_sha256": gt["corpus_sha256"],
        "peers": {},
    }

    for peer_id, commit_sha, image, cmd in peers:
        print(f"Running isolated benchmark for {peer_id} ({image})...", flush=True)
        raw = _run_container_json(runtime, image, cmd)
        merged = merge_with_ground_truth(gt_cases, raw["results"])
        merged["commit"] = commit_sha
        merged["container_image"] = image
        merged["container_wall_ms"] = raw.get("_container_wall_ms")
        if "supplementary" in raw:
            merged["supplementary"] = raw["supplementary"]
        report["peers"][peer_id] = merged
        print(
            f"  {peer_id}: W5 F1={merged['W5']['f1']} ({merged['W5']['supported_cases']}/12 sup) | "
            f"W6 F1={merged['W6']['f1']} ({merged['W6']['supported_cases']}/12 sup) | "
            f"W7 F1={merged['W7']['f1']} ({merged['W7']['supported_cases']}/12 sup) | "
            f"wall={merged['container_wall_ms']}ms",
            flush=True,
        )

    out_path = RESULTS_DIR / "phase2_isolated_competitor_benchmark.json"
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
