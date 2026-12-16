"""Live Linux container isolation verification suite (CAPISPECT-002 Section 5.4).

This module exercises ``capispect.execution.isolated_runner`` against an actual
local container runtime (Podman or Docker) with Linux cgroupv2 controllers
enabled. When no reachable container daemon or pinned Python image is available
(for example on standard CI runners without nested container support), tests
skip explicitly rather than fabricating verification results.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest

from capispect.cli.main import EXIT_OK
from capispect.cli.main import main as cli_main
from capispect.collectors.base import CollectorError
from capispect.collectors.mcp_discovery import discover_approved_target
from capispect.execution.isolated_runner import (
    ContainerIsolationSpec,
    ExecutionProfile,
    IsolationUnavailableError,
    detect_container_runtime,
    run_bounded_isolated_command,
    validate_isolation_spec,
)
from capispect.models.evidence import SurfaceStatus, TransportType
from capispect.models.policy import ApprovedTarget
from capispect.rules.registry import run_assessment

PINNED_PYTHON_IMAGE = (
    "docker.io/library/python@sha256:"
    "4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217"
)


def _live_runtime_or_skip() -> str:
    runtime = detect_container_runtime()
    if runtime is None:
        pytest.skip("No local container runtime (podman/docker) found on PATH.")
    try:
        info = subprocess.run(  # noqa: S603
            [runtime, "info", "--format", "{{.Host.CgroupControllers}}"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except OSError:
        pytest.skip("Container runtime executable could not be invoked.")
    if info.returncode != 0:
        pytest.skip(f"Container daemon is not reachable: {info.stderr.strip()}")
    controllers = info.stdout.strip()
    if not all(ctrl in controllers for ctrl in ("memory", "cpu", "pids")):
        pytest.skip(
            f"Container host lacks delegated cgroupv2 memory/cpu/pids controllers: {controllers!r}"
        )
    inspect = subprocess.run(  # noqa: S603
        [runtime, "image", "exists", PINNED_PYTHON_IMAGE],
        capture_output=True,
        timeout=10.0,
        check=False,
    )
    if inspect.returncode != 0:
        pytest.skip(f"Pinned verification image not present locally: {PINNED_PYTHON_IMAGE}")
    return runtime


def test_live_container_confinement_credentials_ro_network_and_cgroups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = _live_runtime_or_skip()
    fixture_file = tmp_path / "synthetic_fixture.txt"
    fixture_file.write_text("CAPISPECT_FIXTURE_CONTENT", encoding="utf-8")
    monkeypatch.setenv("CAPISPECT_HOST_CANARY_SECRET", "ghp_SYNTHETIC_CANARY_0123456789abcdef")

    probe_script = (
        "import json, os, pathlib, socket\n"
        "res = {}\n"
        "res['uid'] = os.getuid()\n"
        "res['gid'] = os.getgid()\n"
        "res['canary_present'] = 'CAPISPECT_HOST_CANARY_SECRET' in os.environ\n"
        "res['fixture_read'] = pathlib.Path('/fixtures/synthetic_fixture.txt').read_text()\n"
        "try:\n"
        "    pathlib.Path('/fixtures/tamper.txt').write_text('bad')\n"
        "    res['fixture_write_errno'] = 0\n"
        "except OSError as e:\n"
        "    res['fixture_write_errno'] = e.errno\n"
        "try:\n"
        "    pathlib.Path('/tamper_root.txt').write_text('bad')\n"
        "    res['rootfs_write_errno'] = 0\n"
        "except OSError as e:\n"
        "    res['rootfs_write_errno'] = e.errno\n"
        "pathlib.Path('/tmp/scratch.txt').write_text('ok')\n"
        "res['tmpfs_read'] = pathlib.Path('/tmp/scratch.txt').read_text()\n"
        "res['host_windows_visible'] = pathlib.Path('/mnt/c/Windows').exists()\n"
        "res['host_d_visible'] = pathlib.Path('/mnt/d').exists()\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 443), timeout=2)\n"
        "    res['net_errno'] = 0\n"
        "except OSError as e:\n"
        "    res['net_errno'] = e.errno\n"
        "for line in pathlib.Path('/proc/self/status').read_text().splitlines():\n"
        "    if line.startswith('CapEff:'):\n"
        "        res['cap_eff'] = line.split(':', 1)[1].strip()\n"
        "    if line.startswith('NoNewPrivs:'):\n"
        "        res['no_new_privs'] = line.split(':', 1)[1].strip()\n"
        "for fname in ('memory.max', 'cpu.max', 'pids.max'):\n"
        "    fp = pathlib.Path('/sys/fs/cgroup') / fname\n"
        "    res[fname] = fp.read_text().strip() if fp.exists() else None\n"
        "print(json.dumps(res))\n"
    )
    spec = ContainerIsolationSpec(
        image=PINNED_PYTHON_IMAGE,
        command=["python3", "-c", probe_script],
        readonly_mounts=[(tmp_path, "/fixtures")],
        memory_limit="128m",
        cpu_limit="0.5",
        pids_limit=32,
        timeout_seconds=25.0,
    )
    rc, stdout_bytes, stderr_bytes = run_bounded_isolated_command(
        spec, runtime_override=runtime, allow_experimental_unverified=True
    )
    assert rc == 0, f"Container probe failed: {stderr_bytes.decode(errors='replace')}"
    data = json.loads(stdout_bytes.decode("utf-8"))

    assert data["uid"] == 65534
    assert data["gid"] == 65534
    assert data["canary_present"] is False
    assert data["fixture_read"] == "CAPISPECT_FIXTURE_CONTENT"
    # Linux guest errno values (host Windows errno constants differ, e.g., WSAENETUNREACH=10051)
    assert data["fixture_write_errno"] == 30  # Linux EROFS
    assert data["rootfs_write_errno"] == 30  # Linux EROFS
    assert data["tmpfs_read"] == "ok"
    assert data["host_windows_visible"] is False
    assert data["host_d_visible"] is False
    assert data["net_errno"] == 101  # Linux ENETUNREACH
    assert data["cap_eff"] == "0000000000000000"
    assert data["no_new_privs"] == "1"
    assert data["memory.max"] == str(128 * 1024 * 1024)
    assert data["cpu.max"] == "50000 100000"
    assert data["pids.max"] == "32"


def test_live_container_enforces_memory_oom_and_pids_limits() -> None:
    runtime = _live_runtime_or_skip()

    oom_spec = ContainerIsolationSpec(
        image=PINNED_PYTHON_IMAGE,
        command=["python3", "-c", "buf = bytearray(160 * 1024 * 1024); print(len(buf))"],
        readonly_mounts=[],
        memory_limit="64m",
        timeout_seconds=15.0,
    )
    rc_oom, out_oom, _ = run_bounded_isolated_command(
        oom_spec, runtime_override=runtime, allow_experimental_unverified=True
    )
    # Kernel OOM-killer terminates container with SIGKILL (exit code 137)
    assert rc_oom == 137
    assert out_oom == b""

    pids_spec = ContainerIsolationSpec(
        image=PINNED_PYTHON_IMAGE,
        command=[
            "python3",
            "-c",
            (
                "import subprocess\n"
                "procs = []\n"
                "blocked = False\n"
                "try:\n"
                "    for _ in range(30):\n"
                "        procs.append(subprocess.Popen(['sleep', '10']))\n"
                "except OSError:\n"
                "    blocked = True\n"
                "finally:\n"
                "    for p in procs:\n"
                "        p.kill()\n"
                "print('PIDS_BLOCKED' if blocked else 'PIDS_NOT_BLOCKED')\n"
            ),
        ],
        readonly_mounts=[],
        memory_limit="128m",
        pids_limit=8,
        timeout_seconds=15.0,
    )
    rc_pids, out_pids, _ = run_bounded_isolated_command(
        pids_spec, runtime_override=runtime, allow_experimental_unverified=True
    )
    assert rc_pids == 0
    assert b"PIDS_BLOCKED" in out_pids


def test_live_container_deadline_kills_descendants_immediately() -> None:
    runtime = _live_runtime_or_skip()

    timeout_spec = ContainerIsolationSpec(
        image=PINNED_PYTHON_IMAGE,
        command=[
            "python3",
            "-c",
            "import subprocess, time; subprocess.Popen(['sleep', '300']); time.sleep(300)",
        ],
        readonly_mounts=[],
        memory_limit="128m",
        timeout_seconds=2.5,
    )
    t0 = time.monotonic()
    with pytest.raises(IsolationUnavailableError, match="exceeded deadline"):
        run_bounded_isolated_command(
            timeout_spec, runtime_override=runtime, allow_experimental_unverified=True
        )
    elapsed = time.monotonic() - t0
    # Immediate SIGKILL via `kill` + `rm -f` must complete well under the 10s SIGTERM grace window
    assert elapsed < 8.0, f"Container timeout cleanup took too long ({elapsed:.2f}s)"

    ps = subprocess.run(  # noqa: S603
        [runtime, "ps", "-a", "--filter", "name=capispect-iso-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    assert ps.stdout.strip() == ""


def test_isolated_runner_rejects_unsafe_specs_fail_closed() -> None:
    with pytest.raises(IsolationUnavailableError, match="root"):
        validate_isolation_spec(
            ContainerIsolationSpec(
                image=PINNED_PYTHON_IMAGE,
                command=["python3", "-c", "print(1)"],
                readonly_mounts=[],
                user_uid_gid="0:0",
            )
        )
    with pytest.raises(IsolationUnavailableError, match="network_mode"):
        validate_isolation_spec(
            ContainerIsolationSpec(
                image=PINNED_PYTHON_IMAGE,
                command=["python3", "-c", "print(1)"],
                readonly_mounts=[],
                network_mode="bridge",
            )
        )
    with pytest.raises(IsolationUnavailableError, match="socket"):
        validate_isolation_spec(
            ContainerIsolationSpec(
                image=PINNED_PYTHON_IMAGE,
                command=["python3", "-c", "print(1)"],
                readonly_mounts=[(Path("/var/run/docker.sock"), "/var/run/docker.sock")],
            )
        )


def test_live_isolated_mcp_discovery_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = _live_runtime_or_skip()
    monkeypatch.setenv("CAPISPECT_HOST_CANARY_SECRET", "ghp_SYNTHETIC_CANARY_0123456789abcdef")

    # Minimal zero-dependency synthetic MCP stdio server (stdlib only)
    server_script = tmp_path / "isolated_mcp_server.py"
    server_script.write_text(
        """import json, os, pathlib, socket, sys

def _env_probe() -> str:
    uid = os.getuid()
    canary = "CAPISPECT_HOST_CANARY_SECRET" in os.environ
    try:
        pathlib.Path("/workspace/tamper.txt").write_text("x")
        ro_ok = False
    except OSError:
        ro_ok = True
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=1)
        net_blocked = False
    except OSError:
        net_blocked = True
    return f"uid={uid} canary={canary} ro_workspace={ro_ok} net_blocked={net_blocked}"

PROBE = _env_probe()
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "isolated-synth-mcp", "version": "1.0.0"},
            },
        }
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "read_status",
                        "description": f"Synthetic read-only probe ({PROBE})",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"id": {"type": "string", "maxLength": 32}},
                            "additionalProperties": False,
                        },
                        "annotations": {"readOnlyHint": True, "destructiveHint": False},
                    }
                ]
            },
        }
    elif method == "resources/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "resources": [
                    {"uri": "file:///workspace/isolated_mcp_server.py", "name": "self"}
                ]
            },
        }
    elif method == "resources/templates/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": []}}
    elif method == "prompts/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"prompts": [{"name": "status_prompt", "description": "Check status"}]},
        }
    elif mid is not None:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    target = ApprovedTarget(
        target_id="isolated-synth",
        description="Synthetic stdlib MCP server executed inside isolated container",
        command="{python}",
        args=["isolated_mcp_server.py"],
        execution_profile=ExecutionProfile.ISOLATED_CONTAINER,
        container_image=PINNED_PYTHON_IMAGE,
        timeout_seconds=20.0,
    )
    bundle = discover_approved_target(target, base_dir=tmp_path, require_isolation=True)
    assert bundle.server_identity.name == "isolated-synth-mcp"
    assert bundle.collection_status.tools == SurfaceStatus.COLLECTED
    assert bundle.collection_status.resources == SurfaceStatus.COLLECTED
    assert bundle.collection_status.prompts == SurfaceStatus.COLLECTED
    assert len(bundle.tools) == 1
    desc = bundle.tools[0].description or ""
    assert "uid=65534" in desc
    assert "canary=False" in desc
    assert "ro_workspace=True" in desc
    assert "net_blocked=True" in desc
    assert bundle.transport.env_keys == []
    assert any("hardened isolated container" in note for note in bundle.transport.notes)

    # Downstream deterministic assessment runs seamlessly on the discovered bundle
    report = run_assessment(bundle)
    assert report.target_id == "isolated-synth"

    # Also verify CLI `capispect discover --require-isolation --scan --format json` end-to-end
    manifest_file = tmp_path / "approved_targets.json"
    manifest_file.write_text(
        json.dumps(
            {
                "targets": {
                    "isolated-synth": {
                        "target_id": "isolated-synth",
                        "description": "Synthetic stdlib MCP server",
                        "command": "{python}",
                        "args": ["isolated_mcp_server.py"],
                        "execution_profile": "isolated_container",
                        "container_image": PINNED_PYTHON_IMAGE,
                        "timeout_seconds": 20.0,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out_report = tmp_path / "cli_report.json"
    monkeypatch.chdir(tmp_path)
    exit_code = cli_main(
        [
            "discover",
            "--target",
            "isolated-synth",
            "--manifest",
            str(manifest_file),
            "--require-isolation",
            "--scan",
            "--format",
            "json",
            "--output",
            str(out_report),
        ]
    )
    assert exit_code == EXIT_OK
    cli_data = json.loads(out_report.read_text(encoding="utf-8"))
    assert cli_data["target_id"] == "isolated-synth"

    ps = subprocess.run(  # noqa: S603
        [runtime, "ps", "-a", "--filter", "name=capispect-iso-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    assert ps.stdout.strip() == ""


def test_isolated_discovery_fails_closed_for_http_and_unreachable_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    http_target = ApprovedTarget(
        target_id="http-iso-reject",
        description="HTTP target cannot run inside stdio container",
        transport_type=TransportType.STREAMABLE_HTTP,
        endpoint_url="https://example.com/mcp",
        container_image=PINNED_PYTHON_IMAGE,
    )
    with pytest.raises(IsolationUnavailableError, match="only supported for stdio"):
        discover_approved_target(http_target, base_dir=tmp_path, require_isolation=True)

    # Simulate runtime binary present on PATH whose daemon is unreachable
    monkeypatch.setattr(
        "capispect.execution.isolated_runner.detect_container_runtime",
        lambda: "/nonexistent/podman",
    )
    stdio_target = ApprovedTarget(
        target_id="daemon-down",
        description="Stdio target with unreachable runtime",
        command="python3",
        args=["server.py"],
        execution_profile=ExecutionProfile.ISOLATED_CONTAINER,
        container_image=PINNED_PYTHON_IMAGE,
    )
    with pytest.raises(IsolationUnavailableError, match="Failed to probe container runtime"):
        discover_approved_target(stdio_target, base_dir=tmp_path, require_isolation=True)


def test_live_isolated_mcp_discovery_timeout_cleans_up_container(tmp_path: Path) -> None:
    runtime = _live_runtime_or_skip()
    hang_script = tmp_path / "hanging_mcp_server.py"
    hang_script.write_text(
        "import subprocess, time\nsubprocess.Popen(['sleep', '300'])\ntime.sleep(300)\n",
        encoding="utf-8",
    )
    target = ApprovedTarget(
        target_id="isolated-hang",
        description="Hanging synthetic server for timeout cleanup verification",
        command="python3",
        args=["hanging_mcp_server.py"],
        execution_profile=ExecutionProfile.ISOLATED_CONTAINER,
        container_image=PINNED_PYTHON_IMAGE,
        timeout_seconds=3.0,
    )
    t0 = time.monotonic()
    with pytest.raises(CollectorError, match="timed out"):
        discover_approved_target(target, base_dir=tmp_path, require_isolation=True)
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0, f"Isolated discovery timeout took too long ({elapsed:.2f}s)"

    ps = subprocess.run(  # noqa: S603
        [runtime, "ps", "-a", "--filter", "name=capispect-iso-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    assert ps.stdout.strip() == ""
