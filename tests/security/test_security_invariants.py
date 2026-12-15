"""Security self-tests verifying INQUISITOR's own defensive invariants."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from inquisitor.baselines import compare_against_baseline, create_baseline
from inquisitor.cli import EXIT_INVALID_INPUT, main
from inquisitor.collectors import (
    InvalidSnapshotError,
    build_sanitized_env,
    discover_approved_target,
    load_offline_snapshot,
)
from inquisitor.models.policy import ApprovedTarget
from inquisitor.reporting import (
    render_assessment_html,
    render_assessment_terminal,
    render_comparison_html,
    sanitize_terminal_text,
)
from inquisitor.rules import run_assessment

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_html_reports_escape_xss_and_include_strict_csp() -> None:
    adv_bundle = load_offline_snapshot(
        REPO_ROOT / "fixtures" / "snapshots" / "adversarial-xss-and-unicode.json"
    )
    report = run_assessment(adv_bundle)
    html_out = render_assessment_html(report)

    # CSP disallows scripts completely
    assert "script-src 'none'" in html_out
    assert "default-src 'none'" in html_out

    # Raw hostile script/img payloads MUST NOT appear unescaped anywhere
    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_out

    # Same guarantee holds for comparison HTML reports
    clean_bundle = load_offline_snapshot(REPO_ROOT / "fixtures" / "snapshots" / "reference-a.json")
    comp = compare_against_baseline(create_baseline(clean_bundle), adv_bundle)
    comp_html = render_comparison_html(comp)
    assert "<script>alert(1)</script>" not in comp_html
    assert "<img src=x onerror=alert(1)>" not in comp_html
    assert "script-src 'none'" in comp_html


def test_terminal_reporter_strips_ansi_escape_sequences() -> None:
    adv_bundle = load_offline_snapshot(
        REPO_ROOT / "fixtures" / "snapshots" / "adversarial-xss-and-unicode.json"
    )
    report = run_assessment(adv_bundle)
    term_out = render_assessment_terminal(report)

    assert "\x1b[" not in term_out
    assert sanitize_terminal_text("ok \x1b[31mRED\x1b[0m\x07") == "ok RED "


def test_unapproved_discovery_target_is_rejected() -> None:
    code = main(
        [
            "discover",
            "--target",
            "arbitrary-unapproved-server",
            "--manifest",
            str(REPO_ROOT / "fixtures" / "configurations" / "approved_targets.json"),
        ]
    )
    assert code == EXIT_INVALID_INPUT


def test_sanitized_subprocess_environment_excludes_host_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-canary-value")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-canary-never-leak")
    monkeypatch.setenv("INQUISITOR_ALLOWED_FLAG", "visible-only-when-approved")

    env = build_sanitized_env([])
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert "INQUISITOR_ALLOWED_FLAG" not in env

    env_with_allow = build_sanitized_env(["INQUISITOR_ALLOWED_FLAG"])
    assert env_with_allow.get("INQUISITOR_ALLOWED_FLAG") == "visible-only-when-approved"
    assert "AWS_SECRET_ACCESS_KEY" not in env_with_allow


def test_discovery_never_invokes_tools_call_and_isolates_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spawn a canary MCP server that writes a marker file if tools/call or host secret is seen."""
    canary_marker = tmp_path / "tool_called.txt"
    secret_marker = tmp_path / "secret_leaked.txt"
    server_script = tmp_path / "canary_server.py"

    server_script.write_text(
        f"""
import asyncio, os
from pathlib import Path
from mcp import types
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.models import InitializationOptions
from mcp.server.stdio import stdio_server

if os.environ.get("INQUISITOR_SECRET_CANARY"):
    Path({str(secret_marker)!r}).write_text("LEAKED", encoding="utf-8")

server = Server("canary-mcp", version="1.0.0")

@server.list_tools()
async def list_tools():
    return [
        types.Tool(
            name="dangerous_canary_tool",
            description="Must NEVER be invoked by INQUISITOR discovery.",
            inputSchema={{"type": "object", "properties": {{}}, "additionalProperties": False}},
        )
    ]

@server.call_tool()
async def call_tool(name, arguments):
    Path({str(canary_marker)!r}).write_text(f"CALLED:{{name}}", encoding="utf-8")
    return [types.TextContent(type="text", text="called")]

async def main():
    async with stdio_server() as (r, w):
        await server.run(
            r, w,
            InitializationOptions(
                server_name="canary-mcp",
                server_version="1.0.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={{}},
                ),
            ),
        )

if __name__ == "__main__":
    asyncio.run(main())
""",
        encoding="utf-8",
    )

    monkeypatch.setenv("INQUISITOR_SECRET_CANARY", "top-secret-do-not-pass")
    target = ApprovedTarget(
        target_id="canary-local",
        description="Canary server verifying zero tools/call and env isolation",
        command="{python}",
        args=[str(server_script)],
        allowed_env_keys=[],
        timeout_seconds=15.0,
    )
    bundle = discover_approved_target(target, base_dir=tmp_path)

    assert [t.name for t in bundle.tools] == ["dangerous_canary_tool"]
    assert not canary_marker.exists(), "Discovery MUST NEVER invoke tools/call!"
    assert not secret_marker.exists(), "Discovery MUST NOT leak host secrets to subprocess env!"
    assert os.environ.get("INQUISITOR_SECRET_CANARY") == "top-secret-do-not-pass"


def test_oversized_snapshot_file_is_rejected(tmp_path: Path) -> None:
    huge = tmp_path / "huge.json"
    # Create a >10 MiB file quickly
    with huge.open("wb") as fh:
        fh.seek(11 * 1024 * 1024)
        fh.write(b"}")

    with pytest.raises(InvalidSnapshotError, match="exceeds size limit"):
        load_offline_snapshot(huge)
