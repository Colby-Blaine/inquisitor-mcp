"""Integration & security tests for authorized Streamable HTTP discovery and OAuth 2.1 checks."""

from __future__ import annotations

import socket
import threading
import time
from typing import Any

import pytest
import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from inquisitor.collectors import (
    CollectorError,
    discover_approved_http_target,
    validate_approved_http_url,
)
from inquisitor.models.evidence import AuthMode, TransportType
from inquisitor.models.policy import ApprovedTarget
from inquisitor.rules import run_assessment


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_validate_approved_http_url_rejects_cleartext_remote_and_unapproved_loopback() -> None:
    remote_http = ApprovedTarget(
        target_id="remote-bad",
        description="Unencrypted remote server",
        transport_type=TransportType.STREAMABLE_HTTP,
        endpoint_url="http://mcp.remote.example/mcp",
        allow_insecure_loopback=True,
    )
    with pytest.raises(CollectorError, match="Refusing cleartext HTTP"):
        validate_approved_http_url(remote_http)

    loopback_no_optin = ApprovedTarget(
        target_id="loopback-no-optin",
        description="Loopback without opt-in",
        transport_type=TransportType.STREAMABLE_HTTP,
        endpoint_url="http://127.0.0.1:9999/mcp",
        allow_insecure_loopback=False,
    )
    with pytest.raises(CollectorError, match="Refusing cleartext HTTP"):
        validate_approved_http_url(loopback_no_optin)

    remote_https = ApprovedTarget(
        target_id="remote-https",
        description="Valid HTTPS endpoint",
        transport_type=TransportType.STREAMABLE_HTTP,
        endpoint_url="https://mcp.trusted.example/mcp",
    )
    url, tls_enabled = validate_approved_http_url(remote_https)
    assert url == "https://mcp.trusted.example/mcp"
    assert tls_enabled is True


def test_live_loopback_streamable_http_discovery_oauth_and_zero_tool_calls() -> None:
    port = _pick_free_loopback_port()
    tool_invoked: list[str] = []

    mcp_server = FastMCP("loopback-http-mcp", stateless_http=True)

    @mcp_server.tool()
    def get_service_health(service: str) -> str:
        """Return synthetic health status for an internal service."""
        tool_invoked.append(service)
        return f"ok:{service}"

    app = mcp_server.streamable_http_app()

    # Attach mock RFC 9728 & RFC 8414 OAuth metadata (intentionally missing PKCE S256
    # and allowing query bearer method so IQ-009's OAuth checks are verified end-to-end!)
    async def prm_endpoint(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": f"http://127.0.0.1:{port}/mcp",
                "authorization_servers": [f"http://127.0.0.1:{port}"],
                "bearer_methods_supported": ["header", "query"],
            }
        )

    async def as_endpoint(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "issuer": f"http://127.0.0.1:{port}",
                "authorization_endpoint": f"http://127.0.0.1:{port}/authorize",
                "token_endpoint": f"http://127.0.0.1:{port}/token",
                "code_challenge_methods_supported": ["plain"],
            }
        )

    app.router.routes.insert(0, Route("/.well-known/oauth-protected-resource", prm_endpoint))
    app.router.routes.insert(1, Route("/.well-known/oauth-authorization-server", as_endpoint))

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    uv_server = uvicorn.Server(config)

    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()

    # Wait for server readiness
    deadline = time.monotonic() + 10.0
    while not uv_server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert uv_server.started, "Local test Streamable HTTP MCP server failed to start"

    try:
        target = ApprovedTarget(
            target_id="loopback-http-test",
            description="Local controlled Streamable HTTP test server",
            transport_type=TransportType.STREAMABLE_HTTP,
            endpoint_url=f"http://127.0.0.1:{port}/mcp",
            allow_insecure_loopback=True,
            timeout_seconds=10.0,
        )
        bundle = discover_approved_http_target(target)
    finally:
        uv_server.should_exit = True
        thread.join(timeout=5.0)

    # Verify read-only discovery succeeded WITHOUT calling any tool
    assert tool_invoked == [], "Streamable HTTP discovery MUST NEVER invoke tools/call!"
    assert bundle.transport.transport_type == TransportType.STREAMABLE_HTTP
    assert bundle.transport.auth_mode == AuthMode.OAUTH2_1
    assert [t.name for t in bundle.tools] == ["get_service_health"]

    oauth: dict[str, Any] = bundle.transport.oauth_metadata or {}
    assert oauth.get("rfc9728_discovered") is True
    assert oauth.get("rfc8414_discovered") is True
    assert oauth.get("pkce_s256_supported") is False

    # Run IQ-009 against captured HTTP + OAuth evidence bundle
    report = run_assessment(bundle)
    iq009_kinds = {
        f.evidence[0].kind for f in report.findings if f.rule_id == "IQ-009"
    }
    assert "oauth_pkce_s256_missing" in iq009_kinds
    assert "oauth_query_bearer" in iq009_kinds
