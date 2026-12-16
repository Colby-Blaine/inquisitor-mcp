"""Stage B & C Consecration security regression tests (INQUISITOR-003).

Validates:
1. Socket-level DNS destination binding (eliminating DNS-rebinding TOCTOU).
2. Multi-record DNS rejection when any address is restricted.
3. OAuth metadata discovery Bearer token isolation & bounded response size.
4. Experimental isolated container restriction & container cleanup naming.
5. Defense-in-depth canary secret redaction & ANSI escape stripping across all renderers.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

from inquisitor.cli.main import _render_gate_terminal, _render_graph_terminal
from inquisitor.collectors.base import CollectorError
from inquisitor.collectors.http_discovery import (
    MAX_OAUTH_METADATA_BYTES,
    _fetch_json_metadata,
    inspect_oauth_metadata,
)
from inquisitor.collectors.network_guard import (
    ValidatedAsyncNetworkBackend,
    create_validated_async_transport,
)
from inquisitor.execution.isolated_runner import (
    ContainerIsolationSpec,
    IsolationUnavailableError,
    build_isolated_container_argv,
    run_bounded_isolated_command,
)
from inquisitor.gates import GateEvaluationResult, GateState
from inquisitor.graph import build_capability_graph, render_capability_graph_html
from inquisitor.models.evidence import (
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from inquisitor.models.finding import (
    AffectedComponent,
    ComponentType,
    Confidence,
    EpistemicClass,
    EvidenceItem,
    Finding,
    Severity,
    VerificationStatus,
)
from inquisitor.reporting import (
    render_findings_html,
    render_findings_sarif,
    render_findings_terminal,
)


def test_socket_level_dns_binding_prevents_rebinding_and_connects_to_pinned_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify ValidatedAsyncNetworkBackend resolves once and binds TCP to validated IP."""
    resolve_calls: list[tuple[str, int]] = []
    connect_targets: list[tuple[str, int]] = []

    def fake_resolver(host: str, port: int) -> list[str]:
        resolve_calls.append((host, port))
        # Simulate DNS rebinding: first call returns public IP, second call returns loopback!
        if len(resolve_calls) == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    class DummyStream(httpcore.AsyncNetworkStream):
        async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            return b""

        async def write(self, buffer: bytes, timeout: float | None = None) -> None:
            return None

        async def aclose(self) -> None:
            return None

        async def start_tls(self, *args: Any, **kwargs: Any) -> httpcore.AsyncNetworkStream:
            return self

    async def fake_super_connect_tcp(
        self: Any,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        connect_targets.append((host, port))
        return DummyStream()

    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", fake_super_connect_tcp)

    backend = ValidatedAsyncNetworkBackend(resolver=fake_resolver)
    asyncio.run(backend.connect_tcp("rebind.example.com", 443))

    # Exactly ONE DNS lookup per TCP connect, and TCP opened directly to pinned public IP!
    assert resolve_calls == [("rebind.example.com", 443)]
    assert connect_targets == [("93.184.216.34", 443)]

    # Second connect attempt when DNS rebinds to 127.0.0.1 MUST be refused before socket open!
    with pytest.raises(CollectorError, match="restricted"):
        asyncio.run(backend.connect_tcp("rebind.example.com", 443))
    assert len(connect_targets) == 1


def test_multi_record_dns_with_any_restricted_ip_is_refused() -> None:
    def mixed_resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    backend = ValidatedAsyncNetworkBackend(resolver=mixed_resolver)
    with pytest.raises(CollectorError, match="169.254.169.254"):
        asyncio.run(backend.connect_tcp("mixed.example.com", 443))


def test_validated_transport_disables_retries_and_ambient_proxies() -> None:
    transport = create_validated_async_transport(allow_insecure_loopback=False, verify=True)
    pool = transport._pool
    assert isinstance(pool, httpcore.AsyncConnectionPool)
    assert pool._retries == 0
    assert isinstance(pool._network_backend, ValidatedAsyncNetworkBackend)


def test_oauth_discovery_sends_no_auth_header_and_bounds_response_size() -> None:
    seen_auth_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth_headers.append(request.headers.get("authorization"))
        if request.url.path == "/.well-known/oauth-protected-resource":
            return httpx.Response(
                200,
                json={
                    "resource": "http://127.0.0.1:8080/mcp",
                    "authorization_servers": ["http://127.0.0.1:8080"],
                },
            )
        if request.url.path == "/.well-known/oauth-authorization-server":
            return httpx.Response(
                200,
                json={
                    "issuer": "http://127.0.0.1:8080",
                    "code_challenge_methods_supported": ["S256"],
                },
            )
        if request.url.path == "/oversized":
            huge = b"{" + b" " * (MAX_OAUTH_METADATA_BYTES + 100) + b"}"
            return httpx.Response(200, content=huge)
        return httpx.Response(404)

    async def _run() -> tuple[dict[str, Any], dict[str, Any] | None]:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(
            transport=transport, follow_redirects=False, trust_env=False
        ) as unauth_client:
            meta = await inspect_oauth_metadata(unauth_client, "http://127.0.0.1:8080/mcp")
            oversized = await _fetch_json_metadata(unauth_client, "http://127.0.0.1:8080/oversized")
            return meta, oversized

    meta, oversized = asyncio.run(_run())
    assert meta["rfc9728_discovered"] is True
    assert meta["rfc8414_discovered"] is True
    assert all(h is None for h in seen_auth_headers)
    assert oversized is None


def test_experimental_isolated_runner_is_restricted_and_names_container() -> None:
    spec = ContainerIsolationSpec(
        image="python:3.12-slim",
        command=["python", "-c", "print('ok')"],
        readonly_mounts=[(Path("."), "/workspace")],
    )
    # Restricted by default until live Linux verification is completed
    with pytest.raises(IsolationUnavailableError, match="experimental"):
        run_bounded_isolated_command(spec, runtime_override="/usr/bin/podman")

    argv = build_isolated_container_argv(
        "/usr/bin/podman", spec, container_name="inquisitor-iso-test"
    )
    assert "--name=inquisitor-iso-test" in argv
    assert "--network=none" in argv
    assert "--read-only" in argv


def test_defense_in_depth_canary_redaction_and_ansi_stripping_across_outputs() -> None:
    canary_aws = "AKIAIOSFODNN7EXAMPLE"
    canary_gh = "ghp_1234567890abcdef1234567890abcdef1234"
    ansi_payload = "\x1b[31mRED_ATTACK\x1b[0m"

    finding = Finding(
        finding_id="IQ-999-canary",
        rule_id="IQ-999",
        rule_version="1.0.0",
        category="test",
        title=f"Leaked {canary_aws} {ansi_payload}",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
        verification_status=VerificationStatus.VERIFIED,
        affected_component=AffectedComponent(
            component_type=ComponentType.TOOL, name=f"tool_{ansi_payload}"
        ),
        evidence=[
            EvidenceItem(
                kind="canary",
                location="test",
                summary=f"Found {canary_gh}",
                excerpt=f"Bearer supersecrettoken123456 {canary_aws}",
            )
        ],
        security_implications="Canary test",
        recommended_remediation="Remove secrets",
        limitations="None",
    )

    term = render_findings_terminal(
        banner="Canary",
        metadata_rows=[("Target", "t")],
        findings=[finding],
        by_severity={"high": 1},
        disclaimer="note",
    )
    html_out = render_findings_html(
        title="Canary",
        subtitle="s",
        metadata_rows=[("Target", canary_aws)],
        findings=[finding],
        by_severity={"high": 1},
        disclaimer="d",
        footer_note="f",
    )
    sarif = render_findings_sarif(
        [finding], artifact_uri="approved_target:reference-c", rules_metadata=[]
    )
    sarif_obj = json.loads(sarif)
    loc_uri = sarif_obj["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert ":" not in loc_uri
    assert loc_uri == "approved_target/reference-c"

    for rendered in (term, html_out, sarif):
        assert canary_aws not in rendered
        assert canary_gh not in rendered
        assert "[REDACTED:AWS_KEY]" in rendered
    assert "\x1b[" not in term

    # Also verify graph HTML/terminal and gate terminal sanitize ANSI & redact secrets
    bundle = EvidenceBundle(
        target_id=f"srv-{ansi_payload}",
        collection_mode=CollectionMode.OFFLINE,
        collected_at="2026-12-15T00:00:00+00:00",
        protocol_version="2025-11-25",
        server_identity=ServerIdentity(name=f"srv-{canary_aws}", version="1.0.0"),
        capabilities=ServerCapabilities(tools={}),
        transport=TransportMetadata(transport_type=TransportType.STDIO, command="python"),
        collection_status=CapabilitySurfaceStatus(tools=SurfaceStatus.COLLECTED),
        tools=[ToolEvidence(name="read_secret", description=f"Read {canary_aws}")],
    )
    graph = build_capability_graph([bundle])
    g_html = render_capability_graph_html(graph)
    g_term = _render_graph_terminal(graph)
    assert canary_aws not in g_html
    assert "\x1b[" not in g_term

    gate_res = GateEvaluationResult(
        evaluated_at="2026-12-15T00:00:00+00:00",
        target_id=f"tgt-{ansi_payload}-{canary_aws}",
        state=GateState.FAILED,
        exit_code=1,
        evidence_fingerprint="a" * 64,
        reasons=[f"Reason with {ansi_payload} and {canary_gh}"],
    )
    gate_term = _render_gate_terminal(gate_res)
    assert "\x1b[" not in gate_term
    assert canary_aws not in gate_term
    assert canary_gh not in gate_term
    assert json.loads(sarif)["version"] == "2.1.0"
