"""Authorized read-only Streamable HTTP discovery and OAuth 2.1 metadata inspection.

Security invariants:
1. Only connects to targets explicitly registered in an ApprovedTargetManifest.
2. Enforces HTTPS by default; cleartext HTTP is strictly rejected unless BOTH
   ``target.allow_insecure_loopback`` is True AND the hostname is loopback
   (``127.0.0.1``, ``localhost``, ``::1``) for local controlled testing.
3. Disables HTTP redirects (``follow_redirects=False``) so an untrusted server
   cannot redirect discovery to internal metadata IPs (SSRF prevention).
4. Performs read-only discovery ONLY (OAuth RFC 9728 / RFC 8414 GET probes +
   MCP initialize / list_tools / list_resources / list_resource_templates /
   list_prompts) and NEVER calls ``tools/call``.
5. Never records raw authorization header token values in captured evidence.
"""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from mcp import ClientSession, McpError
from mcp.client.streamable_http import streamable_http_client

from inquisitor.collectors.base import CollectorError
from inquisitor.collectors.mcp_discovery import (
    _JSONRPC_METHOD_NOT_FOUND,
    _convert_prompt,
    _convert_resource,
    _convert_resource_template,
    _convert_tool,
    _extract_capabilities,
)
from inquisitor.collectors.network_guard import (
    create_validated_async_transport,
    is_non_public_host_literal,
    validate_network_destination,
)
from inquisitor.limits import DEFAULT_LIMITS, ResourceLimitExceededError, validate_json_depth
from inquisitor.models.evidence import (
    AuthMode,
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    PromptEvidence,
    ResourceEvidence,
    ResourceTemplateEvidence,
    ServerIdentity,
    SurfaceStatus,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from inquisitor.models.policy import ApprovedTarget
from inquisitor.normalization import normalize_evidence

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MAX_OAUTH_METADATA_BYTES = 512 * 1024


def _is_non_public_ip_literal(host: str) -> bool:
    """Backward-compatible wrapper delegating to ``network_guard.is_non_public_host_literal``."""
    return is_non_public_host_literal(host)


def validate_approved_http_url(
    target: ApprovedTarget, *, resolve_dns: bool = False
) -> tuple[str, bool]:
    """Validate an approved Streamable HTTP endpoint URL.

    Returns ``(endpoint_url, tls_enabled)`` or raises ``CollectorError``.
    """
    if not target.endpoint_url:
        raise CollectorError(
            f"Approved HTTP target '{target.target_id}' is missing 'endpoint_url'."
        )
    url, tls_enabled, _ips = validate_network_destination(
        target.endpoint_url,
        allow_insecure_loopback=target.allow_insecure_loopback,
        resolve_dns=resolve_dns,
    )
    return url, tls_enabled


async def _fetch_json_metadata(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int = MAX_OAUTH_METADATA_BYTES,
) -> dict[str, Any] | None:
    """Fetch bounded JSON metadata without forwarding Authorization headers."""
    try:
        async with client.stream(
            "GET", url, headers={"Accept": "application/json"}
        ) as resp:
            if resp.status_code != 200:
                return None
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    return None
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
    except (httpx.HTTPError, CollectorError):
        return None
    try:
        import json as _json

        data = _json.loads(raw_bytes.decode("utf-8"))
        validate_json_depth(data, max_depth=DEFAULT_LIMITS.max_json_depth)
    except (ValueError, UnicodeDecodeError, ResourceLimitExceededError):
        return None
    return dict(data) if isinstance(data, dict) else None


async def inspect_oauth_metadata(
    client: httpx.AsyncClient, endpoint_url: str
) -> dict[str, Any]:
    """Perform read-only RFC 9728 (Protected Resource) and RFC 8414 (Auth Server) checks."""
    parsed = urlparse(endpoint_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path_suffix = parsed.path.rstrip("/")

    # RFC 9728 well-known locations (path-specific first, then origin root)
    prm_candidates = (
        [f"{origin}/.well-known/oauth-protected-resource{path_suffix}"]
        if path_suffix
        else []
    ) + [f"{origin}/.well-known/oauth-protected-resource"]

    prm: dict[str, Any] | None = None
    prm_url: str | None = None
    for candidate in prm_candidates:
        prm = await _fetch_json_metadata(client, candidate)
        if prm is not None:
            prm_url = candidate
            break

    auth_server_meta: dict[str, Any] | None = None
    auth_server_url: str | None = None

    if prm is not None:
        auth_servers = prm.get("authorization_servers")
        if isinstance(auth_servers, list) and auth_servers and isinstance(auth_servers[0], str):
            as_base = auth_servers[0].rstrip("/")
            as_parsed = urlparse(as_base)
            is_same_origin = (
                as_parsed.scheme == parsed.scheme and as_parsed.netloc == parsed.netloc
            )
            # DNS-aware SSRF guard: probe RFC 8414 only if validated public HTTPS or same-origin
            try:
                validate_network_destination(
                    as_base,
                    allow_insecure_loopback=is_same_origin and parsed.scheme == "http",
                    resolve_dns=True,
                )
            except CollectorError:
                as_base = ""
            if as_base:
                as_candidate = f"{as_base}/.well-known/oauth-authorization-server"
                auth_server_meta = await _fetch_json_metadata(client, as_candidate)
                if auth_server_meta is not None:
                    auth_server_url = as_candidate
    else:
        # Fallback RFC 8414 check on the same origin
        as_candidate = f"{origin}/.well-known/oauth-authorization-server"
        auth_server_meta = await _fetch_json_metadata(client, as_candidate)
        if auth_server_meta is not None:
            auth_server_url = as_candidate

    pkce_methods: list[str] = []
    if auth_server_meta and isinstance(
        auth_server_meta.get("code_challenge_methods_supported"), list
    ):
        pkce_methods = [
            str(m) for m in auth_server_meta["code_challenge_methods_supported"]
        ]

    return {
        "rfc9728_discovered": prm is not None,
        "rfc9728_url": prm_url,
        "resource_identifier": prm.get("resource") if prm else None,
        "authorization_servers": (
            list(prm.get("authorization_servers", []))
            if prm and isinstance(prm.get("authorization_servers"), list)
            else []
        ),
        "bearer_methods_supported": (
            list(prm.get("bearer_methods_supported", []))
            if prm and isinstance(prm.get("bearer_methods_supported"), list)
            else []
        ),
        "rfc8414_discovered": auth_server_meta is not None,
        "rfc8414_url": auth_server_url,
        "issuer": auth_server_meta.get("issuer") if auth_server_meta else None,
        "pkce_methods_supported": pkce_methods,
        "pkce_s256_supported": "S256" in pkce_methods,
        "dynamic_client_registration_endpoint_present": bool(
            auth_server_meta and auth_server_meta.get("registration_endpoint")
        ),
    }


async def _discover_streamable_http_async(target: ApprovedTarget) -> EvidenceBundle:
    endpoint_url, tls_enabled = validate_approved_http_url(target, resolve_dns=True)
    timeout = target.timeout_seconds

    headers: dict[str, str] = {}
    auth_header_used = False
    if target.auth_header_env_key:
        token_val = os.environ.get(target.auth_header_env_key)
        if token_val:
            headers["Authorization"] = (
                token_val if " " in token_val.strip() else f"Bearer {token_val.strip()}"
            )
            auth_header_used = True

    tools: list[ToolEvidence] = []
    resources: list[ResourceEvidence] = []
    resource_templates: list[ResourceTemplateEvidence] = []
    prompts: list[PromptEvidence] = []
    status = CapabilitySurfaceStatus()

    http_timeout = httpx.Timeout(timeout)
    # Socket-bound transports prevent DNS rebinding TOCTOU between validation and connect.
    # OAuth discovery uses a dedicated UNAUTHENTICATED client so a hostile MCP server
    # advertising an external authorization_servers URL can NEVER steal target Bearer tokens.
    oauth_transport = create_validated_async_transport(
        allow_insecure_loopback=target.allow_insecure_loopback,
        verify=True,
    )
    mcp_transport = create_validated_async_transport(
        allow_insecure_loopback=target.allow_insecure_loopback,
        verify=True,
    )
    try:
        async with httpx.AsyncClient(
            transport=oauth_transport,
            timeout=http_timeout,
            follow_redirects=False,
            trust_env=False,
        ) as oauth_client:
            oauth_meta = await asyncio.wait_for(
                inspect_oauth_metadata(oauth_client, endpoint_url),
                timeout=timeout,
            )

        async with (
            httpx.AsyncClient(
                transport=mcp_transport,
                headers=headers,
                timeout=http_timeout,
                follow_redirects=False,
                trust_env=False,
            ) as http_client,
            streamable_http_client(endpoint_url, http_client=http_client) as (
                read_stream,
                write_stream,
                _get_session_id,
            ),
            ClientSession(read_stream, write_stream) as session,
        ):
                init_result = await asyncio.wait_for(session.initialize(), timeout=timeout)
                server_info = getattr(init_result, "serverInfo", None)
                server_identity = ServerIdentity(
                    name=str(getattr(server_info, "name", "unknown")),
                    version=getattr(server_info, "version", None),
                    title=getattr(server_info, "title", None),
                )
                protocol_version = getattr(init_result, "protocolVersion", None)
                instructions = getattr(init_result, "instructions", None)
                capabilities = _extract_capabilities(getattr(init_result, "capabilities", None))

                if capabilities.tools is not None:
                    try:
                        tools_res = await asyncio.wait_for(session.list_tools(), timeout=timeout)
                        tools = [_convert_tool(t) for t in getattr(tools_res, "tools", [])]
                        status.tools = SurfaceStatus.COLLECTED
                    except McpError as exc:
                        code = getattr(getattr(exc, "error", None), "code", None)
                        if code == _JSONRPC_METHOD_NOT_FOUND:
                            status.tools = SurfaceStatus.UNSUPPORTED
                        else:
                            status.tools = SurfaceStatus.ERROR
                            status.errors["tools"] = str(exc)
                    except Exception as exc:  # noqa: BLE001
                        status.tools = SurfaceStatus.ERROR
                        status.errors["tools"] = str(exc)
                else:
                    status.tools = SurfaceStatus.UNSUPPORTED

                if capabilities.resources is not None:
                    try:
                        res_list = await asyncio.wait_for(
                            session.list_resources(), timeout=timeout
                        )
                        resources = [
                            _convert_resource(r) for r in getattr(res_list, "resources", [])
                        ]
                        status.resources = SurfaceStatus.COLLECTED
                    except McpError as exc:
                        code = getattr(getattr(exc, "error", None), "code", None)
                        if code == _JSONRPC_METHOD_NOT_FOUND:
                            status.resources = SurfaceStatus.UNSUPPORTED
                        else:
                            status.resources = SurfaceStatus.ERROR
                            status.errors["resources"] = str(exc)
                    except Exception as exc:  # noqa: BLE001
                        status.resources = SurfaceStatus.ERROR
                        status.errors["resources"] = str(exc)

                    try:
                        tpl_list = await asyncio.wait_for(
                            session.list_resource_templates(), timeout=timeout
                        )
                        resource_templates = [
                            _convert_resource_template(rt)
                            for rt in getattr(tpl_list, "resourceTemplates", [])
                        ]
                        status.resource_templates = SurfaceStatus.COLLECTED
                    except McpError as exc:
                        code = getattr(getattr(exc, "error", None), "code", None)
                        if code == _JSONRPC_METHOD_NOT_FOUND:
                            status.resource_templates = SurfaceStatus.UNSUPPORTED
                        else:
                            status.resource_templates = SurfaceStatus.ERROR
                            status.errors["resource_templates"] = str(exc)
                    except Exception as exc:  # noqa: BLE001
                        status.resource_templates = SurfaceStatus.ERROR
                        status.errors["resource_templates"] = str(exc)
                else:
                    status.resources = SurfaceStatus.UNSUPPORTED
                    status.resource_templates = SurfaceStatus.UNSUPPORTED

                if capabilities.prompts is not None:
                    try:
                        prompt_list = await asyncio.wait_for(
                            session.list_prompts(), timeout=timeout
                        )
                        prompts = [
                            _convert_prompt(p) for p in getattr(prompt_list, "prompts", [])
                        ]
                        status.prompts = SurfaceStatus.COLLECTED
                    except McpError as exc:
                        code = getattr(getattr(exc, "error", None), "code", None)
                        if code == _JSONRPC_METHOD_NOT_FOUND:
                            status.prompts = SurfaceStatus.UNSUPPORTED
                        else:
                            status.prompts = SurfaceStatus.ERROR
                            status.errors["prompts"] = str(exc)
                    except Exception as exc:  # noqa: BLE001
                        status.prompts = SurfaceStatus.ERROR
                        status.errors["prompts"] = str(exc)
                else:
                    status.prompts = SurfaceStatus.UNSUPPORTED
    except TimeoutError as exc:
        raise CollectorError(
            f"Streamable HTTP discovery timed out after {timeout}s for '{target.target_id}'"
        ) from exc
    except CollectorError:
        raise
    except Exception as exc:
        raise CollectorError(
            f"Streamable HTTP discovery failed for approved target '{target.target_id}': {exc}"
        ) from exc

    if oauth_meta.get("rfc9728_discovered") or oauth_meta.get("rfc8414_discovered"):
        auth_mode = AuthMode.OAUTH2_1
    elif auth_header_used:
        auth_mode = AuthMode.BEARER
    else:
        # Connected and listed tools/resources without presenting credentials!
        auth_mode = AuthMode.NONE

    transport_meta = TransportMetadata(
        transport_type=TransportType.STREAMABLE_HTTP,
        endpoint_url=endpoint_url,
        auth_mode=auth_mode,
        tls_enabled=tls_enabled,
        oauth_metadata=oauth_meta,
        notes=[
            "Collected via authorized Streamable HTTP discovery without invoking tools/call.",
            "HTTP redirects were disabled (follow_redirects=False) during inspection.",
        ],
    )

    if len(tools) > DEFAULT_LIMITS.max_tools:
        raise CollectorError(
            f"Discovered tool count ({len(tools)}) exceeds limit ({DEFAULT_LIMITS.max_tools})."
        )
    if len(resources) + len(resource_templates) > DEFAULT_LIMITS.max_resources:
        raise CollectorError(
            f"Discovered resource count exceeds limit ({DEFAULT_LIMITS.max_resources})."
        )
    if len(prompts) > DEFAULT_LIMITS.max_prompts:
        raise CollectorError(
            f"Discovered prompt count ({len(prompts)}) exceeds limit "
            f"({DEFAULT_LIMITS.max_prompts})."
        )

    bundle = EvidenceBundle(
        target_id=target.target_id,
        collection_mode=CollectionMode.DISCOVERY,
        collected_at=datetime.now(UTC).isoformat(),
        source_reference=f"approved_http_target:{target.target_id}",
        protocol_version=str(protocol_version) if protocol_version is not None else None,
        server_identity=server_identity,
        instructions=str(instructions) if instructions is not None else None,
        capabilities=capabilities,
        collection_status=status,
        transport=transport_meta,
        tools=tools,
        resources=resources,
        resource_templates=resource_templates,
        prompts=prompts,
    )
    return normalize_evidence(bundle)


def discover_approved_http_target(target: ApprovedTarget) -> EvidenceBundle:
    """Synchronously execute read-only Streamable HTTP discovery for an approved target."""
    return asyncio.run(_discover_streamable_http_async(target))
