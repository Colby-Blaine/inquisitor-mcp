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
import ipaddress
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


def _is_non_public_ip_literal(host: str) -> bool:
    """Return True if ``host`` is a private, loopback, link-local, or reserved IP literal."""
    cleaned = host.strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned.lower() in _LOOPBACK_HOSTS
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_approved_http_url(target: ApprovedTarget) -> tuple[str, bool]:
    """Validate an approved Streamable HTTP endpoint URL.

    Returns ``(endpoint_url, tls_enabled)`` or raises ``CollectorError``.
    """
    if not target.endpoint_url:
        raise CollectorError(
            f"Approved HTTP target '{target.target_id}' is missing 'endpoint_url'."
        )
    parsed = urlparse(target.endpoint_url)
    if parsed.username or parsed.password:
        raise CollectorError(
            f"Refusing endpoint_url with embedded userinfo credentials for '{target.target_id}'. "
            "Use auth_header_env_key instead."
        )
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        if not host:
            raise CollectorError(f"Invalid endpoint_url '{target.endpoint_url}'.")
        return target.endpoint_url, True
    if parsed.scheme == "http":
        if target.allow_insecure_loopback and host in _LOOPBACK_HOSTS:
            return target.endpoint_url, False
        raise CollectorError(
            f"Refusing cleartext HTTP discovery to '{target.endpoint_url}'. "
            "Use https:// or set allow_insecure_loopback=true for loopback test servers."
        )
    raise CollectorError(
        f"Unsupported URL scheme '{parsed.scheme}' for target '{target.target_id}'."
    )


async def _fetch_json_metadata(
    client: httpx.AsyncClient, url: str
) -> dict[str, Any] | None:
    try:
        resp = await client.get(url, headers={"Accept": "application/json"})
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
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
            as_host = (as_parsed.hostname or "").lower()
            is_same_origin = (
                as_parsed.scheme == parsed.scheme and as_parsed.netloc == parsed.netloc
            )
            # SSRF guard: allow RFC 8414 probe ONLY if same-origin OR public HTTPS host
            # (never follow an authorization_servers link to private/link-local/loopback IPs)
            if is_same_origin or (
                as_parsed.scheme == "https"
                and as_host
                and not _is_non_public_ip_literal(as_host)
            ):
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
    endpoint_url, tls_enabled = validate_approved_http_url(target)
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
    try:
        async with httpx.AsyncClient(
            headers=headers,
            timeout=http_timeout,
            follow_redirects=False,
        ) as http_client:
            oauth_meta = await asyncio.wait_for(
                inspect_oauth_metadata(http_client, endpoint_url),
                timeout=timeout,
            )

            async with (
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
