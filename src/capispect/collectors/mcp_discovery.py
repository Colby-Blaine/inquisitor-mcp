"""Controlled local MCP discovery collector using the official MCP Python SDK.

Security invariants:
1. Only executes targets defined in an explicitly approved target manifest.
2. Uses a minimal, allowlisted subprocess environment (never passes host secrets).
3. Performs read-only MCP initialization and listing methods ONLY
   (initialize, tools/list, resources/list, resources/templates/list, prompts/list).
4. NEVER calls ``tools/call`` or executes instructions found in server metadata.
5. Enforces strict RPC timeouts so a hanging target cannot stall assessment.

Limitation:
Launching a local stdio MCP server as a subprocess does NOT provide OS-level
sandbox isolation. Discovery mode must only target approved, trusted, or
controlled reference servers.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp import ClientSession, McpError, StdioServerParameters
from mcp.client.stdio import stdio_client

from capispect.collectors.base import CollectorError
from capispect.limits import DEFAULT_LIMITS
from capispect.models.evidence import (
    AuthMode,
    CapabilitySurfaceStatus,
    CollectionMode,
    EvidenceBundle,
    PromptArgumentEvidence,
    PromptEvidence,
    ResourceEvidence,
    ResourceTemplateEvidence,
    ServerCapabilities,
    ServerIdentity,
    SurfaceStatus,
    ToolAnnotations,
    ToolEvidence,
    TransportMetadata,
    TransportType,
)
from capispect.models.policy import ApprovedTarget
from capispect.normalization import normalize_evidence

# Minimal OS environment keys needed to spawn a Python/native subprocess safely on
# Windows and POSIX without exposing developer API keys, tokens, or cloud credentials.
_BASE_SAFE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
)

# JSON-RPC error code for unsupported MCP method (Method not found)
_JSONRPC_METHOD_NOT_FOUND = -32601


# Minimal environment keys needed ONLY by the local container runtime CLI
# (podman/docker) to locate its local VM/daemon socket. None of these keys are
# forwarded into the container process (zero -e flags are passed to `run`).
_CONTAINER_CLI_ENV_KEYS: tuple[str, ...] = (
    *_BASE_SAFE_ENV_KEYS,
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "CONTAINER_HOST",
    "DOCKER_HOST",
    "PODMAN_CONNECTIONS_CONF",
)


def build_sanitized_env(allowed_extra_keys: list[str]) -> dict[str, str]:
    """Construct a minimal allowlisted environment dictionary for a child process."""
    env: dict[str, str] = {"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    requested = set(_BASE_SAFE_ENV_KEYS) | set(allowed_extra_keys)
    # Case-insensitive matching on Windows while preserving canonical key names
    host_lookup = {k.upper(): (k, v) for k, v in os.environ.items()}
    for key in sorted(requested):
        found = host_lookup.get(key.upper())
        if found is not None:
            orig_key, value = found
            env[orig_key] = value
    return env


def build_container_cli_env() -> dict[str, str]:
    """Construct minimal environment for the local container CLI (never forwarded into guest)."""
    return build_sanitized_env(list(_CONTAINER_CLI_ENV_KEYS))


def _resolve_command_and_args(
    target: ApprovedTarget, base_dir: Path
) -> tuple[str, list[str], Path | None]:
    """Resolve safe placeholders (e.g., ``{python}``) and working directory."""
    if not target.command:
        raise CollectorError(
            f"Approved stdio target '{target.target_id}' is missing 'command'."
        )
    command = sys.executable if target.command == "{python}" else target.command
    resolved_args = [sys.executable if arg == "{python}" else arg for arg in target.args]
    cwd_path: Path | None = None
    if target.cwd is not None:
        candidate = Path(target.cwd)
        cwd_path = candidate if candidate.is_absolute() else (base_dir / candidate).resolve()
    return command, resolved_args, cwd_path


def _contains_timeout_error(exc: BaseException) -> bool:
    """Return True if ``exc`` is a TimeoutError or an ExceptionGroup containing one."""
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_contains_timeout_error(sub) for sub in exc.exceptions)
    return False


def _model_to_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if hasattr(obj, "model_dump"):
        dumped = obj.model_dump(by_alias=True, exclude_none=True)
        return dict(dumped) if isinstance(dumped, dict) else None
    if isinstance(obj, dict):
        return dict(obj)
    return None


def _extract_capabilities(raw_caps: Any) -> ServerCapabilities:
    caps_dict = _model_to_dict(raw_caps) or {}
    known_keys = {"tools", "resources", "prompts", "logging", "experimental"}
    extra = {k: v for k, v in caps_dict.items() if k not in known_keys}
    return ServerCapabilities(
        tools=caps_dict.get("tools") if isinstance(caps_dict.get("tools"), dict) else None,
        resources=(
            caps_dict.get("resources") if isinstance(caps_dict.get("resources"), dict) else None
        ),
        prompts=caps_dict.get("prompts") if isinstance(caps_dict.get("prompts"), dict) else None,
        logging=caps_dict.get("logging") if isinstance(caps_dict.get("logging"), dict) else None,
        experimental=(
            caps_dict.get("experimental")
            if isinstance(caps_dict.get("experimental"), dict)
            else None
        ),
        extra=extra,
    )


def _convert_tool(raw_tool: Any) -> ToolEvidence:
    annotations_obj: ToolAnnotations | None = None
    raw_ann = getattr(raw_tool, "annotations", None)
    if raw_ann is not None:
        ann_dict = _model_to_dict(raw_ann)
        if ann_dict:
            annotations_obj = ToolAnnotations.model_validate(ann_dict)

    input_schema = getattr(raw_tool, "inputSchema", None)
    output_schema = getattr(raw_tool, "outputSchema", None)

    return ToolEvidence(
        name=str(getattr(raw_tool, "name", "")),
        title=getattr(raw_tool, "title", None),
        description=getattr(raw_tool, "description", None),
        input_schema=dict(input_schema) if isinstance(input_schema, dict) else None,
        output_schema=dict(output_schema) if isinstance(output_schema, dict) else None,
        annotations=annotations_obj,
    )


def _convert_resource(raw_res: Any) -> ResourceEvidence:
    return ResourceEvidence(
        uri=str(getattr(raw_res, "uri", "")),
        name=str(getattr(raw_res, "name", "")),
        title=getattr(raw_res, "title", None),
        description=getattr(raw_res, "description", None),
        mime_type=getattr(raw_res, "mimeType", None),
        size=getattr(raw_res, "size", None),
    )


def _convert_resource_template(raw_tpl: Any) -> ResourceTemplateEvidence:
    return ResourceTemplateEvidence(
        uri_template=str(getattr(raw_tpl, "uriTemplate", "")),
        name=str(getattr(raw_tpl, "name", "")),
        title=getattr(raw_tpl, "title", None),
        description=getattr(raw_tpl, "description", None),
        mime_type=getattr(raw_tpl, "mimeType", None),
    )


def _convert_prompt(raw_prompt: Any) -> PromptEvidence:
    raw_args = getattr(raw_prompt, "arguments", None) or []
    args = [
        PromptArgumentEvidence(
            name=str(getattr(a, "name", "")),
            description=getattr(a, "description", None),
            required=getattr(a, "required", None),
        )
        for a in raw_args
    ]
    return PromptEvidence(
        name=str(getattr(raw_prompt, "name", "")),
        title=getattr(raw_prompt, "title", None),
        description=getattr(raw_prompt, "description", None),
        arguments=args,
    )


async def _discover_stdio_async(
    target: ApprovedTarget,
    base_dir: Path,
    *,
    isolated_runtime_argv: tuple[str, list[str], str] | None = None,
) -> EvidenceBundle:
    if target.transport_type != TransportType.STDIO:
        raise CollectorError(
            f"Phase I discovery only supports stdio approved targets; got {target.transport_type}"
        )

    if isolated_runtime_argv is not None:
        _runtime_bin, container_argv, _container_name = isolated_runtime_argv
        server_params = StdioServerParameters(
            command=container_argv[0],
            args=container_argv[1:],
            env=build_container_cli_env(),
            cwd=None,
        )
    else:
        command, resolved_args, cwd_path = _resolve_command_and_args(target, base_dir)
        sanitized_env = build_sanitized_env(target.allowed_env_keys)
        server_params = StdioServerParameters(
            command=command,
            args=resolved_args,
            env=sanitized_env,
            cwd=str(cwd_path) if cwd_path is not None else None,
        )

    tools: list[ToolEvidence] = []
    resources: list[ResourceEvidence] = []
    resource_templates: list[ResourceTemplateEvidence] = []
    prompts: list[PromptEvidence] = []
    status = CapabilitySurfaceStatus()
    timeout = target.timeout_seconds

    try:
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            try:
                init_result = await asyncio.wait_for(session.initialize(), timeout=timeout)
            except TimeoutError:
                if isolated_runtime_argv is not None:
                    from capispect.execution import force_remove_container

                    force_remove_container(isolated_runtime_argv[0], isolated_runtime_argv[2])
                raise

            server_info = getattr(init_result, "serverInfo", None)
            server_identity = ServerIdentity(
                name=str(getattr(server_info, "name", "unknown")),
                version=getattr(server_info, "version", None),
                title=getattr(server_info, "title", None),
            )
            protocol_version = getattr(init_result, "protocolVersion", None)
            instructions = getattr(init_result, "instructions", None)
            capabilities = _extract_capabilities(getattr(init_result, "capabilities", None))

            # 1. Enumerate tools (read-only list_tools; NEVER call_tool)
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

            # 2. Enumerate resources & resource templates
            if capabilities.resources is not None:
                try:
                    res_list = await asyncio.wait_for(session.list_resources(), timeout=timeout)
                    resources = [_convert_resource(r) for r in getattr(res_list, "resources", [])]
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

            # 3. Enumerate prompts
            if capabilities.prompts is not None:
                try:
                    prompt_list = await asyncio.wait_for(session.list_prompts(), timeout=timeout)
                    prompts = [_convert_prompt(p) for p in getattr(prompt_list, "prompts", [])]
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
    except BaseException as exc:
        if _contains_timeout_error(exc):
            raise CollectorError(
                f"Discovery timed out after {timeout}s for target '{target.target_id}'"
            ) from exc
        if isinstance(exc, Exception):
            raise CollectorError(
                f"Discovery failed for approved target '{target.target_id}': {exc}"
            ) from exc
        raise
    finally:
        if isolated_runtime_argv is not None:
            from capispect.execution import force_remove_container

            force_remove_container(isolated_runtime_argv[0], isolated_runtime_argv[2])

    if isolated_runtime_argv is not None:
        transport_notes = [
            "Collected via read-only stdio discovery inside a hardened isolated container "
            "without invoking tools/call.",
            f"Container image: {target.container_image} "
            "(--network=none, --read-only, --user=65534:65534, --cap-drop=ALL, "
            "--security-opt=no-new-privileges:true, zero host env passthrough).",
        ]
        env_keys_recorded: list[str] = []
    else:
        transport_notes = [
            "Collected via controlled local stdio discovery without invoking tools/call.",
            "Subprocess execution does not constitute OS-level sandbox isolation.",
        ]
        env_keys_recorded = sorted(target.allowed_env_keys)

    transport_meta = TransportMetadata(
        transport_type=TransportType.STDIO,
        command=target.command,
        args=list(target.args),
        env_keys=env_keys_recorded,
        auth_mode=AuthMode.NOT_APPLICABLE,
        tls_enabled=None,
        notes=transport_notes,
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
        source_reference=f"approved_target:{target.target_id}",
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


def discover_approved_target(
    target: ApprovedTarget,
    *,
    base_dir: Path,
    require_isolation: bool = False,
) -> EvidenceBundle:
    """Synchronously execute read-only MCP discovery for an approved target (stdio or HTTP).

    Security invariant: If ``require_isolation`` is True or
    ``target.execution_profile == ExecutionProfile.ISOLATED_CONTAINER``, Capispect
    verifies container isolation controls and fails closed with
    ``IsolationUnavailableError`` if unavailable — NEVER silently falling back to
    an unrestricted local subprocess.
    """
    from capispect.execution import (
        ContainerIsolationSpec,
        ExecutionProfile,
        IsolationUnavailableError,
        require_isolated_container_argv,
        verify_container_runtime_ready,
    )

    if target.execution_profile == ExecutionProfile.UNSUPPORTED:
        raise IsolationUnavailableError(
            f"Target '{target.target_id}' is marked with execution_profile='unsupported'."
        )

    if require_isolation or target.execution_profile == ExecutionProfile.ISOLATED_CONTAINER:
        if target.transport_type != TransportType.STDIO:
            raise IsolationUnavailableError(
                f"Isolated container execution for target '{target.target_id}' is only "
                f"supported for stdio targets (got {target.transport_type})."
            )
        if not target.container_image:
            raise IsolationUnavailableError(
                f"Isolated execution required for target '{target.target_id}', but no "
                "'container_image' is configured. Refusing to fall back to local subprocess."
            )
        container_cmd = (
            "python3"
            if (target.command is None or target.command == "{python}")
            else target.command
        )
        container_args = ["python3" if arg == "{python}" else arg for arg in target.args]
        spec = ContainerIsolationSpec(
            image=target.container_image,
            command=[container_cmd, *container_args],
            readonly_mounts=[(base_dir, "/workspace")],
            workdir="/workspace",
            timeout_seconds=target.timeout_seconds,
        )
        cname = f"capispect-iso-{secrets.token_hex(6)}"
        # Fail closed here if podman/docker is unavailable or daemon unreachable
        runtime, argv = require_isolated_container_argv(spec, container_name=cname)
        verify_container_runtime_ready(runtime)
        return asyncio.run(
            _discover_stdio_async(
                target,
                base_dir,
                isolated_runtime_argv=(runtime, argv, cname),
            )
        )

    if target.transport_type == TransportType.STREAMABLE_HTTP:
        from capispect.collectors.http_discovery import discover_approved_http_target

        return discover_approved_http_target(target)
    return asyncio.run(_discover_stdio_async(target, base_dir))
