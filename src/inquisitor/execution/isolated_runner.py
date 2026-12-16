"""Experimental isolated container execution runner with strict fail-closed semantics.

Status: **EXPERIMENTAL / UNVERIFIED LIVE ON HOST**
Live Linux container execution has not yet been exercised on the Windows release
validation host (Docker, Podman, and WSL2 unavailable). Accordingly, live
container execution requires explicit ``allow_experimental_unverified=True``
opt-in and fails closed whenever a runtime is unavailable or a workload times out.

Security invariants:
1. Clearly distinguishes ``offline``, ``trusted_local``, ``isolated_container``,
   and ``unsupported`` execution profiles.
2. When ``isolated_container`` is requested, constructs a hardened non-privileged
   container invocation (``--network=none``, ``--read-only``, ``--cap-drop=ALL``,
   ``--security-opt=no-new-privileges:true``, ``--user=65534:65534``, memory/CPU/PID
   caps, unique ``--name`` for forced cleanup on timeout, read-only fixture mounts,
   zero host env passthrough, zero socket mounts).
3. FAIL-CLOSED: If no supported container runtime (``podman`` or ``docker``) is
   available, raises ``IsolationUnavailableError`` — NEVER silently falls back to
   unrestricted local subprocess execution.
"""

from __future__ import annotations

import contextlib
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class ExecutionProfile(StrEnum):
    """Explicit operational execution boundary classification."""

    OFFLINE = "offline"
    TRUSTED_LOCAL = "trusted_local"
    ISOLATED_CONTAINER = "isolated_container"
    UNSUPPORTED = "unsupported"


class IsolationUnavailableError(RuntimeError):
    """Raised when required isolated container controls cannot be established."""


@dataclass(frozen=True, slots=True)
class ContainerIsolationSpec:
    """Hardened, non-privileged container execution parameters."""

    image: str
    command: list[str]
    readonly_mounts: list[tuple[Path, str]]
    network_mode: str = "none"
    memory_limit: str = "256m"
    cpu_limit: str = "1.0"
    pids_limit: int = 64
    tmpfs_size: str = "64m"
    timeout_seconds: float = 20.0
    max_output_bytes: int = 2 * 1024 * 1024
    user_uid_gid: str = "65534:65534"


def detect_container_runtime(preferred: tuple[str, ...] = ("podman", "docker")) -> str | None:
    """Return the first available container runtime executable, or ``None``."""
    for runtime in preferred:
        found = shutil.which(runtime)
        if found is not None:
            return found
    return None


def validate_isolation_spec(spec: ContainerIsolationSpec) -> None:
    """Enforce security invariants on a ContainerIsolationSpec before building argv."""
    if not spec.image or not spec.image.strip():
        raise IsolationUnavailableError("Container image must be explicitly specified.")
    if spec.network_mode not in {"none"}:
        raise IsolationUnavailableError(
            f"Unsupported container network_mode '{spec.network_mode}'; isolated runner "
            "restricts network_mode strictly to 'none'."
        )
    if spec.user_uid_gid.startswith("0:") or spec.user_uid_gid == "root":
        raise IsolationUnavailableError("Refusing root container user in isolated runner.")
    for host_path, container_path in spec.readonly_mounts:
        resolved = host_path.resolve()
        lower_str = str(resolved).lower()
        if "docker.sock" in lower_str or "podman.sock" in lower_str:
            raise IsolationUnavailableError(
                f"Refusing to mount container runtime socket: {resolved}"
            )
        if not container_path.startswith("/"):
            raise IsolationUnavailableError(
                f"Container mount destination must be absolute: {container_path!r}"
            )


def build_isolated_container_argv(
    runtime_binary: str,
    spec: ContainerIsolationSpec,
    *,
    container_name: str | None = None,
) -> list[str]:
    """Construct a hardened, shell-free container argv list."""
    validate_isolation_spec(spec)
    cname = container_name or f"inquisitor-iso-{secrets.token_hex(6)}"
    argv: list[str] = [
        runtime_binary,
        "run",
        "--rm",
        "-i",
        f"--name={cname}",
        f"--network={spec.network_mode}",
        "--read-only",
        f"--tmpfs=/tmp:rw,noexec,nosuid,size={spec.tmpfs_size}",  # noqa: S108
        f"--user={spec.user_uid_gid}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--memory={spec.memory_limit}",
        f"--cpus={spec.cpu_limit}",
        f"--pids-limit={spec.pids_limit}",
    ]
    for host_path, container_path in spec.readonly_mounts:
        argv.extend(["-v", f"{host_path.resolve()}:{container_path}:ro"])
    argv.append(spec.image)
    argv.extend(spec.command)
    return argv


def require_isolated_container_argv(
    spec: ContainerIsolationSpec,
    *,
    runtime_override: str | None = None,
    container_name: str | None = None,
) -> tuple[str, list[str]]:
    """Resolve an available container runtime and build hardened argv, or fail closed.

    NEVER falls back to local subprocess execution if no runtime is available.
    """
    runtime = runtime_override if runtime_override is not None else detect_container_runtime()
    if not runtime:
        raise IsolationUnavailableError(
            "Isolated container execution requested, but neither 'podman' nor 'docker' "
            "is available on this host. Refusing to fall back to unrestricted local "
            "subprocess execution."
        )
    argv = build_isolated_container_argv(runtime, spec, container_name=container_name)
    return runtime, argv


def _force_remove_container(runtime: str, container_name: str) -> None:
    """Best-effort forced removal of a timed-out container so descendants do not survive."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(  # noqa: S603
            [runtime, "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10.0,
            check=False,
        )


def run_bounded_isolated_command(
    spec: ContainerIsolationSpec,
    *,
    stdin_bytes: bytes = b"",
    runtime_override: str | None = None,
    allow_experimental_unverified: bool = False,
) -> tuple[int, bytes, bytes]:
    """Execute a bounded command inside an isolated container, failing closed if unavailable.

    Restricted by default (``allow_experimental_unverified=False``) until live
    Linux container validation has been completed on a supported runtime host.
    """
    if not allow_experimental_unverified:
        raise IsolationUnavailableError(
            "Isolated container execution is experimental and has not been live-verified "
            "on this release host (Docker/Podman/WSL2 unavailable). Pass "
            "allow_experimental_unverified=True only during explicit Linux validation."
        )
    cname = f"inquisitor-iso-{secrets.token_hex(6)}"
    runtime, argv = require_isolated_container_argv(
        spec, runtime_override=runtime_override, container_name=cname
    )
    proc = subprocess.Popen(  # noqa: S603
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    try:
        stdout_data, stderr_data = proc.communicate(
            input=stdin_bytes, timeout=spec.timeout_seconds
        )
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.communicate()
        _force_remove_container(runtime, cname)
        raise IsolationUnavailableError(
            f"Isolated container execution exceeded deadline ({spec.timeout_seconds}s) "
            "and container cleanup was invoked."
        ) from exc

    if len(stdout_data) > spec.max_output_bytes or len(stderr_data) > spec.max_output_bytes:
        raise IsolationUnavailableError(
            f"Isolated container output exceeded max_output_bytes ({spec.max_output_bytes})."
        )
    return proc.returncode, stdout_data, stderr_data
