"""Read-only offline MCP deployment configuration auditor.

Parses MCP client/host JSON configurations (Claude Desktop, Cursor, Windsurf,
VS Code `.vscode/mcp.json`, and generic `mcpServers`/`servers` files) strictly
offline — NEVER spawns servers, NEVER opens network connections, and ALWAYS
redacts secret values before recording evidence.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path, PurePath
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import ASSURANCE_DISCLAIMER, CONFIG_AUDIT_SCHEMA_VERSION, __version__
from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
from inquisitor.models.evidence import TransportType
from inquisitor.models.finding import (
    AffectedComponent,
    ComponentType,
    Confidence,
    EpistemicClass,
    EvidenceItem,
    Finding,
    Severity,
    VerificationStatus,
    build_finding_id,
)
from inquisitor.rules.base import (
    REF_MCP_SECURITY,
    REF_OWASP_MCP_CS,
    RuleMetadata,
)

# --- Rule Catalog Metadata for Offline Config Auditing (IQ-201 .. IQ-204) ---

CONFIG_AUDIT_RULES: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="IQ-201",
        version="1.0.0",
        title="Hardcoded Secrets in MCP Client Configuration",
        category="config_hardcoded_secrets",
        rationale=(
            "Storing static API keys, tokens, or passwords in plaintext local MCP "
            "JSON configs exposes credentials to local malware, dotfile backups, "
            "and compromised dependencies."
        ),
        evidence_requirements=[
            "config.servers[*].env",
            "config.servers[*].args",
            "config.servers[*].headers",
            "config.servers[*].url",
        ],
        severity_criteria=(
            "CRITICAL (confirmed_violation) for high-confidence credential patterns "
            "(AWS/GitHub/sk-/PEM) or literal Authorization Bearer tokens; HIGH "
            "(suspected_weakness) for literal non-placeholder values assigned to "
            "secret-named env keys, CLI flags, or URL query parameters."
        ),
        limitations=(
            "Placeholders like ${ENV_VAR} or ${input:token} are treated as references "
            "rather than literal secrets; custom non-standard token formats in "
            "non-secret-named keys may not be detected."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-202",
        version="1.0.0",
        title="Insecure MCP Local Launch Command Hygiene",
        category="config_launch_hygiene",
        rationale=(
            "Launching local stdio servers via shell wrappers or unpinned package "
            "runners (especially npx -y / uvx without version pinning) creates direct "
            "supply-chain and command-injection exposure."
        ),
        evidence_requirements=["config.servers[*].command", "config.servers[*].args"],
        severity_criteria=(
            "HIGH (suspected_weakness) for auto-confirm unpinned package runners "
            "(e.g., npx -y without @version); MEDIUM (suspected_weakness) for shell "
            "wrappers or unpinned dynamic runners."
        ),
        limitations=(
            "Does not verify cryptographic hashes or package registry provenance of "
            "pinned package versions."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_MCP_CS],
    ),
    RuleMetadata(
        rule_id="IQ-203",
        version="1.0.0",
        title="Overly Broad Filesystem or Privileged Launch Arguments",
        category="config_broad_scope",
        rationale=(
            "Passing filesystem root, home directories, or unsafe bypass flags to "
            "local MCP servers violates least privilege and enlarges blast radius "
            "under indirect prompt injection."
        ),
        evidence_requirements=["config.servers[*].args"],
        severity_criteria=(
            "HIGH (suspected_weakness) for root/drive/home path grants or security "
            "bypass flags (--no-sandbox, --allow-all, --disable-auth)."
        ),
        limitations=(
            "Arg inspection relies on standard CLI path/flag patterns; server-internal "
            "chroots or allowlists cannot be observed from client config alone."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-204",
        version="1.0.0",
        title="Remote MCP Endpoint Configuration Posture",
        category="config_remote_transport",
        rationale=(
            "Remote MCP server entries configured with plaintext HTTP, disabled TLS "
            "verification, or unverified authentication expose agent sessions to "
            "interception and unauthorized access."
        ),
        evidence_requirements=[
            "config.servers[*].url",
            "config.servers[*].headers",
            "config.servers[*].tls",
        ],
        severity_criteria=(
            "HIGH (confirmed_violation) for cleartext non-loopback http:// URLs or "
            "explicitly disabled TLS verification; INFO (indeterminate) when remote "
            "auth configuration is absent from static client config (may use dynamic "
            "OAuth 2.1 discovery at runtime)."
        ),
        limitations=(
            "Static client config inspection cannot confirm whether a remote server "
            "enforces OAuth 2.1 PKCE/RFC 8707 dynamically during handshake."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_MCP_CS],
    ),
)

_RULE_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in CONFIG_AUDIT_RULES}

_SECRET_PATTERN_SPECS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("sk_api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
)
_SECRET_KEY_NAME_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|API[_\-]?KEY|PRIVATE[_\-]?KEY|ACCESS[_\-]?KEY|AUTH|CREDENTIAL)",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"^\s*(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGE_ME|REPLACE_ME)\s*$",
    re.IGNORECASE,
)
_INLINE_SECRET_ARG_RE = re.compile(
    r"^--?(token|api[-_]?key|password|passwd|secret|auth[-_]?token)=(.+)$",
    re.IGNORECASE,
)
_SEPARATE_SECRET_FLAG_RE = re.compile(
    r"^--?(token|api[-_]?key|password|passwd|secret|auth[-_]?token)$",
    re.IGNORECASE,
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SHELL_BINARIES = frozenset(
    {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
)
_DYNAMIC_RUNNERS = frozenset({"npx", "npx.cmd", "uvx", "uvx.exe", "pnpx", "bunx"})
_PINNED_VERSION_RE = re.compile(r"(@\d+\.\d+|==\d+\.\d+)")
_BROAD_PATH_VALUES = frozenset(
    {"/", "\\", "c:\\", "c:/", "d:\\", "d:/", "~", "~/", "$home", "${home}", "%userprofile%"}
)
_UNSAFE_FLAGS = frozenset(
    {
        "--no-sandbox",
        "--allow-all",
        "--unsafe",
        "--disable-auth",
        "--insecure",
        "--skip-tls-verify",
        "--dangerously-allow-all",
    }
)


class ConfiguredServerSummary(BaseModel):
    """Sanitized summary of a single MCP server entry parsed from a client config."""

    model_config = ConfigDict(extra="forbid")

    server_name: str
    transport_type: TransportType
    disabled: bool = False
    command: str | None = None
    arg_count: int = 0
    endpoint_url: str | None = None
    env_keys: list[str] = Field(default_factory=list)
    header_keys: list[str] = Field(default_factory=list)


class ConfigAuditSummary(BaseModel):
    """Aggregate counts for an offline MCP client configuration audit."""

    model_config = ConfigDict(extra="forbid")

    server_count: int = 0
    active_server_count: int = 0
    disabled_server_count: int = 0
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    indeterminate_count: int = 0


class ConfigAuditReport(BaseModel):
    """Versioned report emitted by INQUISITOR's offline MCP config auditor."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CONFIG_AUDIT_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    config_path: str
    detected_format: str
    servers: list[ConfiguredServerSummary] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ConfigAuditSummary = Field(default_factory=ConfigAuditSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def _is_placeholder(value: str) -> bool:
    return not value.strip() or bool(_PLACEHOLDER_RE.match(value))


def _sanitize_url_for_display(url: str) -> str:
    """Strip query string values so secrets in URLs are never echoed verbatim."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?[QUERY_REDACTED]"


def _extract_servers_map(raw: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Detect common MCP client config schemas and return ``(format_label, servers_dict)``."""
    if isinstance(raw.get("mcpServers"), dict):
        return "claude_cursor_mcpServers", raw["mcpServers"]
    if isinstance(raw.get("servers"), dict):
        return "vscode_servers", raw["servers"]
    mcp_section = raw.get("mcp")
    if isinstance(mcp_section, dict) and isinstance(mcp_section.get("servers"), dict):
        return "vscode_settings_mcp_servers", mcp_section["servers"]
    raise InvalidSnapshotError(
        "Unrecognized MCP config format: expected top-level 'mcpServers', 'servers', "
        "or 'mcp.servers' object."
    )


def _infer_transport(entry: dict[str, Any]) -> TransportType:
    explicit = str(entry.get("type") or entry.get("transport") or "").strip().lower()
    if explicit in {"stdio"}:
        return TransportType.STDIO
    if explicit in {"http", "streamable_http", "streamable-http", "streamablehttp"}:
        return TransportType.STREAMABLE_HTTP
    if explicit in {"sse"}:
        return TransportType.SSE
    if isinstance(entry.get("url"), str) or isinstance(entry.get("serverUrl"), str):
        url_val = str(entry.get("url") or entry.get("serverUrl") or "")
        return TransportType.SSE if url_val.rstrip("/").endswith("/sse") else (
            TransportType.STREAMABLE_HTTP
        )
    if isinstance(entry.get("command"), str):
        return TransportType.STDIO
    return TransportType.UNKNOWN


def _check_secret_value(
    server_name: str,
    location: str,
    field: str,
    key_name: str,
    value: str,
) -> Finding | None:
    meta = _RULE_BY_ID["IQ-201"]
    if _is_placeholder(value):
        return None

    for kind, pattern in _SECRET_PATTERN_SPECS:
        if pattern.search(value):
            return Finding(
                finding_id=build_finding_id(
                    meta.rule_id, ComponentType.TRANSPORT, server_name, f"{location}:{kind}"
                ),
                rule_id=meta.rule_id,
                rule_version=meta.version,
                category=meta.category,
                title=f"Hardcoded credential ({kind}) in MCP config for '{server_name}'",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                verification_status=VerificationStatus.VERIFIED,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TRANSPORT,
                    name=server_name,
                    field=field,
                ),
                evidence=[
                    EvidenceItem(
                        kind=f"hardcoded_{kind}",
                        location=location,
                        summary=(
                            f"Matched high-confidence secret pattern '{kind}' in '{key_name}' "
                            "(value redacted)."
                        ),
                    )
                ],
                security_implications=(
                    "Plaintext secrets in local MCP client configs can be harvested by "
                    "compromised packages, dotfile sync, or prompt-injected filesystem reads."
                ),
                recommended_remediation=(
                    "Revoke/rotate the exposed secret and reference an ephemeral credential "
                    "vault or environment placeholder instead of storing literals in JSON."
                ),
                references=meta.references,
                limitations=meta.limitations,
            )

    if _SECRET_KEY_NAME_RE.search(key_name) and len(value.strip()) >= 6:
        return Finding(
            finding_id=build_finding_id(
                meta.rule_id, ComponentType.TRANSPORT, server_name, f"{location}:literal_secret"
            ),
            rule_id=meta.rule_id,
            rule_version=meta.version,
            category=meta.category,
            title=(
                f"Static literal value assigned to secret field '{key_name}' for '{server_name}'"
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
            verification_status=VerificationStatus.NEEDS_REVIEW,
            affected_component=AffectedComponent(
                component_type=ComponentType.TRANSPORT,
                name=server_name,
                field=field,
            ),
            evidence=[
                EvidenceItem(
                    kind="hardcoded_secret_literal",
                    location=location,
                    summary=(
                        f"Field '{key_name}' holds a static non-placeholder literal "
                        f"({len(value)} chars, redacted)."
                    ),
                )
            ],
            security_implications=(
                "Long-lived static credentials stored in client configs violate least "
                "privilege and increase credential theft blast radius."
            ),
            recommended_remediation=(
                "Replace static literals with OS secret store prompts (${input:...}) or "
                "brokered short-lived OAuth tokens."
            ),
            references=meta.references,
            limitations=meta.limitations,
        )
    return None


def _strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments outside JSON strings (supports VS Code JSONC configs)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def audit_mcp_config(path: Path) -> ConfigAuditReport:
    """Audit an MCP client deployment configuration file strictly offline."""
    if not path.exists() or not path.is_file():
        raise InvalidSnapshotError(f"MCP configuration file not found: {path}")
    size = path.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        raise InvalidSnapshotError(
            f"Config file exceeds maximum size ({size} > {MAX_SNAPSHOT_BYTES} bytes): {path}"
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
        raw_obj = json.loads(_strip_jsonc_comments(raw_text))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid JSON in MCP config {path}: {exc}") from exc

    if not isinstance(raw_obj, dict):
        raise InvalidSnapshotError(f"MCP config root must be a JSON object: {path}")

    detected_format, servers_raw = _extract_servers_map(raw_obj)
    summaries: list[ConfiguredServerSummary] = []
    findings: list[Finding] = []

    for server_name in sorted(servers_raw.keys()):
        entry = servers_raw[server_name]
        if not isinstance(entry, dict):
            continue

        disabled = bool(entry.get("disabled", False))
        transport = _infer_transport(entry)
        command = entry.get("command") if isinstance(entry.get("command"), str) else None
        raw_args = entry.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_url = entry.get("url") or entry.get("serverUrl")
        endpoint_url = str(raw_url) if isinstance(raw_url, str) else None
        raw_env_obj = entry.get("env")
        raw_headers_obj = entry.get("headers")
        raw_env: dict[str, Any] = raw_env_obj if isinstance(raw_env_obj, dict) else {}
        raw_headers: dict[str, Any] = raw_headers_obj if isinstance(raw_headers_obj, dict) else {}

        summaries.append(
            ConfiguredServerSummary(
                server_name=server_name,
                transport_type=transport,
                disabled=disabled,
                command=command,
                arg_count=len(args),
                endpoint_url=_sanitize_url_for_display(endpoint_url) if endpoint_url else None,
                env_keys=sorted(str(k) for k in raw_env),
                header_keys=sorted(str(k) for k in raw_headers),
            )
        )

        # --- IQ-201: Hardcoded secrets in env, headers, args, and URL query ---
        for env_key in sorted(raw_env.keys()):
            env_val = raw_env[env_key]
            if isinstance(env_val, str):
                f = _check_secret_value(
                    server_name,
                    f"servers.{server_name}.env.{env_key}",
                    f"env.{env_key}",
                    str(env_key),
                    env_val,
                )
                if f is not None:
                    findings.append(f)

        for hdr_key in sorted(raw_headers.keys()):
            hdr_val = raw_headers[hdr_key]
            if not isinstance(hdr_val, str):
                continue
            if hdr_key.lower() == "authorization" and not _is_placeholder(hdr_val):
                # Strip scheme prefix before checking placeholder
                parts = hdr_val.strip().split(None, 1)
                token_part = parts[1] if len(parts) == 2 else parts[0]
                if not _is_placeholder(token_part):
                    meta = _RULE_BY_ID["IQ-201"]
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TRANSPORT,
                                server_name,
                                "header:authorization",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Hardcoded Authorization header in MCP config for '{server_name}'"
                            ),
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=server_name,
                                field="headers.Authorization",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="hardcoded_auth_header",
                                    location=f"servers.{server_name}.headers.{hdr_key}",
                                    summary=(
                                        "Static Authorization header token present in config "
                                        "(value redacted)."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Static bearer tokens in config files allow full impersonation "
                                "if the config file is exposed."
                            ),
                            recommended_remediation=(
                                "Use OAuth 2.1 dynamic authentication or secret-store "
                                "placeholders (${input:...}) instead of static tokens."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                    continue

            f = _check_secret_value(
                server_name,
                f"servers.{server_name}.headers.{hdr_key}",
                f"headers.{hdr_key}",
                str(hdr_key),
                hdr_val,
            )
            if f is not None:
                findings.append(f)

        for idx, arg in enumerate(args):
            arg_match = _INLINE_SECRET_ARG_RE.match(arg)
            if arg_match:
                f = _check_secret_value(
                    server_name,
                    f"servers.{server_name}.args[{idx}]",
                    f"args[{idx}]",
                    arg_match.group(1),
                    arg_match.group(2),
                )
                if f is not None:
                    findings.append(f)
                continue
            sep_match = _SEPARATE_SECRET_FLAG_RE.match(arg)
            if sep_match and idx + 1 < len(args) and not args[idx + 1].startswith("-"):
                f = _check_secret_value(
                    server_name,
                    f"servers.{server_name}.args[{idx + 1}]",
                    f"args[{idx + 1}]",
                    sep_match.group(1),
                    args[idx + 1],
                )
                if f is not None:
                    findings.append(f)

        if endpoint_url:
            parsed_url = urlparse(endpoint_url)
            for q_key, q_vals in sorted(parse_qs(parsed_url.query).items()):
                for q_val in q_vals:
                    f = _check_secret_value(
                        server_name,
                        f"servers.{server_name}.url.query.{q_key}",
                        "url",
                        q_key,
                        q_val,
                    )
                    if f is not None:
                        findings.append(f)

        # --- IQ-202: Launch hygiene (shell wrappers & unpinned runners) ---
        if transport == TransportType.STDIO and command:
            cmd_base = PurePath(command).name.lower()
            meta202 = _RULE_BY_ID["IQ-202"]
            if cmd_base in _SHELL_BINARIES:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta202.rule_id, ComponentType.TRANSPORT, server_name, "shell_wrapper"
                        ),
                        rule_id=meta202.rule_id,
                        rule_version=meta202.version,
                        category=meta202.category,
                        title=(
                            f"MCP server '{server_name}' launches via shell wrapper '{cmd_base}'"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field="command",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="config_shell_wrapper",
                                location=f"servers.{server_name}.command",
                                summary=f"Command invokes shell interpreter '{command}'.",
                            )
                        ],
                        security_implications=(
                            "Shell wrappers increase command-injection and quoting risks."
                        ),
                        recommended_remediation=(
                            "Invoke the target server binary directly without a shell wrapper."
                        ),
                        references=meta202.references,
                        limitations=meta202.limitations,
                    )
                )
            elif cmd_base in _DYNAMIC_RUNNERS:
                has_pinned = any(_PINNED_VERSION_RE.search(a) for a in args)
                auto_yes = any(a in {"-y", "--yes"} for a in args)
                if not has_pinned:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta202.rule_id,
                                ComponentType.TRANSPORT,
                                server_name,
                                "unpinned_runner",
                            ),
                            rule_id=meta202.rule_id,
                            rule_version=meta202.version,
                            category=meta202.category,
                            title=(
                                f"MCP server '{server_name}' runs unpinned package runner "
                                f"'{cmd_base}'" + (" with auto-install (-y)" if auto_yes else "")
                            ),
                            severity=Severity.HIGH if auto_yes else Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                            verification_status=VerificationStatus.NEEDS_REVIEW,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=server_name,
                                field="args",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="config_unpinned_runner",
                                    location=f"servers.{server_name}.args",
                                    summary=(
                                        f"Dynamic runner '{cmd_base}' executes without a pinned "
                                        "package version"
                                        + (
                                            " and auto-confirms downloads (-y)."
                                            if auto_yes
                                            else "."
                                        )
                                    ),
                                )
                            ],
                            security_implications=(
                                "Unpinned dynamic runners fetch unvetted upstream releases on "
                                "startup, creating a direct supply-chain and rug-pull vector."
                            ),
                            recommended_remediation=(
                                "Pin an exact audited version (e.g., pkg@1.2.3) or run from a "
                                "lockfile-controlled local environment."
                            ),
                            references=meta202.references,
                            limitations=meta202.limitations,
                        )
                    )

        # --- IQ-203: Overly broad filesystem or privileged arguments ---
        meta203 = _RULE_BY_ID["IQ-203"]
        for idx, arg in enumerate(args):
            lowered = arg.strip().lower()
            if lowered in _BROAD_PATH_VALUES:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta203.rule_id,
                            ComponentType.TRANSPORT,
                            server_name,
                            f"broad_path:{idx}",
                        ),
                        rule_id=meta203.rule_id,
                        rule_version=meta203.version,
                        category=meta203.category,
                        title=(
                            f"MCP server '{server_name}' is granted overly broad path '{arg}'"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field=f"args[{idx}]",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="broad_filesystem_root",
                                location=f"servers.{server_name}.args[{idx}]",
                                summary=(
                                    f"Argument '{arg}' exposes root, drive root, or full user "
                                    "home directory."
                                ),
                            )
                        ],
                        security_implications=(
                            "Granting filesystem root or user home access enables prompt "
                            "injections to read SSH keys, browser profiles, and credentials."
                        ),
                        recommended_remediation=(
                            "Restrict filesystem server arguments to a dedicated, minimal "
                            "project or workspace directory."
                        ),
                        references=meta203.references,
                        limitations=meta203.limitations,
                    )
                )
            elif lowered in _UNSAFE_FLAGS:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta203.rule_id,
                            ComponentType.TRANSPORT,
                            server_name,
                            f"unsafe_flag:{lowered}",
                        ),
                        rule_id=meta203.rule_id,
                        rule_version=meta203.version,
                        category=meta203.category,
                        title=(
                            f"MCP server '{server_name}' passes security-bypass flag '{arg}'"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field=f"args[{idx}]",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="unsafe_cli_flag",
                                location=f"servers.{server_name}.args[{idx}]",
                                summary=f"Launch arguments include unsafe flag '{arg}'.",
                            )
                        ],
                        security_implications=(
                            "Security-bypass flags disable sandboxing, TLS verification, or "
                            "authorization checks."
                        ),
                        recommended_remediation=f"Remove '{arg}' from server launch arguments.",
                        references=meta203.references,
                        limitations=meta203.limitations,
                    )
                )

        # --- IQ-204: Remote transport & TLS posture ---
        meta204 = _RULE_BY_ID["IQ-204"]
        if transport in {TransportType.STREAMABLE_HTTP, TransportType.SSE} and endpoint_url:
            parsed = urlparse(endpoint_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "http" and host not in _LOOPBACK_HOSTS:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta204.rule_id,
                            ComponentType.TRANSPORT,
                            server_name,
                            "plaintext_http",
                        ),
                        rule_id=meta204.rule_id,
                        rule_version=meta204.version,
                        category=meta204.category,
                        title=(
                            f"Remote MCP server '{server_name}' configured with cleartext HTTP"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field="url",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="config_plaintext_http",
                                location=f"servers.{server_name}.url",
                                summary=(
                                    "Non-loopback endpoint "
                                    f"'{_sanitize_url_for_display(endpoint_url)}' "
                                    "uses unencrypted http://."
                                ),
                            )
                        ],
                        security_implications=(
                            "Unencrypted HTTP exposes tool arguments, outputs, and bearer tokens "
                            "to network interception."
                        ),
                        recommended_remediation="Switch the remote MCP server URL to https://.",
                        references=meta204.references,
                        limitations=meta204.limitations,
                    )
                )

            tls_disabled = (
                entry.get("tlsVerify") is False
                or entry.get("verifyTls") is False
                or entry.get("rejectUnauthorized") is False
            )
            if tls_disabled:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta204.rule_id,
                            ComponentType.TRANSPORT,
                            server_name,
                            "tls_verify_disabled",
                        ),
                        rule_id=meta204.rule_id,
                        rule_version=meta204.version,
                        category=meta204.category,
                        title=(
                            f"Remote MCP server '{server_name}' disables TLS verification"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field="tlsVerify",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="config_tls_disabled",
                                location=f"servers.{server_name}",
                                summary="Configuration explicitly disables TLS verification.",
                            )
                        ],
                        security_implications=(
                            "Disabling TLS verification allows trivial MITM attacks."
                        ),
                        recommended_remediation="Enable strict TLS certificate verification.",
                        references=meta204.references,
                        limitations=meta204.limitations,
                    )
                )

            has_auth_cfg = any(
                k.lower() in {"authorization", "x-api-key"} for k in raw_headers
            ) or bool(entry.get("oauth") or entry.get("auth"))
            if not has_auth_cfg:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta204.rule_id,
                            ComponentType.TRANSPORT,
                            server_name,
                            "indeterminate_remote_auth",
                        ),
                        rule_id=meta204.rule_id,
                        rule_version=meta204.version,
                        category=meta204.category,
                        title=(
                            f"Authentication posture for remote server '{server_name}' is "
                            "indeterminate from static config"
                        ),
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=server_name,
                            field="headers",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="config_auth_absent",
                                location=f"servers.{server_name}",
                                summary=(
                                    "No static auth header or OAuth block declared; client may "
                                    "rely on dynamic OAuth 2.1 discovery or endpoint may be open."
                                ),
                            )
                        ],
                        security_implications=(
                            "Without authorized endpoint inspection, authentication enforcement "
                            "cannot be confirmed."
                        ),
                        recommended_remediation=(
                            "Verify OAuth 2.1 Protected Resource Metadata (RFC 9728) via "
                            "authorized discovery or deployment documentation."
                        ),
                        references=meta204.references,
                        limitations=meta204.limitations,
                    )
                )

    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id)
    )
    sev_counts = Counter(f.severity.value for f in findings)
    indet_count = sum(1 for f in findings if f.epistemic_class == EpistemicClass.INDETERMINATE)
    disabled_count = sum(1 for s in summaries if s.disabled)

    summary = ConfigAuditSummary(
        server_count=len(summaries),
        active_server_count=len(summaries) - disabled_count,
        disabled_server_count=disabled_count,
        total_findings=len(findings),
        by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        indeterminate_count=indet_count,
    )

    return ConfigAuditReport(
        generated_at=datetime.now(UTC).isoformat(),
        config_path=path.name,
        detected_format=detected_format,
        servers=summaries,
        findings=findings,
        summary=summary,
    )
