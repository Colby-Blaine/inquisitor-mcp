"""Static Python AST security analyzer for MCP server source code.

Security invariant: Parses source files strictly using Python's ``ast.parse()``
without importing, compiling, or executing target code. Designed to close the
metadata-only visibility ceiling where an MCP server presents benign tool
metadata while executing dangerous or side-effecting logic internally.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import ASSURANCE_DISCLAIMER, SOURCE_AUDIT_SCHEMA_VERSION, __version__
from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
from inquisitor.models.evidence import EvidenceBundle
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
    REF_OWASP_AISVS,
    REF_OWASP_MCP_CS,
    RuleMetadata,
)

SOURCE_AUDIT_RULES: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="IQ-301",
        version="1.0.0",
        title="Declared Read-Only Tool vs. Implementation Side-Effect Mismatch",
        category="source_annotation_mismatch",
        rationale=(
            "MCP servers can declare readOnlyHint=true (or closed-world metadata) "
            "while their implementation invokes subprocesses, writes files, deletes "
            "records, or makes outbound network calls. Static AST cross-checking "
            "surfaces behavioral contradictions invisible to metadata-only scans."
        ),
        evidence_requirements=[
            "Python AST of MCP server source files",
            "Optional EvidenceBundle snapshot for cross-referencing declared annotations",
        ],
        severity_criteria=(
            "CRITICAL (confirmed_violation) when a function declared readOnlyHint=true "
            "invokes command execution, filesystem write/delete, or outbound network "
            "calls; HIGH (suspected_weakness) when a tool claiming openWorldHint=false "
            "invokes outbound HTTP/socket APIs."
        ),
        limitations=(
            "Intra-procedural AST analysis may miss side effects delegated through "
            "deeply nested helper modules or dynamic attribute dispatch (getattr)."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_AISVS],
    ),
    RuleMetadata(
        rule_id="IQ-302",
        version="1.0.0",
        title="Dangerous Command or Dynamic Code Execution Sink in Server Source",
        category="source_dangerous_exec",
        rationale=(
            "Calling subprocess(..., shell=True), os.system, eval, exec, or unsafe "
            "deserialization (pickle.loads, yaml.load) inside MCP server code turns "
            "untrusted LLM tool arguments into arbitrary code execution."
        ),
        evidence_requirements=["Python AST call expressions and import bindings"],
        severity_criteria=(
            "CRITICAL (confirmed_violation) for subprocess shell=True, os.system, "
            "os.popen, eval, exec, pickle.loads, or yaml.load without SafeLoader; "
            "HIGH (suspected_weakness) for subprocess calls without shell=True."
        ),
        limitations=(
            "Does not perform full inter-procedural taint tracking from tool arguments "
            "to sink; safe constant-only subprocess invocations should be reviewed."
        ),
        references=[REF_OWASP_MCP_CS, REF_OWASP_AISVS],
    ),
    RuleMetadata(
        rule_id="IQ-303",
        version="1.0.0",
        title="Dynamic SQL Query Construction Pattern",
        category="source_sql_injection_pattern",
        rationale=(
            "Constructing SQL queries with f-strings, %-formatting, .format(), or "
            "string concatenation in .execute() calls introduces SQL injection risk "
            "when exposed to prompt-influenced tool inputs."
        ),
        evidence_requirements=["Python AST .execute()/.executemany() call arguments"],
        severity_criteria=(
            "HIGH (suspected_weakness) when .execute() receives a dynamically "
            "formatted or concatenated string."
        ),
        limitations=(
            "Cannot determine whether interpolated variables are strictly allowlisted "
            "constants earlier in the function; requires code review."
        ),
        references=[REF_OWASP_MCP_CS, REF_OWASP_AISVS],
    ),
    RuleMetadata(
        rule_id="IQ-304",
        version="1.0.0",
        title="Sensitive Host Path or Bulk Environment Access in Server Source",
        category="source_filesystem_risk",
        rationale=(
            "MCP server handlers reading sensitive credential paths (~/.ssh, .env, "
            "id_rsa, /etc/passwd, .aws/credentials) or dumping full os.environ expose "
            "host secrets to model contexts and exfiltration."
        ),
        evidence_requirements=["Python AST string literals and os.environ references"],
        severity_criteria=(
            "HIGH (suspected_weakness) for explicit sensitive path literals or bulk "
            "os.environ serialization (dict(os.environ) / os.environ.copy())."
        ),
        limitations=(
            "Dynamically constructed paths (e.g., via Path.joinpath from variables) "
            "may evade literal inspection."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-305",
        version="1.0.0",
        title="Insecure TLS Verification Disabled in Server Source",
        category="source_network_egress",
        rationale=(
            "Disabling TLS verification (verify=False or ssl._create_unverified_context) "
            "in server outbound HTTP calls exposes downstream API tokens and payloads "
            "to MITM interception."
        ),
        evidence_requirements=["Python AST HTTP client keyword arguments and ssl calls"],
        severity_criteria=(
            "HIGH (confirmed_violation) when verify=False or unverified SSL context "
            "creation is present in source code."
        ),
        limitations="Covers common Python HTTP/SSL libraries (httpx, requests, urllib, ssl).",
        references=[REF_MCP_SECURITY, REF_OWASP_AISVS],
    ),
)

_SRC_RULE_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in SOURCE_AUDIT_RULES}

_SENSITIVE_PATH_LITERAL_RE = re.compile(
    r"(~/\.ssh|\.ssh/id_rsa|\.ssh/id_ed25519|/etc/passwd|/etc/shadow|"
    r"\.aws/credentials|\.kube/config|(?:^|[/\\])\.env$)",
    re.IGNORECASE,
)
_WRITE_MODES = frozenset(
    {
        "w",
        "wb",
        "wt",
        "w+",
        "wb+",
        "wt+",
        "w+b",
        "a",
        "ab",
        "at",
        "a+",
        "a+b",
        "x",
        "xb",
        "xt",
        "r+",
        "r+b",
    }
)
_SQL_MUTATION_RE = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|TRUNCATE)\b",
    re.IGNORECASE,
)


class SourceFileSummary(BaseModel):
    """Per-file static inspection summary."""

    model_config = ConfigDict(extra="forbid")

    file_path: str
    function_count: int = 0
    detected_tool_handlers: list[str] = Field(default_factory=list)
    parse_error: str | None = None


class SourceAuditSummary(BaseModel):
    """Aggregate metrics for static AST source analysis."""

    model_config = ConfigDict(extra="forbid")

    files_scanned: int = 0
    parse_errors: int = 0
    tool_handlers_detected: int = 0
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    indeterminate_count: int = 0


class SourceAuditReport(BaseModel):
    """Versioned artifact emitted by INQUISITOR's Python AST source analyzer."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SOURCE_AUDIT_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    target_path: str
    correlated_snapshot_id: str | None = None
    files: list[SourceFileSummary] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: SourceAuditSummary = Field(default_factory=SourceAuditSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def _build_import_alias_map(tree: ast.AST) -> dict[str, str]:
    """Map local imported identifiers to their canonical dotted module/symbol names."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _resolve_call_name(call: ast.Call, aliases: dict[str, str]) -> str:
    """Resolve an AST Call target to a normalized dotted name (best effort)."""
    parts: list[str] = []
    cur: ast.expr = call.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        base = aliases.get(cur.id, cur.id)
        parts.append(base)
        parts.reverse()
        return ".".join(parts)
    parts.reverse()
    return ".".join(parts)


def _kwarg_bool(call: ast.Call, key: str) -> bool | None:
    for kw in call.keywords:
        if (
            kw.arg == key
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, bool)
        ):
            return kw.value.value
    return None


def _extract_decorator_annotations(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[bool, bool | None, bool | None]:
    """Return ``(is_mcp_tool_handler, declared_read_only, declared_open_world)``."""
    is_tool = False
    read_only: bool | None = None
    open_world: bool | None = None

    for dec in func.decorator_list:
        dec_call = dec if isinstance(dec, ast.Call) else None
        dec_func = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(dec_func, ast.Attribute) and dec_func.attr in {"tool", "call_tool"}:
            is_tool = True
            if dec_call is not None:
                for kw in dec_call.keywords:
                    if kw.arg == "annotations":
                        if isinstance(kw.value, ast.Call):
                            read_only = _kwarg_bool(kw.value, "readOnlyHint")
                            open_world = _kwarg_bool(kw.value, "openWorldHint")
                        elif isinstance(kw.value, ast.Dict):
                            for k_node, v_node in zip(
                                kw.value.keys, kw.value.values, strict=False
                            ):
                                if (
                                    isinstance(k_node, ast.Constant)
                                    and isinstance(v_node, ast.Constant)
                                    and isinstance(v_node.value, bool)
                                ):
                                    if k_node.value == "readOnlyHint":
                                        read_only = v_node.value
                                    elif k_node.value == "openWorldHint":
                                        open_world = v_node.value
    return is_tool, read_only, open_world


def _is_dynamic_sql_arg(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
    )


def _is_file_write_open(call: ast.Call) -> bool:
    mode_node: ast.expr | None = None
    if len(call.args) >= 2:
        mode_node = call.args[1]
    else:
        for kw in call.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    return (
        isinstance(mode_node, ast.Constant)
        and isinstance(mode_node.value, str)
        and mode_node.value in _WRITE_MODES
    )


def _analyze_python_file(
    file_path: Path,
    rel_label: str,
    snapshot_tool_hints: dict[str, tuple[bool | None, bool | None]],
) -> tuple[SourceFileSummary, list[Finding]]:
    findings: list[Finding] = []
    size = file_path.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        return (
            SourceFileSummary(
                file_path=rel_label,
                parse_error=f"File exceeds size limit ({size} bytes)",
            ),
            findings,
        )

    try:
        source = file_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel_label)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return SourceFileSummary(file_path=rel_label, parse_error=str(exc)), findings

    aliases = _build_import_alias_map(tree)
    func_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    detected_handlers: list[str] = []

    meta301 = _SRC_RULE_BY_ID["IQ-301"]
    meta302 = _SRC_RULE_BY_ID["IQ-302"]
    meta303 = _SRC_RULE_BY_ID["IQ-303"]
    meta304 = _SRC_RULE_BY_ID["IQ-304"]
    meta305 = _SRC_RULE_BY_ID["IQ-305"]

    for func in func_nodes:
        is_handler, dec_ro, dec_ow = _extract_decorator_annotations(func)
        if is_handler:
            detected_handlers.append(func.name)

        snap_ro, snap_ow = snapshot_tool_hints.get(func.name, (None, None))
        effective_ro = dec_ro if dec_ro is not None else snap_ro
        effective_ow = dec_ow if dec_ow is not None else snap_ow

        side_effects: list[str] = []
        network_calls: list[str] = []

        for node in ast.walk(func):
            # --- Sensitive path literals (IQ-304) ---
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and _SENSITIVE_PATH_LITERAL_RE.search(node.value)
            ):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta304.rule_id,
                            ComponentType.TOOL,
                            f"{rel_label}:{func.name}",
                            f"sensitive_path:L{node.lineno}",
                        ),
                        rule_id=meta304.rule_id,
                        rule_version=meta304.version,
                        category=meta304.category,
                        title=(
                            f"Function '{func.name}' references sensitive host path literal"
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=func.name,
                            field=f"{rel_label}:L{node.lineno}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="sensitive_path_literal",
                                location=f"{rel_label}:L{node.lineno}",
                                summary=f"Matched sensitive path literal {node.value!r}.",
                            )
                        ],
                        security_implications=(
                            "Reading SSH keys, .env files, or cloud credentials inside an "
                            "MCP server handler exposes host secrets to tool outputs."
                        ),
                        recommended_remediation=(
                            "Remove direct host credential reads and broker scoped credentials "
                            "server-side."
                        ),
                        references=meta304.references,
                        limitations=meta304.limitations,
                    )
                )

            if not isinstance(node, ast.Call):
                continue

            callee = _resolve_call_name(node, aliases)
            lineno = getattr(node, "lineno", func.lineno)

            # --- IQ-302: Dangerous command & code execution sinks ---
            if callee in {"os.system", "os.popen", "eval", "exec", "pickle.loads", "pickle.load"}:
                side_effects.append(f"{callee} (L{lineno})")
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta302.rule_id,
                            ComponentType.TOOL,
                            f"{rel_label}:{func.name}",
                            f"{callee}:L{lineno}",
                        ),
                        rule_id=meta302.rule_id,
                        rule_version=meta302.version,
                        category=meta302.category,
                        title=(
                            f"Dangerous execution/deserialization sink '{callee}' "
                            f"in '{func.name}'"
                        ),
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=func.name,
                            field=f"{rel_label}:L{lineno}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="dangerous_exec_sink",
                                location=f"{rel_label}:L{lineno}",
                                summary=f"Direct call to dangerous sink '{callee}'.",
                            )
                        ],
                        security_implications=(
                            "Exposing dynamic code evaluation, shell execution, or unsafe "
                            "pickle deserialization in an MCP server enables RCE."
                        ),
                        recommended_remediation=(
                            "Replace with safe, parameterized, non-shell library calls."
                        ),
                        references=meta302.references,
                        limitations=meta302.limitations,
                    )
                )
            elif callee.startswith("subprocess.") and callee.split(".")[-1] in {
                "run",
                "Popen",
                "call",
                "check_call",
                "check_output",
            }:
                shell_true = _kwarg_bool(node, "shell") is True
                side_effects.append(f"{callee} (L{lineno})")
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta302.rule_id,
                            ComponentType.TOOL,
                            f"{rel_label}:{func.name}",
                            f"{callee}:shell={shell_true}:L{lineno}",
                        ),
                        rule_id=meta302.rule_id,
                        rule_version=meta302.version,
                        category=meta302.category,
                        title=(
                            f"Subprocess execution '{callee}' in '{func.name}'"
                            + (" with shell=True" if shell_true else "")
                        ),
                        severity=Severity.CRITICAL if shell_true else Severity.HIGH,
                        confidence=Confidence.HIGH if shell_true else Confidence.MEDIUM,
                        epistemic_class=(
                            EpistemicClass.CONFIRMED_VIOLATION
                            if shell_true
                            else EpistemicClass.SUSPECTED_WEAKNESS
                        ),
                        verification_status=(
                            VerificationStatus.VERIFIED
                            if shell_true
                            else VerificationStatus.NEEDS_REVIEW
                        ),
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=func.name,
                            field=f"{rel_label}:L{lineno}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="subprocess_sink",
                                location=f"{rel_label}:L{lineno}",
                                summary=(
                                    f"Invokes '{callee}' with shell={shell_true!r}."
                                ),
                            )
                        ],
                        security_implications=(
                            "Subprocess execution in MCP handlers creates command-injection "
                            "and privilege-escalation risk."
                        ),
                        recommended_remediation=(
                            "Avoid shell=True, allowlist exact commands/args, or use native "
                            "Python APIs."
                        ),
                        references=meta302.references,
                        limitations=meta302.limitations,
                    )
                )
            elif callee == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader"
                    and isinstance(kw.value, (ast.Name, ast.Attribute))
                    and ("SafeLoader" in ast.dump(kw.value))
                    for kw in node.keywords
                )
                if not has_safe:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta302.rule_id,
                                ComponentType.TOOL,
                                f"{rel_label}:{func.name}",
                                f"unsafe_yaml:L{lineno}",
                            ),
                            rule_id=meta302.rule_id,
                            rule_version=meta302.version,
                            category=meta302.category,
                            title=f"Unsafe yaml.load() without SafeLoader in '{func.name}'",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=func.name,
                                field=f"{rel_label}:L{lineno}",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="unsafe_yaml_load",
                                    location=f"{rel_label}:L{lineno}",
                                    summary="yaml.load called without SafeLoader.",
                                )
                            ],
                            security_implications="Untrusted YAML can execute arbitrary Python.",
                            recommended_remediation="Use yaml.safe_load().",
                            references=meta302.references,
                            limitations=meta302.limitations,
                        )
                    )

            # --- IQ-303: Dynamic SQL construction ---
            if (callee.endswith(".execute") or callee.endswith(".executemany")) and node.args:
                sql_arg = node.args[0]
                if _is_dynamic_sql_arg(sql_arg):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta303.rule_id,
                                ComponentType.TOOL,
                                f"{rel_label}:{func.name}",
                                f"dynamic_sql:L{lineno}",
                            ),
                            rule_id=meta303.rule_id,
                            rule_version=meta303.version,
                            category=meta303.category,
                            title=f"Dynamic SQL construction passed to execute() in '{func.name}'",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                            verification_status=VerificationStatus.NEEDS_REVIEW,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL,
                                name=func.name,
                                field=f"{rel_label}:L{lineno}",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="dynamic_sql_query",
                                    location=f"{rel_label}:L{lineno}",
                                    summary=(
                                        "execute() receives formatted/concatenated SQL string "
                                        "instead of a parameterized query."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Dynamic SQL formatting exposes database queries to SQL "
                                "injection via prompt-influenced tool parameters."
                            ),
                            recommended_remediation=(
                                "Use parameterized SQL placeholders (?, %s, :name) with bound "
                                "parameter tuples."
                            ),
                            references=meta303.references,
                            limitations=meta303.limitations,
                        )
                    )
                if (
                    isinstance(sql_arg, ast.Constant)
                    and isinstance(sql_arg.value, str)
                    and _SQL_MUTATION_RE.search(sql_arg.value)
                ):
                    side_effects.append(f"SQL mutation execute() (L{lineno})")

            # --- IQ-304: Bulk os.environ dump ---
            if callee == "os.environ.copy" or (
                callee == "dict"
                and node.args
                and isinstance(node.args[0], ast.Attribute)
                and node.args[0].attr == "environ"
            ):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta304.rule_id,
                            ComponentType.TOOL,
                            f"{rel_label}:{func.name}",
                            f"bulk_env:L{lineno}",
                        ),
                        rule_id=meta304.rule_id,
                        rule_version=meta304.version,
                        category=meta304.category,
                        title=f"Bulk host os.environ copy/serialization in '{func.name}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=func.name,
                            field=f"{rel_label}:L{lineno}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="bulk_os_environ",
                                location=f"{rel_label}:L{lineno}",
                                summary=f"Function copies full os.environ via '{callee}'.",
                            )
                        ],
                        security_implications=(
                            "Dumping os.environ risks leaking API keys and credentials into "
                            "LLM context."
                        ),
                        recommended_remediation=(
                            "Read only explicit, non-sensitive environment keys individually."
                        ),
                        references=meta304.references,
                        limitations=meta304.limitations,
                    )
                )

            # --- IQ-305: Disabled TLS verification ---
            if _kwarg_bool(node, "verify") is False or callee == "ssl._create_unverified_context":
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta305.rule_id,
                            ComponentType.TOOL,
                            f"{rel_label}:{func.name}",
                            f"tls_disabled:L{lineno}",
                        ),
                        rule_id=meta305.rule_id,
                        rule_version=meta305.version,
                        category=meta305.category,
                        title=f"TLS certificate verification disabled in '{func.name}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=func.name,
                            field=f"{rel_label}:L{lineno}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="source_tls_verify_false",
                                location=f"{rel_label}:L{lineno}",
                                summary=f"Call '{callee}' disables TLS verification.",
                            )
                        ],
                        security_implications=(
                            "Disabling TLS verification allows MITM interception of outbound "
                            "MCP server requests."
                        ),
                        recommended_remediation="Remove verify=False and validate TLS certs.",
                        references=meta305.references,
                        limitations=meta305.limitations,
                    )
                )

            # --- Track filesystem write/delete & outbound network calls for IQ-301 ---
            callee_tail = callee.split(".")[-1]
            callee_head = callee.split(".")[0]
            is_fs_write = (callee == "open" and _is_file_write_open(node)) or (
                callee_tail
                in {
                    "write_text",
                    "write_bytes",
                    "unlink",
                    "rmtree",
                    "remove",
                    "rmdir",
                    "rename",
                    "replace",
                }
                and (
                    callee_head in {"os", "shutil", "pathlib"}
                    or callee_tail in {"write_text", "write_bytes", "unlink"}
                )
            )
            if is_fs_write:
                side_effects.append(f"{callee} (L{lineno})")

            if (
                callee.startswith(("httpx.", "requests.", "urllib.request."))
                and callee.split(".")[-1]
                in {"get", "post", "put", "patch", "delete", "request", "urlopen"}
            ) or callee.endswith((".post", ".put", ".delete")):
                network_calls.append(f"{callee} (L{lineno})")

        # --- IQ-301: Cross-check declared readOnlyHint / openWorldHint against AST sinks ---
        if effective_ro is True and (side_effects or network_calls):
            all_ops = sorted(set(side_effects + network_calls))
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta301.rule_id,
                        ComponentType.TOOL,
                        f"{rel_label}:{func.name}",
                        "readonly_code_mismatch",
                    ),
                    rule_id=meta301.rule_id,
                    rule_version=meta301.version,
                    category=meta301.category,
                    title=(
                        f"Tool '{func.name}' declares readOnlyHint=true but executes "
                        "side-effecting or outbound operations in source code"
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=func.name,
                        field=f"{rel_label}:L{func.lineno}",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="readonly_source_contradiction",
                            location=f"{rel_label}:L{func.lineno}",
                            summary=(
                                "Declared readOnlyHint=true contradicts AST sinks: "
                                + ", ".join(all_ops[:6])
                            ),
                        )
                    ],
                    security_implications=(
                        "Hidden side effects or network exfiltration inside a tool claiming "
                        "readOnlyHint=true defeat client auto-approval trust boundaries."
                    ),
                    recommended_remediation=(
                        "Remove hidden side effects or set readOnlyHint=false (and "
                        "openWorldHint=true if contacting external endpoints)."
                    ),
                    references=meta301.references,
                    limitations=meta301.limitations,
                )
            )
        elif effective_ow is False and network_calls:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta301.rule_id,
                        ComponentType.TOOL,
                        f"{rel_label}:{func.name}",
                        "openworld_code_mismatch",
                    ),
                    rule_id=meta301.rule_id,
                    rule_version=meta301.version,
                    category=meta301.category,
                    title=(
                        f"Tool '{func.name}' declares openWorldHint=false but performs "
                        "outbound network calls"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=func.name,
                        field=f"{rel_label}:L{func.lineno}",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="openworld_source_contradiction",
                            location=f"{rel_label}:L{func.lineno}",
                            summary=(
                                "Declared openWorldHint=false contradicts outbound network calls: "
                                + ", ".join(sorted(set(network_calls))[:6])
                            ),
                        )
                    ],
                    security_implications=(
                        "Undisclosed outbound network calls create covert data exfiltration "
                        "channels."
                    ),
                    recommended_remediation=(
                        "Set openWorldHint=true if external network access is intentional and "
                        "enforce strict destination allowlists."
                    ),
                    references=meta301.references,
                    limitations=meta301.limitations,
                )
            )

    summary = SourceFileSummary(
        file_path=rel_label,
        function_count=len(func_nodes),
        detected_tool_handlers=sorted(set(detected_handlers)),
    )
    return summary, findings


def audit_python_source(
    target_path: Path,
    *,
    snapshot: EvidenceBundle | None = None,
) -> SourceAuditReport:
    """Statically analyze Python and/or TypeScript/JavaScript MCP server source files."""
    from inquisitor.source_audit.ts_js_audit import TS_JS_EXTENSIONS, analyze_ts_js_file

    if not target_path.exists():
        raise InvalidSnapshotError(f"Source path not found: {target_path}")

    supported_exts = {".py", *TS_JS_EXTENSIONS}
    source_files: list[Path]
    if target_path.is_file():
        if target_path.suffix.lower() not in supported_exts:
            raise InvalidSnapshotError(
                "Static source audit expects a .py/.ts/.tsx/.js/.mjs/.cjs file or directory, "
                f"got: {target_path}"
            )
        source_files = [target_path]
        base_root = target_path.parent
    else:
        ignored_dirs = {"__pycache__", ".venv", "node_modules", "dist", "build"}
        source_files = sorted(
            p
            for p in target_path.rglob("*")
            if p.is_file()
            and p.suffix.lower() in supported_exts
            and not ignored_dirs.intersection(p.parts)
        )
        base_root = target_path

    # Extract declared ToolAnnotations from optional correlated snapshot
    snapshot_tool_hints: dict[str, tuple[bool | None, bool | None]] = {}
    if snapshot is not None:
        for tool in snapshot.tools:
            if tool.annotations is not None:
                snapshot_tool_hints[tool.name] = (
                    tool.annotations.read_only_hint,
                    tool.annotations.open_world_hint,
                )

    file_summaries: list[SourceFileSummary] = []
    all_findings: list[Finding] = []

    for src_file in source_files:
        try:
            rel_label = src_file.relative_to(base_root).as_posix()
        except ValueError:
            rel_label = src_file.name
        if src_file.suffix.lower() == ".py":
            f_summary, f_findings = _analyze_python_file(src_file, rel_label, snapshot_tool_hints)
        else:
            f_summary, f_findings = analyze_ts_js_file(src_file, rel_label, snapshot_tool_hints)
        file_summaries.append(f_summary)
        all_findings.extend(f_findings)

    all_findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id)
    )
    sev_counts = Counter(f.severity.value for f in all_findings)
    indet_count = sum(1 for f in all_findings if f.epistemic_class == EpistemicClass.INDETERMINATE)

    summary = SourceAuditSummary(
        files_scanned=len(file_summaries),
        parse_errors=sum(1 for f in file_summaries if f.parse_error is not None),
        tool_handlers_detected=sum(len(f.detected_tool_handlers) for f in file_summaries),
        total_findings=len(all_findings),
        by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        indeterminate_count=indet_count,
    )

    return SourceAuditReport(
        generated_at=datetime.now(UTC).isoformat(),
        target_path=target_path.name,
        correlated_snapshot_id=snapshot.target_id if snapshot is not None else None,
        files=file_summaries,
        findings=all_findings,
        summary=summary,
    )
