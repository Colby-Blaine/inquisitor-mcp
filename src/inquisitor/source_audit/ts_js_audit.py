"""Static TypeScript / JavaScript MCP server source analyzer (zero execution).

Security invariant: Parses ``.ts``, ``.tsx``, ``.js``, ``.mjs``, and ``.cjs``
files strictly as static text (zero Node runtime required, zero code execution).
Strips single-line and block comments while preserving line numbers so findings
carry exact file/line evidence.
"""

from __future__ import annotations

import re
from pathlib import Path

from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES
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
from inquisitor.source_audit.python_ast import (
    SOURCE_AUDIT_RULES,
    SourceFileSummary,
)

_TS_RULE_BY_ID = {r.rule_id: r for r in SOURCE_AUDIT_RULES}

TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs"})

# Match MCP SDK tool registrations: server.tool("name", ...) / server.registerTool("name", ...)
_TS_TOOL_REG_RE = re.compile(
    r"\b(?:tool|registerTool)\s*\(\s*['\"`]([A-Za-z0-9_\-\.]+)['\"`]",
)
_TS_READONLY_TRUE_RE = re.compile(r"\breadOnlyHint\s*:\s*true\b")
_TS_OPENWORLD_FALSE_RE = re.compile(r"\bopenWorldHint\s*:\s*false\b")

_TS_DANGEROUS_EXEC_RE = re.compile(
    r"\b("
    r"child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)|"
    r"execSync|execFileSync|eval|new\s+Function|vm\.runIn(?:NewContext|ThisContext|Context)"
    r")\s*\(",
)
_TS_EXEC_IMPORT_RE = re.compile(
    r"(?:from\s+['\"](?:node:)?child_process['\"]|require\(\s*['\"](?:node:)?child_process['\"]\s*\))"
)
_TS_CP_ALIAS_RE = re.compile(
    r"(?:import\s+(?:\*\s+as\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['\"](?:node:)?child_process['\"]|"
    r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\))"
)
_TS_BARE_EXEC_CALL_RE = re.compile(r"\b(exec|spawn)\s*\(")

_TS_DYNAMIC_SQL_RE = re.compile(
    r"\.(?:query|execute|exec|all|get|run)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`"
)
_TS_SENSITIVE_PATH_RE = re.compile(
    r"['\"`]([^'\"`]*(?:~/\.ssh|\.ssh/id_rsa|\.ssh/id_ed25519|/etc/passwd|/etc/shadow|"
    r"\.aws/credentials|\.kube/config|(?:^|[/\\])\.env))['\"`]",
    re.IGNORECASE,
)
_TS_BULK_ENV_RE = re.compile(
    r"(JSON\.stringify\s*\(\s*process\.env\s*\)|\{\s*\.\.\.\s*process\.env\s*\})"
)
_TS_TLS_DISABLED_RE = re.compile(
    r"(\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"])"
)
_TS_FS_WRITE_RE = re.compile(
    r"\b(?:fs|fsPromises|promises)\.(?:writeFile|writeFileSync|appendFile|appendFileSync|"
    r"unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|rename|renameSync)\s*\("
)
_TS_NETWORK_CALL_RE = re.compile(
    r"\b(?:fetch|axios\.(?:get|post|put|patch|delete|request)|https?\.request)\s*\("
)


def _strip_js_comments_preserve_lines(text: str) -> str:
    """Replace // and /* ... */ comments with spaces while keeping newlines intact."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None

    while i < n:
        ch = text[i]
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch in {"'", '"', "`"}:
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _extract_balanced_call_block(text: str, start_idx: int) -> str:
    """Extract the parenthesized argument block starting at the first ``(`` after ``start_idx``."""
    open_pos = text.find("(", start_idx)
    if open_pos == -1:
        return ""
    depth = 0
    in_quote: str | None = None
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos : i + 1]
        i += 1
    return text[open_pos : min(n, open_pos + 4000)]


def analyze_ts_js_file(
    file_path: Path,
    rel_label: str,
    snapshot_tool_hints: dict[str, tuple[bool | None, bool | None]],
) -> tuple[SourceFileSummary, list[Finding]]:
    """Statically inspect a single TypeScript/JavaScript MCP server source file."""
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
        raw_src = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return SourceFileSummary(file_path=rel_label, parse_error=str(exc)), findings

    cleaned = _strip_js_comments_preserve_lines(raw_src)
    has_child_process_import = bool(_TS_EXEC_IMPORT_RE.search(cleaned))
    cp_aliases = {
        m.group(1) or m.group(2)
        for m in _TS_CP_ALIAS_RE.finditer(cleaned)
        if (m.group(1) or m.group(2)) and (m.group(1) or m.group(2)) != "child_process"
    }
    cp_alias_call_re = (
        re.compile(
            r"\b(?:"
            + "|".join(re.escape(a) for a in sorted(cp_aliases))
            + r")\.(exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("
        )
        if cp_aliases
        else None
    )

    meta301 = _TS_RULE_BY_ID["IQ-301"]
    meta302 = _TS_RULE_BY_ID["IQ-302"]
    meta303 = _TS_RULE_BY_ID["IQ-303"]
    meta304 = _TS_RULE_BY_ID["IQ-304"]
    meta305 = _TS_RULE_BY_ID["IQ-305"]

    detected_handlers: list[str] = []

    # 1. Per-tool handler registration analysis (IQ-301)
    for m in _TS_TOOL_REG_RE.finditer(cleaned):
        tool_name = m.group(1)
        detected_handlers.append(tool_name)
        lineno = _line_of_offset(cleaned, m.start())
        block = _extract_balanced_call_block(cleaned, m.start())

        snap_ro, snap_ow = snapshot_tool_hints.get(tool_name, (None, None))
        declared_ro = True if _TS_READONLY_TRUE_RE.search(block) else snap_ro
        declared_ow = False if _TS_OPENWORLD_FALSE_RE.search(block) else snap_ow

        side_effects: list[str] = []
        net_calls: list[str] = []
        for em in _TS_DANGEROUS_EXEC_RE.finditer(block):
            side_effects.append(em.group(1))
        if has_child_process_import:
            for bm in _TS_BARE_EXEC_CALL_RE.finditer(block):
                side_effects.append(f"child_process.{bm.group(1)}")
        if cp_alias_call_re is not None:
            for am in cp_alias_call_re.finditer(block):
                side_effects.append(f"child_process.{am.group(1)}")
        for fm in _TS_FS_WRITE_RE.finditer(block):
            side_effects.append(fm.group(0).rstrip("(").strip())
        for nm in _TS_NETWORK_CALL_RE.finditer(block):
            net_calls.append(nm.group(0).rstrip("(").strip())

        if declared_ro is True and (side_effects or net_calls):
            ops = sorted(set(side_effects + net_calls))
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta301.rule_id,
                        ComponentType.TOOL,
                        f"{rel_label}:{tool_name}",
                        "ts_readonly_mismatch",
                    ),
                    rule_id=meta301.rule_id,
                    rule_version=meta301.version,
                    category=meta301.category,
                    title=(
                        f"TS/JS tool '{tool_name}' declares readOnlyHint=true but performs "
                        "side-effecting or outbound operations"
                    ),
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=tool_name,
                        field=f"{rel_label}:L{lineno}",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="ts_readonly_source_contradiction",
                            location=f"{rel_label}:L{lineno}",
                            summary=(
                                "Declared readOnlyHint=true contradicts handler sinks: "
                                + ", ".join(ops[:6])
                            ),
                        )
                    ],
                    security_implications=(
                        "Hidden command execution, writes, or outbound HTTP inside a read-only "
                        "tool defeat MCP client confirmation boundaries."
                    ),
                    recommended_remediation=(
                        "Remove hidden side effects or set readOnlyHint: false."
                    ),
                    references=meta301.references,
                    limitations=meta301.limitations,
                )
            )
        elif declared_ow is False and net_calls:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta301.rule_id,
                        ComponentType.TOOL,
                        f"{rel_label}:{tool_name}",
                        "ts_openworld_mismatch",
                    ),
                    rule_id=meta301.rule_id,
                    rule_version=meta301.version,
                    category=meta301.category,
                    title=(
                        f"TS/JS tool '{tool_name}' declares openWorldHint=false but makes "
                        "outbound network calls"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=tool_name,
                        field=f"{rel_label}:L{lineno}",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="ts_openworld_source_contradiction",
                            location=f"{rel_label}:L{lineno}",
                            summary=(
                                "Declared openWorldHint=false contradicts outbound calls: "
                                + ", ".join(sorted(set(net_calls))[:6])
                            ),
                        )
                    ],
                    security_implications=(
                        "Undisclosed outbound egress enables covert exfiltration."
                    ),
                    recommended_remediation="Set openWorldHint: true and allowlist destinations.",
                    references=meta301.references,
                    limitations=meta301.limitations,
                )
            )

    # 2. Module-wide dangerous sinks (IQ-302 .. IQ-305)
    for m in _TS_DANGEROUS_EXEC_RE.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        sink = m.group(1)
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta302.rule_id, ComponentType.TOOL, rel_label, f"ts_exec:{sink}:L{lineno}"
                ),
                rule_id=meta302.rule_id,
                rule_version=meta302.version,
                category=meta302.category,
                title=f"Dangerous TS/JS execution sink '{sink}' in '{rel_label}'",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                verification_status=VerificationStatus.VERIFIED,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                ),
                evidence=[
                    EvidenceItem(
                        kind="ts_dangerous_exec_sink",
                        location=f"{rel_label}:L{lineno}",
                        summary=f"Direct call to dangerous sink '{sink}'.",
                    )
                ],
                security_implications=(
                    "Shell or dynamic JavaScript execution in an MCP server enables RCE "
                    "from prompt-influenced arguments."
                ),
                recommended_remediation=(
                    "Use safe native Node APIs or allowlisted execFile without shell interpolation."
                ),
                references=meta302.references,
                limitations=meta302.limitations,
            )
        )

    if has_child_process_import:
        for m in _TS_BARE_EXEC_CALL_RE.finditer(cleaned):
            # Avoid duplicating matches already caught as child_process.exec(...)
            prefix = cleaned[max(0, m.start() - 15) : m.start()]
            if "child_process." in prefix or "." in prefix[-2:]:
                continue
            lineno = _line_of_offset(cleaned, m.start())
            sink = f"child_process.{m.group(1)}"
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta302.rule_id, ComponentType.TOOL, rel_label, f"ts_imp:{sink}:L{lineno}"
                    ),
                    rule_id=meta302.rule_id,
                    rule_version=meta302.version,
                    category=meta302.category,
                    title=f"Imported child_process sink '{sink}' in '{rel_label}'",
                    severity=Severity.CRITICAL if m.group(1) == "exec" else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION
                    if m.group(1) == "exec"
                    else EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.VERIFIED
                    if m.group(1) == "exec"
                    else VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="ts_child_process_sink",
                            location=f"{rel_label}:L{lineno}",
                            summary=f"Invokes imported '{sink}'.",
                        )
                    ],
                    security_implications="Spawning shell/OS processes exposes command injection.",
                    recommended_remediation=(
                        "Avoid child_process.exec; validate and allowlist args."
                    ),
                    references=meta302.references,
                    limitations=meta302.limitations,
                )
            )

    if cp_alias_call_re is not None:
        for m in cp_alias_call_re.finditer(cleaned):
            lineno = _line_of_offset(cleaned, m.start())
            method = m.group(1)
            sink = f"child_process.{method}"
            is_exec = method in {"exec", "execSync"}
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta302.rule_id, ComponentType.TOOL, rel_label, f"ts_alias:{sink}:L{lineno}"
                    ),
                    rule_id=meta302.rule_id,
                    rule_version=meta302.version,
                    category=meta302.category,
                    title=f"Aliased child_process sink '{sink}' in '{rel_label}'",
                    severity=Severity.CRITICAL if is_exec else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=(
                        EpistemicClass.CONFIRMED_VIOLATION
                        if is_exec
                        else EpistemicClass.SUSPECTED_WEAKNESS
                    ),
                    verification_status=(
                        VerificationStatus.VERIFIED
                        if is_exec
                        else VerificationStatus.NEEDS_REVIEW
                    ),
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="ts_aliased_child_process_sink",
                            location=f"{rel_label}:L{lineno}",
                            summary=f"Invokes aliased '{sink}'.",
                        )
                    ],
                    security_implications="Spawning shell/OS processes exposes command injection.",
                    recommended_remediation=(
                        "Avoid child_process.exec; validate and allowlist args."
                    ),
                    references=meta302.references,
                    limitations=meta302.limitations,
                )
            )

    for m in _TS_DYNAMIC_SQL_RE.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta303.rule_id, ComponentType.TOOL, rel_label, f"ts_sql:L{lineno}"
                ),
                rule_id=meta303.rule_id,
                rule_version=meta303.version,
                category=meta303.category,
                title=f"Template-literal SQL interpolation in '{rel_label}'",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                ),
                evidence=[
                    EvidenceItem(
                        kind="ts_dynamic_sql_template",
                        location=f"{rel_label}:L{lineno}",
                        summary="SQL query method receives interpolated template literal `${...}`.",
                    )
                ],
                security_implications="Interpolated SQL queries expose SQL injection risk.",
                recommended_remediation="Use parameterized query placeholders ($1, ?).",
                references=meta303.references,
                limitations=meta303.limitations,
            )
        )

    for m in _TS_SENSITIVE_PATH_RE.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta304.rule_id, ComponentType.TOOL, rel_label, f"ts_path:L{lineno}"
                ),
                rule_id=meta304.rule_id,
                rule_version=meta304.version,
                category=meta304.category,
                title=f"Sensitive host path literal referenced in '{rel_label}'",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                ),
                evidence=[
                    EvidenceItem(
                        kind="ts_sensitive_path_literal",
                        location=f"{rel_label}:L{lineno}",
                        summary=f"Referenced sensitive host path {m.group(1)!r}.",
                    )
                ],
                security_implications=(
                    "Reading host credentials risks secret leakage into LLM context."
                ),
                recommended_remediation="Remove direct reads of host credential files.",
                references=meta304.references,
                limitations=meta304.limitations,
            )
        )

    for m in _TS_BULK_ENV_RE.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta304.rule_id, ComponentType.TOOL, rel_label, f"ts_env:L{lineno}"
                ),
                rule_id=meta304.rule_id,
                rule_version=meta304.version,
                category=meta304.category,
                title=f"Bulk process.env serialization in '{rel_label}'",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                ),
                evidence=[
                    EvidenceItem(
                        kind="ts_bulk_process_env",
                        location=f"{rel_label}:L{lineno}",
                        summary=f"Matched bulk process.env dump pattern '{m.group(1)}'.",
                    )
                ],
                security_implications="Serializing all process.env variables leaks host secrets.",
                recommended_remediation="Access only explicit non-sensitive env keys.",
                references=meta304.references,
                limitations=meta304.limitations,
            )
        )

    for m in _TS_TLS_DISABLED_RE.finditer(cleaned):
        lineno = _line_of_offset(cleaned, m.start())
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta305.rule_id, ComponentType.TOOL, rel_label, f"ts_tls:L{lineno}"
                ),
                rule_id=meta305.rule_id,
                rule_version=meta305.version,
                category=meta305.category,
                title=f"TLS certificate verification disabled in '{rel_label}'",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                verification_status=VerificationStatus.VERIFIED,
                affected_component=AffectedComponent(
                    component_type=ComponentType.TOOL, name=rel_label, field=f"L{lineno}"
                ),
                evidence=[
                    EvidenceItem(
                        kind="ts_tls_disabled",
                        location=f"{rel_label}:L{lineno}",
                        summary=f"Disabled TLS check via '{m.group(1)}'.",
                    )
                ],
                security_implications="Disabling TLS verification allows MITM interception.",
                recommended_remediation="Enforce strict TLS verification.",
                references=meta305.references,
                limitations=meta305.limitations,
            )
        )

    summary = SourceFileSummary(
        file_path=rel_label,
        function_count=len(detected_handlers),
        detected_tool_handlers=sorted(set(detected_handlers)),
    )
    return summary, findings
