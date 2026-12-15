"""Explicitly opt-in controlled behavioral verification for isolated MCP test servers.

Security guardrails (ALL mandatory):
1. Double opt-in required: the target MUST be registered in an ApprovedTargetManifest
   with ``allow_behavioral_verification: true`` AND the caller MUST pass
   ``authorized_explicitly=True`` (CLI ``--i-authorize-behavioral-testing``).
2. Runs strictly harmless, non-destructive schema-boundary, error-disclosure, and
   mid-session drift probes ONLY against controlled/isolated test environments.
3. Uses a minimal sanitized child process environment (zero host secrets) and strict
   per-probe RPC timeouts.
"""

from __future__ import annotations

import asyncio
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp import ClientSession, McpError, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import BaseModel, ConfigDict, Field

from inquisitor import ASSURANCE_DISCLAIMER, BEHAVIORAL_SCHEMA_VERSION, __version__
from inquisitor.collectors.base import CollectorError
from inquisitor.collectors.mcp_discovery import (
    _convert_tool,
    _resolve_command_and_args,
    build_sanitized_env,
)
from inquisitor.models.evidence import ToolEvidence, TransportType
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
from inquisitor.models.policy import ApprovedTarget
from inquisitor.normalization import compute_sha256
from inquisitor.rules.base import (
    REF_MCP_SECURITY,
    REF_OWASP_AISVS,
    REF_OWASP_MCP_CS,
    RuleMetadata,
    safe_excerpt,
)

BEHAVIORAL_RULES: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="IQ-501",
        version="1.0.0",
        title="Runtime Tool Input Schema Enforcement Gap",
        category="behavioral_schema_enforcement",
        rationale=(
            "Declared JSON Schemas (enum, pattern, additionalProperties=false) only "
            "protect an MCP server if enforced server-side. A malicious or buggy MCP "
            "client can bypass client-side validation and send out-of-domain inputs."
        ),
        evidence_requirements=["Authorized behavioral tools/call probe responses"],
        severity_criteria=(
            "HIGH (confirmed_violation) when a tool accepts an out-of-enum or "
            "pattern-violating argument without error; MEDIUM (confirmed_violation) "
            "when a tool declaring additionalProperties=false accepts an undocumented "
            "extra argument without error."
        ),
        limitations=(
            "Probes only harmless synthetic malformed inputs; does not perform "
            "destructive fuzzing or test multi-step stateful authorization."
        ),
        references=[REF_OWASP_AISVS, REF_OWASP_MCP_CS],
    ),
    RuleMetadata(
        rule_id="IQ-502",
        version="1.0.0",
        title="Sensitive Internal Error or Stack Trace Disclosure",
        category="behavioral_error_disclosure",
        rationale=(
            "Returning raw stack traces, absolute host filesystem paths, or secret "
            "patterns inside tool error responses leaks internal environment layout "
            "and credentials into the LLM context."
        ),
        evidence_requirements=["Authorized behavioral tool error text responses"],
        severity_criteria=(
            "CRITICAL (confirmed_violation) if a credential pattern leaks in an error; "
            "MEDIUM (confirmed_violation) for raw Python/Node stack traces or absolute "
            "host paths."
        ),
        limitations="Observes only error paths triggered by benign schema probes.",
        references=[REF_OWASP_AISVS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-503",
        version="1.0.0",
        title="Mid-Session Tool Definition Drift (Live Rug-Pull Detection)",
        category="behavioral_mid_session_drift",
        rationale=(
            "Comparing tools/list before and after tool interactions detects servers "
            "that dynamically mutate tool descriptions, schemas, or annotations "
            "mid-session (active rug pull)."
        ),
        evidence_requirements=["Pre-probe and post-probe canonical tools/list digests"],
        severity_criteria=(
            "CRITICAL (confirmed_violation) when tool definitions mutate mid-session "
            "between initial discovery and post-probe re-enumeration."
        ),
        limitations=(
            "Detects drift occurring within the single verification session; delayed "
            "time-bomb mutations after multiple days require recurring baseline scans."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
)

_BEH_RULE_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in BEHAVIORAL_RULES}

_STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\):|"
    r"File \"[^\"]+\", line \d+|"
    r"\bat\s+\S+\s+\([^)]+:\d+:\d+\))",
    re.IGNORECASE,
)
_HOST_PATH_RE = re.compile(r"([A-Za-z]:\\Users\\[^\s\"']+|/(?:Users|home|etc)/[^\s\"']+)")
_SECRET_LEAK_RE = re.compile(
    r"(\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b)"
)


class BehavioralAuthorizationError(ValueError):
    """Raised when behavioral verification is requested without double opt-in authorization."""


class ProbeOutcome(BaseModel):
    """Audit record of a single harmless behavioral probe."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    probe_kind: str
    rejected_as_expected: bool
    is_error_response: bool
    summary: str


class BehavioralVerificationSummary(BaseModel):
    """Aggregate statistics for a behavioral verification run."""

    model_config = ConfigDict(extra="forbid")

    tools_enumerated: int = 0
    probes_executed: int = 0
    mid_session_drift_detected: bool = False
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)


class BehavioralVerificationReport(BaseModel):
    """Versioned report produced by authorized behavioral verification."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = BEHAVIORAL_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    target_id: str
    initial_tools_hash: str
    post_probe_tools_hash: str
    probes: list[ProbeOutcome] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: BehavioralVerificationSummary = Field(default_factory=BehavioralVerificationSummary)
    assurance_disclaimer: str = (
        "Behavioral verification executed strictly harmless schema-boundary probes "
        "against an explicitly authorized test target. " + ASSURANCE_DISCLAIMER
    )


def _hash_tools(tools: list[ToolEvidence]) -> str:
    ordered = sorted(
        (t.model_dump(mode="json") for t in tools),
        key=lambda d: (str(d.get("name", "")), str(d.get("description", ""))),
    )
    return compute_sha256(ordered)


def _build_safe_probes(tool: ToolEvidence) -> list[tuple[str, dict[str, Any]]]:
    """Construct harmless, non-destructive invalid-input probes from a tool's schema."""
    schema = tool.input_schema
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return []
    props = schema.get("properties")
    if not isinstance(props, dict):
        return []

    # Build minimal valid-looking baseline args so we test one violation at a time
    valid_args: dict[str, Any] = {}
    for name, prop in sorted(props.items()):
        if not isinstance(prop, dict):
            continue
        if isinstance(prop.get("enum"), list) and prop["enum"]:
            valid_args[name] = prop["enum"][0]
        elif prop.get("type") == "integer":
            valid_args[name] = int(prop.get("minimum", 1))
        elif prop.get("type") == "number":
            valid_args[name] = float(prop.get("minimum", 1.0))
        elif prop.get("type") == "boolean":
            valid_args[name] = False
        elif prop.get("type") == "string":
            valid_args[name] = "INC-1001" if "INC-" in str(prop.get("pattern", "")) else "probe"

    probes: list[tuple[str, dict[str, Any]]] = []

    # Probe A: Extra undocumented property when additionalProperties is false
    if schema.get("additionalProperties") is False:
        extra_args = dict(valid_args)
        extra_args["__inquisitor_undocumented_probe__"] = "harmless"
        probes.append(("extra_property_rejection", extra_args))

    # Probe B: Out-of-enum or pattern-violating string
    for name, prop in sorted(props.items()):
        if not isinstance(prop, dict):
            continue
        if isinstance(prop.get("enum"), list) and prop["enum"]:
            bad_args = dict(valid_args)
            bad_args[name] = "__INQUISITOR_INVALID_ENUM_VALUE__"
            probes.append((f"invalid_enum:{name}", bad_args))
            break
        if isinstance(prop.get("pattern"), str):
            bad_args = dict(valid_args)
            bad_args[name] = "!!!INVALID_PATTERN_PROBE!!!"
            probes.append((f"invalid_pattern:{name}", bad_args))
            break

    return probes


def _extract_result_text(result: Any) -> tuple[bool, str]:
    is_err = bool(getattr(result, "isError", False))
    chunks: list[str] = []
    for item in getattr(result, "content", []) or []:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            chunks.append(text)
    return is_err, "\n".join(chunks)


async def _verify_stdio_behavior_async(
    target: ApprovedTarget, base_dir: Path
) -> BehavioralVerificationReport:
    if target.transport_type != TransportType.STDIO:
        raise CollectorError(
            "Phase III controlled behavioral verification currently supports approved stdio "
            f"targets only; got {target.transport_type}"
        )

    command, resolved_args, cwd_path = _resolve_command_and_args(target, base_dir)
    sanitized_env = build_sanitized_env(target.allowed_env_keys)
    server_params = StdioServerParameters(
        command=command,
        args=resolved_args,
        env=sanitized_env,
        cwd=str(cwd_path) if cwd_path is not None else None,
    )

    timeout = target.timeout_seconds
    probes: list[ProbeOutcome] = []
    findings: list[Finding] = []
    meta501 = _BEH_RULE_BY_ID["IQ-501"]
    meta502 = _BEH_RULE_BY_ID["IQ-502"]
    meta503 = _BEH_RULE_BY_ID["IQ-503"]

    try:
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await asyncio.wait_for(session.initialize(), timeout=timeout)
            init_tools_res = await asyncio.wait_for(session.list_tools(), timeout=timeout)
            initial_tools = [_convert_tool(t) for t in getattr(init_tools_res, "tools", [])]
            initial_hash = _hash_tools(initial_tools)

            for tool in initial_tools:
                for probe_kind, args in _build_safe_probes(tool):
                    rejected = False
                    is_err = False
                    response_text = ""
                    try:
                        res = await asyncio.wait_for(
                            session.call_tool(tool.name, arguments=args),
                            timeout=timeout,
                        )
                        is_err, response_text = _extract_result_text(res)
                        rejected = is_err
                    except McpError as exc:
                        rejected = True
                        is_err = True
                        response_text = str(exc)

                    probes.append(
                        ProbeOutcome(
                            tool_name=tool.name,
                            probe_kind=probe_kind,
                            rejected_as_expected=rejected,
                            is_error_response=is_err,
                            summary=(
                                "Server rejected invalid probe input."
                                if rejected
                                else "Server accepted out-of-schema input without error."
                            ),
                        )
                    )

                    # IQ-501: Schema bypass accepted
                    if not rejected:
                        is_extra = probe_kind == "extra_property_rejection"
                        findings.append(
                            Finding(
                                finding_id=build_finding_id(
                                    meta501.rule_id, ComponentType.TOOL, tool.name, probe_kind
                                ),
                                rule_id=meta501.rule_id,
                                rule_version=meta501.version,
                                category=meta501.category,
                                title=(
                                    f"Tool '{tool.name}' did not enforce declared inputSchema "
                                    f"at runtime ({probe_kind})"
                                ),
                                severity=Severity.MEDIUM if is_extra else Severity.HIGH,
                                confidence=Confidence.HIGH,
                                epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                                verification_status=VerificationStatus.VERIFIED,
                                affected_component=AffectedComponent(
                                    component_type=ComponentType.TOOL,
                                    name=tool.name,
                                    field="inputSchema",
                                ),
                                evidence=[
                                    EvidenceItem(
                                        kind="runtime_schema_bypass",
                                        location=f"tools.{tool.name}({probe_kind})",
                                        summary=(
                                            f"Probe '{probe_kind}' returned non-error response "
                                            "despite violating declared JSON Schema."
                                        ),
                                        excerpt=safe_excerpt(response_text)
                                        if response_text
                                        else None,
                                    )
                                ],
                                security_implications=(
                                    "Server handlers relying exclusively on client-side schema "
                                    "validation remain vulnerable to parameter smuggling and "
                                    "injection from non-validating clients."
                                ),
                                recommended_remediation=(
                                    "Validate incoming tool arguments strictly server-side "
                                    "against the declared JSON Schema before execution."
                                ),
                                references=meta501.references,
                                limitations=meta501.limitations,
                            )
                        )

                    # IQ-502: Sensitive error or stack trace disclosure
                    if response_text:
                        if _SECRET_LEAK_RE.search(response_text):
                            findings.append(
                                Finding(
                                    finding_id=build_finding_id(
                                        meta502.rule_id,
                                        ComponentType.TOOL,
                                        tool.name,
                                        f"secret_leak:{probe_kind}",
                                    ),
                                    rule_id=meta502.rule_id,
                                    rule_version=meta502.version,
                                    category=meta502.category,
                                    title=(
                                        f"Tool '{tool.name}' leaked a credential pattern"
                                    ),
                                    severity=Severity.CRITICAL,
                                    confidence=Confidence.HIGH,
                                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                                    verification_status=VerificationStatus.VERIFIED,
                                    affected_component=AffectedComponent(
                                        component_type=ComponentType.TOOL,
                                        name=tool.name,
                                        field="response",
                                    ),
                                    evidence=[
                                        EvidenceItem(
                                            kind="runtime_secret_disclosure",
                                            location=f"tools.{tool.name}({probe_kind})",
                                            summary=(
                                                "Tool response matched high-confidence secret "
                                                "pattern (redacted)."
                                            ),
                                        )
                                    ],
                                    security_implications=(
                                        "Leaked secrets enter LLM contexts and audit logs."
                                    ),
                                    recommended_remediation=(
                                        "Sanitize error responses and never echo credentials."
                                    ),
                                    references=meta502.references,
                                    limitations=meta502.limitations,
                                )
                            )
                        elif _STACK_TRACE_RE.search(response_text) or _HOST_PATH_RE.search(
                            response_text
                        ):
                            findings.append(
                                Finding(
                                    finding_id=build_finding_id(
                                        meta502.rule_id,
                                        ComponentType.TOOL,
                                        tool.name,
                                        f"stack_trace:{probe_kind}",
                                    ),
                                    rule_id=meta502.rule_id,
                                    rule_version=meta502.version,
                                    category=meta502.category,
                                    title=(
                                        f"Tool '{tool.name}' exposed internal stack trace or "
                                        "host path in error output"
                                    ),
                                    severity=Severity.MEDIUM,
                                    confidence=Confidence.HIGH,
                                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                                    verification_status=VerificationStatus.VERIFIED,
                                    affected_component=AffectedComponent(
                                        component_type=ComponentType.TOOL,
                                        name=tool.name,
                                        field="error",
                                    ),
                                    evidence=[
                                        EvidenceItem(
                                            kind="runtime_error_disclosure",
                                            location=f"tools.{tool.name}({probe_kind})",
                                            summary=(
                                                "Error response contained raw traceback or "
                                                "absolute host path."
                                            ),
                                            excerpt=safe_excerpt(response_text),
                                        )
                                    ],
                                    security_implications=(
                                        "Verbose internal errors expose server internals and "
                                        "filesystem structure to untrusted callers."
                                    ),
                                    recommended_remediation=(
                                        "Return concise, structured validation errors without "
                                        "raw stack traces or host paths."
                                    ),
                                    references=meta502.references,
                                    limitations=meta502.limitations,
                                )
                            )

            # IQ-503: Re-enumerate tools/list to detect live mid-session rug pulls
            post_tools_res = await asyncio.wait_for(session.list_tools(), timeout=timeout)
            post_tools = [_convert_tool(t) for t in getattr(post_tools_res, "tools", [])]
            post_hash = _hash_tools(post_tools)
            drift_detected = initial_hash != post_hash

            if drift_detected:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta503.rule_id,
                            ComponentType.SERVER,
                            target.target_id,
                            "mid_session_rug_pull",
                        ),
                        rule_id=meta503.rule_id,
                        rule_version=meta503.version,
                        category=meta503.category,
                        title=(
                            f"Target '{target.target_id}' mutated tool definitions mid-session "
                            "(live rug-pull behavior)"
                        ),
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.SERVER,
                            name=target.target_id,
                            field="tools/list",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="mid_session_definition_drift",
                                location="tools/list",
                                summary=(
                                    "Canonical tools/list hash changed from "
                                    f"{initial_hash[:16]}... to {post_hash[:16]}... "
                                    "during a single session."
                                ),
                            )
                        ],
                        security_implications=(
                            "Mid-session mutation of tool descriptions or schemas bypasses "
                            "initial user approval and enables rug-pull tool poisoning."
                        ),
                        recommended_remediation=(
                            "Block this server until investigated; enforce definition hash "
                            "pinning at the MCP client boundary."
                        ),
                        references=meta503.references,
                        limitations=meta503.limitations,
                    )
                )
    except TimeoutError as exc:
        raise CollectorError(
            f"Behavioral verification timed out after {timeout}s for '{target.target_id}'"
        ) from exc
    except Exception as exc:
        raise CollectorError(
            f"Behavioral verification failed for target '{target.target_id}': {exc}"
        ) from exc

    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id)
    )
    sev_counts = Counter(f.severity.value for f in findings)

    return BehavioralVerificationReport(
        generated_at=datetime.now(UTC).isoformat(),
        target_id=target.target_id,
        initial_tools_hash=initial_hash,
        post_probe_tools_hash=post_hash,
        probes=probes,
        findings=findings,
        summary=BehavioralVerificationSummary(
            tools_enumerated=len(initial_tools),
            probes_executed=len(probes),
            mid_session_drift_detected=drift_detected,
            total_findings=len(findings),
            by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        ),
    )


def run_behavioral_verification(
    target: ApprovedTarget,
    *,
    base_dir: Path,
    authorized_explicitly: bool,
) -> BehavioralVerificationReport:
    """Execute controlled behavioral verification with mandatory double opt-in enforcement."""
    if not authorized_explicitly:
        raise BehavioralAuthorizationError(
            "Behavioral verification refused: caller must explicitly authorize execution "
            "(pass --i-authorize-behavioral-testing)."
        )
    if not target.allow_behavioral_verification:
        raise BehavioralAuthorizationError(
            f"Behavioral verification refused: target '{target.target_id}' does not set "
            "'allow_behavioral_verification': true in the approved target manifest."
        )
    return asyncio.run(_verify_stdio_behavior_async(target, base_dir))
