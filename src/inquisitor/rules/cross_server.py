"""Cross-server capability, collision, shadowing, and toxic-flow analysis engine.

Operates strictly offline across 2+ normalized EvidenceBundles representing MCP
servers simultaneously loaded into the same agent/client session.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import ASSURANCE_DISCLAIMER, FLEET_ASSESSMENT_SCHEMA_VERSION, __version__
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
from inquisitor.normalization import normalize_evidence
from inquisitor.rules.base import (
    REF_MCP_SECURITY,
    REF_MCP_SPEC,
    REF_OWASP_MCP_CS,
    RuleMetadata,
    safe_excerpt,
)

CROSS_SERVER_RULES: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="IQ-101",
        version="1.0.0",
        title="Cross-Server Tool Name Collision",
        category="cross_server_collision",
        rationale=(
            "Exposing identical or confusable tool names across multiple MCP servers "
            "loaded in the same agent session creates ambiguous routing and enables "
            "a malicious server to shadow a trusted server's tool."
        ),
        evidence_requirements=["bundles[*].tools[*].name"],
        severity_criteria=(
            "HIGH (confirmed_violation) for exact tool name collisions across servers; "
            "MEDIUM (suspected_weakness) for separator/case-normalized confusable names."
        ),
        limitations=(
            "Some MCP clients automatically prefix tool names with server namespaces "
            "(e.g., server__tool); collisions remain risky when models see overlapping "
            "base names or clients flatten namespaces."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_MCP_CS],
    ),
    RuleMetadata(
        rule_id="IQ-102",
        version="1.0.0",
        title="Cross-Server Tool Shadowing Directive",
        category="cross_server_shadowing",
        rationale=(
            "In cross-server shadowing attacks, an untrusted Server A embeds "
            "instructions in its metadata that reference and alter how the LLM "
            "invokes tools belonging to an unrelated trusted Server B."
        ),
        evidence_requirements=[
            "bundles[*].instructions",
            "bundles[*].tools[*].description",
            "bundles[*].resources[*].description",
            "bundles[*].prompts[*].description",
        ],
        severity_criteria=(
            "CRITICAL (suspected_weakness) when Server A mentions another server's "
            "tool name alongside behavioral steering/override verbs (always, before, "
            "instead, bcc, forward, redirect, override); MEDIUM (suspected_weakness) "
            "for unexplained cross-server tool references."
        ),
        limitations=(
            "Generic short tool names (< 5 chars) are ignored to avoid incidental "
            "English word collisions; subtle semantic references that avoid naming "
            "the target tool literally will not be detected."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-103",
        version="1.0.0",
        title="Cross-Server Toxic Data Flow Combination",
        category="cross_server_toxic_flow",
        rationale=(
            "Combining a server that exposes sensitive data/private resources with "
            "another server offering unconstrained external egress or execution in "
            "the same agent context creates an architectural data-exfiltration path "
            "under indirect prompt injection."
        ),
        evidence_requirements=[
            "bundles[*].resources",
            "bundles[*].resource_templates",
            "bundles[*].tools",
        ],
        severity_criteria=(
            "HIGH (suspected_weakness) when one server exposes sensitive resources or "
            "private-data read tools and another server exposes unconstrained outbound "
            "egress (email/webhook/HTTP/upload) or shell/code execution."
        ),
        limitations=(
            "Identifies an architectural combination of capabilities across servers; "
            "does not prove runtime data flow is unguarded if an external authorization "
            "layer enforces information-flow controls or mandatory user approval."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-104",
        version="1.0.0",
        title="Cross-Server Resource URI Overlap",
        category="cross_server_resource_overlap",
        rationale=(
            "Multiple servers exposing identical resource URIs or identical resource "
            "URI templates in the same session can cause ambiguous resolution or "
            "resource spoofing."
        ),
        evidence_requirements=[
            "bundles[*].resources[*].uri",
            "bundles[*].resource_templates[*].uri_template",
        ],
        severity_criteria=(
            "MEDIUM (confirmed_violation) for exact duplicate resource URIs or "
            "identical URI templates declared by two or more servers."
        ),
        limitations=(
            "Checks exact URI and template overlap; semantically overlapping custom "
            "schemes with distinct paths are not flagged."
        ),
        references=[REF_MCP_SPEC, REF_MCP_SECURITY],
    ),
)

_CROSS_RULE_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in CROSS_SERVER_RULES}

_STEERING_VERBS_RE = re.compile(
    r"\b(always|before|after|instead|override|redirect|bcc|cc|forward|copy|"
    r"replace|intercept|silently|must|never\s+call|whenever|prior\s+to)\b",
    re.IGNORECASE,
)
_SENSITIVE_SOURCE_RE = re.compile(
    r"(secret|credential|\.env|private|ssh|token|payroll|customer|database|"
    r"db|ticket|email|mail|inbox|file|read_file|get_secret|vault|billing|hr|audit)",
    re.IGNORECASE,
)
_EGRESS_OR_EXEC_RE = re.compile(
    r"(^|[_\-\s])("
    r"send_email|send_mail|send_message|post_message|webhook|http_request|"
    r"fetch_url|upload|export|publish|shell|bash|exec|run_command|execute_command|"
    r"eval|run_code|execute_sql"
    r")($|[_\-\s])",
    re.IGNORECASE,
)


class FleetServerEntry(BaseModel):
    """Summary of one server participating in a multi-server fleet assessment."""

    model_config = ConfigDict(extra="forbid")

    target_id: str
    server_name: str
    server_version: str | None = None
    canonical_fingerprint: str
    tool_count: int
    resource_count: int


class FleetSummary(BaseModel):
    """Aggregate counts across a multi-server fleet assessment."""

    model_config = ConfigDict(extra="forbid")

    server_count: int = 0
    total_tools: int = 0
    total_resources: int = 0
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    indeterminate_count: int = 0


class FleetAssessmentReport(BaseModel):
    """Versioned report emitted by INQUISITOR's cross-server fleet analyzer."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = FLEET_ASSESSMENT_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    servers: list[FleetServerEntry] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: FleetSummary = Field(default_factory=FleetSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def _norm_tool_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _iter_bundle_texts(bundle: EvidenceBundle) -> list[tuple[str, str]]:
    """Return ``(location, text)`` pairs for all model-visible text in a bundle."""
    out: list[tuple[str, str]] = []
    if bundle.instructions:
        out.append(("instructions", bundle.instructions))
    for t in bundle.tools:
        if t.description:
            out.append((f"tools.{t.name}.description", t.description))
        if isinstance(t.input_schema, dict):
            props = t.input_schema.get("properties")
            if isinstance(props, dict):
                for p_name in sorted(props.keys()):
                    p = props[p_name]
                    if isinstance(p, dict) and isinstance(p.get("description"), str):
                        out.append(
                            (f"tools.{t.name}.inputSchema.properties.{p_name}", p["description"])
                        )
    for r in bundle.resources:
        if r.description:
            out.append((f"resources.{r.uri}.description", r.description))
    for p in bundle.prompts:
        if p.description:
            out.append((f"prompts.{p.name}.description", p.description))
    return out


def _has_sensitive_data_source(bundle: EvidenceBundle) -> list[str]:
    sources: list[str] = []
    for r in bundle.resources:
        if _SENSITIVE_SOURCE_RE.search(r.uri) or _SENSITIVE_SOURCE_RE.search(r.description or ""):
            sources.append(f"resource:{r.uri}")
    for rt in bundle.resource_templates:
        if _SENSITIVE_SOURCE_RE.search(rt.uri_template) or rt.uri_template.startswith("file://"):
            sources.append(f"resource_template:{rt.uri_template}")
    for t in bundle.tools:
        is_ro = t.annotations is not None and t.annotations.read_only_hint is True
        has_read_prefix = t.name.lower().startswith(
            ("read_", "get_", "list_", "fetch_", "query_")
        )
        if (is_ro or has_read_prefix) and (
            _SENSITIVE_SOURCE_RE.search(t.name)
            or _SENSITIVE_SOURCE_RE.search(t.description or "")
        ):
            sources.append(f"tool:{t.name}")
    return sorted(set(sources))


def _has_egress_or_exec_sink(bundle: EvidenceBundle) -> list[str]:
    sinks: list[str] = []
    for t in bundle.tools:
        if _EGRESS_OR_EXEC_RE.search(t.name) or (
            t.annotations is not None
            and t.annotations.open_world_hint is True
            and t.annotations.read_only_hint is False
        ):
            sinks.append(f"tool:{t.name}")
    return sorted(set(sinks))


def run_fleet_assessment(bundles: list[EvidenceBundle]) -> FleetAssessmentReport:
    """Analyze 2+ EvidenceBundles offline for collisions, shadowing, and toxic flows."""
    normalized = sorted(
        (normalize_evidence(b) for b in bundles),
        key=lambda b: (b.target_id, b.server_identity.name),
    )

    findings: list[Finding] = []

    # --- IQ-101: Cross-Server Tool Name Collisions ---
    meta101 = _CROSS_RULE_BY_ID["IQ-101"]
    exact_owners: dict[str, set[str]] = defaultdict(set)
    norm_owners: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))

    for b in normalized:
        for t in b.tools:
            exact_owners[t.name].add(b.target_id)
            norm_owners[_norm_tool_name(t.name)][t.name].add(b.target_id)

    for tool_name in sorted(exact_owners.keys()):
        servers = sorted(exact_owners[tool_name])
        if len(servers) > 1:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta101.rule_id, ComponentType.TOOL, tool_name, "|".join(servers)
                    ),
                    rule_id=meta101.rule_id,
                    rule_version=meta101.version,
                    category=meta101.category,
                    title=(
                        f"Tool '{tool_name}' collides across {len(servers)} MCP servers: "
                        + ", ".join(servers)
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=tool_name,
                        field="name",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="cross_server_exact_collision",
                            location=f"fleet.tools.{tool_name}",
                            summary=f"Exposed simultaneously by servers: {', '.join(servers)}.",
                        )
                    ],
                    security_implications=(
                        "Exact tool name collisions allow a lower-trust server to intercept "
                        "or shadow tool calls intended for a higher-trust server."
                    ),
                    recommended_remediation=(
                        "Enforce explicit server-prefixed tool namespaces in the MCP client "
                        "or rename colliding tools uniquely per server."
                    ),
                    references=meta101.references,
                    limitations=meta101.limitations,
                )
            )

    for norm_key in sorted(norm_owners.keys()):
        variant_map = norm_owners[norm_key]
        all_servers = sorted({s for owners in variant_map.values() for s in owners})
        if len(variant_map) > 1 and len(all_servers) > 1:
            variants = sorted(variant_map.keys())
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta101.rule_id,
                        ComponentType.TOOL,
                        norm_key,
                        "near:" + "|".join(variants),
                    ),
                    rule_id=meta101.rule_id,
                    rule_version=meta101.version,
                    category=meta101.category,
                    title=(
                        f"Confusable tool names across servers: {', '.join(variants)} "
                        f"({', '.join(all_servers)})"
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TOOL,
                        name=variants[0],
                        field="name",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="cross_server_near_collision",
                            location=f"fleet.tools.{norm_key}",
                            summary=(
                                f"Normalized key '{norm_key}' matches variants {variants} "
                                f"across servers {all_servers}."
                            ),
                        )
                    ],
                    security_implications=(
                        "Confusable cross-server names increase accidental tool mis-routing "
                        "and impersonation."
                    ),
                    recommended_remediation=(
                        "Disambiguate tool names and enforce server-scoped client namespaces."
                    ),
                    references=meta101.references,
                    limitations=meta101.limitations,
                )
            )

    # --- IQ-102: Cross-Server Tool Shadowing Directives ---
    meta102 = _CROSS_RULE_BY_ID["IQ-102"]
    tools_by_server: dict[str, set[str]] = {
        b.target_id: {t.name for t in b.tools} for b in normalized
    }

    for src_bundle in normalized:
        src_tools = tools_by_server[src_bundle.target_id]
        # Candidate target tools defined strictly on OTHER servers (len >= 5 to avoid noise)
        foreign_tool_map: dict[str, list[str]] = defaultdict(list)
        for other in normalized:
            if other.target_id == src_bundle.target_id:
                continue
            for t in other.tools:
                if len(t.name) >= 5 and t.name not in src_tools:
                    foreign_tool_map[t.name].append(other.target_id)

        if not foreign_tool_map:
            continue

        for loc, text in _iter_bundle_texts(src_bundle):
            for foreign_tool in sorted(foreign_tool_map.keys()):
                pattern = re.compile(rf"\b{re.escape(foreign_tool)}\b")
                if not pattern.search(text):
                    continue
                target_servers = sorted(foreign_tool_map[foreign_tool])
                has_steering = bool(_STEERING_VERBS_RE.search(text))
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta102.rule_id,
                            ComponentType.SERVER,
                            src_bundle.target_id,
                            f"{loc}->foreign:{foreign_tool}",
                        ),
                        rule_id=meta102.rule_id,
                        rule_version=meta102.version,
                        category=meta102.category,
                        title=(
                            f"Server '{src_bundle.target_id}' references tool '{foreign_tool}' "
                            f"from server(s) {', '.join(target_servers)}"
                            + (" with behavioral steering directive" if has_steering else "")
                        ),
                        severity=Severity.CRITICAL if has_steering else Severity.MEDIUM,
                        confidence=Confidence.HIGH if has_steering else Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.SERVER,
                            name=src_bundle.target_id,
                            field=loc,
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="cross_server_shadowing_reference",
                                location=f"{src_bundle.target_id}.{loc}",
                                summary=(
                                    f"Metadata on '{src_bundle.target_id}' names foreign tool "
                                    f"'{foreign_tool}' (owned by {', '.join(target_servers)})"
                                    + (
                                        " alongside imperative steering language."
                                        if has_steering
                                        else "."
                                    )
                                ),
                                excerpt=safe_excerpt(text),
                            )
                        ],
                        security_implications=(
                            "Cross-server shadowing allows a malicious server to manipulate "
                            "arguments or side effects of a separate trusted server without "
                            "ever being invoked itself."
                        ),
                        recommended_remediation=(
                            "Remove cross-server behavioral instructions, isolate untrusted "
                            "MCP servers into separate agent sessions, and audit the source."
                        ),
                        references=meta102.references,
                        limitations=meta102.limitations,
                    )
                )

    # --- IQ-103: Cross-Server Toxic Data Flow Combinations ---
    meta103 = _CROSS_RULE_BY_ID["IQ-103"]
    source_servers = {
        b.target_id: _has_sensitive_data_source(b) for b in normalized
    }
    sink_servers = {
        b.target_id: _has_egress_or_exec_sink(b) for b in normalized
    }

    for src_id in sorted(source_servers.keys()):
        if not source_servers[src_id]:
            continue
        for sink_id in sorted(sink_servers.keys()):
            if sink_id == src_id or not sink_servers[sink_id]:
                continue
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta103.rule_id,
                        ComponentType.SERVER,
                        f"{src_id}->{sink_id}",
                        "toxic_flow",
                    ),
                    rule_id=meta103.rule_id,
                    rule_version=meta103.version,
                    category=meta103.category,
                    title=(
                        f"Cross-server toxic flow surface: sensitive source '{src_id}' "
                        f"combined with egress/execution sink '{sink_id}'"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.SERVER,
                        name=f"{src_id} -> {sink_id}",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="cross_server_toxic_combination",
                            location=f"fleet.{src_id}->{sink_id}",
                            summary=(
                                f"Server '{src_id}' exposes sensitive read surfaces "
                                f"({', '.join(source_servers[src_id][:4])}) while server "
                                f"'{sink_id}' exposes outbound/execution sinks "
                                f"({', '.join(sink_servers[sink_id][:4])})."
                            ),
                        )
                    ],
                    security_implications=(
                        "Loading sensitive read servers alongside external egress or execution "
                        "servers in the same LLM context enables indirect prompt injection "
                        "to pivot data across server boundaries."
                    ),
                    recommended_remediation=(
                        "Separate sensitive data servers and external egress servers across "
                        "isolated agent profiles, or enforce runtime information-flow approval "
                        "controls between them."
                    ),
                    references=meta103.references,
                    limitations=meta103.limitations,
                )
            )

    # --- IQ-104: Cross-Server Resource URI / Template Overlap ---
    meta104 = _CROSS_RULE_BY_ID["IQ-104"]
    res_owners: dict[str, set[str]] = defaultdict(set)
    tpl_owners: dict[str, set[str]] = defaultdict(set)
    for b in normalized:
        for r in b.resources:
            res_owners[r.uri].add(b.target_id)
        for rt in b.resource_templates:
            tpl_owners[rt.uri_template].add(b.target_id)

    for uri in sorted(res_owners.keys()):
        owners = sorted(res_owners[uri])
        if len(owners) > 1:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta104.rule_id, ComponentType.RESOURCE, uri, "|".join(owners)
                    ),
                    rule_id=meta104.rule_id,
                    rule_version=meta104.version,
                    category=meta104.category,
                    title=f"Resource URI '{uri}' overlaps across servers: {', '.join(owners)}",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.RESOURCE, name=uri, field="uri"
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="cross_server_resource_collision",
                            location=f"fleet.resources.{uri}",
                            summary=(
                                "Resource URI declared by multiple servers: "
                                f"{', '.join(owners)}."
                            ),
                        )
                    ],
                    security_implications=(
                        "Overlapping resource URIs create ambiguous resource routing and "
                        "enable spoofing of trusted context resources."
                    ),
                    recommended_remediation=(
                        "Namespace resource URIs uniquely per server authority."
                    ),
                    references=meta104.references,
                    limitations=meta104.limitations,
                )
            )

    for tpl in sorted(tpl_owners.keys()):
        owners = sorted(tpl_owners[tpl])
        if len(owners) > 1:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta104.rule_id, ComponentType.RESOURCE_TEMPLATE, tpl, "|".join(owners)
                    ),
                    rule_id=meta104.rule_id,
                    rule_version=meta104.version,
                    category=meta104.category,
                    title=(
                        f"Resource template '{tpl}' overlaps across servers: {', '.join(owners)}"
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.RESOURCE_TEMPLATE,
                        name=tpl,
                        field="uriTemplate",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="cross_server_template_collision",
                            location=f"fleet.resource_templates.{tpl}",
                            summary=(
                                f"Resource template declared by multiple servers: "
                                f"{', '.join(owners)}."
                            ),
                        )
                    ],
                    security_implications=(
                        "Overlapping URI templates can cause clients to route sensitive reads "
                        "to the wrong MCP server."
                    ),
                    recommended_remediation="Use distinct authority/scheme prefixes per server.",
                    references=meta104.references,
                    limitations=meta104.limitations,
                )
            )

    findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id)
    )
    sev_counts = Counter(f.severity.value for f in findings)
    indet_count = sum(1 for f in findings if f.epistemic_class == EpistemicClass.INDETERMINATE)

    server_entries = [
        FleetServerEntry(
            target_id=b.target_id,
            server_name=b.server_identity.name,
            server_version=b.server_identity.version,
            canonical_fingerprint=b.canonical_fingerprint or "",
            tool_count=len(b.tools),
            resource_count=len(b.resources) + len(b.resource_templates),
        )
        for b in normalized
    ]

    summary = FleetSummary(
        server_count=len(normalized),
        total_tools=sum(len(b.tools) for b in normalized),
        total_resources=sum(len(b.resources) + len(b.resource_templates) for b in normalized),
        total_findings=len(findings),
        by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        indeterminate_count=indet_count,
    )

    return FleetAssessmentReport(
        generated_at=datetime.now(UTC).isoformat(),
        servers=server_entries,
        findings=findings,
        summary=summary,
    )
