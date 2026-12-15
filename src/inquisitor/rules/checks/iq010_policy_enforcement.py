"""IQ-010: Organizational assessment policy enforcement."""

from __future__ import annotations

import fnmatch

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
    REF_OWASP_AISVS,
    REF_OWASP_MCP_CS,
    RuleContext,
    RuleMetadata,
    SecurityRule,
)


class PolicyEnforcementRule(SecurityRule):
    """Evaluate a normalized EvidenceBundle against a caller-supplied AssessmentPolicy."""

    metadata = RuleMetadata(
        rule_id="IQ-010",
        version="1.0.0",
        title="Organizational Policy Compliance",
        category="policy_enforcement",
        rationale=(
            "Least-privilege boundaries depend on organizational context. This rule "
            "deterministically enforces allowlists, denylists, maximum tool budgets, "
            "transport constraints, and schema/annotation strictness policies."
        ),
        evidence_requirements=[
            "AssessmentPolicy (caller-supplied)",
            "tools",
            "resources",
            "resource_templates",
            "transport",
            "protocol_version",
        ],
        severity_criteria=(
            "HIGH (confirmed_violation) for denied or unallowlisted tools, denied "
            "resources, or disallowed transport types; MEDIUM (confirmed_violation) "
            "for exceeded max_tools, outdated protocol version, missing required "
            "annotations, or non-strict additionalProperties."
        ),
        limitations=(
            "Skipped when no AssessmentPolicy is supplied. Policy enforcement verifies "
            "declared surface conformance, not backend runtime enforcement."
        ),
        references=[REF_OWASP_MCP_CS, REF_OWASP_AISVS],
    )

    def is_applicable(self, context: RuleContext) -> tuple[bool, str | None]:
        if context.policy is None:
            return False, "No AssessmentPolicy supplied."
        return True, None

    def evaluate(self, context: RuleContext) -> list[Finding]:
        policy = context.policy
        if policy is None:
            return []

        findings: list[Finding] = []
        meta = self.metadata
        bundle = context.bundle

        # 1. Max tool count
        if policy.max_tools is not None and len(bundle.tools) > policy.max_tools:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta.rule_id, ComponentType.POLICY, policy.policy_name, "max_tools"
                    ),
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    category=meta.category,
                    title=(
                        f"Server exposes {len(bundle.tools)} tools, exceeding policy limit "
                        f"of {policy.max_tools}"
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.POLICY,
                        name=policy.policy_name,
                        field="max_tools",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="policy_max_tools_exceeded",
                            location="tools",
                            summary=(
                                f"Observed {len(bundle.tools)} tools vs policy max_tools="
                                f"{policy.max_tools}."
                            ),
                        )
                    ],
                    security_implications=(
                        "Excessive capability exposure increases agent attack surface and "
                        "violates organizational least-privilege budgets."
                    ),
                    recommended_remediation=(
                        "Remove unnecessary tools or split capabilities into scoped servers."
                    ),
                    references=meta.references,
                    limitations=meta.limitations,
                )
            )

        # 2. Allowed/denied tools & per-tool policy checks
        allowed_set = set(policy.allowed_tools)
        for tool in bundle.tools:
            if allowed_set and tool.name not in allowed_set:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TOOL, tool.name, "not_in_allowlist"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' is not in policy allowlist",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=tool.name, field="name"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="policy_tool_not_allowlisted",
                                location=f"tools.{tool.name}",
                                summary=(
                                    f"Policy '{policy.policy_name}' restricts tools to "
                                    f"{sorted(allowed_set)}."
                                ),
                            )
                        ],
                        security_implications=(
                            "Unapproved tools expand capabilities outside reviewed boundaries."
                        ),
                        recommended_remediation=(
                            "Remove the unapproved tool or review and update the policy allowlist."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            for pattern in policy.denied_tool_patterns:
                if fnmatch.fnmatchcase(tool.name.lower(), pattern.lower()):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TOOL,
                                tool.name,
                                f"denied_pattern:{pattern}",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(f"Tool '{tool.name}' matches denied policy pattern '{pattern}'"),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TOOL, name=tool.name, field="name"
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="policy_denied_tool",
                                    location=f"tools.{tool.name}",
                                    summary=(
                                        f"Tool name '{tool.name}' matched denied pattern "
                                        f"'{pattern}' in policy '{policy.policy_name}'."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Server exposes a capability class explicitly prohibited by policy."
                            ),
                            recommended_remediation=(
                                "Disable or remove the prohibited tool before deployment."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                    break

            if policy.require_annotations and tool.annotations is None:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool.name,
                            "policy_require_annotations",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Tool '{tool.name}' violates policy requirement for ToolAnnotations",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL, name=tool.name, field="annotations"
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="policy_missing_annotations",
                                location=f"tools.{tool.name}.annotations",
                                summary=(
                                    f"Policy '{policy.policy_name}' sets require_annotations=true."
                                ),
                            )
                        ],
                        security_implications=(
                            "Missing annotations prevent consistent policy enforcement and "
                            "client-side approval gating."
                        ),
                        recommended_remediation="Populate explicit ToolAnnotations for this tool.",
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            if (
                policy.require_strict_additional_properties
                and isinstance(tool.input_schema, dict)
                and tool.input_schema.get("additionalProperties") is not False
            ):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.TOOL,
                            tool.name,
                            "policy_require_strict_additional_properties",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Tool '{tool.name}' violates policy requiring "
                            "additionalProperties=false"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TOOL,
                            name=tool.name,
                            field="inputSchema.additionalProperties",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="policy_non_strict_schema",
                                location=f"tools.{tool.name}.inputSchema.additionalProperties",
                                summary=(
                                    f"Policy '{policy.policy_name}' requires "
                                    "additionalProperties=false."
                                ),
                            )
                        ],
                        security_implications=(
                            "Non-strict object schemas allow undocumented argument injection."
                        ),
                        recommended_remediation="Set additionalProperties=false on inputSchema.",
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # 3. Denied resource URI & template patterns
        for res in bundle.resources:
            for pattern in policy.denied_resource_patterns:
                if fnmatch.fnmatchcase(res.uri.lower(), pattern.lower()):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.RESOURCE,
                                res.uri,
                                f"denied_resource:{pattern}",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Resource '{res.uri}' matches denied policy pattern '{pattern}'"
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.RESOURCE, name=res.uri, field="uri"
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="policy_denied_resource",
                                    location=f"resources.{res.uri}",
                                    summary=(
                                        f"Resource URI '{res.uri}' matched denied pattern "
                                        f"'{pattern}'."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Server exposes a resource namespace prohibited by policy."
                            ),
                            recommended_remediation="Remove the prohibited resource exposure.",
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                    break

        for tpl in bundle.resource_templates:
            for pattern in policy.denied_resource_patterns:
                if fnmatch.fnmatchcase(tpl.uri_template.lower(), pattern.lower()):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.RESOURCE_TEMPLATE,
                                tpl.uri_template,
                                f"denied_template:{pattern}",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(
                                f"Resource template '{tpl.uri_template}' matches denied "
                                f"policy pattern '{pattern}'"
                            ),
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.RESOURCE_TEMPLATE,
                                name=tpl.uri_template,
                                field="uriTemplate",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="policy_denied_resource_template",
                                    location=f"resource_templates.{tpl.uri_template}",
                                    summary=(
                                        f"Resource template '{tpl.uri_template}' matched denied "
                                        f"pattern '{pattern}'."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Server exposes a parameterized resource template prohibited "
                                "by policy."
                            ),
                            recommended_remediation="Remove or narrow the resource template.",
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )
                    break

        # 4. Allowed transport types
        if (
            policy.allowed_transports
            and bundle.transport.transport_type not in policy.allowed_transports
        ):
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta.rule_id,
                        ComponentType.TRANSPORT,
                        bundle.transport.transport_type.value,
                        "disallowed_transport",
                    ),
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    category=meta.category,
                    title=(
                        f"Transport '{bundle.transport.transport_type.value}' is not permitted "
                        f"by policy '{policy.policy_name}'"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                    verification_status=VerificationStatus.VERIFIED,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TRANSPORT,
                        name=bundle.transport.transport_type.value,
                        field="transport.transport_type",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="policy_disallowed_transport",
                            location="transport.transport_type",
                            summary=(
                                f"Observed '{bundle.transport.transport_type.value}'; "
                                f"allowed: {[t.value for t in policy.allowed_transports]}."
                            ),
                        )
                    ],
                    security_implications=(
                        "Server uses a transport outside approved deployment policy."
                    ),
                    recommended_remediation="Migrate target to an approved MCP transport.",
                    references=meta.references,
                    limitations=meta.limitations,
                )
            )

        # 5. Minimum protocol version (ISO date comparison e.g. 2025-03-26)
        if policy.min_protocol_version:
            if not bundle.protocol_version:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.SERVER,
                            bundle.server_identity.name,
                            "missing_protocol_version",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title="Protocol version is missing; cannot verify minimum policy version",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.SERVER,
                            name=bundle.server_identity.name,
                            field="protocol_version",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="missing_protocol_version",
                                location="protocol_version",
                                summary=(
                                    f"Policy requires >= {policy.min_protocol_version}, but "
                                    "protocol_version was not present in the evidence bundle."
                                ),
                            )
                        ],
                        security_implications="Protocol security feature baseline is unverified.",
                        recommended_remediation=(
                            "Record negotiated protocolVersion during discovery."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif bundle.protocol_version < policy.min_protocol_version:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.SERVER,
                            bundle.server_identity.name,
                            "outdated_protocol_version",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Negotiated MCP protocol '{bundle.protocol_version}' is older "
                            f"than policy minimum '{policy.min_protocol_version}'"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.SERVER,
                            name=bundle.server_identity.name,
                            field="protocol_version",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="policy_outdated_protocol",
                                location="protocol_version",
                                summary=(
                                    f"Observed '{bundle.protocol_version}' < minimum "
                                    f"'{policy.min_protocol_version}'."
                                ),
                            )
                        ],
                        security_implications=(
                            "Older MCP revisions lack modern security primitives such as "
                            "ToolAnnotations, outputSchema, and OAuth 2.1 security refinements."
                        ),
                        recommended_remediation=(
                            f"Upgrade MCP server SDK to support >= {policy.min_protocol_version}."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
