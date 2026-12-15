"""IQ-007: Capability declaration consistency, dynamic mutability, and coverage gaps."""

from __future__ import annotations

from inquisitor.models.evidence import SurfaceStatus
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
    REF_MCP_SPEC,
    RuleContext,
    RuleMetadata,
    SecurityRule,
)


class CapabilityConsistencyRule(SecurityRule):
    """Compare advertised MCP capabilities against enumerated surfaces and coverage gaps."""

    metadata = RuleMetadata(
        rule_id="IQ-007",
        version="1.0.0",
        title="Capability Declaration Consistency and Coverage",
        category="capability_consistency",
        rationale=(
            "Discrepancies between advertised capabilities and observed surfaces indicate "
            "protocol non-conformance or undeclared functionality. Surfaces advertising "
            "listChanged=true can mutate definitions mid-session (rug-pull surface), and "
            "uncollected surfaces must be explicitly reported as indeterminate."
        ),
        evidence_requirements=[
            "capabilities",
            "collection_status",
            "tools",
            "resources",
            "resource_templates",
            "prompts",
        ],
        severity_criteria=(
            "MEDIUM (confirmed_violation) when items exist for an unadvertised capability; "
            "LOW (informational) when listChanged=true is advertised; INFO (indeterminate) "
            "when an advertised surface could not be collected or errored."
        ),
        limitations=(
            "Single-pass enumeration cannot observe dynamic notifications sent later during "
            "an active session."
        ),
        references=[REF_MCP_SPEC, REF_MCP_SECURITY],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata
        bundle = context.bundle
        caps = bundle.capabilities
        status = bundle.collection_status

        surface_checks: list[tuple[str, dict[str, object] | None, SurfaceStatus, int]] = [
            ("tools", caps.tools, status.tools, len(bundle.tools)),
            (
                "resources",
                caps.resources,
                status.resources,
                len(bundle.resources) + len(bundle.resource_templates),
            ),
            ("prompts", caps.prompts, status.prompts, len(bundle.prompts)),
        ]

        for surface_name, cap_obj, surface_status, item_count in surface_checks:
            # 1. Undeclared capability exposing items
            if cap_obj is None and item_count > 0:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.CAPABILITY,
                            surface_name,
                            "undeclared_surface",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Server exposes {item_count} {surface_name} without advertising "
                            f"capabilities.{surface_name}"
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.CAPABILITY,
                            name=surface_name,
                            field=f"capabilities.{surface_name}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="capability_mismatch",
                                location=f"capabilities.{surface_name}",
                                summary=(
                                    f"capabilities.{surface_name} is absent/null, but "
                                    f"{item_count} item(s) were present in the evidence bundle."
                                ),
                            )
                        ],
                        security_implications=(
                            "Undeclared capability surfaces violate MCP negotiation expectations "
                            "and may bypass client-side capability allowlisting."
                        ),
                        recommended_remediation=(
                            f"Explicitly advertise capabilities.{surface_name} during MCP "
                            "initialize or disable the unused surface."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 2. Advertised capability that could not be verified -> INDETERMINATE
            if cap_obj is not None and surface_status in {
                SurfaceStatus.ERROR,
                SurfaceStatus.NOT_COLLECTED,
            }:
                err_msg = status.errors.get(surface_name)
                detail = f" Error: {err_msg}" if err_msg else ""
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.CAPABILITY,
                            surface_name,
                            "unverified_surface",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Advertised '{surface_name}' capability was not verified "
                            f"(status: {surface_status.value})"
                        ),
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.CAPABILITY,
                            name=surface_name,
                            field=f"collection_status.{surface_name}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="collection_gap",
                                location=f"collection_status.{surface_name}",
                                summary=(
                                    f"Server advertised capabilities.{surface_name}, but "
                                    f"collection status is '{surface_status.value}'.{detail}"
                                ),
                            )
                        ],
                        security_implications=(
                            "Security checks for this capability surface could not be executed; "
                            "absence of findings does not imply this surface is safe."
                        ),
                        recommended_remediation=(
                            f"Re-run collection ensuring {surface_name} enumeration completes "
                            "cleanly and verify server health."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 3. Dynamic definition mutation surface (listChanged: true)
            if isinstance(cap_obj, dict) and cap_obj.get("listChanged") is True:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id,
                            ComponentType.CAPABILITY,
                            surface_name,
                            "dynamic_list_changed",
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=(
                            f"Server advertises dynamic '{surface_name}.listChanged=true' "
                            "mutation capability"
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INFORMATIONAL,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.CAPABILITY,
                            name=surface_name,
                            field=f"capabilities.{surface_name}.listChanged",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="dynamic_surface_flag",
                                location=f"capabilities.{surface_name}.listChanged",
                                summary=(
                                    f"capabilities.{surface_name}.listChanged is true, allowing "
                                    "runtime definition changes after initial approval."
                                ),
                            )
                        ],
                        security_implications=(
                            "Dynamic list mutation enables 'rug pull' changes where tool "
                            "descriptions, schemas, or resources alter post-approval without "
                            "restarting the server."
                        ),
                        recommended_remediation=(
                            "Disable listChanged if static declarations suffice; otherwise "
                            "enforce client-side definition hash pinning and re-approval on change."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        # Also explicitly surface resource_templates collection gaps when resources is advertised
        if caps.resources is not None and status.resource_templates in {
            SurfaceStatus.ERROR,
            SurfaceStatus.NOT_COLLECTED,
        }:
            rt_err = status.errors.get("resource_templates")
            rt_detail = f" Error: {rt_err}" if rt_err else ""
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta.rule_id,
                        ComponentType.CAPABILITY,
                        "resource_templates",
                        "unverified_surface",
                    ),
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    category=meta.category,
                    title=(
                        "Advertised 'resources' template surface was not verified "
                        f"(status: {status.resource_templates.value})"
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.INDETERMINATE,
                    verification_status=VerificationStatus.INDETERMINATE,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.CAPABILITY,
                        name="resource_templates",
                        field="collection_status.resource_templates",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="collection_gap",
                            location="collection_status.resource_templates",
                            summary=(
                                "Server advertised capabilities.resources, but "
                                "resource_templates status is "
                                f"'{status.resource_templates.value}'.{rt_detail}"
                            ),
                        )
                    ],
                    security_implications=(
                        "Parameterized resource templates could not be audited for broad "
                        "or sensitive URI patterns."
                    ),
                    recommended_remediation=(
                        "Re-run discovery ensuring resources/templates/list completes cleanly."
                    ),
                    references=meta.references,
                    limitations=meta.limitations,
                )
            )

        return findings
