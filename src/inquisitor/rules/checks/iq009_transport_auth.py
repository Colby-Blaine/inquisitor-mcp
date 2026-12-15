"""IQ-009: Transport, authentication, and local launch configuration posture."""

from __future__ import annotations

import re
from pathlib import PurePath
from urllib.parse import urlparse

from inquisitor.models.evidence import AuthMode, TransportType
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
    RuleContext,
    RuleMetadata,
    SecurityRule,
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SHELL_BINARIES = frozenset(
    {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
)
_DYNAMIC_RUNNERS = frozenset({"npx", "npx.cmd", "uvx", "uvx.exe", "pnpx", "bunx"})
_PINNED_VERSION_RE = re.compile(r"(@\d+\.\d+|==\d+\.\d+)")
_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|AWS_SECRET|ACCESS_KEY|CREDENTIAL)",
    re.IGNORECASE,
)


class TransportAuthPostureRule(SecurityRule):
    """Evaluate transport encryption, authentication visibility, and stdio launch hygiene."""

    metadata = RuleMetadata(
        rule_id="IQ-009",
        version="1.0.0",
        title="Transport, Authentication, and Launch Configuration Posture",
        category="transport_auth_posture",
        rationale=(
            "Remote MCP endpoints without TLS or authentication expose tool calls and "
            "sensitive data to interception and unauthorized invocation. Local stdio "
            "targets using shell wrappers, unpinned package runners, or sensitive "
            "environment keys enlarge supply-chain and secret-exposure risks."
        ),
        evidence_requirements=["transport"],
        severity_criteria=(
            "HIGH (confirmed_violation) for cleartext non-loopback HTTP remote endpoints; "
            "MEDIUM (suspected_weakness) for remote endpoints with auth_mode='none', "
            "shell-wrapped stdio commands, unpinned npx/uvx runners, or sensitive env keys; "
            "INFO (indeterminate) when transport or remote auth posture is unknown/absent."
        ),
        limitations=(
            "Static metadata inspection cannot verify TLS certificate validation, OAuth 2.1 "
            "PKCE/RFC 8707 audience enforcement, or OS-level process sandboxing."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_MCP_CS],
    )

    def evaluate(self, context: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        meta = self.metadata
        transport = context.bundle.transport

        # 1. Unknown transport metadata -> explicit INDETERMINATE
        if transport.transport_type == TransportType.UNKNOWN:
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta.rule_id, ComponentType.TRANSPORT, "transport", "unknown_transport"
                    ),
                    rule_id=meta.rule_id,
                    rule_version=meta.version,
                    category=meta.category,
                    title="Transport and authentication posture is indeterminate (metadata absent)",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.INDETERMINATE,
                    verification_status=VerificationStatus.INDETERMINATE,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.TRANSPORT,
                        name="transport",
                        field="transport.transport_type",
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="missing_transport_metadata",
                            location="transport.transport_type",
                            summary=(
                                "Transport type is 'unknown'; TLS, authentication, and launch "
                                "hygiene could not be verified from this evidence bundle."
                            ),
                        )
                    ],
                    security_implications=(
                        "Without transport and deployment configuration metadata, network "
                        "encryption and authorization controls remain unverified."
                    ),
                    recommended_remediation=(
                        "Include transport and auth posture metadata in snapshots or perform "
                        "deployment configuration inspection."
                    ),
                    references=meta.references,
                    limitations=meta.limitations,
                )
            )
            return findings

        # 2. Remote HTTP / SSE transport checks
        if transport.transport_type in {TransportType.STREAMABLE_HTTP, TransportType.SSE}:
            if transport.endpoint_url:
                parsed = urlparse(transport.endpoint_url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme == "http" and host not in _LOOPBACK_HOSTS:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TRANSPORT,
                                transport.endpoint_url,
                                "plaintext_remote_http",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title="Remote MCP endpoint uses unencrypted HTTP",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=transport.endpoint_url,
                                field="transport.endpoint_url",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="plaintext_http_endpoint",
                                    location="transport.endpoint_url",
                                    summary=(
                                        f"Non-loopback endpoint '{transport.endpoint_url}' uses "
                                        "cleartext http://."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Cleartext HTTP exposes bearer tokens, tool arguments, and "
                                "returned data to network eavesdropping and MITM tampering."
                            ),
                            recommended_remediation=(
                                "Enforce HTTPS (TLS 1.2+) for all non-loopback MCP endpoints."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

            if transport.auth_mode == AuthMode.NONE:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TRANSPORT, "auth_mode", "unauthenticated"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title="Remote MCP endpoint is configured without authentication",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=transport.endpoint_url or "remote",
                            field="transport.auth_mode",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="missing_remote_auth",
                                location="transport.auth_mode",
                                summary="Remote transport declares auth_mode='none'.",
                            )
                        ],
                        security_implications=(
                            "Unauthenticated remote MCP servers allow any reachable client to "
                            "enumerate and invoke tools without identity verification."
                        ),
                        recommended_remediation=(
                            "Require OAuth 2.1 with PKCE and RFC 8707 resource indicators "
                            "or mutual TLS on remote MCP endpoints."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif transport.auth_mode == AuthMode.UNKNOWN:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TRANSPORT, "auth_mode", "unknown_auth"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title="Remote MCP authentication posture is indeterminate",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.INDETERMINATE,
                        verification_status=VerificationStatus.INDETERMINATE,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=transport.endpoint_url or "remote",
                            field="transport.auth_mode",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="unknown_remote_auth",
                                location="transport.auth_mode",
                                summary="Remote transport auth_mode was not recorded ('unknown').",
                            )
                        ],
                        security_implications=(
                            "Authentication controls for this remote server could not be "
                            "confirmed from the captured evidence."
                        ),
                        recommended_remediation=(
                            "Verify OAuth 2.1 / bearer token enforcement in deployment config."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

            # 2b. OAuth 2.1 metadata posture checks (RFC 9728 / RFC 8414) when captured
            oauth_meta = transport.oauth_metadata
            if isinstance(oauth_meta, dict):
                if oauth_meta.get("rfc8414_discovered") and not oauth_meta.get(
                    "pkce_s256_supported"
                ):
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TRANSPORT,
                                transport.endpoint_url or "remote",
                                "oauth_missing_pkce_s256",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title="OAuth 2.1 authorization server metadata omits PKCE S256 support",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=transport.endpoint_url or "remote",
                                field="transport.oauth_metadata.pkce_methods_supported",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="oauth_pkce_s256_missing",
                                    location="transport.oauth_metadata",
                                    summary=(
                                        "RFC 8414 metadata did not advertise 'S256' in "
                                        "code_challenge_methods_supported."
                                    ),
                                )
                            ],
                            security_implications=(
                                "MCP's OAuth 2.1 profile mandates PKCE S256 to prevent "
                                "authorization code interception attacks."
                            ),
                            recommended_remediation=(
                                "Enable PKCE with S256 in the OAuth 2.1 authorization server."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

                bearer_methods = oauth_meta.get("bearer_methods_supported")
                if isinstance(bearer_methods, list) and "query" in bearer_methods:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TRANSPORT,
                                transport.endpoint_url or "remote",
                                "oauth_query_bearer_token",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title="OAuth metadata allows bearer tokens in URL query parameters",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=transport.endpoint_url or "remote",
                                field="transport.oauth_metadata.bearer_methods_supported",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="oauth_query_bearer",
                                    location="transport.oauth_metadata.bearer_methods_supported",
                                    summary=(
                                        "RFC 9728 metadata lists 'query' in "
                                        "bearer_methods_supported."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Passing bearer tokens in URLs leaks credentials via HTTP "
                                "access logs, proxies, and browser history."
                            ),
                            recommended_remediation=(
                                "Restrict bearer_methods_supported strictly to ['header']."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

        # 3. Local stdio launch hygiene checks
        if transport.transport_type == TransportType.STDIO:
            cmd_base = PurePath(transport.command).name.lower() if transport.command else ""
            if cmd_base in _SHELL_BINARIES:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TRANSPORT, cmd_base, "shell_wrapper"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title=f"Local stdio MCP server launches through shell wrapper '{cmd_base}'",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name=cmd_base,
                            field="transport.command",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="stdio_shell_wrapper",
                                location="transport.command",
                                summary=(
                                    f"Launch command invokes shell interpreter "
                                    f"'{transport.command}'."
                                ),
                            )
                        ],
                        security_implications=(
                            "Wrapping MCP launches inside a shell increases command-injection "
                            "and argument-quoting risks."
                        ),
                        recommended_remediation=(
                            "Invoke the target executable directly without a shell wrapper."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )
            elif cmd_base in _DYNAMIC_RUNNERS:
                has_pinned = any(_PINNED_VERSION_RE.search(arg) for arg in transport.args)
                if not has_pinned:
                    findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta.rule_id,
                                ComponentType.TRANSPORT,
                                cmd_base,
                                "unpinned_package_runner",
                            ),
                            rule_id=meta.rule_id,
                            rule_version=meta.version,
                            category=meta.category,
                            title=(f"Local stdio target uses unpinned dynamic runner '{cmd_base}'"),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                            verification_status=VerificationStatus.NEEDS_REVIEW,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.TRANSPORT,
                                name=cmd_base,
                                field="transport.args",
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="unpinned_dynamic_runner",
                                    location="transport.args",
                                    summary=(
                                        f"Command '{cmd_base}' executes without an explicit "
                                        "pinned package version."
                                    ),
                                )
                            ],
                            security_implications=(
                                "Unpinned package runners fetch the latest upstream release at "
                                "startup, creating a direct supply-chain and rug-pull vector."
                            ),
                            recommended_remediation=(
                                "Pin an exact verified package version and hash, or run from a "
                                "locally audited virtual environment / lockfile."
                            ),
                            references=meta.references,
                            limitations=meta.limitations,
                        )
                    )

            sensitive_keys = sorted(
                k for k in transport.env_keys if _SENSITIVE_ENV_KEY_RE.search(k)
            )
            if sensitive_keys:
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta.rule_id, ComponentType.TRANSPORT, "env_keys", "sensitive_env_keys"
                        ),
                        rule_id=meta.rule_id,
                        rule_version=meta.version,
                        category=meta.category,
                        title="Local stdio launch configuration passes sensitive environment keys",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.TRANSPORT,
                            name="env_keys",
                            field="transport.env_keys",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="sensitive_env_keys",
                                location="transport.env_keys",
                                summary=(
                                    "Launch configuration references secret-like environment "
                                    "variables: " + ", ".join(sensitive_keys)
                                ),
                            )
                        ],
                        security_implications=(
                            "Static secrets passed via local process environments can be read "
                            "by compromised dependencies or exfiltrated via prompt injection."
                        ),
                        recommended_remediation=(
                            "Prefer short-lived scoped tokens or a credential-brokering gateway."
                        ),
                        references=meta.references,
                        limitations=meta.limitations,
                    )
                )

        return findings
