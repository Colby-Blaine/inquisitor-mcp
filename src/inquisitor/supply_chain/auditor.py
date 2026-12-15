"""Offline dependency and supply-chain security auditor for MCP server projects.

Inspects ``requirements.txt``, ``pyproject.toml``, and ``package.json`` strictly
offline (zero network calls, zero package installation) and optionally evaluates
packages against a local offline advisory JSON file.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from inquisitor import ASSURANCE_DISCLAIMER, SUPPLY_CHAIN_SCHEMA_VERSION, __version__
from inquisitor.collectors.base import MAX_SNAPSHOT_BYTES, InvalidSnapshotError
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

SUPPLY_CHAIN_RULES: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="IQ-401",
        version="1.0.0",
        title="Unpinned or Volatile MCP Server Dependency",
        category="supply_chain_unpinned",
        rationale=(
            "Unpinned dependencies (wildcards, unbounded ranges, 'latest', or "
            "unpinned VCS URLs) allow compromised upstream releases to enter MCP "
            "server builds silently."
        ),
        evidence_requirements=["requirements.txt", "pyproject.toml", "package.json"],
        severity_criteria=(
            "HIGH (suspected_weakness) for VCS/URL dependencies or wildcard/'latest' "
            "specs; LOW (suspected_weakness) for unpinned range constraints without "
            "an accompanying lockfile."
        ),
        limitations=(
            "Range constraints in pyproject.toml or package.json are normal for "
            "libraries when accompanied by a committed lockfile (uv.lock, poetry.lock, "
            "package-lock.json); absence of a lockfile increases drift risk."
        ),
        references=[REF_MCP_SECURITY, REF_OWASP_AISVS],
    ),
    RuleMetadata(
        rule_id="IQ-402",
        version="1.0.0",
        title="Missing Lockfile or Cryptographic Hash Pinning",
        category="supply_chain_integrity",
        rationale=(
            "Without a lockfile or cryptographic SHA-256 package hashes, MCP server "
            "installations cannot deterministically reproduce exact transitive "
            "dependency trees."
        ),
        evidence_requirements=["project directory manifests & lockfiles"],
        severity_criteria=(
            "MEDIUM (suspected_weakness) when requirements.txt omits --hash=sha256 "
            "pins or a project manifest has no lockfile alongside it."
        ),
        limitations=(
            "Lockfile presence verifies reproducibility metadata only; it does not "
            "verify that locked packages are free of vulnerabilities."
        ),
        references=[REF_OWASP_MCP_CS, REF_OWASP_AISVS],
    ),
    RuleMetadata(
        rule_id="IQ-403",
        version="1.0.0",
        title="Insecure Package Registry Source or Risky Lifecycle Hook",
        category="supply_chain_scripts_and_sources",
        rationale=(
            "Plaintext HTTP package indexes, --extra-index-url dependency confusion "
            "patterns, and npm preinstall/postinstall scripts invoking shells or "
            "network downloaders are primary supply-chain compromise vectors."
        ),
        evidence_requirements=[
            "requirements.txt index directives",
            "package.json lifecycle scripts",
        ],
        severity_criteria=(
            "HIGH (confirmed_violation) for cleartext http:// index URLs; HIGH "
            "(suspected_weakness) for npm preinstall/postinstall scripts invoking "
            "curl/wget/powershell/bash/eval; MEDIUM (suspected_weakness) for "
            "--extra-index-url usage."
        ),
        limitations=(
            "Inspects manifest-level scripts only; transitive package hooks are out of scope."
        ),
        references=[REF_OWASP_MCP_CS, REF_MCP_SECURITY],
    ),
    RuleMetadata(
        rule_id="IQ-404",
        version="1.0.0",
        title="Dependency Vulnerability Advisory Verification",
        category="supply_chain_advisory",
        rationale=(
            "Known CVEs in MCP server dependencies require advisory matching. When "
            "running strictly offline without a local advisory database, vulnerability "
            "status must be explicitly reported as indeterminate."
        ),
        evidence_requirements=[
            "Parsed dependencies",
            "Optional offline advisory JSON database (--advisories)",
        ],
        severity_criteria=(
            "CRITICAL/HIGH (confirmed_violation) when a pinned dependency matches a "
            "supplied offline advisory; INFO (indeterminate) when no offline advisory "
            "database was supplied."
        ),
        limitations=(
            "Offline advisory checking matches exact package names and affected "
            "version lists from the caller-supplied advisory JSON."
        ),
        references=[REF_OWASP_AISVS, REF_MCP_SECURITY],
    ),
)

_SC_RULE_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in SUPPLY_CHAIN_RULES}

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$")
_EXACT_PIN_RE = re.compile(r"^==\s*[A-Za-z0-9_.\-+]+$")
_VCS_OR_URL_RE = re.compile(r"(git\+|hg\+|svn\+|https?://|github:|file:)", re.IGNORECASE)
_RISKY_SCRIPT_RE = re.compile(
    r"\b(curl|wget|powershell|pwsh|bash\s+-c|sh\s+-c|cmd\s+/c|eval\b|nc\b|Invoke-WebRequest)\b",
    re.IGNORECASE,
)
_LOCKFILE_NAMES = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "pdm.lock",
        "pipfile.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "bun.lock",
    }
)


class DependencyRecord(BaseModel):
    """Normalized dependency entry extracted from a manifest."""

    model_config = ConfigDict(extra="forbid")

    ecosystem: str
    name: str
    specifier: str
    source_file: str
    is_pinned: bool
    has_hash: bool = False


class SupplyChainSummary(BaseModel):
    """Aggregate counts for an offline dependency & supply-chain audit."""

    model_config = ConfigDict(extra="forbid")

    manifests_scanned: int = 0
    lockfiles_detected: list[str] = Field(default_factory=list)
    dependency_count: int = 0
    unpinned_count: int = 0
    total_findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    indeterminate_count: int = 0


class SupplyChainReport(BaseModel):
    """Versioned artifact emitted by INQUISITOR's offline supply-chain auditor."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = SUPPLY_CHAIN_SCHEMA_VERSION
    inquisitor_version: str = __version__
    generated_at: str
    target_path: str
    advisory_source: str | None = None
    dependencies: list[DependencyRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: SupplyChainSummary = Field(default_factory=SupplyChainSummary)
    assurance_disclaimer: str = ASSURANCE_DISCLAIMER


def _load_offline_advisories(path: Path) -> list[dict[str, Any]]:
    if not path.exists() or not path.is_file():
        raise InvalidSnapshotError(f"Offline advisory file not found: {path}")
    if path.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise InvalidSnapshotError(f"Advisory file exceeds size limit: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid advisory JSON in {path}: {exc}") from exc
    if isinstance(raw, dict) and isinstance(raw.get("advisories"), list):
        return [dict(a) for a in raw["advisories"] if isinstance(a, dict)]
    if isinstance(raw, list):
        return [dict(a) for a in raw if isinstance(a, dict)]
    raise InvalidSnapshotError(
        f"Offline advisory file {path} must be a JSON list or object with 'advisories' list."
    )


def _extract_exact_version(specifier: str) -> str | None:
    cleaned = specifier.strip()
    if cleaned.startswith("=="):
        return cleaned[2:].strip().split()[0]
    if re.match(r"^\d+\.\d+\.\d+", cleaned):
        return cleaned
    return None


def _iter_logical_requirement_lines(raw_text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines (e.g. pip-compile --generate-hashes) preserving line no."""
    logical: list[tuple[int, str]] = []
    buf: list[str] = []
    start_line = 1
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped:
            if buf:
                logical.append((start_line, " ".join(buf)))
                buf = []
            continue
        if not buf:
            start_line = line_no
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
        else:
            buf.append(stripped)
            logical.append((start_line, " ".join(buf)))
            buf = []
    if buf:
        logical.append((start_line, " ".join(buf)))
    return logical


def _audit_requirements_txt(
    path: Path, rel_label: str, has_lockfile: bool
) -> tuple[list[DependencyRecord], list[Finding]]:
    deps: list[DependencyRecord] = []
    findings: list[Finding] = []
    meta401 = _SC_RULE_BY_ID["IQ-401"]
    meta402 = _SC_RULE_BY_ID["IQ-402"]
    meta403 = _SC_RULE_BY_ID["IQ-403"]

    logical_lines = _iter_logical_requirement_lines(path.read_text(encoding="utf-8"))
    any_missing_hash = False

    for line_no, line in logical_lines:

        # Check index directives
        if line.startswith(("--index-url", "-i ", "--extra-index-url")):
            if "http://" in line.lower():
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta403.rule_id,
                            ComponentType.POLICY,
                            rel_label,
                            f"http_index:L{line_no}",
                        ),
                        rule_id=meta403.rule_id,
                        rule_version=meta403.version,
                        category=meta403.category,
                        title=f"Plaintext HTTP package index configured in '{rel_label}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                        verification_status=VerificationStatus.VERIFIED,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.POLICY,
                            name=rel_label,
                            field=f"L{line_no}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="plaintext_package_index",
                                location=f"{rel_label}:L{line_no}",
                                summary=f"Cleartext http:// index URL detected: {line}",
                            )
                        ],
                        security_implications=(
                            "Fetching Python packages over unencrypted HTTP enables MITM "
                            "package tampering."
                        ),
                        recommended_remediation="Use https:// package index URLs exclusively.",
                        references=meta403.references,
                        limitations=meta403.limitations,
                    )
                )
            if line.startswith("--extra-index-url"):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta403.rule_id,
                            ComponentType.POLICY,
                            rel_label,
                            f"extra_index:L{line_no}",
                        ),
                        rule_id=meta403.rule_id,
                        rule_version=meta403.version,
                        category=meta403.category,
                        title=f"--extra-index-url dependency confusion risk in '{rel_label}'",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.POLICY,
                            name=rel_label,
                            field=f"L{line_no}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="extra_index_url_risk",
                                location=f"{rel_label}:L{line_no}",
                                summary="Manifest uses --extra-index-url alongside default PyPI.",
                            )
                        ],
                        security_implications=(
                            "--extra-index-url checks public PyPI in parallel, exposing "
                            "private package names to dependency confusion."
                        ),
                        recommended_remediation=(
                            "Use a single private mirror via --index-url or enforce hash pinning."
                        ),
                        references=meta403.references,
                        limitations=meta403.limitations,
                    )
                )
            continue

        if line.startswith("-"):
            continue

        has_hash = "--hash=sha256:" in line
        if not has_hash:
            any_missing_hash = True

        # Strip --hash options before parsing package spec
        spec_only = line.split("--hash", 1)[0].strip().rstrip("\\").strip()
        if _VCS_OR_URL_RE.search(spec_only):
            pkg_name = spec_only.split("@", 1)[0].strip() or spec_only[:40]
            deps.append(
                DependencyRecord(
                    ecosystem="pypi",
                    name=pkg_name,
                    specifier=spec_only,
                    source_file=rel_label,
                    is_pinned=False,
                    has_hash=has_hash,
                )
            )
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta401.rule_id, ComponentType.POLICY, pkg_name, f"vcs:{rel_label}"
                    ),
                    rule_id=meta401.rule_id,
                    rule_version=meta401.version,
                    category=meta401.category,
                    title=f"Direct VCS/URL dependency '{pkg_name}' in '{rel_label}'",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.POLICY, name=pkg_name, field=rel_label
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="vcs_or_url_dependency",
                            location=f"{rel_label}:L{line_no}",
                            summary=f"Dependency uses volatile URL/VCS reference: {spec_only}",
                        )
                    ],
                    security_implications=(
                        "Mutable VCS branches or external URLs can change silently."
                    ),
                    recommended_remediation=(
                        "Pin immutable package versions with SHA-256 hashes or commit SHAs."
                    ),
                    references=meta401.references,
                    limitations=meta401.limitations,
                )
            )
            continue

        match = _REQ_LINE_RE.match(spec_only)
        if not match:
            continue
        pkg_name = match.group(1)
        spec = match.group(2).strip()
        is_pinned = bool(_EXACT_PIN_RE.match(spec))
        deps.append(
            DependencyRecord(
                ecosystem="pypi",
                name=pkg_name.lower(),
                specifier=spec or "*",
                source_file=rel_label,
                is_pinned=is_pinned,
                has_hash=has_hash,
            )
        )
        if not is_pinned:
            is_wild = not spec or "*" in spec
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta401.rule_id,
                        ComponentType.POLICY,
                        pkg_name.lower(),
                        f"unpinned:{rel_label}",
                    ),
                    rule_id=meta401.rule_id,
                    rule_version=meta401.version,
                    category=meta401.category,
                    title=(
                        f"Unpinned Python dependency '{pkg_name}' ({spec or '*'}) "
                        f"in '{rel_label}'"
                    ),
                    severity=Severity.HIGH if is_wild else Severity.LOW,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.POLICY, name=pkg_name.lower(), field=rel_label
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="unpinned_dependency",
                            location=f"{rel_label}:L{line_no}",
                            summary=f"Dependency '{pkg_name}' is not pinned with exact '=='.",
                        )
                    ],
                    security_implications=(
                        "Unpinned requirements permit upstream releases to alter MCP server "
                        "behavior without review."
                    ),
                    recommended_remediation=(
                        "Pin exact versions (pkg==x.y.z) with --hash=sha256 or a lockfile."
                    ),
                    references=meta401.references,
                    limitations=meta401.limitations,
                )
            )

    if deps and any_missing_hash and not has_lockfile:
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta402.rule_id, ComponentType.POLICY, rel_label, "missing_hashes"
                ),
                rule_id=meta402.rule_id,
                rule_version=meta402.version,
                category=meta402.category,
                title=f"Manifest '{rel_label}' lacks --hash=sha256 pins and no lockfile is present",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.POLICY, name=rel_label
                ),
                evidence=[
                    EvidenceItem(
                        kind="missing_integrity_hashes",
                        location=rel_label,
                        summary="No --hash=sha256 integrity hashes or companion lockfile found.",
                    )
                ],
                security_implications=(
                    "Without cryptographic hashes or a lockfile, transitive dependency "
                    "integrity cannot be verified reproducibly."
                ),
                recommended_remediation=(
                    "Generate hash-pinned requirements (pip-compile --generate-hashes) or "
                    "commit uv.lock / poetry.lock."
                ),
                references=meta402.references,
                limitations=meta402.limitations,
            )
        )

    return deps, findings


def _audit_pyproject_toml(
    path: Path, rel_label: str, has_lockfile: bool
) -> tuple[list[DependencyRecord], list[Finding]]:
    deps: list[DependencyRecord] = []
    findings: list[Finding] = []
    meta401 = _SC_RULE_BY_ID["IQ-401"]
    meta402 = _SC_RULE_BY_ID["IQ-402"]

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid TOML in {path}: {exc}") from exc

    project = data.get("project")
    raw_deps = project.get("dependencies", []) if isinstance(project, dict) else []
    if not isinstance(raw_deps, list):
        raw_deps = []

    for dep_str in raw_deps:
        if not isinstance(dep_str, str):
            continue
        spec_only = dep_str.strip()
        if _VCS_OR_URL_RE.search(spec_only):
            pkg_name = spec_only.split("@", 1)[0].strip()
            deps.append(
                DependencyRecord(
                    ecosystem="pypi",
                    name=pkg_name.lower(),
                    specifier=spec_only,
                    source_file=rel_label,
                    is_pinned=False,
                )
            )
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta401.rule_id, ComponentType.POLICY, pkg_name.lower(), f"vcs:{rel_label}"
                    ),
                    rule_id=meta401.rule_id,
                    rule_version=meta401.version,
                    category=meta401.category,
                    title=f"Direct VCS/URL dependency '{pkg_name}' in '{rel_label}'",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.POLICY, name=pkg_name.lower(), field=rel_label
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="vcs_or_url_dependency",
                            location=rel_label,
                            summary=f"Dependency uses URL/VCS reference: {spec_only}",
                        )
                    ],
                    security_implications=(
                        "Direct URL/VCS dependencies bypass registry immutability."
                    ),
                    recommended_remediation="Pin exact released versions in a committed lockfile.",
                    references=meta401.references,
                    limitations=meta401.limitations,
                )
            )
            continue

        match = _REQ_LINE_RE.match(spec_only)
        if not match:
            continue
        pkg_name = match.group(1).lower()
        spec = match.group(2).strip()
        is_pinned = bool(_EXACT_PIN_RE.match(spec))
        deps.append(
            DependencyRecord(
                ecosystem="pypi",
                name=pkg_name,
                specifier=spec or "*",
                source_file=rel_label,
                is_pinned=is_pinned,
            )
        )
        if not is_pinned and (not spec or "*" in spec):
            findings.append(
                Finding(
                    finding_id=build_finding_id(
                        meta401.rule_id, ComponentType.POLICY, pkg_name, f"wildcard:{rel_label}"
                    ),
                    rule_id=meta401.rule_id,
                    rule_version=meta401.version,
                    category=meta401.category,
                    title=f"Unbounded dependency '{pkg_name}' in '{rel_label}'",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                    verification_status=VerificationStatus.NEEDS_REVIEW,
                    affected_component=AffectedComponent(
                        component_type=ComponentType.POLICY, name=pkg_name, field=rel_label
                    ),
                    evidence=[
                        EvidenceItem(
                            kind="unbounded_dependency",
                            location=rel_label,
                            summary=f"Dependency '{pkg_name}' has no version constraint.",
                        )
                    ],
                    security_implications=(
                        "Unbounded dependencies pull arbitrary upstream versions."
                    ),
                    recommended_remediation="Add version bounds and commit a lockfile.",
                    references=meta401.references,
                    limitations=meta401.limitations,
                )
            )

    if deps and not has_lockfile:
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta402.rule_id, ComponentType.POLICY, rel_label, "missing_lockfile"
                ),
                rule_id=meta402.rule_id,
                rule_version=meta402.version,
                category=meta402.category,
                title=f"Python project '{rel_label}' has no companion lockfile",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.POLICY, name=rel_label
                ),
                evidence=[
                    EvidenceItem(
                        kind="missing_lockfile",
                        location=rel_label,
                        summary=(
                            "No uv.lock, poetry.lock, or pdm.lock found alongside pyproject.toml."
                        ),
                    )
                ],
                security_implications=(
                    "Transitive dependency resolution can drift silently across deployments."
                ),
                recommended_remediation="Commit a deterministic lockfile (e.g., uv.lock).",
                references=meta402.references,
                limitations=meta402.limitations,
            )
        )

    return deps, findings


def _audit_package_json(
    path: Path, rel_label: str, has_lockfile: bool
) -> tuple[list[DependencyRecord], list[Finding]]:
    deps: list[DependencyRecord] = []
    findings: list[Finding] = []
    meta401 = _SC_RULE_BY_ID["IQ-401"]
    meta402 = _SC_RULE_BY_ID["IQ-402"]
    meta403 = _SC_RULE_BY_ID["IQ-403"]

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidSnapshotError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        return deps, findings

    for section in ("dependencies", "devDependencies"):
        sec_map = data.get(section)
        if not isinstance(sec_map, dict):
            continue
        for pkg_name in sorted(sec_map.keys()):
            spec = str(sec_map[pkg_name]).strip()
            is_exact = bool(re.match(r"^\d+\.\d+\.\d+(-[A-Za-z0-9.\-]+)?$", spec))
            deps.append(
                DependencyRecord(
                    ecosystem="npm",
                    name=pkg_name,
                    specifier=spec,
                    source_file=rel_label,
                    is_pinned=is_exact,
                )
            )
            if spec.lower() in {"*", "latest", ""} or _VCS_OR_URL_RE.search(spec):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta401.rule_id, ComponentType.POLICY, pkg_name, f"npm_wild:{rel_label}"
                        ),
                        rule_id=meta401.rule_id,
                        rule_version=meta401.version,
                        category=meta401.category,
                        title=f"Volatile npm dependency '{pkg_name}' ({spec}) in '{rel_label}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.POLICY, name=pkg_name, field=rel_label
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="volatile_npm_dependency",
                                location=f"{rel_label}.{section}.{pkg_name}",
                                summary=f"Package uses volatile specifier '{spec}'.",
                            )
                        ],
                        security_implications=(
                            "Volatile npm specifiers allow arbitrary upstream code execution."
                        ),
                        recommended_remediation="Pin exact semver and commit package-lock.json.",
                        references=meta401.references,
                        limitations=meta401.limitations,
                    )
                )

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and _RISKY_SCRIPT_RE.search(cmd):
                findings.append(
                    Finding(
                        finding_id=build_finding_id(
                            meta403.rule_id, ComponentType.POLICY, rel_label, f"script:{hook}"
                        ),
                        rule_id=meta403.rule_id,
                        rule_version=meta403.version,
                        category=meta403.category,
                        title=f"Risky npm lifecycle script '{hook}' in '{rel_label}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                        verification_status=VerificationStatus.NEEDS_REVIEW,
                        affected_component=AffectedComponent(
                            component_type=ComponentType.POLICY,
                            name=rel_label,
                            field=f"scripts.{hook}",
                        ),
                        evidence=[
                            EvidenceItem(
                                kind="risky_npm_lifecycle_script",
                                location=f"{rel_label}.scripts.{hook}",
                                summary=f"Lifecycle script invokes shell/network downloader: {cmd}",
                            )
                        ],
                        security_implications=(
                            "Lifecycle hooks execute automatically during npm install and are "
                            "frequently abused for credential theft and supply-chain attacks."
                        ),
                        recommended_remediation=(
                            "Remove shell/downloader commands from lifecycle hooks and run "
                            "installs with --ignore-scripts where feasible."
                        ),
                        references=meta403.references,
                        limitations=meta403.limitations,
                    )
                )

    if deps and not has_lockfile:
        findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta402.rule_id, ComponentType.POLICY, rel_label, "missing_npm_lockfile"
                ),
                rule_id=meta402.rule_id,
                rule_version=meta402.version,
                category=meta402.category,
                title=f"Node MCP project '{rel_label}' has no companion lockfile",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.SUSPECTED_WEAKNESS,
                verification_status=VerificationStatus.NEEDS_REVIEW,
                affected_component=AffectedComponent(
                    component_type=ComponentType.POLICY, name=rel_label
                ),
                evidence=[
                    EvidenceItem(
                        kind="missing_npm_lockfile",
                        location=rel_label,
                        summary="No package-lock.json, pnpm-lock.yaml, or yarn.lock found.",
                    )
                ],
                security_implications=(
                    "Without a lockfile, npm installs can pull unreviewed transitive updates."
                ),
                recommended_remediation="Commit package-lock.json and install via 'npm ci'.",
                references=meta402.references,
                limitations=meta402.limitations,
            )
        )

    return deps, findings


def audit_supply_chain(
    target_path: Path,
    *,
    advisories_path: Path | None = None,
) -> SupplyChainReport:
    """Audit MCP server dependency manifests and lockfiles strictly offline."""
    if not target_path.exists():
        raise InvalidSnapshotError(f"Dependency target path not found: {target_path}")

    manifest_files: list[Path] = []
    lockfiles: list[str] = []

    if target_path.is_file():
        manifest_files = [target_path]
        base_dir = target_path.parent
    else:
        base_dir = target_path
        for name in ("requirements.txt", "pyproject.toml", "package.json"):
            candidate = target_path / name
            if candidate.is_file():
                manifest_files.append(candidate)

    for child in sorted(base_dir.iterdir()):
        if child.is_file() and child.name.lower() in _LOCKFILE_NAMES:
            lockfiles.append(child.name)

    has_lockfile = len(lockfiles) > 0
    all_deps: list[DependencyRecord] = []
    all_findings: list[Finding] = []

    for mf in manifest_files:
        rel_label = mf.name
        lower_name = mf.name.lower()
        if lower_name.endswith(".txt"):
            d, f = _audit_requirements_txt(mf, rel_label, has_lockfile)
        elif lower_name == "pyproject.toml":
            d, f = _audit_pyproject_toml(mf, rel_label, has_lockfile)
        elif lower_name == "package.json":
            d, f = _audit_package_json(mf, rel_label, has_lockfile)
        else:
            raise InvalidSnapshotError(
                f"Unsupported dependency manifest '{mf.name}'; expected requirements.txt, "
                "pyproject.toml, or package.json."
            )
        all_deps.extend(d)
        all_findings.extend(f)

    # --- IQ-404: Offline advisory evaluation or explicit INDETERMINATE ---
    meta404 = _SC_RULE_BY_ID["IQ-404"]
    if not manifest_files:
        all_findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta404.rule_id, ComponentType.POLICY, target_path.name, "no_manifests"
                ),
                rule_id=meta404.rule_id,
                rule_version=meta404.version,
                category=meta404.category,
                title="Supply-chain posture is indeterminate (no dependency manifests found)",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.INDETERMINATE,
                verification_status=VerificationStatus.INDETERMINATE,
                affected_component=AffectedComponent(
                    component_type=ComponentType.POLICY, name=target_path.name
                ),
                evidence=[
                    EvidenceItem(
                        kind="no_dependency_manifests",
                        location=target_path.name,
                        summary=(
                            "No requirements.txt, pyproject.toml, or package.json found in "
                            f"'{target_path.name}'."
                        ),
                    )
                ],
                security_implications=(
                    "Dependency pinning and vulnerability status could not be assessed."
                ),
                recommended_remediation=(
                    "Point audit-deps at the MCP server's dependency manifest directory."
                ),
                references=meta404.references,
                limitations=meta404.limitations,
            )
        )
    elif advisories_path is not None:
        advisories = _load_offline_advisories(advisories_path)
        for dep in all_deps:
            exact_ver = _extract_exact_version(dep.specifier)
            for adv in advisories:
                adv_pkg = str(adv.get("package", "")).lower()
                adv_eco = str(adv.get("ecosystem", "")).lower()
                affected = adv.get("affected_versions")
                if adv_pkg != dep.name.lower():
                    continue
                if adv_eco and adv_eco != dep.ecosystem.lower():
                    continue
                if isinstance(affected, list) and exact_ver is not None and exact_ver in affected:
                    adv_id = str(adv.get("id", "ADVISORY"))
                    sev_str = str(adv.get("severity", "high")).lower()
                    sev = (
                        Severity(sev_str)
                        if sev_str in {s.value for s in Severity}
                        else Severity.HIGH
                    )
                    all_findings.append(
                        Finding(
                            finding_id=build_finding_id(
                                meta404.rule_id, ComponentType.POLICY, dep.name, adv_id
                            ),
                            rule_id=meta404.rule_id,
                            rule_version=meta404.version,
                            category=meta404.category,
                            title=f"Known vulnerability {adv_id} in '{dep.name}=={exact_ver}'",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            epistemic_class=EpistemicClass.CONFIRMED_VIOLATION,
                            verification_status=VerificationStatus.VERIFIED,
                            affected_component=AffectedComponent(
                                component_type=ComponentType.POLICY,
                                name=dep.name,
                                field=dep.source_file,
                            ),
                            evidence=[
                                EvidenceItem(
                                    kind="offline_advisory_match",
                                    location=f"{dep.source_file}:{dep.name}",
                                    summary=(
                                        f"Matched offline advisory {adv_id}: "
                                        f"{adv.get('summary', 'Vulnerable version detected.')}"
                                    ),
                                )
                            ],
                            security_implications=(
                                "Deploying an MCP server with known vulnerable dependencies "
                                "exposes the host environment to documented exploits."
                            ),
                            recommended_remediation=str(
                                adv.get(
                                    "remediation",
                                    f"Upgrade '{dep.name}' to a patched release.",
                                )
                            ),
                            references=meta404.references,
                            limitations=meta404.limitations,
                        )
                    )
    elif all_deps:
        all_findings.append(
            Finding(
                finding_id=build_finding_id(
                    meta404.rule_id,
                    ComponentType.POLICY,
                    target_path.name,
                    "no_offline_advisory_db",
                ),
                rule_id=meta404.rule_id,
                rule_version=meta404.version,
                category=meta404.category,
                title="CVE/advisory status is indeterminate (no offline advisory DB supplied)",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.INDETERMINATE,
                verification_status=VerificationStatus.INDETERMINATE,
                affected_component=AffectedComponent(
                    component_type=ComponentType.POLICY, name=target_path.name
                ),
                evidence=[
                    EvidenceItem(
                        kind="missing_advisory_database",
                        location=target_path.name,
                        summary=(
                            f"Parsed {len(all_deps)} dependency entries, but no --advisories "
                            "database was provided for offline CVE matching."
                        ),
                    )
                ],
                security_implications=(
                    "Absence of vulnerability findings does not confirm dependencies are CVE-free."
                ),
                recommended_remediation=(
                    "Supply a synced offline advisory JSON file via --advisories or run "
                    "pip-audit/OSV in CI."
                ),
                references=meta404.references,
                limitations=meta404.limitations,
            )
        )

    all_findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.affected_component.name, f.finding_id)
    )
    sev_counts = Counter(f.severity.value for f in all_findings)
    indet_count = sum(1 for f in all_findings if f.epistemic_class == EpistemicClass.INDETERMINATE)

    summary = SupplyChainSummary(
        manifests_scanned=len(manifest_files),
        lockfiles_detected=lockfiles,
        dependency_count=len(all_deps),
        unpinned_count=sum(1 for d in all_deps if not d.is_pinned),
        total_findings=len(all_findings),
        by_severity={sev.value: sev_counts.get(sev.value, 0) for sev in Severity},
        indeterminate_count=indet_count,
    )

    return SupplyChainReport(
        generated_at=datetime.now(UTC).isoformat(),
        target_path=target_path.name,
        advisory_source=advisories_path.name if advisories_path is not None else None,
        dependencies=all_deps,
        findings=all_findings,
        summary=summary,
    )
