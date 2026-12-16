"""Backward-compatibility helpers for legacy INQUISITOR (v0.1–v0.5) artifacts.

Capispect was formerly named INQUISITOR (renamed in v0.6.0rc1 to avoid package
namespace conflicts). These helpers allow Capispect to read legacy serialized
``inquisitor.*/v1`` artifacts and resolve legacy ``IQ-XXX`` rule aliases without
silently discarding historical evidence.
"""

from __future__ import annotations

import re

_LEGACY_RULE_RE = re.compile(r"^IQ-(\d{3})$", re.IGNORECASE)
_LEGACY_SCHEMA_PREFIX = "inquisitor."


def normalize_rule_id(rule_id: str) -> str:
    """Normalize a rule identifier, mapping legacy ``IQ-XXX`` aliases to ``CS-XXX``."""
    stripped = rule_id.strip().upper()
    match = _LEGACY_RULE_RE.match(stripped)
    if match:
        return f"CS-{match.group(1)}"
    return stripped


def normalize_schema_version(schema_version: str | None) -> str | None:
    """Normalize a schema version, accepting legacy ``inquisitor.*/v1`` identifiers."""
    if schema_version is None:
        return None
    if schema_version.startswith(_LEGACY_SCHEMA_PREFIX):
        return "capispect." + schema_version[len(_LEGACY_SCHEMA_PREFIX) :]
    return schema_version


def is_legacy_schema_version(schema_version: str | None) -> bool:
    """Return True when ``schema_version`` uses the legacy ``inquisitor.*`` prefix."""
    return isinstance(schema_version, str) and schema_version.startswith(_LEGACY_SCHEMA_PREFIX)
