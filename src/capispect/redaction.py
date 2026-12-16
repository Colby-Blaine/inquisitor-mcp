"""Centralized secret redaction utilities for derived excerpts, reports, and exceptions.

Placed at package root to preserve the unidirectional dependency DAG
(rules -> models/redaction; reporting -> rules/models/redaction).
"""

from __future__ import annotations

import re

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_KEY", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("GITHUB_TOKEN", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])")),
    ("API_KEY", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9])")),
    (
        "PEM_KEY",
        re.compile(
            r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"
            r"[\s\S]{0,4096}?"
            r"-----END\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"
        ),
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{12,}\b", re.IGNORECASE),
    ),
)


def redact_sensitive_text(text: str) -> str:
    """Replace high-confidence credential literals with deterministic redaction markers."""
    cleaned = text
    for label, pattern in _REDACTION_PATTERNS:
        cleaned = pattern.sub(f"[REDACTED:{label}]", cleaned)
    return cleaned
