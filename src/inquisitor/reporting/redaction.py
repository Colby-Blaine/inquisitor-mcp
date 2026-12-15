"""Re-export of centralized secret redaction helper for reporting consumers."""

from inquisitor.redaction import redact_sensitive_text

__all__ = ["redact_sensitive_text"]
