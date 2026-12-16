"""Shared collector exceptions and input bounds."""

from __future__ import annotations

MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024  # 10 MiB hard limit for offline inputs


class CollectorError(RuntimeError):
    """Raised when evidence collection fails due to transport, timeout, or runtime errors."""


class InvalidSnapshotError(ValueError):
    """Raised when an offline snapshot or artifact cannot be parsed or validated."""
