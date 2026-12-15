"""CLI entrypoint package for INQUISITOR."""

from inquisitor.cli.main import (
    EXIT_EXECUTION_ERROR,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_THRESHOLD_OR_POLICY_FAIL,
    build_parser,
    main,
)

__all__ = [
    "EXIT_EXECUTION_ERROR",
    "EXIT_INVALID_INPUT",
    "EXIT_OK",
    "EXIT_THRESHOLD_OR_POLICY_FAIL",
    "build_parser",
    "main",
]
