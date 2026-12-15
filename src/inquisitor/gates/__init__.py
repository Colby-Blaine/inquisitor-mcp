"""Coverage-aware continuous assurance security gates."""

from inquisitor.gates.evaluator import (
    GATE_EXIT_CODES,
    CoverageCheckItem,
    GateEvaluationResult,
    GatePolicy,
    GateState,
    evaluate_security_gate,
)

__all__ = [
    "GATE_EXIT_CODES",
    "CoverageCheckItem",
    "GateEvaluationResult",
    "GatePolicy",
    "GateState",
    "evaluate_security_gate",
]
