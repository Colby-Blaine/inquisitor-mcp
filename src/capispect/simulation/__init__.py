"""Counterfactual deployment change simulation subsystem."""

from __future__ import annotations

from capispect.simulation.engine import (
    CounterfactualError,
    render_simulation_terminal,
    simulate_counterfactual,
)
from capispect.simulation.models import (
    ChangeOperationType,
    CounterfactualImpactReport,
    CounterfactualProposal,
    HypotheticalChange,
    ReviewRecommendation,
)

__all__ = [
    "ChangeOperationType",
    "CounterfactualError",
    "CounterfactualImpactReport",
    "CounterfactualProposal",
    "HypotheticalChange",
    "ReviewRecommendation",
    "render_simulation_terminal",
    "simulate_counterfactual",
]
