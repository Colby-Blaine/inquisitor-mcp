"""Offline dependency and supply-chain security auditor."""

from inquisitor.supply_chain.auditor import (
    SUPPLY_CHAIN_RULES,
    DependencyRecord,
    SupplyChainReport,
    SupplyChainSummary,
    audit_supply_chain,
)

__all__ = [
    "SUPPLY_CHAIN_RULES",
    "DependencyRecord",
    "SupplyChainReport",
    "SupplyChainSummary",
    "audit_supply_chain",
]
