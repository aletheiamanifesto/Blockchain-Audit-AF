"""Adattatore EVM: riusa i moduli esistenti (collector, static, Foundry)."""
from __future__ import annotations

from ..chains import Family
from ..collector import fetch_source as _fetch
from ..models import ContractSource, StaticHint
from ..static import run_patterns, run_slither, slither_available


class EVMAdapter:
    family = Family.EVM

    def supported(self) -> bool:
        return True

    def fetch_source(self, address: str, chain_key: str) -> ContractSource:
        # il collector mappa già le chain EVM note (mainnet/sepolia); le altre
        # usano lo stesso schema explorer/Sourcify.
        return _fetch(address, chain_key)

    def static_analyze(self, source: ContractSource) -> list[StaticHint]:
        hints: list[StaticHint] = []
        if slither_available():
            hints += run_slither(source)
        hints += run_patterns(source)
        return hints

    def dynamic_capable(self) -> bool:
        # fork testing con Foundry (richiede forge installato + RPC della chain)
        from ..executor import FoundryWorkspace
        return FoundryWorkspace().available()
