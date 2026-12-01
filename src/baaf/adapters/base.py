"""Interfaccia degli adattatori di chain.

La pipeline (Planner → Static → Dynamic → Report) resta identica per ogni chain;
l'adattatore incapsula le 3 cose che cambiano per famiglia:
  - come si recupera il codice (fetch_source)
  - come si analizza staticamente (static_analyze)
  - se/come si collauda dinamicamente (dynamic_capable)

Oggi esiste l'adattatore EVM. Le altre famiglie restituiscono un messaggio guida
finché il relativo motore non è implementato (vedi docs/MULTICHAIN.md).
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..chains import Family
from ..models import ContractSource, StaticHint


@runtime_checkable
class ChainAdapter(Protocol):
    family: Family

    def supported(self) -> bool: ...
    def fetch_source(self, address: str, chain_key: str) -> ContractSource: ...
    def static_analyze(self, source: ContractSource) -> list[StaticHint]: ...
    def dynamic_capable(self) -> bool: ...


class UnsupportedAdapter:
    """Segnaposto per le famiglie non ancora implementate: spiega cosa servirebbe."""

    def __init__(self, family: Family, guidance: str):
        self.family = family
        self._guidance = guidance

    def supported(self) -> bool:
        return False

    def _fail(self):
        raise NotImplementedError(
            f"Famiglia '{self.family.value}' non ancora supportata. {self._guidance}"
        )

    def fetch_source(self, address: str, chain_key: str) -> ContractSource:
        self._fail()

    def static_analyze(self, source: ContractSource) -> list[StaticHint]:
        self._fail()

    def dynamic_capable(self) -> bool:
        return False
