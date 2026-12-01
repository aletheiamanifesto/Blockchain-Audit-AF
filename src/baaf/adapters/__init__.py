"""Adattatori di chain per famiglia di motore.

- EVM: completo (statica + dinamica con Foundry fork).
- TVM/SVM/Move/Wasm: analisi STATICA reale; dinamica da toolchain native (guida).
"""
from __future__ import annotations

from ..chains import Chain, Family, get_chain
from .base import ChainAdapter, UnsupportedAdapter
from .evm import EVMAdapter
from .nonevm import FamilyStaticAdapter

_EVM = EVMAdapter()
_NONEVM = {
    Family.TVM: FamilyStaticAdapter(Family.TVM),
    Family.SVM: FamilyStaticAdapter(Family.SVM),
    Family.MOVE: FamilyStaticAdapter(Family.MOVE),
    Family.WASM: FamilyStaticAdapter(Family.WASM),
}


def get_adapter(family: Family) -> ChainAdapter:
    if family == Family.EVM:
        return _EVM
    adapter = _NONEVM.get(family)
    if adapter is None:
        return UnsupportedAdapter(family, "Adattatore non disponibile.")
    return adapter


def adapter_for_chain(chain_key: str) -> ChainAdapter:
    """Ritorna l'adattatore giusto per la chain indicata."""
    chain: Chain | None = get_chain(chain_key)
    if chain is None:
        raise ValueError(f"chain sconosciuta: {chain_key}")
    return get_adapter(chain.family)


__all__ = [
    "ChainAdapter", "EVMAdapter", "FamilyStaticAdapter", "UnsupportedAdapter",
    "get_adapter", "adapter_for_chain",
]
