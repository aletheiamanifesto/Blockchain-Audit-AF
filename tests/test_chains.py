"""Test del registro chain e degli adattatori."""
import pytest

from baaf.adapters import EVMAdapter, FamilyStaticAdapter, adapter_for_chain, get_adapter
from baaf.chains import Family, chains_by_family, get_chain, supported_chains


def test_registry_has_key_chains():
    for key in ("ethereum", "sepolia", "bsc", "base", "avalanche", "solana", "tron", "near", "aptos", "sui"):
        assert get_chain(key) is not None, key


def test_evm_chains_supported_nonevm_not():
    assert get_chain("bsc").supported is True
    assert get_chain("base").supported is True
    assert get_chain("solana").supported is False
    assert get_chain("tron").supported is False


def test_families():
    assert get_chain("solana").family == Family.SVM
    assert get_chain("aptos").family == Family.MOVE
    assert get_chain("near").family == Family.WASM
    assert get_chain("tron").family == Family.TVM
    assert len(chains_by_family(Family.EVM)) >= 6


def test_adapter_routing():
    base = adapter_for_chain("base")
    assert isinstance(base, EVMAdapter)
    assert base.supported() is True and base.dynamic_capable() in (True, False)
    sol = adapter_for_chain("solana")
    assert isinstance(sol, FamilyStaticAdapter)
    assert sol.supported() is True          # statica disponibile
    # Solana (Rust) ha il livello dinamico di logica via cargo se presente;
    # Aptos (Move) resta senza dinamico (toolchain nativa gated).
    assert adapter_for_chain("aptos").dynamic_capable() is False


def test_nonevm_onchain_fetch_raises():
    sol = get_adapter(Family.SVM)
    with pytest.raises(NotImplementedError) as e:
        sol.fetch_source("x", "solana")
    assert "locale" in str(e.value).lower() or "svm" in str(e.value).lower()


def test_unknown_chain_raises():
    with pytest.raises(ValueError):
        adapter_for_chain("dogechain-of-fools")


def test_supported_chains_are_evm():
    assert all(c.family == Family.EVM for c in supported_chains())
