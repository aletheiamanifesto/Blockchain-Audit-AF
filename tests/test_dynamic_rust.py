"""Test del livello dinamico Rust (cargo) per le chain SVM/Wasm.

Compila ed esegue codice Rust reale: richiede cargo. Se assente, il test è skippato.
"""
from pathlib import Path

import pytest

from baaf.adapters import adapter_for_chain
from baaf.executor import CargoRunner

EX = Path(__file__).parent.parent / "examples" / "multichain" / "solana" / "overflow_proof.rs"
_HAS_CARGO = CargoRunner().available()
pytestmark = pytest.mark.skipif(not _HAS_CARGO, reason="cargo non disponibile")


def test_solana_adapter_dynamic_capable():
    assert adapter_for_chain("solana").dynamic_capable() is True


def test_overflow_proof_runs_dynamically():
    adapter = adapter_for_chain("solana")
    result = adapter.run_dynamic_logic(EX.read_text(encoding="utf-8"), release=True)
    assert result.compiled is True
    assert result.passed is True          # dimostra overflow silenzioso + fix


def test_move_dynamic_not_available():
    # Move richiede toolchain nativa (gated): niente dinamico qui
    assert adapter_for_chain("aptos").dynamic_capable() is False
