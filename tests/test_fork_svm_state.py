"""Test del FORK DI STATO Solana: clona lo stato reale di account mainnet in litesvm.

Clona il mint USDC dalla mainnet e verifica i dati reali nel SVM locale.
Opt-in (rete + compilazione litesvm): BAAF_SVM_TEST=1 pytest tests/test_fork_svm_state.py
"""
import os
from pathlib import Path

import pytest

from baaf.adapters import adapter_for_chain

EX = Path(__file__).parent.parent / "examples" / "multichain" / "solana" / "svm_state_fork.rs"
USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
RPC = os.getenv("RPC_URL_SOLANA", "https://api.mainnet-beta.solana.com")

pytestmark = pytest.mark.skipif(
    os.getenv("BAAF_SVM_TEST") != "1",
    reason="opt-in: imposta BAAF_SVM_TEST=1 (rete + compilazione litesvm)",
)


def test_real_state_cloned_into_local_svm():
    adapter = adapter_for_chain("solana")
    res = adapter.run_fork_svm_state(
        state_pubkeys=[USDC_MINT], rpc_url=RPC, lib_rs=EX.read_text(encoding="utf-8"),
        cache_dir=os.getenv("BAAF_SVM_CACHE"),
    )
    assert res.compiled is True
    assert res.passed is True   # lo stato reale di USDC è nel SVM locale (decimals==6)
