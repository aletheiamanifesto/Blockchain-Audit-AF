"""Test del FORK LOCALE Solana (litesvm) via l'adattatore.

Clona SPL Memo dalla mainnet (RPC) e lo esegue in un SVM locale. Richiede rete +
compilazione litesvm: opt-in, come il runtime SVM.
    BAAF_SVM_TEST=1 pytest tests/test_fork_svm.py
"""
import os
from pathlib import Path

import pytest

from baaf.adapters import adapter_for_chain

EX = Path(__file__).parent.parent / "examples" / "multichain" / "solana" / "svm_fork_memo.rs"
MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
RPC = os.getenv("RPC_URL_SOLANA", "https://api.mainnet-beta.solana.com")

pytestmark = pytest.mark.skipif(
    os.getenv("BAAF_SVM_TEST") != "1",
    reason="opt-in: imposta BAAF_SVM_TEST=1 (rete + compilazione litesvm)",
)


def test_local_fork_runs_cloned_mainnet_program():
    adapter = adapter_for_chain("solana")
    res = adapter.run_fork_svm(
        program_id=MEMO, rpc_url=RPC, lib_rs=EX.read_text(encoding="utf-8"),
        cache_dir=os.getenv("BAAF_SVM_CACHE"),
    )
    assert res.compiled is True
    assert res.passed is True   # il bytecode clonato dalla mainnet esegue in locale
