"""Test del builder di istruzioni TIPIZZATO (spl-token) sul fork Solana.

Clona il programma SPL Token reale e compone un flusso completo con costruttori
tipizzati (initialize_mint / initialize_account / mint_to), verificando il saldo.
Opt-in (rete + compilazione): BAAF_SVM_TEST=1 pytest tests/test_spl_typed.py
"""
import os
from pathlib import Path

import pytest

from baaf.adapters import adapter_for_chain

EX = Path(__file__).parent.parent / "examples" / "multichain" / "solana" / "svm_spl_typed.rs"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
RPC = os.getenv("RPC_URL_SOLANA", "https://api.mainnet-beta.solana.com")

pytestmark = pytest.mark.skipif(
    os.getenv("BAAF_SVM_TEST") != "1",
    reason="opt-in: imposta BAAF_SVM_TEST=1 (rete + compilazione litesvm/spl-token)",
)


def test_typed_spl_builder():
    adapter = adapter_for_chain("solana")
    res = adapter.run_fork_svm_exploit(
        lib_rs=EX.read_text(encoding="utf-8"), rpc_url=RPC,
        clone_program_ids=[TOKEN],
        extra_dev_deps={"spl-token": '{ version = "6", default-features = false }'},
        cache_dir=os.getenv("BAAF_SVM_CACHE"),
    )
    assert res.compiled is True
    assert res.passed is True   # flusso SPL con istruzioni tipizzate: saldo atteso
