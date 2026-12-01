"""Test del runtime SVM reale (solana-program-test) via l'adattatore Solana.

Compila lo stack Solana: lento al primo giro. Opt-in per non rallentare la suite:
esegui con BAAF_SVM_TEST=1 (consigliata una CARGO cache in BAAF_SVM_CACHE).
    BAAF_SVM_TEST=1 pytest tests/test_dynamic_svm.py
"""
import os
from pathlib import Path

import pytest

from baaf.adapters import adapter_for_chain

EX = Path(__file__).parent.parent / "examples" / "multichain" / "solana" / "svm_takeover.rs"

pytestmark = pytest.mark.skipif(
    os.getenv("BAAF_SVM_TEST") != "1",
    reason="opt-in: imposta BAAF_SVM_TEST=1 (compila lo stack Solana)",
)


def test_svm_runtime_takeover():
    adapter = adapter_for_chain("solana")
    res = adapter.run_dynamic_svm(EX.read_text(encoding="utf-8"),
                                  cache_dir=os.getenv("BAAF_SVM_CACHE"))
    assert res.compiled is True
    assert res.passed is True   # l'exploit (takeover) riesce nel runtime SVM
