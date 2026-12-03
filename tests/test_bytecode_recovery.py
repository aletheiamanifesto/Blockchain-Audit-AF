"""Percorso B: ricostruzione di un "sorgente" analizzabile dal solo bytecode.

Deterministico, nessuna rete: evmole lavora sul bytecode in memoria.
"""

from __future__ import annotations

from baaf.collector.bytecode import (
    KNOWN_SELECTORS,
    RecoveredFn,
    _recover_selectors_raw,
    recover,
    reconstruct_source,
    recovery_meta,
)

# bytecode minimale con dispatcher per mint(address,uint256)=0x40c10f19 e owner()=0x8da5cb5b
_CODE = (
    "0x6080604052348015600e575f80fd5b50600436106030575f3560e01c8063"
    "40c10f191460345780638da5cb5b146044575b5f80fd5b"
)


def test_recover_resolves_known_selectors():
    rec = recover("0x" + "ab" * 20, "mainnet", _CODE, with_decompile=False)
    names = {f.name for f in rec.functions}
    assert "mint" in names and "owner" in names
    assert all(f.selector in KNOWN_SELECTORS for f in rec.functions)


def test_reconstruct_source_is_bytecode_kind_and_compiles_only_interface():
    src = reconstruct_source("0x" + "cd" * 20, "mainnet", _CODE)
    assert src.source_kind == "bytecode"
    # un solo .sol (l'interfaccia), cosi' forge non prova a compilare pseudo-sorgente
    sol = [k for k in src.files if k.endswith(".sol")]
    assert sol == ["IRecovered.sol"]
    assert "interface IRecovered" in src.files["IRecovered.sol"]
    assert "RECOVERY.md" in src.files


def test_unknown_selector_becomes_fn_placeholder():
    fn = RecoveredFn(selector="deadbeef")
    assert fn.name == "fn_deadbeef"
    assert fn.signature is None


def test_raw_fallback_extracts_selectors_without_evmole():
    # il ripiego (senza evmole) trova comunque i selettori dal pattern PUSH4..EQ
    body = _CODE[2:]
    fns = _recover_selectors_raw(body)
    sels = {f.selector for f in fns}
    assert "40c10f19" in sels and "8da5cb5b" in sels


def test_recovery_meta_shape():
    m = recovery_meta("0x" + "ab" * 20, "mainnet", _CODE)
    assert m["kind"] == "bytecode_recovery"
    assert m["functions"] == 2
    assert "mint(address,uint256)" in m["known"]
    assert m["unknown_selectors"] == []
    assert set(m["tools"]) == {"evmole", "heimdall"}


def test_null_not_zero_on_empty_code():
    # codice vuoto: nessuna funzione, ma non deve sollevare
    rec = recover("0x" + "ab" * 20, "mainnet", "0x", with_decompile=False)
    assert rec.functions == []
    assert rec.size_bytes == 0
