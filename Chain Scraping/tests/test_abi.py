"""Recupero ABI offline (evmole) + arricchimento dei segnali.

Nessuna rete: il bytecode e' letto dai fixture del corpus e passato direttamente.
I test del percorso CLI/deep passano il runtime a mano (offline puro).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from scout.contract.schema import (
    Bucket,
    ChainRef,
    ContractRef,
    DedupInfo,
    Finding,
    Links,
    Score,
    Severity,
    Signal,
    Stage,
    Tvl,
)
from scout.enrich.abi import (
    AbiFunction,
    enrich_signals,
    evmole_available,
    index_by_selector,
    recover_abi,
    selector_of,
)

pytestmark = pytest.mark.skipif(not evmole_available(), reason="evmole non installato")

FIX = Path(__file__).parent / "fixtures"
USDC = (FIX / "corpus_real" / "neg_usdc_impl.hex").read_text().strip()


# --- selector_of: keccak della firma ---------------------------------------- #
def test_selector_of_known():
    assert selector_of("transfer(address,uint256)") == "0xa9059cbb"
    assert selector_of("mint(address,uint256)") == "0x40c10f19"
    assert selector_of("transferFrom(address,address,uint256)") == "0x23b872dd"


def test_selector_of_rejects_non_signature():
    assert selector_of("mint") is None
    assert selector_of("not a sig") is None
    assert selector_of("") is None


# --- recover_abi su bytecode reale ------------------------------------------ #
def test_recover_abi_real_contract():
    funcs = recover_abi(USDC)
    assert len(funcs) >= 50  # l'impl USDC espone ~55 funzioni
    idx = index_by_selector(funcs)
    # selettori certi (dal codice) + nome risolto dalle tabelle note
    tf = idx["0x23b872dd"]
    assert tf.name == "transferFrom"
    assert tf.arguments == "address,address,uint256"
    assert tf.state_mutability in ("nonpayable", "payable", "view", "pure")
    # view risolto correttamente
    assert idx["0x18160ddd"].state_mutability == "view"  # totalSupply()


def test_recover_abi_empty_and_eoa():
    assert recover_abi("0x") == []
    assert recover_abi(b"") == []


def test_recover_abi_bad_bytecode_no_crash():
    # bytecode malformato: nessuna ABI, nessuna eccezione
    assert recover_abi("0xdeadbeef") == []


def test_recover_abi_accepts_bytes():
    raw = bytes.fromhex(USDC[2:] if USDC.startswith("0x") else USDC)
    assert len(recover_abi(raw)) >= 50


# --- enrich_signals: da "sospetto" a "chiamabile" --------------------------- #
def _sig(function: str, functions: list[str] | None = None) -> Signal:
    return Signal(
        rule_id="R16_ALLOWANCE_SWEEP", severity=Severity.HIGH, confidence=0.6,
        title="t", function=function,
        evidence={"functions": functions if functions is not None else [function]},
    )


def test_enrich_signals_fills_selector_and_abi():
    funcs = recover_abi(USDC)
    sig = _sig("transferFrom(address,address,uint256)")
    out, stats = enrich_signals([sig], funcs)
    s = out[0]
    assert s.selector == "0x23b872dd"
    assert s.evidence["abi_source"] == "evmole"
    abi = s.evidence["abi"]
    assert abi[0]["selector"] == "0x23b872dd"
    assert abi[0]["state_mutability"] == "nonpayable"
    assert abi[0]["signature"] == "transferFrom(address,address,uint256)"
    assert stats.signals_enriched == 1
    assert stats.functions_recovered >= 50


def test_enrich_signals_does_not_mutate_input():
    funcs = recover_abi(USDC)
    sig = _sig("mint(address,uint256)")
    before = sig.model_dump()
    enrich_signals([sig], funcs)
    assert sig.model_dump() == before  # l'originale resta intatto


def test_enrich_signals_unresolved_tracked():
    # una firma che NON e' dispatchata nel bytecode USDC
    funcs = recover_abi(USDC)
    sig = _sig("selfDestructAll(address)")
    out, stats = enrich_signals([sig], funcs)
    assert out[0].selector is None  # nessun match => niente selettore
    assert "selfDestructAll(address)" in stats.unresolved
    assert stats.signals_enriched == 0


def test_enrich_signals_no_functions_passthrough():
    sig = _sig("mint(address,uint256)")
    out, stats = enrich_signals([sig], [])
    assert out[0] is sig or out[0].selector is None
    assert stats.signals_enriched == 0


# --- deep stage offline: enrich_finding_abi (runtime passato, zero rete) ----- #
def _finding(addr: str = "0xabc", function: str = "transferFrom(address,address,uint256)") -> Finding:
    return Finding(
        event_id="e", finding_id="f", stage=Stage.FAST, emitted_at=datetime.now(timezone.utc),
        chain=ChainRef(id=1, name="ethereum", block=1, block_hash="0x0"),
        contract=ContractRef(address=addr, code_hash="0x", code_hash_skeleton="0x", size_bytes=10),
        signals=[Signal(rule_id="R16_ALLOWANCE_SWEEP", severity=Severity.HIGH, confidence=0.6,
                        title="t", function=function, evidence={"functions": [function]})],
        tvl=Tvl(usd_estimate=0.0),
        score=Score(value=80.0, bucket=Bucket.ALERT, components=[]),
        dedup=DedupInfo(family_key="k"), links=Links(),
    )


def test_enrich_finding_abi_offline_runtime():
    from scout.deep.abi_stage import enrich_finding_abi

    base = _finding()
    f = enrich_finding_abi(base, runtime=USDC)
    assert f.stage == Stage.DEEP
    assert f.revision == base.revision + 1
    # segnale reso chiamabile
    assert f.signals[0].selector == "0x23b872dd"
    assert f.signals[0].evidence["abi"][0]["state_mutability"] == "nonpayable"
    # tool_finding ABI nel deep
    tf = next(t for t in f.deep.tool_findings if t.get("kind") == "abi_recovery")
    assert tf["status"] == "ok"
    assert tf["functions"] >= 50
    assert tf["signals_enriched"] == 1
    assert tf["address_analyzed"] == "0xabc"
    assert any(x["selector"] == "0x23b872dd" for x in tf["callable_surface"])


def test_enrich_finding_abi_no_bytecode_no_rpc():
    from scout.deep.abi_stage import enrich_finding_abi

    f = enrich_finding_abi(_finding(), runtime=None, rpc_url=None)
    tf = next(t for t in f.deep.tool_findings if t.get("kind") == "abi_recovery")
    assert tf["status"] == "no_bytecode"
    # nessun selettore inventato
    assert f.signals[0].selector is None


def test_enrich_finding_abi_no_functions():
    from scout.deep.abi_stage import enrich_finding_abi

    f = enrich_finding_abi(_finding(), runtime="0x")
    tf = next(t for t in f.deep.tool_findings if t.get("kind") == "abi_recovery")
    assert tf["status"] == "no_functions"


def test_enrich_finding_abi_follows_delegation():
    from scout.deep.abi_stage import _analysis_target

    f = _finding()
    f = f.model_copy(update={"contract": f.contract.model_copy(update={"delegation": "0xdelegate"})})
    assert _analysis_target(f) == "0xdelegate"


def test_enrich_many_abi_only_buckets():
    from scout.deep.abi_stage import enrich_many_abi

    hot = _finding(addr="0xhot")
    cold = _finding(addr="0xcold").model_copy(
        update={"score": Score(value=5.0, bucket=Bucket.NOISE, components=[])}
    )
    # senza rpc_map: il bucket caldo prova il recupero (no_bytecode), il freddo e' saltato
    out, tally = enrich_many_abi([hot, cold], rpc_map={})
    assert out[1].score.bucket == Bucket.NOISE
    assert out[1].stage == Stage.FAST  # cold non toccato
    assert out[0].stage == Stage.DEEP  # hot toccato
    assert tally.get("no_bytecode") == 1
