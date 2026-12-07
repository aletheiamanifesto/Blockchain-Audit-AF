"""Derivazione del blocco `capability` (descrizione dell'effetto) dal deep stage.

Offline: ABI reale dai fixture, nessuna rete. Copre i template per regola, il caso
null (regola senza template / ABI non confermata), la retrocompatibilita' dello schema
e il forzamento via --rules (enrich_many_abi force_rules).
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
from scout.enrich.abi import AbiFunction, enrich_signals, evmole_available, recover_abi
from scout.enrich.capability import TEMPLATES, derive_capability, has_template

pytestmark = pytest.mark.skipif(not evmole_available(), reason="evmole non installato")

FIX = Path(__file__).parent / "fixtures"
USDC = (FIX / "corpus_real" / "neg_usdc_impl.hex").read_text().strip()


def _sig(rule_id: str, function: str, evidence: dict | None = None) -> Signal:
    ev = {"functions": [function]}
    ev.update(evidence or {})
    return Signal(rule_id=rule_id, severity=Severity.HIGH, confidence=0.6,
                  title="t", function=function, evidence=ev)


# --- derivazione pura per regola -------------------------------------------- #
def _abi(selector: str, args: str, mut: str, name: str, sig: str) -> AbiFunction:
    return AbiFunction(selector=selector, arguments=args, state_mutability=mut,
                       name=name, signature=sig)


def test_template_mint_hole_persistent():
    fn = _abi("0x40c10f19", "address,uint256", "nonpayable", "mint", "mint(address,uint256)")
    cap, reason = derive_capability(
        _sig("R10_UNPROTECTED_MINT", "mint(address,uint256)", {"reads_caller": False}), fn)
    assert reason is None
    assert cap.effect.kind == "mint"
    assert cap.source.kind == "hole"
    assert cap.time_class == "persistent"
    assert cap.guard.status == "none"
    assert cap.entry.selector == "0x40c10f19"
    assert cap.entry.args == ["address", "uint256"]
    assert cap.entry.mutability == "nonpayable"
    assert cap.confirm.status == "unconfirmed"     # offline: mai confermato qui
    assert cap.effect.amount is None               # mai stimato


def test_template_upgrade_persistent():
    fn = _abi("0x3659cfe6", "address", "payable", "upgradeTo", "upgradeTo(address)")
    cap, _ = derive_capability(
        _sig("R06_UNPROTECTED_UPGRADE", "upgradeTo(address)", {"reads_caller": False}), fn)
    assert cap.effect.kind == "upgrade"
    assert cap.time_class == "persistent"
    assert cap.entry.selector == "0x3659cfe6"


def test_template_allowance_sweep_expr_race():
    fn = _abi("0x23b872dd", "address,address,uint256", "nonpayable",
              "transferFrom", "transferFrom(address,address,uint256)")
    cap, _ = derive_capability(
        _sig("R16_ALLOWANCE_SWEEP", "transferFrom(address,address,uint256)"), fn)
    assert cap.effect.kind == "pull"
    assert cap.source.kind == "expr"       # allowance, non un buco di auth
    assert cap.time_class == "race"


def test_guard_weak_on_uups_declass():
    fn = _abi("0x3659cfe6", "address", "payable", "upgradeTo", "upgradeTo(address)")
    cap, _ = derive_capability(
        _sig("R06_UNPROTECTED_UPGRADE", "upgradeTo(address)",
             {"uups_context": True, "declassed": True}), fn)
    assert cap.guard.status == "weak"      # UUPS: guard fuori range shallow, non "none"
    assert cap.guard.status != "proven"    # mai proven per default


def test_guard_weak_on_spot_oracle():
    fn = _abi("0x0902f1ac", "", "view", "getReserves", "getReserves()")
    cap, _ = derive_capability(_sig("R13_SPOT_PRICE_ORACLE", "getReserves()"), fn)
    assert cap.effect.kind == "arbitrary_call"
    assert cap.guard.status == "weak"      # base_guard del template


def test_guard_never_proven():
    for rule in TEMPLATES:
        fn = _abi("0xdeadbeef", "", "nonpayable", None, None)
        cap, _ = derive_capability(_sig(rule, "x()"), fn)
        assert cap.guard.status in ("none", "weak")


# --- caso null: regola senza template / ABI non confermata ------------------ #
def test_no_template_rules_null_with_reason():
    fn = _abi("0xa9059cbb", "address,uint256", "nonpayable", "transfer", "transfer(address,uint256)")
    for rule in ("R03_DELEGATECALL", "R04_SELFDESTRUCT", "R05_TX_ORIGIN",
                 "R11_DONATION_MANIPULABLE_RATE"):
        cap, reason = derive_capability(_sig(rule, "transfer(address,uint256)"), fn)
        assert cap is None
        assert reason and reason.strip()         # mai vuoto
        assert not has_template(rule)


def test_template_but_abi_missing_null_with_reason():
    cap, reason = derive_capability(_sig("R06_UNPROTECTED_UPGRADE", "upgradeTo(address)"), None)
    assert cap is None
    assert "ABI non recuperata" in reason


# --- integrazione con enrich_signals (ABI reale) ---------------------------- #
def test_enrich_signals_sets_capability_and_function_source():
    funcs = recover_abi(USDC)
    sig = _sig("R10_UNPROTECTED_MINT", "mint(address,uint256)", {"reads_caller": False})
    out, _ = enrich_signals([sig], funcs)
    s = out[0]
    assert s.function_source == "evmole"            # selettore confermato nel bytecode
    assert s.capability is not None
    # criterio 2: entry.selector non nullo e uguale a quello in evidence.abi
    assert s.capability.entry.selector == s.evidence["abi"][0]["selector"]
    assert s.capability.entry.selector == "0x40c10f19"


def test_enrich_signals_no_template_null_reason():
    funcs = recover_abi(USDC)
    sig = _sig("R05_TX_ORIGIN", "transfer(address,uint256)")
    out, _ = enrich_signals([sig], funcs)
    assert out[0].capability is None
    assert out[0].capability_reason                 # non vuoto


# --- --rules: force oltre il bucket ----------------------------------------- #
def _finding(rule_id: str, bucket: Bucket, addr: str) -> Finding:
    return Finding(
        event_id="e", finding_id=f"f-{addr}", stage=Stage.FAST,
        emitted_at=datetime.now(timezone.utc),
        chain=ChainRef(id=1, name="ethereum", block=1, block_hash="0x0"),
        contract=ContractRef(address=addr, code_hash="0x", code_hash_skeleton="0x", size_bytes=1),
        signals=[_sig(rule_id, "mint(address,uint256)", {"reads_caller": False})],
        tvl=Tvl(usd_estimate=0.0), score=Score(value=5.0, bucket=bucket, components=[]),
        dedup=DedupInfo(family_key="k"), links=Links(),
    )


def test_force_rules_enriches_below_bucket():
    from scout.deep.abi_stage import enrich_many_abi

    # R14 in bucket NOISE: senza --rules verrebbe saltato; con force_rules no.
    noise = _finding("R14_CALLBACK_REENTRANCY_MINT", Bucket.NOISE, "0xnoise")
    out, tally = enrich_many_abi([noise], rpc_map={}, force_rules={"R14_CALLBACK_REENTRANCY_MINT"})
    assert out[0].stage == Stage.DEEP                # toccato nonostante il bucket NOISE
    assert "no_bytecode" in tally                    # nessun RPC -> no_bytecode, ma TOCCATO


def test_without_force_rules_noise_skipped():
    from scout.deep.abi_stage import enrich_many_abi

    noise = _finding("R14_CALLBACK_REENTRANCY_MINT", Bucket.NOISE, "0xnoise")
    out, tally = enrich_many_abi([noise], rpc_map={})
    assert out[0].stage == Stage.FAST                # bucket NOISE, non forzato -> saltato


def test_force_rules_matches_short_code():
    """--rules usa i codici corti (R14), i rule_id sono completi
    (R14_CALLBACK_REENTRANCY_MINT): il match deve funzionare per prefisso E per id pieno."""
    from scout.deep.abi_stage import enrich_many_abi

    noise = _finding("R14_CALLBACK_REENTRANCY_MINT", Bucket.NOISE, "0xnoise")
    # codice corto
    out_short, _ = enrich_many_abi([noise], rpc_map={}, force_rules={"R14"})
    assert out_short[0].stage == Stage.DEEP
    # id completo
    out_full, _ = enrich_many_abi([noise], rpc_map={}, force_rules={"R14_CALLBACK_REENTRANCY_MINT"})
    assert out_full[0].stage == Stage.DEEP
    # codice non correlato: non forza
    out_no, _ = enrich_many_abi([noise], rpc_map={}, force_rules={"R06"})
    assert out_no[0].stage == Stage.FAST
