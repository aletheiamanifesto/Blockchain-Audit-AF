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


def test_spot_oracle_r13_is_no_template():
    """R13 segnala una CHIAMATA a un oracolo esterno (getReserves/quote), non una
    funzione dispatchata: niente entry ABI -> capability null + reason, mai inventata."""
    fn = _abi("0x0902f1ac", "", "view", "getReserves", "getReserves()")
    cap, reason = derive_capability(_sig("R13_SPOT_PRICE_ORACLE", "getReserves()"), fn)
    assert cap is None                     # anche con un'ABI in mano: non e' il suo selettore
    assert reason and "R13" in reason      # non vuoto e cita la regola
    assert not has_template("R13_SPOT_PRICE_ORACLE")


def test_guard_never_proven():
    for rule in TEMPLATES:
        fn = _abi("0xdeadbeef", "", "nonpayable", None, None)
        cap, _ = derive_capability(_sig(rule, "x()"), fn)
        assert cap.guard.status in ("none", "weak")


# --- caso null: regola senza template / ABI non confermata ------------------ #
@pytest.mark.parametrize("rule", [
    "R03_DELEGATECALL", "R04_SELFDESTRUCT", "R05_TX_ORIGIN", "R13_SPOT_PRICE_ORACLE",
])
def test_no_template_reason_non_empty_and_cites_rule(rule):
    """Criterio 3: per ogni regola senza template la reason e' non vuota E cita la
    regola. Vale anche con un'ABI plausibile in mano (il template manca comunque)."""
    fn = _abi("0xa9059cbb", "address,uint256", "nonpayable", "transfer", "transfer(address,uint256)")
    short = rule.split("_", 1)[0]
    for abi in (None, fn):                       # con e senza ABI: sempre null + reason
        cap, reason = derive_capability(_sig(rule, "transfer(address,uint256)"), abi)
        assert cap is None
        assert reason and reason.strip()         # mai vuoto / mai solo spazi
        assert short in reason                   # cita la regola (es. "R03")
    assert not has_template(rule)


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
    assert reason and reason.strip()                   # mai vuoto
    assert "R06_UNPROTECTED_UPGRADE" in reason          # cita la regola
    assert "ABI" in reason                              # dice che il problema e' l'ABI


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


# --- capability a livello FINDING (intervento 1) ---------------------------- #
def _sig_with_cap(rule_id: str, sev: Severity, abi_fn) -> Signal:
    """Un segnale con capability derivata (riusa derive_capability, niente mock)."""
    cap, _ = derive_capability(
        _sig(rule_id, abi_fn.signature, {"reads_caller": False}), abi_fn)
    return Signal(rule_id=rule_id, severity=sev, confidence=0.7, title="t",
                  function=abi_fn.signature, capability=cap)


def test_finding_capability_primary_rule_wins():
    """Due segnali con capability diverse: vince quella della REGOLA PRIMARIA
    (severita' massima via primary_rule_from_signals), non la prima in lista."""
    from scout.deep.abi_stage import finding_capability

    mint = _abi("0x40c10f19", "address,uint256", "nonpayable", "mint", "mint(address,uint256)")
    upg = _abi("0x3659cfe6", "address", "payable", "upgradeTo", "upgradeTo(address)")
    # mint HIGH e' PRIMA in lista, ma upgrade CRITICAL deve vincere come primaria.
    s_mint = _sig_with_cap("R10_UNPROTECTED_MINT", Severity.HIGH, mint)
    s_upg = _sig_with_cap("R06_UNPROTECTED_UPGRADE", Severity.CRITICAL, upg)
    cap, reason = finding_capability([s_mint, s_upg])
    assert reason is None
    assert cap is not None
    assert cap.rule_id == "R06_UNPROTECTED_UPGRADE"    # la critica, non la prima
    assert cap.effect.kind == "upgrade"


def test_finding_capability_zero_signals_null_reason():
    """Nessun segnale con capability -> (None, reason non vuoto). Mai stringa vuota."""
    from scout.deep.abi_stage import finding_capability

    # R05 (no template) + R13 (no template): nessuno porta capability.
    s1 = Signal(rule_id="R05_TX_ORIGIN", severity=Severity.MEDIUM, confidence=0.5,
                title="t", capability=None, capability_reason="R05: anti-pattern")
    s2 = Signal(rule_id="R13_SPOT_PRICE_ORACLE", severity=Severity.LOW, confidence=0.4,
                title="t", capability=None, capability_reason="R13: oracolo esterno")
    cap, reason = finding_capability([s1, s2])
    assert cap is None
    assert reason and reason.strip()                   # mai vuoto


def test_finding_level_capability_schema_roundtrip():
    """Un finding con capability a livello finding fa round-trip JSON senza perdite."""
    import json

    mint = _abi("0x40c10f19", "address,uint256", "nonpayable", "mint", "mint(address,uint256)")
    cap, _ = derive_capability(
        _sig("R10_UNPROTECTED_MINT", "mint(address,uint256)", {"reads_caller": False}), mint)
    f = _finding("R10_UNPROTECTED_MINT", Bucket.DEEP, "0xcap")
    f = f.model_copy(update={"capability": cap, "capability_reason": None})
    raw = f.model_dump_json()
    back = Finding.model_validate(json.loads(raw))
    assert back.capability is not None
    assert back.capability.rule_id == "R10_UNPROTECTED_MINT"
    assert back.capability.entry.selector == "0x40c10f19"
    assert back.capability_reason is None
