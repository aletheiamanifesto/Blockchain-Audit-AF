"""Popolamento di effective_risk dalle fixture di bytecode (path puro, no I/O).

Per ogni parametro una fixture positiva (deve scattare/valorizzare) e una
negativa (contratto "sano": NON deve scattare). Senza le negative non si sa se
la regola e' tarata o solo rumorosa.
"""

from __future__ import annotations

import json
from pathlib import Path

from scout.contract.schema import Confidence, Tvl
from scout.fastpath.value_profile import detect_value_profile
from scout.fastpath.disasm import Disassembly
from scout.fastpath.effective_risk import populate_static
from scout.fastpath.rules import RuleContext, run_rules

FIX = Path(__file__).resolve().parent / "fixtures" / "bytecode"
INDEX = json.loads((FIX / "index.json").read_text())


def _run(name: str, tvl: Tvl | None = None):
    code = (FIX / f"{name}.hex").read_text().strip()
    disasm = Disassembly.build(bytes.fromhex(code[2:]))
    signals = run_rules(RuleContext(disasm=disasm))
    cap = detect_value_profile(disasm)
    tvl = tvl or Tvl(usd_estimate=0.0, confidence=Confidence.NONE, method="none")
    er = populate_static(signals=signals, disasm=disasm, value_profile=cap, tvl=tvl, block=1)
    return signals, cap, er


def test_fixtures_rules_match_expectations():
    """Positive: le regole attese scattano. Negative: NESSUNA regola unprotected."""
    for name, meta in INDEX.items():
        signals, _, _ = _run(name)
        fired = {s.rule_id for s in signals}
        for r in meta["expect_rules"]:
            assert r in fired, f"{name}: attesa {r}, ottenute {fired}"
        if name.startswith("neg_"):
            unprotected = {"R01_UNPROTECTED_INIT", "R06_UNPROTECTED_UPGRADE",
                           "R08_UNPROTECTED_SELFDESTRUCT", "R10_UNPROTECTED_MINT"}
            assert not (fired & unprotected), f"{name}: FALSO POSITIVO {fired & unprotected}"


def test_reachability_public_only_when_unprotected():
    # positiva: mint non protetto -> entry public, callable_by_eoa True, scope risolto
    _, _, er = _run("pos_unprotected_mint_token")
    assert er.reachability.entry.value == "public"
    assert er.reachability.callable_by_eoa.value is True
    assert er.reachability.scope.kind == "selector"
    assert er.reachability.scope.selector == "0x40c10f19"
    assert er.reachability.scope.pc_start is not None  # range risolto dal dispatcher
    # negativa: mint protetto -> nessun segnale unprotected -> entry resta "non so" (null)
    _, _, ern = _run("neg_protected_mint_token")
    assert ern.reachability.entry.value is None
    assert ern.reachability.callable_by_eoa.value is None


def test_value_path_from_value_profile_and_tvl():
    tvl = Tvl(usd_estimate=50_000.0, confidence=Confidence.HIGH, method="balance_snapshot")
    _, cap, er = _run("pos_unprotected_mint_token", tvl=tvl)
    assert "token" in cap.labels
    assert er.value_path.moves_value.value is True
    assert er.value_path.value_kind.value == "erc20"
    assert er.value_path.max_outflow_estimate.value == "50000.0"
    assert er.value_path.outflow_basis.value == "balance"
    # destinazione controllabile NON deducibile staticamente -> null, non False
    assert er.value_path.destination_controllable.value is None


def test_value_path_null_when_no_value_profile():
    # upgrade non protetto: takeover ma nessun selettore di valore -> moves_value null
    _, cap, er = _run("pos_unprotected_upgrade")
    assert cap.labels == ()
    assert er.value_path.moves_value.value is None
    assert er.value_path.max_outflow_estimate.value is None  # mai 0 di default


def test_atomicity_and_guard_active_are_null_in_pure_path():
    # atomicity dipende dal fork: resta null qui (lo riempie il deep stage)
    _, _, er = _run("pos_unprotected_mint_token")
    assert er.atomicity.single_tx.value is None
    assert er.atomicity.capital_required_usd.value is None
    # eventuali guardie rilevate hanno active=None (presenza != stato attivo)
    for g in er.guards:
        assert g.active is None


def test_upgrade_guard_detected_statically():
    _, _, er = _run("pos_unprotected_upgrade")
    kinds = {g.kind for g in er.guards}
    assert "upgradeable_admin" in kinds  # selettore upgradeTo presente


def test_competition_only_when_public_and_moves_value():
    tvl = Tvl(usd_estimate=1000.0, confidence=Confidence.HIGH, method="balance_snapshot")
    _, _, er = _run("pos_unprotected_mint_token", tvl=tvl)
    assert er.competition.public_visibility.value is True
    assert er.competition.ordering_sensitive.value is True
    assert er.competition.expected_window_blocks.value == 2
    # negativa sana: nessuna visibilita' pubblica dedotta
    _, _, ern = _run("neg_standard_erc20")
    assert ern.competition.public_visibility.value is None


def test_determinism_same_input_same_output():
    a = _run("pos_unprotected_mint_token")[2].model_dump_json()
    b = _run("pos_unprotected_mint_token")[2].model_dump_json()
    assert a == b
