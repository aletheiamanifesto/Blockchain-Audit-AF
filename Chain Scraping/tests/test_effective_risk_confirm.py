"""Ponte fork -> effective_risk: confirm_from_fork (Step finale).

Un PoC confermato scrive i campi dinamici (atomicita'/destinazione/valore) con
evidenza fork_sim e rende eleggibile il finding; senza conferma non si inventa
nulla e il gate resta non eleggibile per dato mancante.
"""

from __future__ import annotations

from scout.contract.schema import (
    EffectiveRisk, Observation, Reachability, ValuePath,
)
from scout.fastpath.effective_risk import confirm_from_fork


def _partially_known() -> EffectiveRisk:
    """Stato tipico del fast-path: ingresso pubblico noto, dinamici ancora null."""
    return EffectiveRisk(
        reachability=Reachability(
            entry=Observation(value="public", confidence="high"),
            callable_by_eoa=Observation(value=True, confidence="high"),
        ),
        value_path=ValuePath(
            moves_value=Observation(value=True, confidence="medium"),
            value_kind=Observation(value="erc20", confidence="low"),
            # destination_controllable e single_tx: null (solo il fork li stabilisce)
        ),
    )


def test_confirmed_poc_makes_eligible():
    er = confirm_from_fork(
        _partially_known(), confirmed=True,
        primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0, fork_block=123,
    )
    assert er.value_path.destination_controllable.value is True
    assert er.atomicity.single_tx.value is True
    assert er.eligible is True
    assert er.blocking_reasons == []
    # l'evidenza dice che viene dal fork
    srcs = {e.source for e in er.atomicity.single_tx.evidence}
    assert "fork_sim" in srcs


def test_unconfirmed_leaves_dynamic_fields_null_and_not_eligible():
    er = confirm_from_fork(
        _partially_known(), confirmed=False,
        primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0,
    )
    # non si inventa: i campi dinamici restano null (non 0, non False)
    assert er.atomicity.single_tx.value is None
    assert er.value_path.destination_controllable.value is None
    assert er.eligible is False
    assert any("single_tx" in r for r in er.blocking_reasons)
    assert any("destination_controllable" in r for r in er.blocking_reasons)


def test_confirmed_but_blocking_guard_still_not_eligible():
    from scout.contract.schema import Guard
    base = _partially_known()
    base.guards = [Guard(kind="pause", active=True)]
    er = confirm_from_fork(
        base, confirmed=True, primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1000.0,
    )
    assert er.eligible is False
    assert any("guardia attiva bloccante: pause" in r for r in er.blocking_reasons)
