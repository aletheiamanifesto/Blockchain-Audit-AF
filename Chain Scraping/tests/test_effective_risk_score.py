"""Gate + formula di effective_risk (Step 3): deterministici e spiegabili."""

from __future__ import annotations

from scout.contract.effective_risk_config import CONFIG
from scout.contract.schema import (
    Atomicity,
    Competition,
    EffectiveRisk,
    EffectiveRiskBucket,
    Guard,
    Observation,
    Reachability,
    ValuePath,
)
from scout.fastpath.effective_risk import evaluate


def _eligible_er() -> EffectiveRisk:
    """Tutte e quattro le condizioni del gate a True, nessuna guardia attiva."""
    return EffectiveRisk(
        reachability=Reachability(
            entry=Observation(value="public", confidence="high"),
            callable_by_eoa=Observation(value=True, confidence="high"),
        ),
        value_path=ValuePath(
            moves_value=Observation(value=True, confidence="high"),
            value_kind=Observation(value="erc20", confidence="high"),
            destination_controllable=Observation(value=True, confidence="high"),
        ),
        atomicity=Atomicity(single_tx=Observation(value=True, confidence="high")),
    )


def test_gate_true_when_all_conditions_met():
    er = evaluate(_eligible_er(), primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0)
    assert er.eligible is True
    assert er.blocking_reasons == []
    assert er.value is not None and er.value > 0
    assert er.config_version == CONFIG.version


def test_gate_distinguishes_null_from_false():
    er = _eligible_er()
    # single_tx sconosciuto (null) e moves_value esplicitamente False
    er.atomicity.single_tx = Observation(value=None)
    er.value_path.moves_value = Observation(value=False)
    er = evaluate(er, primary_rule="R10_UNPROTECTED_MINT", tvl_usd=0.0)
    assert er.eligible is False
    assert any("dato mancante: single_tx" in r for r in er.blocking_reasons)
    assert any("condizione non soddisfatta: moves_value" in r for r in er.blocking_reasons)


def test_blocking_guard_makes_ineligible():
    er = _eligible_er()
    er.guards = [Guard(kind="pause", active=True)]
    er = evaluate(er, primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1000.0)
    assert er.eligible is False
    assert any("guardia attiva bloccante: pause" in r for r in er.blocking_reasons)


def test_components_present_for_every_factor():
    er = evaluate(_eligible_er(), primary_rule="R06_UNPROTECTED_UPGRADE", tvl_usd=1000.0)
    names = {c.name for c in er.components}
    assert names == {
        "class_prior", "reach_weight", "value_weight", "atomicity_weight",
        "guard_penalty", "competition_penalty", "size_factor",
    }


def test_size_factor_is_one_at_zero_tvl():
    """Al deploy il TVL e' ~0: size_factor=1, non azzera il rischio intrinseco."""
    er = evaluate(_eligible_er(), primary_rule="R06_UNPROTECTED_UPGRADE", tvl_usd=0.0)
    sf = next(c for c in er.components if c.name == "size_factor")
    assert sf.value == 1.0


def test_active_guard_penalizes_score():
    base = evaluate(_eligible_er(), primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0).value
    er = _eligible_er()
    er.guards = [Guard(kind="per_tx_cap", active=True)]  # non bloccante, ma penalizza
    pen = evaluate(er, primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0).value
    assert pen < base


def test_competition_penalty_applied():
    er = _eligible_er()
    er.competition = Competition(
        public_visibility=Observation(value=True),
        ordering_sensitive=Observation(value=True),
    )
    with_comp = evaluate(er, primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1_000_000.0)
    cp = next(c for c in with_comp.components if c.name == "competition_penalty")
    assert cp.value == CONFIG.competition_penalty


def test_bucket_thresholds():
    # prior alto (R06=90) * tutti 1.0 * size(1e9 cap a 1) -> critical
    er = evaluate(_eligible_er(), primary_rule="R06_UNPROTECTED_UPGRADE", tvl_usd=1e9)
    assert er.bucket == EffectiveRiskBucket.CRITICAL
    # prior basso (R04=30) -> bucket basso
    er2 = evaluate(_eligible_er(), primary_rule="R04_SELFDESTRUCT", tvl_usd=0.0)
    assert er2.bucket in (EffectiveRiskBucket.LOW, EffectiveRiskBucket.MEDIUM, EffectiveRiskBucket.NONE)


def test_determinism():
    a = evaluate(_eligible_er(), primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1234.5).model_dump_json()
    b = evaluate(_eligible_er(), primary_rule="R10_UNPROTECTED_MINT", tvl_usd=1234.5).model_dump_json()
    assert a == b
