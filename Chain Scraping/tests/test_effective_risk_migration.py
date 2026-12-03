"""Step 4: migrazione/compatibilita' + calibrazione da feedback."""

from __future__ import annotations

from datetime import datetime, timezone

from scout.calibration import (
    FeedbackStore,
    backfill_effective_risk,
    confidence_from_precision,
    precision_by_rule,
)
from scout.contract.schema import (
    ChainRef, ContractRef, DedupInfo, Confidence, Finding, Score, Stage, Tvl,
)


def _finding() -> Finding:
    return Finding(
        event_id="01J0", finding_id="0x" + "ab" * 16, stage=Stage.FAST,
        emitted_at=datetime(2026, 12, 3, tzinfo=timezone.utc),
        chain=ChainRef(id=1, name="ethereum", block=1, block_hash="0x0"),
        contract=ContractRef(address="0x" + "cd" * 20, code_hash="0x0",
                             code_hash_skeleton="0x0", size_bytes=10),
        tvl=Tvl(usd_estimate=0.0), score=Score(value=10.0, bucket="noise"),  # type: ignore[arg-type]
        dedup=DedupInfo(family_key="0x0"),
    )


# --- migrazione ---------------------------------------------------------------
def test_backfill_adds_null_not_zeros_and_keeps_finding_id():
    f = _finding()
    payload = f.model_dump(by_alias=True)
    payload.pop("effective_risk", None)          # vecchio payload senza il campo
    before_id = payload["finding_id"]
    out = backfill_effective_risk(payload)
    assert out["finding_id"] == before_id        # finding_id invariato
    er = out["effective_risk"]
    assert er["eligible"] is False
    assert er["value"] is None                   # null, NON 0
    assert er["bucket"] == "none"
    assert er["reachability"]["callable_by_eoa"]["value"] is None
    # ricaricabile come Finding valido
    assert Finding.model_validate(out).effective_risk is not None


def test_backfill_is_idempotent():
    f = _finding()
    payload = f.model_dump(by_alias=True)
    once = backfill_effective_risk(dict(payload))
    twice = backfill_effective_risk(dict(once))
    assert once["effective_risk"] == twice["effective_risk"]


# --- calibrazione -------------------------------------------------------------
def test_precision_by_rule_tp_fp():
    records = [
        {"rule_id": "R10", "decision": "rescued"},
        {"rule_id": "R10", "decision": "rescued"},
        {"rule_id": "R10", "decision": "false_positive"},
        {"rule_id": "R04", "decision": "ignored"},
        {"rule_id": "R10", "decision": "missed"},     # falso negativo: non entra in precisione
        {"rule_id": "R10", "decision": "duplicate"},  # ignorato
    ]
    prec = precision_by_rule(records)
    assert prec["R10"].tp == 2 and prec["R10"].fp == 1
    assert abs(prec["R10"].precision - 2 / 3) < 1e-9
    assert prec["R04"].tp == 0 and prec["R04"].fp == 1
    assert prec["R04"].precision == 0.0


def test_confidence_small_sample_is_capped():
    # 2 campioni, precisione 1.0 -> NON high (poco campione)
    assert confidence_from_precision(1.0, 2) == Confidence.LOW
    # 10 campioni, precisione 0.9 -> high
    assert confidence_from_precision(0.9, 10) == Confidence.HIGH
    # nessun dato -> none, mai un valore ottimistico
    assert confidence_from_precision(None, 0) == Confidence.NONE


def test_feedback_store_roundtrip(tmp_path):
    store = FeedbackStore(tmp_path / "fb.jsonl")
    store.record("0xaaa", "R10_UNPROTECTED_MINT", "false_positive", notes="guardia pause attiva")
    store.record("0xbbb", "R10_UNPROTECTED_MINT", "rescued")
    recs = store.load()
    assert len(recs) == 2
    conf = store.confidence(min_samples=2)
    assert "R10_UNPROTECTED_MINT" in conf
