"""F4: calibrazione da esiti REALI (feedback nello store), non dalle sole fixture.

Verde quando: precisione/confidence per regola sono calcolate sui feedback e il numero
di campioni (sample_size) e' nel report; con pochi campioni la regola e' 'insufficient'
e la confidence NON viene promossa (niente valore inventato)."""

from __future__ import annotations

import pytest

from scout.calibration import calibration_report, primary_rule_from_signals
from scout.store import Repo, make_engine
from tests.baseline import build_findings


def test_primary_rule_picks_highest_severity():
    sigs = [{"rule_id": "R03_DELEGATECALL", "severity": "medium"},
            {"rule_id": "R06_UNPROTECTED_UPGRADE", "severity": "critical"}]
    assert primary_rule_from_signals(sigs) == "R06_UNPROTECTED_UPGRADE"
    assert primary_rule_from_signals([]) is None


def test_report_insufficient_when_few_samples():
    recs = [{"rule_id": "R10_UNPROTECTED_MINT", "decision": "rescued"},
            {"rule_id": "R10_UNPROTECTED_MINT", "decision": "false_positive"}]
    rep = calibration_report(recs, min_samples=5)
    r = rep["rules"]["R10_UNPROTECTED_MINT"]
    assert r["sample_size"] == 2 and r["insufficient"] is True
    assert r["precision"] == 0.5
    assert rep["total_samples"] == 2 and rep["insufficient"] is True


def test_report_promotes_confidence_with_enough_samples():
    recs = [{"rule_id": "R06_UNPROTECTED_UPGRADE", "decision": "rescued"}] * 8
    rep = calibration_report(recs, min_samples=5)
    r = rep["rules"]["R06_UNPROTECTED_UPGRADE"]
    assert r["sample_size"] == 8 and r["insufficient"] is False
    assert r["precision"] == 1.0 and r["confidence"] == "high"


def test_report_empty_invents_nothing():
    rep = calibration_report([], min_samples=5)
    assert rep["rules"] == {} and rep["total_samples"] == 0 and rep["insufficient"] is True


def test_calibrate_from_db_feedback_resolves_rule():
    repo = Repo(make_engine("sqlite+pysqlite:///:memory:"))
    repo.create_all()
    # scegli un finding noto e registra feedback reali su di esso
    f = next(f for f in build_findings() if f.signals)
    repo.emit_finding(f)
    rule = f.signals[0].rule_id  # primaria (il corpus ha 1 signal per caso)
    for _ in range(6):
        repo.add_feedback(f.finding_id, "rescued")
    recs = repo.feedback_with_rules()
    assert all(r["rule_id"] == rule for r in recs) and len(recs) == 6
    rep = calibration_report(recs, min_samples=5)
    assert rep["rules"][rule]["sample_size"] == 6
    assert rep["rules"][rule]["insufficient"] is False
