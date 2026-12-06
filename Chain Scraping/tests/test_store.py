"""Store + outbox + dedup su sqlite (regola F2.3/F2.d: niente docker nei test).

Copre i criteri verdi F2:
  (a) crash a meta' emissione -> il finding non si perde, lo sweeper ripubblica;
  (b) un consumer che riparte non rielabora due volte lo stesso event_id;
  (d) tutto gira con SCOUT_STORE=sqlite (qui in-memory).
"""

from __future__ import annotations

import fakeredis
import pytest

from scout.emit.dedup import event_is_new, skeleton_is_new
from scout.emit.outbox import emit, publish_pending
from scout.emit.sink_redis import RedisSink
from scout.store.repo import Repo, make_engine
from tests.baseline import build_findings


@pytest.fixture
def repo() -> Repo:
    r = Repo(make_engine("sqlite+pysqlite:///:memory:"))
    r.create_all()
    return r


@pytest.fixture
def findings():
    fs = build_findings()
    assert fs, "il corpus deve produrre finding"
    return fs


def test_upsert_and_get(repo, findings):
    f = findings[0]
    res = repo.emit_finding(f)
    assert res["is_new"] and res["revision"] == 1
    got = repo.get_finding(f.finding_id)
    assert got and got["finding_id"] == f.finding_id


def test_reemit_bumps_revision_no_duplicate_event(repo, findings):
    f = findings[0]
    repo.emit_finding(f)
    res2 = repo.emit_finding(f)              # stesso event_id (clock congelato)
    assert res2["revision"] == 2 and not res2["is_new"]
    assert res2["duplicate_event"] is True   # l'evento non si duplica (dedup livello 2)


def test_query_min_score_matches_payload(repo, findings):
    for f in findings:
        repo.emit_finding(f)
    for threshold in (0.0, 70.0, 75.0):
        want = {f.finding_id for f in findings if f.score.value >= threshold}
        got = {p["finding_id"] for p in repo.query_findings(min_score=threshold, limit=500)}
        assert got == want, f"min_score={threshold}: filtro non esatto"


def test_query_bucket_alert_is_consistent_with_score(repo, findings):
    for f in findings:
        repo.emit_finding(f)
    alert = {p["finding_id"] for p in repo.query_findings(bucket="alert", limit=500)}
    by_score = {f.finding_id for f in findings if f.score.bucket.value == "alert"}
    assert alert == by_score


def test_query_ordered_by_score_desc(repo, findings):
    for f in findings:
        repo.emit_finding(f)
    scores = [p["score"]["value"] for p in repo.query_findings(limit=500)]
    assert scores == sorted(scores, reverse=True)


def test_outbox_durability_sweeper_republishes(repo, findings):
    # (a) emissione durabile ma pubblicazione mai avvenuta (crash): evento non pubblicato
    f = findings[0]
    repo.emit_finding(f)                      # commit finding+evento, nessun sink
    pending = repo.unpublished_events()
    assert len(pending) == 1 and pending[0]["event_id"] == f.event_id
    # lo sweeper lo ripesca e pubblica
    r = fakeredis.FakeStrictRedis()
    sink = RedisSink(r)
    out = publish_pending(repo, sink)
    assert out == {"published": 1, "failed": 0}
    assert repo.unpublished_events() == []    # niente piu' in coda
    assert r.xlen("scout.findings") == 1      # finito sullo stream
    # idempotente: un secondo giro non ripubblica
    assert publish_pending(repo, sink) == {"published": 0, "failed": 0}


def test_emit_publish_failure_leaves_event_for_sweeper(repo, findings):
    class BoomSink:
        def publish(self, _):
            raise RuntimeError("redis down")
    res = emit(repo, findings[0], sink=BoomSink())
    assert res["published"] is False
    pend = repo.unpublished_events()
    assert len(pend) == 1                      # resta in coda
    # ora un sink sano: lo sweeper recupera
    sink = RedisSink(fakeredis.FakeStrictRedis())
    assert publish_pending(repo, sink)["published"] == 1


def test_emit_happy_path_publishes(repo, findings):
    sink = RedisSink(fakeredis.FakeStrictRedis())
    res = emit(repo, findings[0], sink=sink)
    assert res["published"] is True
    assert repo.unpublished_events() == []


def test_dedup_event_consumer_idempotent():
    # (b) un consumer che riparte non rielabora lo stesso event_id
    r = fakeredis.FakeStrictRedis()
    assert event_is_new(r, "evt_1") is True
    assert event_is_new(r, "evt_1") is False
    assert event_is_new(r, "evt_2") is True


def test_dedup_skeleton_producer():
    r = fakeredis.FakeStrictRedis()
    assert skeleton_is_new(r, "0xskel") is True
    assert skeleton_is_new(r, "0xskel") is False


def test_emit_skeleton_dedup_skips(repo, findings):
    r = fakeredis.FakeStrictRedis()
    first = emit(repo, findings[0], dedup_client=r, skeleton_hash="0xabc")
    assert first["skipped_skeleton"] is False
    second = emit(repo, findings[1], dedup_client=r, skeleton_hash="0xabc")
    assert second["skipped_skeleton"] is True    # stesso skeleton -> non riemesso


def test_feedback_roundtrip(repo, findings):
    f = findings[0]
    repo.emit_finding(f)
    fid = repo.add_feedback(f.finding_id, "false_positive", notes="UUPS standard")
    assert fid >= 1
    fb = repo.feedback_for(f.finding_id)
    assert len(fb) == 1 and fb[0]["decision"] == "false_positive"
