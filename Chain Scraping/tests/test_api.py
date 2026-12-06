"""API FastAPI su store sqlite in-memory (criterio F2.c + superficie REST).

Verifica che GET /findings?min_score=... restituisca ESATTAMENTE i finding con score
>= soglia (lo stesso insieme del report locale), piu' get/feedback/healthz.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.store.repo import Repo, make_engine
from tests.baseline import build_findings


@pytest.fixture
def client() -> TestClient:
    repo = Repo(make_engine("sqlite+pysqlite:///:memory:"))
    repo.create_all()
    for f in build_findings():
        repo.emit_finding(f)
    return TestClient(create_app(repo))


@pytest.fixture
def findings():
    return build_findings()


def test_list_min_score_exact(client, findings):
    r = client.get("/findings", params={"min_score": 70})
    assert r.status_code == 200
    got = {p["finding_id"] for p in r.json()}
    want = {f.finding_id for f in findings if f.score.value >= 70}
    assert got == want


def test_list_ordered_desc(client):
    scores = [p["score"]["value"] for p in client.get("/findings", params={"limit": 500}).json()]
    assert scores == sorted(scores, reverse=True)


def test_list_chain_filter(client, findings):
    r = client.get("/findings", params={"chain": 1, "limit": 500})
    assert r.status_code == 200 and len(r.json()) == len(findings)
    assert client.get("/findings", params={"chain": 999}).json() == []


def test_list_bucket_filter(client, findings):
    got = {p["finding_id"] for p in client.get("/findings", params={"bucket": "alert", "limit": 500}).json()}
    want = {f.finding_id for f in findings if f.score.bucket.value == "alert"}
    assert got == want


def test_get_finding_and_404(client, findings):
    fid = findings[0].finding_id
    assert client.get(f"/findings/{fid}").json()["finding_id"] == fid
    assert client.get("/findings/nope_does_not_exist").status_code == 404


def test_post_feedback_and_404(client, findings):
    fid = findings[0].finding_id
    ok = client.post(f"/findings/{fid}/feedback", json={"decision": "false_positive", "notes": "x"})
    assert ok.status_code == 200 and ok.json()["ok"] is True
    bad = client.post("/findings/nope/feedback", json={"decision": "ignored"})
    assert bad.status_code == 404
    invalid = client.post(f"/findings/{fid}/feedback", json={"decision": "not_a_decision"})
    assert invalid.status_code == 422   # validazione pydantic


def test_healthz(client, findings):
    h = client.get("/healthz").json()
    assert h["status"] == "ok"
    assert h["findings_total"] == len(findings)
    assert "queue_depth_unpublished" in h and "chains" in h
