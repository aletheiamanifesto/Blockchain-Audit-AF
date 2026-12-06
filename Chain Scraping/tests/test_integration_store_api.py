"""DoD 2 (deterministico): i finding che il pipeline produce, persistiti via lo stesso
`emit`/`store_sink` del backfill, sono serviti identici da GET /findings.

Niente rete: si riusa il corpus (build_findings) al posto di uno scan live. Verifica
che l'insieme e i campi chiave serviti dall'API coincidano col report locale."""

from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from scout.api.app import create_app
from scout.emit import store_sink
from scout.store import Repo, make_engine
from tests.baseline import build_findings, build_report


def test_backfill_store_sink_matches_local_report():
    repo = Repo(make_engine("sqlite+pysqlite:///:memory:"))
    repo.create_all()
    # stessa colla del backfill --store (senza Redis): persiste ogni finding
    sink = store_sink(repo)
    findings = build_findings()

    async def run():
        for f in findings:
            await sink(f)
    asyncio.run(run())

    client = TestClient(create_app(repo))
    served = client.get("/findings", params={"limit": 500}).json()

    report = build_report()  # report locale (stesso contenuto, envelope volatile a parte)
    assert {p["finding_id"] for p in served} == {p["finding_id"] for p in report}
    # i campi chiave combaciano per ogni finding
    served_by_id = {p["finding_id"]: p for p in served}
    for rp in report:
        sp = served_by_id[rp["finding_id"]]
        assert sp["score"]["value"] == rp["score"]["value"]
        assert sp["score"]["bucket"] == rp["score"]["bucket"]
        assert sp["chain"]["id"] == rp["chain"]["id"]
        assert sp["contract"]["address"] == rp["contract"]["address"]
        assert [s["rule_id"] for s in sp["signals"]] == [s["rule_id"] for s in rp["signals"]]
