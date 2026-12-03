"""Registro chain estendibile + loop del watcher real-time.

Il watcher non deve ri-analizzare blocchi gia' visti: parte da head-confirmations
(meno l'eventuale backfill) e scansiona solo l'intervallo nuovo. Qui `scan` e'
sostituito da un finto per verificare la logica di avanzamento in isolamento.
"""

from __future__ import annotations

import asyncio
import json

import scout.live as live
from scout import registry
from scout.chains.evm import ChainConfig
from scout.pipeline import ScanStats


def test_registry_merge_builtin_and_file(tmp_path):
    p = tmp_path / "chains.json"
    p.write_text(json.dumps({"chains": {
        "megaeth": {"id": 4201, "rpc_url": "http://x", "confirmations": 3}
    }}))
    reg = registry.load_registry(p)
    assert "base" in reg  # builtin presente
    assert reg["megaeth"].id == 4201
    assert reg["megaeth"].name == "megaeth"


def test_save_chain_roundtrip(tmp_path):
    p = tmp_path / "chains.json"
    registry.save_chain(ChainConfig(id=777, name="foo", rpc_url="http://y"), p)
    reg = registry.load_registry(p)
    assert reg["foo"].id == 777 and reg["foo"].rpc_url == "http://y"


def test_corrupt_registry_falls_back_to_builtins(tmp_path):
    p = tmp_path / "chains.json"
    p.write_text("{ not json")
    reg = registry.load_registry(p)
    assert "ethereum" in reg  # non esplode, torna i builtin


class _FakeChain:
    def __init__(self, head: int):
        self.cfg = ChainConfig(id=1, name="t", rpc_url="x", confirmations=2, block_time_s=0.01)
        self._head = head

    async def head(self) -> int:
        return self._head

    async def aclose(self) -> None:
        pass


def test_watch_scans_only_confirmed_new_range(monkeypatch):
    calls: list[tuple[int, int]] = []

    async def fake_scan(chain, start, end, on_finding=None, discover="logs", concurrency=4):
        calls.append((start, end))
        return ScanStats()

    monkeypatch.setattr(live, "scan", fake_scan)
    ch = _FakeChain(head=100)
    # backfill=5 -> last iniziale = 100 - 2 (conf) - 5 = 93; end = 98 -> scan 94..98
    last = asyncio.run(live.watch_chain(ch, backfill=5, max_ticks=1, poll_s=0.01))
    assert calls == [(94, 98)]
    assert last == 98


def test_watch_no_new_blocks_does_not_scan(monkeypatch):
    calls: list[tuple[int, int]] = []

    async def fake_scan(chain, start, end, on_finding=None, discover="logs", concurrency=4):
        calls.append((start, end))
        return ScanStats()

    monkeypatch.setattr(live, "scan", fake_scan)
    ch = _FakeChain(head=100)
    stop = asyncio.Event()

    async def go():
        task = asyncio.create_task(live.watch_chain(ch, backfill=0, poll_s=0.01, stop=stop))
        await asyncio.sleep(0.05)
        stop.set()
        await task

    asyncio.run(go())
    # backfill=0 -> last=98=end: nessun blocco nuovo, nessuna scan
    assert calls == []
