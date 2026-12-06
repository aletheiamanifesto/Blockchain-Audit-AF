"""Sink Redis Streams: pubblica i finding su `scout.findings` e li serve ai worker.

Uno stream + consumer group: i worker leggono con XREADGROUP, confermano con XACK, e
un XAUTOCLAIM recupera i messaggi rimasti pending da un worker morto. Il client e'
INIETTATO (redis.Redis in prod, fakeredis nei test) cosi' la logica e' testabile senza
un server. Niente stato globale: una istanza = una connessione.
"""

from __future__ import annotations

import json
from typing import Any

STREAM = "scout.findings"
GROUP = "scout-workers"


class RedisSink:
    def __init__(self, client: Any, stream: str = STREAM):
        self.r = client
        self.stream = stream

    def publish(self, event: dict[str, Any]) -> str:
        """XADD dell'evento (serializzato in un solo campo `data`). Ritorna lo stream id."""
        sid = self.r.xadd(self.stream, {"data": json.dumps(event, separators=(",", ":"))})
        return sid.decode() if isinstance(sid, bytes) else str(sid)

    def ensure_group(self, group: str = GROUP) -> None:
        """Crea il consumer group (mkstream). Idempotente: ignora BUSYGROUP."""
        try:
            self.r.xgroup_create(self.stream, group, id="0", mkstream=True)
        except Exception as e:  # noqa: BLE001 — BUSYGROUP = gia' esistente, ok
            if "BUSYGROUP" not in str(e):
                raise

    def read(self, group: str = GROUP, consumer: str = "c1",
             count: int = 10, block_ms: int | None = None) -> list[tuple[str, dict[str, Any]]]:
        """XREADGROUP di nuovi messaggi. Ritorna [(stream_id, event_dict)]."""
        resp = self.r.xreadgroup(group, consumer, {self.stream: ">"}, count=count, block=block_ms)
        return _decode_entries(resp)

    def ack(self, stream_id: str, group: str = GROUP) -> int:
        return int(self.r.xack(self.stream, group, stream_id))

    def autoclaim(self, group: str = GROUP, consumer: str = "c1",
                  min_idle_ms: int = 60_000, count: int = 10) -> list[tuple[str, dict[str, Any]]]:
        """Recupera i pending abbandonati da un worker morto (XAUTOCLAIM)."""
        res = self.r.xautoclaim(self.stream, group, consumer, min_idle_time=min_idle_ms, count=count)
        # redis-py: (next_cursor, entries, deleted) oppure (next_cursor, entries)
        entries = res[1] if len(res) >= 2 else []
        return _decode_entries([(self.stream, entries)])


def _decode_entries(resp: Any) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []
    if not resp:
        return out
    for _stream, entries in resp:
        for sid, fields in entries:
            sid_s = sid.decode() if isinstance(sid, bytes) else str(sid)
            data = fields.get(b"data") or fields.get("data")
            if isinstance(data, bytes):
                data = data.decode()
            out.append((sid_s, json.loads(data) if data else {}))
    return out
