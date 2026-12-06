"""Deduplica a tre livelli (docs §3): evita rumore e doppie elaborazioni.

  1. skeleton_hash  (produttore): stesso bytecode-skeleton gia' visto di recente ->
     non riemettere. Redis SET NX con TTL 30g.
  2. finding_id     (store): unique PK su scout_findings -> l'upsert non duplica il
     finding (gestito da Repo.emit_finding: is_new=False su re-emit).
  3. event_id       (consumer): un worker che riparte non rielabora lo stesso evento.
     Redis SET NX con TTL 24h lato consumer.

Livelli 1 e 3 vivono qui (Redis); il 2 e' un invariante del DB. Il client e' iniettato.
"""

from __future__ import annotations

from typing import Any

_SKELETON_TTL = 30 * 86_400   # 30 giorni
_EVENT_TTL = 24 * 3_600       # 24 ore


def skeleton_is_new(client: Any, skeleton_hash: str, ttl: int = _SKELETON_TTL) -> bool:
    """True se lo skeleton non era ancora visto (e ora e' marcato) -> emetti.
    False se gia' visto di recente -> salta (dedup produttore)."""
    return bool(client.set(f"scout:skel:{skeleton_hash}", "1", nx=True, ex=ttl))


def event_is_new(client: Any, event_id: str, ttl: int = _EVENT_TTL) -> bool:
    """True se l'evento non era ancora stato elaborato (e ora e' marcato) -> elabora.
    False se gia' elaborato -> salta (dedup consumer, idempotenza su restart)."""
    return bool(client.set(f"scout:evt:{event_id}", "1", nx=True, ex=ttl))
