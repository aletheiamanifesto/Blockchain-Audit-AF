"""Outbox pattern: durabilita' prima della pubblicazione (niente perdita su crash).

`emit()` scrive finding+evento nella stessa transazione (Repo.emit_finding), poi tenta
la pubblicazione su Redis. Se il processo muore tra il commit e la pubblicazione,
l'evento resta con published_at IS NULL: `publish_pending()` (lo sweeper) lo ripesca e
ripubblica. At-least-once lato stream; l'idempotenza a valle e' il dedup event_id.

Il sink e' opzionale: senza Redis (solo DB) `emit` scrive e basta, e lo sweeper
pubblichera' quando un sink sara' disponibile. Determinismo: nessun I/O se sink=None.
"""

from __future__ import annotations

from typing import Any

from scout.emit.dedup import skeleton_is_new
from scout.emit.sink_redis import RedisSink
from scout.store.repo import Repo


def emit(
    repo: Repo,
    finding: Any,
    *,
    sink: RedisSink | None = None,
    dedup_client: Any | None = None,
    skeleton_hash: str | None = None,
) -> dict[str, Any]:
    """Emissione di un finding. Ritorna il risultato dello store arricchito con
    `published` (bool) e `skipped_skeleton` (bool)."""
    # livello 1: dedup produttore sullo skeleton (se abbiamo Redis e l'hash)
    if dedup_client is not None and skeleton_hash:
        if not skeleton_is_new(dedup_client, skeleton_hash):
            return {"skipped_skeleton": True, "published": False}

    res = repo.emit_finding(finding)          # durabile: finding + evento outbox
    res["skipped_skeleton"] = False
    res["published"] = False

    if sink is not None and not res["duplicate_event"]:
        try:
            sink.publish(res["payload"])
            repo.mark_published(res["event_id"])
            res["published"] = True
        except Exception as e:  # noqa: BLE001 — la pubblicazione e' best-effort; resta allo sweeper
            repo.bump_attempt(res["event_id"], str(e))
    return res


def store_sink(repo: Repo, *, sink: RedisSink | None = None, dedup_client: Any | None = None):
    """Adatta `emit` alla firma del sink del pipeline: `async (Finding) -> None`.

    Persiste ogni finding (store + outbox) e, se c'e' un RedisSink, pubblica. Usa lo
    skeleton del bytecode per il dedup produttore quando c'e' un client Redis."""
    async def _write(finding: Any) -> None:
        skel = getattr(getattr(finding, "contract", None), "code_hash_skeleton", None)
        emit(repo, finding, sink=sink, dedup_client=dedup_client, skeleton_hash=skel)
    return _write


def publish_pending(
    repo: Repo, sink: RedisSink, *, limit: int = 100, max_attempts: int = 8
) -> dict[str, int]:
    """Sweeper: ripubblica gli eventi con published_at IS NULL e attempts < N.

    Ritorna {published, failed}. Idempotente: un evento gia' sullo stream che qui
    viene ripubblicato produce un duplicato a livello stream, assorbito dal dedup
    event_id lato consumer (livello 3)."""
    published = failed = 0
    for ev in repo.unpublished_events(limit=limit, max_attempts=max_attempts):
        try:
            sink.publish(ev["payload"])
            repo.mark_published(ev["event_id"])
            published += 1
        except Exception as e:  # noqa: BLE001
            repo.bump_attempt(ev["event_id"], str(e))
            failed += 1
    return {"published": published, "failed": failed}
