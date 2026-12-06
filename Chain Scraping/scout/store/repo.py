"""Repository: unica porta verso il DB. Stessa semantica su sqlite e postgres.

Selezione backend (regola F2.3 — i test girano senza docker):
  SCOUT_STORE=sqlite (default)  -> SCOUT_SQLITE_PATH o ./scout.db
  SCOUT_STORE=postgres          -> SCOUT_DB_URL (es. postgresql+psycopg://...)

Il metodo chiave e' `emit_finding`: upsert del finding + INSERT dell'evento outbox
nella STESSA transazione. La pubblicazione su Redis sta fuori (emit/outbox.py), cosi'
un crash dopo il commit non perde nulla: lo sweeper ripesca gli eventi non pubblicati.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from scout.store.models import Base, ScoutEvent, ScoutFeedback, ScoutFinding


def store_url_from_env() -> str:
    backend = os.getenv("SCOUT_STORE", "sqlite").lower()
    if backend == "postgres":
        url = os.getenv("SCOUT_DB_URL")
        if not url:
            raise RuntimeError("SCOUT_STORE=postgres richiede SCOUT_DB_URL")
        return url
    if backend == "sqlite":
        path = os.getenv("SCOUT_SQLITE_PATH", "scout.db")
        return f"sqlite+pysqlite:///{path}"
    raise RuntimeError(f"SCOUT_STORE sconosciuto: {backend}")


def make_engine(url: str | None = None) -> Engine:
    url = url or store_url_from_env()
    if url.endswith(":memory:") or ":memory:" in url:
        # una sola connessione condivisa, altrimenti ogni sessione vede un DB vuoto
        return create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool, future=True)
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False}, future=True)
    return create_engine(url, future=True, pool_pre_ping=True)


# --- estrazione dei campi indicizzati dal Finding (pydantic) --------------- #

def _row_fields(finding: Any) -> dict[str, Any]:
    """Payload canonico + colonne estratte. Accetta un Finding pydantic o un dict gia'
    serializzato (by_alias)."""
    if hasattr(finding, "model_dump"):
        payload = finding.model_dump(mode="json", by_alias=True)
    else:
        payload = finding
    return {
        "finding_id": payload["finding_id"],
        "stage": payload["stage"],
        "chain_id": payload["chain"]["id"],
        "address": payload["contract"]["address"],
        "score": float(payload["score"]["value"]),
        "bucket": payload["score"]["bucket"],
        "family_key": payload["dedup"]["family_key"],
        "payload": payload,
        "event_id": payload["event_id"],
    }


class Repo:
    def __init__(self, engine: Engine):
        self.engine = engine
        self._sm: sessionmaker[Session] = sessionmaker(engine, expire_on_commit=False, future=True)

    def create_all(self) -> None:
        """Crea lo schema (dev/sqlite). In produzione usa le migrazioni alembic."""
        Base.metadata.create_all(self.engine)

    @contextmanager
    def session(self) -> Iterator[Session]:
        s = self._sm()
        try:
            yield s
        finally:
            s.close()

    # --- scrittura: outbox transazionale ---------------------------------- #

    def emit_finding(self, finding: Any) -> dict[str, Any]:
        """Upsert del finding + INSERT evento outbox, un'unica transazione.

        Ritorna {finding_id, event_id, revision, is_new, duplicate_event}. L'evento e'
        idempotente sull'event_id (PK): un re-emit dello stesso evento non duplica.
        """
        f = _row_fields(finding)
        with self.session() as s, s.begin():
            existing = s.get(ScoutFinding, f["finding_id"])
            if existing is None:
                revision = 1
                s.add(ScoutFinding(
                    finding_id=f["finding_id"], revision=revision, stage=f["stage"],
                    chain_id=f["chain_id"], address=f["address"], score=f["score"],
                    bucket=f["bucket"], family_key=f["family_key"], payload=f["payload"],
                ))
                is_new = True
            else:
                revision = existing.revision + 1
                existing.revision = revision
                existing.stage = f["stage"]
                existing.score = f["score"]
                existing.bucket = f["bucket"]
                existing.payload = f["payload"]
                is_new = False

            duplicate_event = s.get(ScoutEvent, f["event_id"]) is not None
            if not duplicate_event:
                s.add(ScoutEvent(
                    event_id=f["event_id"], finding_id=f["finding_id"],
                    revision=revision, payload=f["payload"],
                ))
        return {
            "finding_id": f["finding_id"], "event_id": f["event_id"],
            "revision": revision, "is_new": is_new, "duplicate_event": duplicate_event,
            "payload": f["payload"],
        }

    # --- outbox: pubblicazione ------------------------------------------- #

    def unpublished_events(self, limit: int = 100, max_attempts: int = 8) -> list[dict[str, Any]]:
        with self.session() as s:
            rows = s.execute(
                select(ScoutEvent)
                .where(ScoutEvent.published_at.is_(None), ScoutEvent.attempts < max_attempts)
                .order_by(ScoutEvent.created_at)
                .limit(limit)
            ).scalars().all()
            return [{"event_id": r.event_id, "finding_id": r.finding_id,
                     "revision": r.revision, "payload": r.payload} for r in rows]

    def mark_published(self, event_id: str, when: datetime | None = None) -> None:
        from scout.store.models import _utcnow
        with self.session() as s, s.begin():
            ev = s.get(ScoutEvent, event_id)
            if ev is not None:
                ev.published_at = when or _utcnow()

    def bump_attempt(self, event_id: str, error: str | None = None) -> None:
        with self.session() as s, s.begin():
            ev = s.get(ScoutEvent, event_id)
            if ev is not None:
                ev.attempts += 1
                ev.last_error = (error or "")[:500] or None

    # --- lettura: query della API ---------------------------------------- #

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.session() as s:
            row = s.get(ScoutFinding, finding_id)
            return row.payload if row else None

    def query_findings(
        self, *, min_score: float | None = None, chain_id: int | None = None,
        since: datetime | None = None, bucket: str | None = None,
        limit: int = 50, offset: int = 0,
    ) -> list[dict[str, Any]]:
        with self.session() as s:
            q = select(ScoutFinding)
            if min_score is not None:
                q = q.where(ScoutFinding.score >= min_score)
            if chain_id is not None:
                q = q.where(ScoutFinding.chain_id == chain_id)
            if since is not None:
                q = q.where(ScoutFinding.created_at >= since)
            if bucket is not None:
                q = q.where(ScoutFinding.bucket == bucket)
            q = q.order_by(ScoutFinding.score.desc(), ScoutFinding.created_at.desc())
            q = q.limit(limit).offset(offset)
            return [r.payload for r in s.execute(q).scalars().all()]

    # --- feedback --------------------------------------------------------- #

    def add_feedback(self, finding_id: str, decision: str,
                     outcome: str | None = None, notes: str | None = None) -> int:
        with self.session() as s, s.begin():
            fb = ScoutFeedback(finding_id=finding_id, decision=decision,
                               outcome=outcome, notes=notes)
            s.add(fb)
            s.flush()
            return fb.id

    def feedback_with_rules(self) -> list[dict[str, Any]]:
        """Tutti i feedback arricchiti con la regola primaria del finding (join col
        payload). Alimenta la calibrazione da esiti REALI: il feedback arriva per
        finding, il rule_id si risolve qui dai signals del finding."""
        from scout.calibration import primary_rule_from_signals
        with self.session() as s:
            rows = s.execute(select(ScoutFeedback)).scalars().all()
            out: list[dict[str, Any]] = []
            for r in rows:
                finding = s.get(ScoutFinding, r.finding_id)
                rule = None
                if finding is not None:
                    rule = primary_rule_from_signals(finding.payload.get("signals", []))
                out.append({"finding_id": r.finding_id, "rule_id": rule,
                            "decision": r.decision, "outcome": r.outcome, "notes": r.notes})
            return out

    def feedback_for(self, finding_id: str) -> list[dict[str, Any]]:
        with self.session() as s:
            rows = s.execute(
                select(ScoutFeedback).where(ScoutFeedback.finding_id == finding_id)
                .order_by(ScoutFeedback.reported_at)
            ).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id, "decision": r.decision,
                     "outcome": r.outcome, "notes": r.notes,
                     "reported_at": r.reported_at.isoformat()} for r in rows]
