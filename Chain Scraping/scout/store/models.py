"""Modello dati del transport layer (componente docs/scout-architecture.md §3).

Tre tabelle:
  - scout_findings: il finding corrente per finding_id (upsert, revisione incrementale),
    coi campi filtrabili estratti in colonna (score, chain, address, family_key, bucket)
    e il payload completo in JSON. Indici per le query della API.
  - scout_events: OUTBOX. Ogni emissione scrive finding+evento nella STESSA transazione;
    la pubblicazione su Redis avviene fuori e marca published_at. Uno sweeper ripesca gli
    eventi con published_at IS NULL e attempts < N (at-least-once, niente perdita su crash).
  - scout_feedback: append-only, chiude il loop di calibrazione.

Portabilita' sqlite<->postgres: JSON e' `JSON` (jsonb su postgres via variant). Le
semantiche devono coincidere tra i due backend (regola F2.3): se divergono, e' un bug.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# jsonb su postgres, json altrove (sqlite)
JsonType = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class ScoutFinding(Base):
    __tablename__ = "scout_findings"

    finding_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    stage: Mapped[str] = mapped_column(String(16), nullable=False)
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False)
    address: Mapped[str] = mapped_column(String(42), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    bucket: Mapped[str] = mapped_column(String(16), nullable=False)
    family_key: Mapped[str] = mapped_column(String(80), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )
    payload: Mapped[dict] = mapped_column(JsonType, nullable=False)

    __table_args__ = (
        Index("ix_findings_score_created", score.desc(), created_at.desc()),
        Index("ix_findings_chain_address", "chain_id", "address"),
        Index("ix_findings_family", "family_key"),
    )


class ScoutEvent(Base):
    __tablename__ = "scout_events"

    event_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(80), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload: Mapped[dict] = mapped_column(JsonType, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_events_unpublished", "published_at", "attempts"),
    )


class ScoutFeedback(Base):
    __tablename__ = "scout_feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)
    outcome: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
