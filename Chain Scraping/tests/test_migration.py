"""La migrazione alembic 0001 crea lo stesso schema di create_all (regola F2.3).

Gira in-process su sqlite temporaneo: niente docker. Verifica tabelle, indici e che
le colonne coincidano con i modelli (le due vie non devono divergere)."""

from __future__ import annotations

import os
from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from scout.store.models import Base

ROOT = Path(__file__).resolve().parents[1]


def _alembic_cfg() -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "scout" / "store" / "migrations"))
    return cfg


def test_migration_0001_builds_full_schema(tmp_path, monkeypatch):
    db = tmp_path / "scout.db"
    monkeypatch.setenv("SCOUT_STORE", "sqlite")
    monkeypatch.setenv("SCOUT_SQLITE_PATH", str(db))
    command.upgrade(_alembic_cfg(), "head")

    eng = sa.create_engine(f"sqlite+pysqlite:///{db}")
    insp = sa.inspect(eng)
    tables = set(insp.get_table_names())
    assert {"scout_findings", "scout_events", "scout_feedback"} <= tables
    # le colonne della migrazione combaciano con i modelli
    for tbl in Base.metadata.sorted_tables:
        migrated = {c["name"] for c in insp.get_columns(tbl.name)}
        declared = {c.name for c in tbl.columns}
        assert declared <= migrated, f"{tbl.name}: colonne mancanti nella migrazione"
    idx = {i["name"] for t in tables for i in insp.get_indexes(t)}
    assert {"ix_findings_score_created", "ix_findings_chain_address",
            "ix_findings_family", "ix_events_unpublished"} <= idx
