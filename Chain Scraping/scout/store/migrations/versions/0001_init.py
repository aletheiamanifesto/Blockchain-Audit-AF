"""schema iniziale: scout_findings, scout_events (outbox), scout_feedback

Revision ID: 0001
Revises:
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from scout.store.models import JsonType

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scout_findings",
        sa.Column("finding_id", sa.String(80), primary_key=True),
        sa.Column("revision", sa.Integer, nullable=False, server_default="1"),
        sa.Column("stage", sa.String(16), nullable=False),
        sa.Column("chain_id", sa.Integer, nullable=False),
        sa.Column("address", sa.String(42), nullable=False),
        sa.Column("score", sa.Float, nullable=False),
        sa.Column("bucket", sa.String(16), nullable=False),
        sa.Column("family_key", sa.String(80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", JsonType, nullable=False),
    )
    op.create_index("ix_findings_score_created", "scout_findings",
                    [sa.text("score DESC"), sa.text("created_at DESC")])
    op.create_index("ix_findings_chain_address", "scout_findings", ["chain_id", "address"])
    op.create_index("ix_findings_family", "scout_findings", ["family_key"])

    op.create_table(
        "scout_events",
        sa.Column("event_id", sa.String(40), primary_key=True),
        sa.Column("finding_id", sa.String(80), nullable=False),
        sa.Column("revision", sa.Integer, nullable=False, server_default="1"),
        sa.Column("payload", JsonType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("last_error", sa.Text, nullable=True),
    )
    op.create_index("ix_events_unpublished", "scout_events", ["published_at", "attempts"])

    op.create_table(
        "scout_feedback",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("finding_id", sa.String(80), nullable=False),
        sa.Column("decision", sa.String(20), nullable=False),
        sa.Column("outcome", sa.Text, nullable=True),
        sa.Column("notes", sa.Text, nullable=True),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scout_feedback_finding_id", "scout_feedback", ["finding_id"])


def downgrade() -> None:
    op.drop_table("scout_feedback")
    op.drop_index("ix_events_unpublished", table_name="scout_events")
    op.drop_table("scout_events")
    op.drop_index("ix_findings_family", table_name="scout_findings")
    op.drop_index("ix_findings_chain_address", table_name="scout_findings")
    op.drop_index("ix_findings_score_created", table_name="scout_findings")
    op.drop_table("scout_findings")
