"""Alembic env: URL da store_url_from_env (SCOUT_STORE), metadata dai modelli."""
from __future__ import annotations

from alembic import context
from sqlalchemy import engine_from_config, pool

from scout.store.models import Base
from scout.store.repo import store_url_from_env

config = context.config
config.set_main_option("sqlalchemy.url", store_url_from_env())
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata, render_as_batch=True
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
