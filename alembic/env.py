import os
from logging.config import fileConfig

from sqlalchemy import engine_from_config, pool

from alembic import context
from backend.app import collaboration_models as _collaboration_models  # noqa: F401
from backend.app import github_development_models as _github_development_models  # noqa: F401
from backend.app import github_models as _github_models  # noqa: F401
from backend.app import github_webhook_models as _github_webhook_models  # noqa: F401
from backend.app import invitation_delivery_models as _invitation_delivery_models  # noqa: F401
from backend.app import notification_models as _notification_models  # noqa: F401
from backend.app.config import get_settings
from backend.app.migration_database import migration_database_url
from backend.app.models import SQLModel

config = context.config
if "BUILDTRACE_TEST_DATABASE_URL" in os.environ:
    database_url = migration_database_url(os.environ)
else:
    database_url = os.environ.get("DATABASE_URL") or get_settings().database_url
config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
if config.config_file_name is not None:
    fileConfig(config.config_file_name)
target_metadata = SQLModel.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
        return
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
