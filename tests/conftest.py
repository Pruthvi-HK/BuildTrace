import os
import secrets

import pytest
from alembic.config import Config
from dotenv import dotenv_values
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from alembic import command


def require_test_database_url() -> str:
    database_url = os.environ.get("BUILDTRACE_TEST_DATABASE_URL")
    if not database_url:
        database_url = dotenv_values(".env", interpolate=True).get(
            "BUILDTRACE_TEST_DATABASE_URL"
        )
    if not database_url:
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL is required; refusing to run tests without it")
    url = make_url(database_url)
    if not url.drivername.startswith("postgresql"):
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL must use PostgreSQL")
    if (
        url.host not in {"localhost", "127.0.0.1"}
        or url.port != 5433
        or url.database != "buildtrace_test"
        or url.username != "buildtrace"
    ):
        pytest.exit(
            "BUILDTRACE_TEST_DATABASE_URL must target buildtrace@localhost:5433/buildtrace_test"
        )
    if not url.password or "${" in url.password or url.password.startswith("replace-with-"):
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL must use the local PostgreSQL password")
    return database_url


def pytest_sessionstart(session: pytest.Session) -> None:
    test_database_url = require_test_database_url()
    # Keep app imports and Alembic subprocesses on the dedicated test database.
    os.environ["BUILDTRACE_TEST_DATABASE_URL"] = test_database_url
    os.environ["DATABASE_URL"] = test_database_url
    os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(32))


@pytest.fixture(scope="session")
def test_engine():
    database_url = require_test_database_url()
    engine = create_engine(database_url, connect_args={"connect_timeout": 5})
    with engine.connect() as connection:
        database_name = connection.execute(text("SELECT current_database()")).scalar_one()
        database_parts = database_name.lower().replace("-", "_").split("_")
        if "test" not in database_parts:
            pytest.exit("Connected database is not a test database; refusing destructive setup")
        alembic_config = Config("alembic.ini")
        alembic_config.attributes["connection"] = connection
        command.upgrade(alembic_config, "head")
        connection.commit()
    yield engine
    engine.dispose()


@pytest.fixture
def session(test_engine):
    from sqlmodel import Session

    with Session(test_engine) as db_session:
        yield db_session
        db_session.rollback()
    with test_engine.begin() as connection:
        connection.execute(text("TRUNCATE TABLE memberships, projects, users CASCADE"))
