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
    expected_port_value = os.environ.get("BUILDTRACE_TEST_DATABASE_PORT", "5433")
    try:
        expected_port = int(expected_port_value)
    except ValueError:
        pytest.exit("BUILDTRACE_TEST_DATABASE_PORT must be 5432 or 5433")
    if expected_port not in {5432, 5433}:
        pytest.exit("BUILDTRACE_TEST_DATABASE_PORT must be 5432 or 5433")

    # Local Compose owns the test database as buildtrace; CI uses its dedicated
    # buildtrace_test role. Limit configuration to those known test roles.
    expected_username = os.environ.get("BUILDTRACE_TEST_DATABASE_USER", "buildtrace")
    if expected_username not in {"buildtrace", "buildtrace_test"}:
        pytest.exit("BUILDTRACE_TEST_DATABASE_USER must be a recognized test database role")
    if (expected_port, expected_username) not in {
        (5433, "buildtrace"),
        (5432, "buildtrace_test"),
    }:
        pytest.exit("Test database port and username must use a matching local or CI pair")

    if not url.drivername.startswith("postgresql"):
        pytest.exit("BUILDTRACE_TEST_DATABASE_URL must use PostgreSQL")
    if (
        url.host not in {"localhost", "127.0.0.1"}
        or url.port != expected_port
        or url.database != "buildtrace_test"
        or url.username != expected_username
    ):
        pytest.exit(
            "BUILDTRACE_TEST_DATABASE_URL must target the configured test role "
            f"on localhost:{expected_port}/buildtrace_test"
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
def reset_test_database(test_engine):
    """Return a test-only cleanup operation for tests using test_engine directly."""
    def reset():
        _truncate_test_data(test_engine)

    return reset


def _truncate_test_data(test_engine):
    with test_engine.begin() as connection:
        # Test-only cleanup for this dedicated database. Temporarily remove only
        # the evidence TRUNCATE guards inside this cleanup transaction; the
        # transaction restores them before returning and application code never
        # receives a trigger-bypass setting or privilege.
        connection.execute(
            text(
                "ALTER TABLE evidence_files "
                "DISABLE TRIGGER trg_evidence_files_no_truncate"
            )
        )
        connection.execute(
            text(
                "ALTER TABLE evidence_submissions "
                "DISABLE TRIGGER trg_evidence_submissions_no_truncate"
            )
        )
        connection.execute(
            text(
                "ALTER TABLE evidence_reviews "
                "DISABLE TRIGGER trg_evidence_reviews_no_truncate"
            )
        )
        connection.execute(
            text(
                "ALTER TABLE account_security_events "
                "DISABLE TRIGGER trg_account_security_events_no_truncate"
            )
        )
        connection.execute(
            text(
                "ALTER TABLE platform_security_events "
                "DISABLE TRIGGER trg_platform_security_events_no_truncate"
            )
        )
        try:
            connection.execute(
                text(
                    "TRUNCATE TABLE projects, users, memberships, "
                    "email_identity_generations CASCADE"
                )
            )
        finally:
            connection.execute(
                text(
                    "ALTER TABLE platform_security_events "
                    "ENABLE TRIGGER trg_platform_security_events_no_truncate"
                )
            )
            connection.execute(
                text(
                    "ALTER TABLE account_security_events "
                    "ENABLE TRIGGER trg_account_security_events_no_truncate"
                )
            )
            connection.execute(
                text(
                    "ALTER TABLE evidence_reviews "
                    "ENABLE TRIGGER trg_evidence_reviews_no_truncate"
                )
            )
            connection.execute(
                text(
                    "ALTER TABLE evidence_submissions "
                    "ENABLE TRIGGER trg_evidence_submissions_no_truncate"
                )
            )
            connection.execute(
                text(
                    "ALTER TABLE evidence_files "
                    "ENABLE TRIGGER trg_evidence_files_no_truncate"
                )
            )


@pytest.fixture
def session(test_engine):
    from sqlmodel import Session

    with Session(test_engine) as db_session:
        yield db_session
        db_session.rollback()
    _truncate_test_data(test_engine)
