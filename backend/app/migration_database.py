"""Database target selection for Alembic, with a strict test-database path."""

from __future__ import annotations

import os
from collections.abc import Mapping

from sqlalchemy.engine import make_url


def migration_database_url(
    environ: Mapping[str, str] | None = None,
    *,
    application_database_url: str | None = None,
) -> str:
    """Select a guarded test target when explicitly configured.

    Alembic tests set ``BUILDTRACE_TEST_DATABASE_URL``. That explicit target
    takes precedence over application settings, but is independently checked
    here so Alembic cannot silently connect to a development database.
    Outside tests, the normal ``DATABASE_URL``/application-settings behavior
    is preserved by the caller.
    """
    values = os.environ if environ is None else environ
    if "BUILDTRACE_TEST_DATABASE_URL" in values:
        test_url = values.get("BUILDTRACE_TEST_DATABASE_URL")
        if not test_url:
            raise ValueError("Invalid guarded test database configuration")
        try:
            parsed = make_url(test_url)
            expected_port = int(values.get("BUILDTRACE_TEST_DATABASE_PORT", "5433"))
        except (TypeError, ValueError):
            raise ValueError("Invalid guarded test database configuration") from None
        expected_user = values.get("BUILDTRACE_TEST_DATABASE_USER", "buildtrace")
        if expected_port not in {5432, 5433} or expected_user not in {
            "buildtrace",
            "buildtrace_test",
        }:
            raise ValueError("Invalid guarded test database configuration")
        if (expected_port, expected_user) not in {
            (5433, "buildtrace"),
            (5432, "buildtrace_test"),
        }:
            raise ValueError("Invalid guarded test database configuration")
        if (
            not parsed.drivername.startswith("postgresql")
            or parsed.host not in {"localhost", "127.0.0.1"}
            or parsed.port != expected_port
            or parsed.database != "buildtrace_test"
            or parsed.username != expected_user
            or parsed.query
            or not parsed.password
            or "${" in parsed.password
            or parsed.password.startswith("replace-with-")
        ):
            raise ValueError("Guarded Alembic target must be the dedicated local test database")
        return test_url

    configured = values.get("DATABASE_URL")
    if configured:
        return configured
    if application_database_url is not None:
        return application_database_url
    raise ValueError("No Alembic database target is configured")
