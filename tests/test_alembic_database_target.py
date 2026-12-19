from __future__ import annotations

import pytest

from backend.app.migration_database import migration_database_url

TEST_URL = "postgresql+psycopg://buildtrace:secret@127.0.0.1:5433/buildtrace_test"
APP_URL = "postgresql+psycopg://buildtrace:secret@127.0.0.1:5433/buildtrace"


def test_explicit_test_target_wins_over_application_settings():
    assert (
        migration_database_url(
            {
                "BUILDTRACE_TEST_DATABASE_URL": TEST_URL,
                "DATABASE_URL": APP_URL,
                "BUILDTRACE_TEST_DATABASE_PORT": "5433",
                "BUILDTRACE_TEST_DATABASE_USER": "buildtrace",
            },
            application_database_url=APP_URL,
        )
        == TEST_URL
    )


@pytest.mark.parametrize(
    "url,port,user",
    [
        (APP_URL, "5433", "buildtrace"),
        (
            "postgresql+psycopg://buildtrace:secret@remote:5433/buildtrace_test",
            "5433",
            "buildtrace",
        ),
        (
            "postgresql+psycopg://buildtrace:secret@127.0.0.1:5433/"
            "buildtrace_test?host=remote",
            "5433",
            "buildtrace",
        ),
        (
            "postgresql+psycopg://buildtrace:secret@127.0.0.1:5432/buildtrace_test",
            "5433",
            "buildtrace",
        ),
        (
            "postgresql+psycopg://buildtrace_test:secret@127.0.0.1:5432/buildtrace_test",
            "5432",
            "buildtrace",
        ),
        ("postgresql+psycopg://buildtrace@127.0.0.1:5433/buildtrace_test", "5433", "buildtrace"),
        (
            "postgresql+psycopg://buildtrace:replace-with-secret@127.0.0.1:5433/"
            "buildtrace_test",
            "5433",
            "buildtrace",
        ),
    ],
)
def test_invalid_explicit_test_target_fails_before_connection(url, port, user):
    with pytest.raises(ValueError):
        migration_database_url(
            {
                "BUILDTRACE_TEST_DATABASE_URL": url,
                "BUILDTRACE_TEST_DATABASE_PORT": port,
                "BUILDTRACE_TEST_DATABASE_USER": user,
                "DATABASE_URL": APP_URL,
            },
            application_database_url=APP_URL,
        )


def test_normal_application_migration_target_is_preserved_without_test_selection():
    assert (
        migration_database_url({"DATABASE_URL": APP_URL}, application_database_url=APP_URL)
        == APP_URL
    )


def test_ambiguous_missing_migration_target_fails_closed():
    with pytest.raises(ValueError):
        migration_database_url({}, application_database_url=None)


def test_empty_explicit_test_target_fails_closed_instead_of_falling_back():
    with pytest.raises(ValueError):
        migration_database_url(
            {"BUILDTRACE_TEST_DATABASE_URL": "", "DATABASE_URL": APP_URL},
            application_database_url=APP_URL,
        )


def test_normal_database_url_precedence_matches_previous_alembic_behavior():
    assert (
        migration_database_url(
            {"DATABASE_URL": APP_URL},
            application_database_url=TEST_URL,
        )
        == APP_URL
    )
