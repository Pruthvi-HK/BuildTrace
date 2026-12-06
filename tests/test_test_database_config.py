import hmac

import pytest
from conftest import require_test_database_url
from sqlalchemy.engine import make_url


def test_test_database_url_interpolates_password_from_dotenv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_URL", raising=False)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_PORT", raising=False)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_USER", raising=False)
    (tmp_path / ".env").write_text(
        "POSTGRES_PASSWORD=dotenv-test-value\n"
        "BUILDTRACE_TEST_DATABASE_URL=postgresql+psycopg://buildtrace:${POSTGRES_PASSWORD}"
        "@localhost:5433/buildtrace_test\n",
        encoding="utf-8",
    )

    parsed = make_url(require_test_database_url())

    assert hmac.compare_digest(parsed.password or "", "dotenv-test-value")
    assert parsed.host == "localhost"
    assert parsed.port == 5433
    assert parsed.database == "buildtrace_test"


def test_environment_test_database_url_takes_precedence(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_PORT", raising=False)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_USER", raising=False)
    (tmp_path / ".env").write_text(
        "POSTGRES_PASSWORD=dotenv-test-value\n"
        "BUILDTRACE_TEST_DATABASE_URL=postgresql+psycopg://buildtrace:${POSTGRES_PASSWORD}"
        "@localhost:5433/buildtrace_test\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(
        "BUILDTRACE_TEST_DATABASE_URL",
        "postgresql+psycopg://buildtrace:environment-test-value@localhost:5433/buildtrace_test",
    )

    parsed = make_url(require_test_database_url())

    assert hmac.compare_digest(parsed.password or "", "environment-test-value")


def test_ci_test_database_uses_configured_port_and_dedicated_user(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_PORT", "5432")
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_USER", "buildtrace_test")
    monkeypatch.setenv(
        "BUILDTRACE_TEST_DATABASE_URL",
        "postgresql+psycopg://buildtrace_test:ci-test-value@localhost:5432/buildtrace_test",
    )

    parsed = make_url(require_test_database_url())

    assert parsed.port == 5432
    assert parsed.database == "buildtrace_test"
    assert parsed.username == "buildtrace_test"


@pytest.mark.parametrize(
    ("port", "configured_user", "url_user"),
    [
        ("5432", "buildtrace", "buildtrace"),
        ("5433", "buildtrace_test", "buildtrace_test"),
    ],
    ids=["ci-port-with-local-user", "local-port-with-ci-user"],
)
def test_rejects_mismatched_test_database_port_and_username(
    tmp_path, monkeypatch, port, configured_user, url_user
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_PORT", port)
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_USER", configured_user)
    monkeypatch.setenv(
        "BUILDTRACE_TEST_DATABASE_URL",
        f"postgresql+psycopg://{url_user}:test-value@localhost:{port}/buildtrace_test",
    )

    with pytest.raises(pytest.exit.Exception):
        require_test_database_url()


@pytest.mark.parametrize(
    "database_url",
    [
        "postgresql+psycopg://buildtrace_test:ci-test-value@database:5432/buildtrace_test",
        "postgresql+psycopg://buildtrace_test:ci-test-value@localhost:5432/buildtrace",
        "postgresql+psycopg://buildtrace:ci-test-value@localhost:5432/buildtrace_test",
    ],
    ids=["wrong-host", "wrong-database", "wrong-username"],
)
def test_ci_rejects_non_test_database_targets(tmp_path, monkeypatch, database_url):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_PORT", "5432")
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_USER", "buildtrace_test")
    monkeypatch.setenv("BUILDTRACE_TEST_DATABASE_URL", database_url)

    with pytest.raises(pytest.exit.Exception):
        require_test_database_url()
