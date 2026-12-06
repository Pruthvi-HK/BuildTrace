import hmac

from conftest import require_test_database_url
from sqlalchemy.engine import make_url


def test_test_database_url_interpolates_password_from_dotenv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUILDTRACE_TEST_DATABASE_URL", raising=False)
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
