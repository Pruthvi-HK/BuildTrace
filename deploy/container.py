"""Entrypoint for the deployment image and the explicitly invoked migration job."""

import json
import os
import sys
from importlib.util import find_spec
from ipaddress import IPv4Address
from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from alembic import command

EXPECTED_HEAD = "0031_invitation_outbox"
SECRET_FILE = Path("/run/secrets/runtime")
RENDER_RUNTIME_VARIABLES = (
    "DATABASE_URL",
    "JWT_SECRET",
    "ACCOUNT_IDENTITY_HMAC_KEY",
    "ACCOUNT_RATE_LIMIT_HMAC_KEY",
)
MIGRATION_LOCK = 618493716946276


class MissingRenderRuntimeVariables(ValueError):
    """The portfolio requires all four credentials in the service environment."""


def load_secrets(path: Path = SECRET_FILE) -> None:
    values = json.loads(path.read_text(encoding="utf-8"))
    allowed = {
        "DATABASE_URL",
        "JWT_SECRET",
        "ACCOUNT_IDENTITY_HMAC_KEY",
        "ACCOUNT_RATE_LIMIT_HMAC_KEY",
        "ACCOUNT_OUTBOX_AEAD_KEY",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "GITHUB_APP_PRIVATE_KEY",
        "GITHUB_APP_CLIENT_SECRET",
        "GITHUB_WEBHOOK_SECRET",
    }
    if not isinstance(values, dict) or not values.keys() <= allowed:
        raise ValueError("Invalid runtime secret fields")
    if any(not isinstance(value, str) or not value or "\x00" in value for value in values.values()):
        raise ValueError("Invalid runtime secret value")
    if "DATABASE_URL" not in values:
        raise ValueError("Missing database secret")
    os.environ.update(values)


def migrate(mode: str) -> None:
    url = make_url(os.environ["DATABASE_URL"])
    if (
        url.drivername != "postgresql+psycopg"
        or url.query.get("sslmode") != "verify-full"
        or not url.host
        or not url.username
        or not url.password
        or not url.database
        or url.database != os.environ["BUILDTRACE_MIGRATION_DATABASE"]
        or url.username != os.environ["BUILDTRACE_MIGRATION_LOGIN"]
        or "BUILDTRACE_TEST_DATABASE_URL" in os.environ
    ):
        raise ValueError("Migration target rejected")
    config = Config("/app/alembic.ini")
    scripts = ScriptDirectory.from_config(config)
    if scripts.get_current_head() != EXPECTED_HEAD:
        raise RuntimeError("Unexpected image revision")
    engine = create_engine(
        url,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={
            "connect_timeout": 5,
            "options": "-c lock_timeout=5000 -c statement_timeout=120000",
        },
    )
    try:
        with engine.connect() as connection:
            if not connection.execute(
                text("SELECT pg_try_advisory_lock(:key)"), {"key": MIGRATION_LOCK}
            ).scalar_one():
                raise RuntimeError("Migration lock unavailable")
            if not connection.execute(
                text("""
                SELECT session_user = current_user
                   AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb
                   AND NOT rolbypassrls
                   AND current_database() = :target
                   AND session_user = :login
                FROM pg_roles WHERE rolname = current_user
            """),
                {"target": url.database, "login": url.username},
            ).scalar_one():
                raise RuntimeError("Migration identity rejected")
            version_exists = connection.execute(
                text("SELECT to_regclass('public.alembic_version') IS NOT NULL")
            ).scalar_one()
            revisions = (
                connection.execute(text("SELECT version_num FROM public.alembic_version"))
                .scalars()
                .all()
                if version_exists
                else []
            )
            if (
                not version_exists
                and connection.execute(
                    text("""
                SELECT EXISTS (
                    SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace
                    AND relkind IN ('r','p','v','m','S','f')
                )
            """)
                ).scalar_one()
            ):
                raise RuntimeError("Migration target contains an unversioned schema")
            if version_exists and (
                len(revisions) != 1
                or revisions[0] not in {item.revision for item in scripts.walk_revisions()}
            ):
                raise RuntimeError("Migration target revision rejected")
            if revisions != [EXPECTED_HEAD] and mode != "upgrade":
                raise RuntimeError("Migration head mismatch")
            config.attributes["connection"] = connection
            # Keep the session advisory lock across the transaction boundary.
            connection.commit()
            with connection.begin():
                if revisions != [EXPECTED_HEAD]:
                    command.upgrade(config, EXPECTED_HEAD)
                command.check(config)
                if (
                    connection.execute(
                        text("SELECT version_num FROM public.alembic_version")
                    ).scalar_one()
                    != EXPECTED_HEAD
                ):
                    raise RuntimeError("Migration postcheck failed")
    finally:
        engine.dispose()


def main() -> int:
    args = sys.argv[1:]
    try:
        render_free = args == ["render-free-portfolio-api"]
        demonstration = render_free or args == ["demonstration-api"]
        environment = os.environ.get("APP_ENVIRONMENT")
        if (demonstration and environment != "demonstration") or (
            not demonstration and environment not in {None, "production"}
        ):
            raise ValueError("Deployment command and profile disagree")
        if not demonstration and find_spec("reportlab") is None:
            raise ValueError("Full deployment requires the production image")
        if not render_free:
            load_secrets(
                Path("/etc/secrets/buildtrace-runtime.json") if demonstration else SECRET_FILE
            )
        if args in (["migrate", "check"], ["migrate", "upgrade"]):
            migrate(args[1])
            print(f"Schema verified at {EXPECTED_HEAD}", flush=True)
            return 0
        if args == ["api"] or demonstration:
            port = int(os.environ["PORT"]) if demonstration else 8000
            if not 1024 <= port <= 65535:
                raise ValueError("Deployment port is invalid")
            command_line = [
                sys.executable,
                "-m",
                "uvicorn",
                "backend.app.main:app",
                "--host",
                "0.0.0.0",
                "--port",
                str(port),
                "--timeout-graceful-shutdown",
                "20",
                "--no-access-log",
            ]
            if render_free:
                command_line.append("--no-proxy-headers")
            else:
                proxy = str(IPv4Address(os.environ["BUILDTRACE_TRUSTED_PROXY"]))
                command_line.extend(("--proxy-headers", "--forwarded-allow-ips", proxy))
            os.environ["RENDER_FREE_INGRESS"] = "true" if render_free else "false"
            if render_free:
                from backend.app.config import get_settings

                if any(not os.environ.get(name, "").strip() for name in RENDER_RUNTIME_VARIABLES):
                    raise MissingRenderRuntimeVariables
                get_settings()
        elif len(args) == 2 and args[0] == "worker" and args[1] != "emergency_delivery":
            command_line = [sys.executable, "-m", "backend.app.worker_supervisor", args[1]]
        else:
            raise ValueError("Unsupported deployment command")
        os.environ["APP_ENVIRONMENT"] = "demonstration" if demonstration else "production"
        os.execv(sys.executable, command_line)
    except Exception as error:
        state = getattr(error.orig, "sqlstate", None) if isinstance(error, DBAPIError) else None
        category = f"database {state}" if state and state.isalnum() else type(error).__name__
        print(f"BuildTrace deployment command failed ({category})", file=sys.stderr, flush=True)
        return 78


if __name__ == "__main__":
    raise SystemExit(main())
