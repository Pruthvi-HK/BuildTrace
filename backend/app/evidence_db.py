"""Transaction-local limits for database work performed by evidence requests."""

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session

from backend.app.config import get_settings


class EvidenceDatabaseTimeout(Exception):
    """A configured PostgreSQL evidence-operation deadline expired."""


def configure_evidence_transaction(session: Session) -> None:
    """Bound PostgreSQL lock waits and statements in the current transaction."""
    settings = get_settings()
    session.exec(
        text(
            "SELECT set_config('lock_timeout', :lock_timeout, true), "
            "set_config('statement_timeout', :statement_timeout, true)"
        ),
        params={
            "lock_timeout": f"{settings.evidence_db_lock_timeout_ms}ms",
            "statement_timeout": f"{settings.evidence_db_statement_timeout_ms}ms",
        },
    )


def is_evidence_database_timeout(error: BaseException) -> bool:
    """Recognize PostgreSQL lock/statement deadlines without exposing driver text."""
    current: BaseException | None = error
    while current is not None:
        code = getattr(current, "sqlstate", None) or getattr(current, "pgcode", None)
        if code in {"55P03", "57014"}:
            return True
        current = current.__cause__ or current.__context__
    return isinstance(error, DBAPIError) and getattr(error.orig, "sqlstate", None) in {
        "55P03",
        "57014",
    }
