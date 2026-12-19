"""Short-lived read snapshots used before governed locking."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlmodel import Session


class PreflightTransactionStateError(RuntimeError):
    """The caller session cannot safely host an isolated preflight savepoint."""


@contextmanager
def preflight_session(session: Session) -> Iterator[Session]:
    if not session.is_active or session.in_nested_transaction():
        raise PreflightTransactionStateError("unsupported caller transaction state")
    # begin_nested() flushes unconditionally. Reject pending caller writes rather
    # than flushing them before the savepoint or including them in its rollback.
    if session.new or session.dirty or session.deleted:
        raise PreflightTransactionStateError("caller session has pending ORM changes")
    savepoint = session.begin_nested()
    try:
        yield session
    finally:
        if savepoint.is_active:
            savepoint.rollback()
