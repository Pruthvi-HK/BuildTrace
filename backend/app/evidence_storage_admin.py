"""Explicit setup for pairing the evidence database with a private storage root."""

from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from backend.app.config import get_settings
from backend.app.db import engine
from backend.app.evidence_db import (
    EvidenceDatabaseTimeout,
    configure_evidence_transaction,
    is_evidence_database_timeout,
)
from backend.app.models import EvidenceStorageIdentity
from backend.app.storage import PrivateEvidenceStorage

_INITIALIZATION_LOCK = 6_248_189_017_231_440_119


def get_database_storage_identity(session: Session) -> UUID:
    try:
        configure_evidence_transaction(session)
        identity = session.exec(
            select(EvidenceStorageIdentity.identity).where(
                EvidenceStorageIdentity.singleton_id == 1
            )
        ).one_or_none()
    except Exception as exc:
        session.rollback()
        if is_evidence_database_timeout(exc):
            raise EvidenceDatabaseTimeout from None
        raise
    if identity is None:
        raise RuntimeError(
            "Evidence storage is not initialized; run the explicit storage initialization command"
        )
    return identity


def initialize_evidence_storage(
    root: Path | str, *, database_engine: Engine = engine
) -> UUID:
    """Idempotently initialize a matching DB/root pair; never adopt an existing marker."""
    # Keep the advisory lock and the identity transaction on one checked-out
    # physical connection. Session-level advisory locks survive COMMIT, and a
    # Session may return/reacquire pooled connections between transactions.
    with database_engine.connect() as connection:
        connection.execute(
            text("SELECT pg_advisory_lock(:lock_id)"),
            {"lock_id": _INITIALIZATION_LOCK},
        )
        connection.commit()
        try:
            with Session(bind=connection) as session:
                identity = session.exec(
                    select(EvidenceStorageIdentity.identity).where(
                        EvidenceStorageIdentity.singleton_id == 1
                    )
                ).one_or_none()
                if identity is None:
                    PrivateEvidenceStorage.validate_initialization_root(root)
                    identity = uuid4()
                    session.add(EvidenceStorageIdentity(identity=identity))
                    session.commit()
                PrivateEvidenceStorage.initialize_root(root, identity)
                session.rollback()
        finally:
            # The externally owned connection remains checked out across the
            # identity commit and marker creation, so this unlock addresses the
            # same backend session that acquired the coordination lock.
            connection.execute(
                text("SELECT pg_advisory_unlock(:lock_id)"),
                {"lock_id": _INITIALIZATION_LOCK},
            )
            connection.commit()
    return identity


if __name__ == "__main__":
    configured_root = get_settings().evidence_storage_root
    initialized_identity = initialize_evidence_storage(configured_root)
    del initialized_identity
    print("Evidence storage initialized and paired with the configured database.")
