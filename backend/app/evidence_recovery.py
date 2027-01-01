"""Remove stale unreferenced objects after verifying database/storage pairing.

Recovery first takes a PostgreSQL shared lock on the immutable installation
identity and keeps that transaction open for the whole sweep. For staged files,
it then acquires the upload lease followed by the scanner lease before deletion.
For final objects, it acquires the upload lease, checks references in a fresh
transaction, and deletes only while still holding the lease. Writers use the
same upload lease through commit. The lock order is identity row, upload lease,
scanner lease (staging only), fresh reference read (final objects). A scanner
acquires its pre-created scanner lease while its upload worker still holds the
upload lease, then checks that the staged file still exists before reading it.
Identity initialization takes the initialization advisory lock before
inserting the identity and writing the marker; it never takes file leases.
Database or marker errors abort before destructive cleanup. Database triggers
prevent ordinary application updates, deletes, or truncation of the identity.
"""

from pathlib import Path
from uuid import UUID

from sqlalchemy import Engine
from sqlmodel import Session, select

from backend.app.config import get_settings
from backend.app.db import engine
from backend.app.demonstration import require_full_deployment
from backend.app.models import EvidenceFile, EvidenceStorageIdentity
from backend.app.storage import PrivateEvidenceStorage


def recover_orphaned_evidence(
    *, storage_root: Path | str | None = None, database_engine: Engine = engine
) -> dict[str, int]:
    require_full_deployment()
    settings = get_settings()
    root = storage_root if storage_root is not None else settings.evidence_storage_root
    # Hold a shared row lock across verification and the entire cleanup pass.
    # Migration/administrator changes cannot switch the database pairing while
    # files are being deleted. The row is also protected by an immutable trigger.
    with Session(database_engine) as session:
        identity = session.exec(
            select(EvidenceStorageIdentity.identity)
            .where(EvidenceStorageIdentity.singleton_id == 1)
            .with_for_update(read=True)
        ).one_or_none()
        if identity is None:
            raise RuntimeError(
                "Evidence storage is not initialized; run the explicit "
                "storage initialization command"
            )
        storage = PrivateEvidenceStorage(root, identity)

        def is_referenced(key: UUID) -> bool:
            # A new transaction is opened only after cleanup holds this object's
            # lease. Failures propagate and abort recovery without deleting it.
            with Session(database_engine) as session:
                return (
                    session.exec(
                        select(EvidenceFile.id).where(EvidenceFile.storage_key == key)
                    ).first()
                    is not None
                )

        return storage.cleanup_orphans(
            is_referenced,
            grace_seconds=settings.evidence_orphan_grace_seconds,
        )


if __name__ == "__main__":
    summary = recover_orphaned_evidence()
    print(
        "Evidence recovery complete: "
        f"{summary['staging_removed']} stale staging files and "
        f"{summary['objects_removed']} unreferenced objects removed."
    )
