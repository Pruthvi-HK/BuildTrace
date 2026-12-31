"""Bounded provider and cleanup exercises for the disposable capacity lab."""

import os
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid5

from fastapi.testclient import TestClient
from pytest import MonkeyPatch
from sqlmodel import Session, select

from backend.app import github_authorization, github_sync_routes
from backend.app.account_lifecycle import cleanup_one, deactivate_account
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.evidence_recovery import recover_orphaned_evidence
from backend.app.github_sync import run as synchronize
from backend.app.github_webhook_worker import run as process_webhooks
from backend.app.invitation_delivery import deliver_invitation
from backend.app.main import app
from backend.app.models import EmailVerificationState, User
from backend.app.organization_services import (
    accept_invitation,
    change_member,
    claim_organization_lifecycle_operation,
    create_invitation,
    process_organization_lifecycle_operation,
)
from backend.app.production_grants import grant_runtime_profile
from backend.app.security import AuthenticatedPrincipal, hash_password
from tests.stage95_workload import PASSWORD, headers, scoped_engine, session_override


@contextmanager
def worker_login(engine, dataset, suffix: str, profile: str):
    password = os.urandom(18).hex()
    dataset["passwords"][suffix] = password
    with engine.begin() as connection:
        connection.exec_driver_sql(
            f"CREATE ROLE lab_{suffix} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS "
            f"PASSWORD '{password}'"
        )
        grant_runtime_profile(connection, f"lab_{suffix}", profile)
    worker = scoped_engine(engine, dataset, suffix)
    try:
        yield worker
    finally:
        worker.dispose()


def provider_drill(engine, api, dataset) -> dict:
    """Reuse the accepted deterministic provider. Requests use ordinary JWTs."""
    with MonkeyPatch.context() as patcher:
        patcher.syspath_prepend(str(Path(__file__).parent))
        # Existing fixtures install only the provider, never an authorization override.
        from test_stage82_github_workflow import Provider, connect
        from test_stage83_github_webhooks import enable, push, signed
        from test_stage84_github_development import configure

        provider = Provider()

        @contextmanager
        def configured():
            yield provider

        configure(patcher, provider)
        patcher.setattr(github_authorization, "configured_app", configured)
        patcher.setattr(github_sync_routes, "configured_app", configured)
        enable(patcher)
        actor = headers(dataset["owner"])
        project = f"/api/v1/projects/{dataset['projects'][0]}"
        root = project + "/integrations/github"
        session_override(api)
        with TestClient(app) as client:
            client.headers.update(actor)
            connection = connect(client, root)
            scope = root + f"/connections/{connection}"
            assert client.post(scope + "/synchronizations").status_code == 202
            with worker_login(engine, dataset, "github", "github_processing") as worker:
                start = time.monotonic()
                pages = synchronize(worker, provider, limit=10)
                sync_seconds = time.monotonic() - start
                assert pages == 5
                # The receiver is invoked only inside this non-listening fixture.
                session_override(engine)
                for index in range(4):
                    delivery = uuid5(dataset["owner"], f"synthetic-delivery-{index}")
                    sha = f"{index + 1:040x}"
                    body = push(after=sha, commits=[{"id": sha, "message": "Synthetic event"}])
                    assert signed(client, body, delivery=delivery).status_code == 202
                    assert signed(client, body, delivery=delivery).status_code == 202
                session_override(api)
                start = time.monotonic()
                targets = process_webhooks(worker, provider, limit=10)
                webhook_seconds = time.monotonic() - start
                assert targets == 4
            start = time.monotonic()
            assert client.get(scope + "/development").status_code == 200
            register_ms = (time.monotonic() - start) * 1000
            task = project + f"/tasks/{dataset['first_task']}/github-links"
            linked = client.post(
                task,
                json={
                    "connection_id": connection,
                    "kind": "issue",
                    "external_id": "20",
                },
            )
            assert linked.status_code == 200
            start = time.monotonic()
            assert client.get(task).status_code == 200
            linked_ms = (time.monotonic() - start) * 1000
    return {
        "pages": pages,
        "sync_seconds": sync_seconds,
        "webhook_targets": targets,
        "webhook_seconds": webhook_seconds,
        "register_ms": register_ms,
        "linked_activity_ms": linked_ms,
    }


def cleanup_drill(engine, root, dataset) -> dict:
    from datetime import UTC, datetime

    owner = AuthenticatedPrincipal(dataset["owner"], 1)
    org = dataset["orgs"][0]
    newcomer_id = uuid5(dataset["owner"], "synthetic-cleanup-person")
    with Session(engine) as session:
        session.add(
            User(
                id=newcomer_id,
                email="lab-cleanup@example.edu",
                password_hash=hash_password(PASSWORD),
                email_verification_state=EmailVerificationState.VERIFIED,
                email_verified_at=datetime.now(UTC),
            )
        )
        session.commit()
        person = AuthenticatedPrincipal(newcomer_id, 1)
        create_invitation(session, org, owner, "lab-cleanup@example.edu", "lab", None, durable=True)
    with worker_login(engine, dataset, "invitation", "invitation_delivery") as worker:
        capture = TestCaptureAdapter()
        start = time.monotonic()
        with Session(worker) as session:
            assert deliver_invitation(session, capture)
        invite_seconds = time.monotonic() - start
        assert len(capture.messages) == 1
    with Session(engine) as session:
        accept_invitation(session, capture.messages[0].token, person)
        change_member(session, org, newcomer_id, owner, "offboard")
    with worker_login(engine, dataset, "org_cleanup", "organization_cleanup") as worker:
        start = time.monotonic()
        with Session(worker) as session:
            claimed = claim_organization_lifecycle_operation(session)
            if claimed is not None:
                process_organization_lifecycle_operation(session, *claimed)
        org_seconds = time.monotonic() - start
    with Session(engine) as session:
        deactivate_account(session, person, current_password=PASSWORD)
    with worker_login(engine, dataset, "account_cleanup", "account_cleanup") as worker:
        start = time.monotonic()
        with Session(worker) as session:
            cleanup_one(session)
        account_seconds = time.monotonic() - start
    with worker_login(engine, dataset, "evidence", "evidence_recovery") as worker:
        start = time.monotonic()
        evidence = recover_orphaned_evidence(storage_root=root, database_engine=worker)
        evidence_seconds = time.monotonic() - start
    with Session(engine) as session:
        assert session.exec(select(User.is_active).where(User.id == newcomer_id)).one() is False
    return {
        "invitation_seconds": invite_seconds,
        "organization_claimed": claimed is not None,
        "organization_seconds": org_seconds,
        "account_seconds": account_seconds,
        "evidence_seconds": evidence_seconds,
        "evidence": evidence,
    }
