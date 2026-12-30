"""Positive application and worker tests using independent restricted logins."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session
from test_stage4_api import _settings, _test_storage
from test_stage5a_account_lifecycle import _verified_user
from test_stage5b_collaboration import _tasks, _user

from backend.app import routes
from backend.app.dependencies import get_session
from backend.app.email_delivery import (
    DeliveryUnavailable,
    TestCaptureAdapter,
    deliver_emergency_restoration,
    deliver_one,
)
from backend.app.invitation_delivery import deliver_invitation
from backend.app.main import app
from backend.app.models import OrganizationType
from backend.app.organization_services import create_invitation
from backend.app.production_database import validate_runtime_database_role
from backend.app.production_grants import grant_runtime_profile
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.security import AuthenticatedPrincipal


def _provision(test_engine, worker, profile):
    with worker.connect() as connection:
        role = connection.execute(text("SELECT session_user")).scalar_one()
    with test_engine.begin() as connection:
        grant_runtime_profile(connection, role, profile)


def test_restricted_worker_profile_boundaries(test_engine, protocol_activation_role_engines):
    profiles = (
        "account_cleanup",
        "organization_cleanup",
        "notification",
        "reminders",
        "github_processing",
        "evidence_recovery",
        "emergency_delivery",
    )
    for profile in profiles:
        worker = protocol_activation_role_engines[profile]
        _provision(test_engine, worker, profile)
        with Session(worker) as session:
            if profile != "emergency_delivery":
                validate_runtime_database_role(session)
            flags = session.execute(
                text("""
                    SELECT has_schema_privilege(current_user, 'public', 'CREATE'),
                        has_any_column_privilege(current_user,
                            'public.account_security_events', 'UPDATE'),
                        has_any_column_privilege(current_user,
                            'public.security_protocol_state', 'UPDATE'),
                        has_any_column_privilege(current_user,
                            'public.protocol_activation_attestations', 'INSERT'),
                        pg_has_role(current_user,
                            'buildtrace_protocol_activation_executor', 'MEMBER')
                    """)
            ).one()
            assert flags == (False, False, False, False, False), profile
            if profile != "emergency_delivery":
                with pytest.raises(DeliveryUnavailable, match="Restricted restoration"):
                    deliver_emergency_restoration(session, TestCaptureAdapter())

    assert set(evaluate_reminders(protocol_activation_role_engines["reminders"])) == {
        "tasks",
        "milestones",
    }


def test_restricted_cleanup_workers(
    test_engine, session, protocol_activation_role_engines, tmp_path
):
    from test_stage5a_account_lifecycle import _principal
    from test_stage6_project_tenant import _replacement_fixture

    from backend.app.account_lifecycle import cleanup_one, deactivate_account
    from backend.app.evidence_recovery import recover_orphaned_evidence
    from backend.app.models import AccountLifecycleOperation, Membership
    from backend.app.organization_services import (
        change_member,
        claim_organization_lifecycle_operation,
        process_organization_lifecycle_operation,
    )

    engines = protocol_activation_role_engines
    for profile in ("account_cleanup", "organization_cleanup", "evidence_recovery"):
        _provision(test_engine, engines[profile], profile)

    user = _verified_user(session)
    operation = deactivate_account(session, _principal(user), current_password="old-password-123")
    with Session(engines["account_cleanup"]) as worker:
        assert cleanup_one(worker)
    assert session.get(AccountLifecycleOperation, operation).state == "completed"

    case = _replacement_fixture(session)
    change_member(session, case.org, case.member.user_id, case.owner, "offboard")
    with Session(engines["organization_cleanup"]) as worker:
        operation, fence = claim_organization_lifecycle_operation(worker)
        assert not process_organization_lifecycle_operation(worker, operation, fence)
        assert process_organization_lifecycle_operation(worker, operation, fence)
    assert session.get(Membership, case.grants[case.first]).left_at is not None

    root = tmp_path / "private"
    _test_storage(session, root)
    assert recover_orphaned_evidence(
        storage_root=root, database_engine=engines["evidence_recovery"]
    ) == {"staging_removed": 0, "objects_removed": 0}


def test_restricted_notification_workers(test_engine, session, protocol_activation_role_engines):
    from sqlmodel import select

    from backend.app.models import ProjectRole
    from backend.app.notification_models import RecipientNotification
    from backend.app.notification_worker import process_notification_batch
    from backend.app.schemas import TaskCreate
    from backend.app.services import add_project_member, create_task

    engines = protocol_activation_role_engines
    for profile in ("notification", "reminders"):
        _provision(test_engine, engines[profile], profile)

    owner, project, _, _ = _tasks(session)
    recipient = _user(session)
    add_project_member(session, owner.id, project.id, recipient.id, ProjectRole.STUDENT)
    create_task(
        session,
        owner.id,
        project.id,
        TaskCreate(
            title="Due today",
            assignee_user_id=recipient.id,
            due_date=datetime.now(UTC).date(),
        ),
    )
    assert evaluate_reminders(engines["reminders"]) == {"tasks": 1, "milestones": 0}
    errors = []

    def record_failure(context):
        errors.append(str(context.original_exception))

    engine = engines["notification"]
    event.listen(engine, "handle_error", record_failure)
    try:
        outcomes = process_notification_batch(engine)
    finally:
        event.remove(engine, "handle_error", record_failure)
    assert not errors
    assert outcomes.get("projected", 0) >= 1
    rows = session.exec(select(RecipientNotification)).all()
    assert rows


def test_restricted_github_workers(
    test_engine, session, protocol_activation_role_engines, monkeypatch
):
    from test_stage5b_collaboration import _client
    from test_stage82_github_workflow import connect, setup
    from test_stage83_github_webhooks import enable, push, signed

    from backend.app.github_sync import run as synchronize
    from backend.app.github_webhook_worker import run as process_webhooks

    engine = protocol_activation_role_engines["github_processing"]
    _provision(test_engine, engine, "github_processing")
    owner, _, provider, root = setup(session, monkeypatch)
    api = _client(session, monkeypatch, owner)
    connection = connect(api, root)
    route = root + f"/connections/{connection}"
    response = api.post(route + "/synchronizations")
    assert response.status_code == 202
    assert synchronize(engine, provider) == 5
    job = response.json()["id"]
    assert api.get(route + f"/synchronizations/{job}").json()["state"] == "completed"

    enable(monkeypatch)
    assert signed(api, push()).status_code == 202
    assert process_webhooks(engine, provider) == 1


def test_positive_api_grants(
    test_engine, session, protocol_activation_role_engines, monkeypatch, tmp_path
):
    role = protocol_activation_role_engines["ordinary"]
    _provision(test_engine, role, "api")
    settings = _settings(tmp_path / "private")
    _test_storage(session, settings.evidence_storage_root)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    user = _verified_user(session)
    email, user_id = user.email, str(user.id)
    session.rollback()

    def request_session():
        with Session(role) as scoped:
            yield scoped

    monkeypatch.setitem(app.dependency_overrides, get_session, request_session)
    with Session(role) as runtime:
        validate_runtime_database_role(runtime)

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login", data={"username": email, "password": "old-password-123"}
    )
    assert login.status_code == 200, login.text
    client.headers["Authorization"] = "Bearer " + login.json()["access_token"]
    created = client.post("/api/v1/projects", json={"name": "Restricted API fixture"})
    assert created.status_code == 201, created.text
    project_id = created.json()["id"]
    task = client.post(
        f"/api/v1/projects/{project_id}/tasks",
        json={"title": "Work", "assignee_user_id": user_id},
    )
    assert task.status_code == 201, task.text
    submission = client.post(
        f"/api/v1/projects/{project_id}/tasks/{task.json()['id']}/submissions",
        files={"explanation": (None, "Restricted evidence fixture")},
    )
    assert submission.status_code == 201, submission.text
    organization = client.post(
        "/api/v1/organizations",
        json={"name": "Restricted organization fixture", "organization_type": "corporate"},
    )
    assert organization.status_code == 201, organization.text
    inbox = client.get("/api/v1/notifications")
    assert inbox.status_code == 200, inbox.text


def test_positive_invitation_worker_grants(test_engine, session, protocol_activation_role_engines):
    role = protocol_activation_role_engines["invitation_delivery"]
    _provision(test_engine, role, "invitation_delivery")
    owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    email = recipient.email
    create_invitation(
        session,
        project.organization_id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        email,
        "stage93",
        None,
        durable=True,
    )
    adapter = TestCaptureAdapter()
    with Session(role) as worker:
        assert deliver_invitation(worker, adapter)
        assert not deliver_invitation(worker, adapter)
        with pytest.raises(DBAPIError) as denied:
            with worker.begin_nested():
                worker.execute(
                    text(
                        "UPDATE public.organization_invitations SET state = 'cancelled' WHERE false"
                    )
                )
        assert denied.value.orig.sqlstate == "42501"
    assert [message.recipient for message in adapter.messages] == [email]


def test_positive_account_delivery_worker_grants(
    test_engine, session, protocol_activation_role_engines, monkeypatch
):
    role = protocol_activation_role_engines["account_delivery"]
    _provision(test_engine, role, "account_delivery")
    email = f"stage93-{uuid4().hex}@example.edu"

    def request_session():
        with Session(test_engine) as scoped:
            yield scoped

    monkeypatch.setitem(app.dependency_overrides, get_session, request_session)
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/register", json={"email": email, "password": "initial-unverified-password"}
    )
    assert response.status_code == 201, response.text
    adapter = TestCaptureAdapter()
    with Session(role) as worker:
        assert deliver_one(worker, adapter)
        assert not deliver_one(worker, adapter)
        with pytest.raises(DBAPIError) as denied:
            with worker.begin_nested():
                worker.execute(text("UPDATE public.users SET auth_version = 1 WHERE false"))
        assert denied.value.orig.sqlstate == "42501"
    assert [message.recipient for message in adapter.messages] == [email]
