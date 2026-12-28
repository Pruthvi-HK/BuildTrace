from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _tasks, _user
from test_stage6_project_tenant import _organization_member

from alembic import command
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import (
    OrganizationRole,
    OrganizationType,
    ProjectRole,
    Task,
    TaskActivity,
)
from backend.app.notifications import (
    get_assignment_notification,
    mark_assignment_notification_read,
    project_assignment_event,
)
from backend.app.organization_services import (
    accept_invitation,
    change_member,
    create_invitation,
    update_organization,
)
from backend.app.reporting import project_task_summary
from backend.app.schemas import TaskCreate
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import (
    NotFoundError,
    _create_task_locked,
    _lock_project,
    add_project_member,
    archive_project,
    create_task,
)


@pytest.mark.parametrize(
    "organization_type", [None, OrganizationType.ACADEMIC, OrganizationType.CORPORATE]
)
def test_summary_scope_and_archive(session, organization_type):
    owner, project, _, _ = _tasks(session, organization_type)
    other = _user(session)
    pid, oid = project.id, owner.id
    result = project_task_summary(session, pid, oid)
    assert (result.total, result.todo, result.completed, result.overdue, result.upcoming) == (
        2,
        2,
        0,
        0,
        0,
    )
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, other.id)
    session.rollback()
    create_task(
        session,
        oid,
        pid,
        TaskCreate(
            title="Overdue",
            assignee_user_id=oid,
            due_date=result.as_of - timedelta(days=1),
        ),
    )
    create_task(
        session,
        oid,
        pid,
        TaskCreate(
            title="Today",
            assignee_user_id=oid,
            due_date=result.as_of,
        ),
    )
    create_task(
        session,
        oid,
        pid,
        TaskCreate(
            title="Outside window",
            assignee_user_id=oid,
            due_date=result.as_of + timedelta(days=7),
        ),
    )
    result = project_task_summary(session, pid, oid)
    assert (result.total, result.overdue, result.upcoming) == (5, 1, 1)
    session.rollback()
    archive_project(session, oid, pid)
    result = project_task_summary(session, pid, oid)
    assert (result.total, result.overdue, result.upcoming) == (5, 0, 0)


def test_summary_employee_visibility_and_empty_scope(session):
    owner, project, _, _ = _tasks(session)
    employee = _user(session)
    pid, oid, eid = project.id, owner.id, employee.id
    add_project_member(session, oid, pid, eid, ProjectRole.STUDENT)
    assert project_task_summary(session, pid, eid).total == 0
    session.rollback()
    create_task(session, oid, pid, TaskCreate(title="Assigned", assignee_user_id=eid))
    assert project_task_summary(session, pid, eid).total == 1
    assert project_task_summary(session, pid, oid).total == 3
    session.rollback()
    employee.membership_epoch += 1
    session.add(employee)
    session.commit()
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, eid)


def test_summary_suspended_organization(session):
    owner, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    update_organization(
        session,
        project.organization_id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        lifecycle="suspended",
    )
    with pytest.raises(NotFoundError):
        project_task_summary(session, project.id, owner.id)


def test_organization_admin_requires_explicit_current_project_episode(session):
    owner, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    outsider, administrator = _user(session), _user(session)
    pid, oid, tenant_id = project.id, owner.id, project.organization_id
    _organization_member(session, tenant_id, administrator, OrganizationRole.ADMIN)
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, administrator.id)
    session.rollback()
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, outsider.id)
    session.rollback()
    add_project_member(session, oid, pid, administrator.id, ProjectRole.FACULTY_MENTOR)
    assert project_task_summary(session, pid, administrator.id).total == 2
    principal = AuthenticatedPrincipal(oid, owner.auth_version)
    recipient = AuthenticatedPrincipal(administrator.id, administrator.auth_version)
    change_member(session, tenant_id, administrator.id, principal, "offboard")
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, administrator.id)
    session.rollback()
    adapter = TestCaptureAdapter()
    create_invitation(session, tenant_id, principal, administrator.email, "stage71", adapter)
    accept_invitation(session, adapter.messages[0].token, recipient)
    with pytest.raises(NotFoundError):
        project_task_summary(session, pid, administrator.id)


def test_rolled_back_task_leaves_no_notification(session):
    owner, project, _, _ = _tasks(session)
    employee = _user(session)
    pid, oid, eid = project.id, owner.id, employee.id
    add_project_member(session, oid, pid, eid, ProjectRole.STUDENT)
    locked = _lock_project(session, pid, {eid}, actor_id=oid)
    task = _create_task_locked(
        session, locked, oid, TaskCreate(title="Uncommitted task", assignee_user_id=eid)
    )
    task_id = task.id
    activity = session.exec(select(TaskActivity.id).where(TaskActivity.task_id == task_id)).one()
    row = project_assignment_event(session, pid, activity, oid)
    assert row is not None
    session.rollback()
    assert session.get(Task, task_id) is None
    with pytest.raises(NotFoundError):
        get_assignment_notification(session, pid, row, eid)


def test_assignment_rollback_deduplication_and_inbox_ownership(session):
    owner, project, initial, _ = _tasks(session)
    employee = _user(session)
    pid, oid, eid = project.id, owner.id, employee.id
    add_project_member(session, oid, pid, eid, ProjectRole.STUDENT)
    self_activity = session.exec(
        select(TaskActivity.id).where(TaskActivity.task_id == initial.id)
    ).one()
    assert project_assignment_event(session, pid, self_activity, oid) is None
    task = create_task(session, oid, pid, TaskCreate(title="Assigned", assignee_user_id=eid))
    activity = session.exec(select(TaskActivity.id).where(TaskActivity.task_id == task.id)).one()
    rolled_back = project_assignment_event(session, pid, activity, oid)
    assert rolled_back is not None
    session.rollback()
    with pytest.raises(NotFoundError):
        get_assignment_notification(session, pid, rolled_back, eid)
    session.rollback()

    notification_id = project_assignment_event(session, pid, activity, oid)
    assert notification_id is not None
    assert project_assignment_event(session, pid, activity, oid) == notification_id
    session.commit()
    with pytest.raises(NotFoundError):
        mark_assignment_notification_read(session, pid, notification_id, oid)
    session.rollback()

    assert get_assignment_notification(session, pid, notification_id, eid).read_at is None
    mark_assignment_notification_read(session, pid, notification_id, eid)
    first = get_assignment_notification(session, pid, notification_id, eid)
    assert first.read_at is not None
    mark_assignment_notification_read(session, pid, notification_id, eid)
    assert get_assignment_notification(session, pid, notification_id, eid) == first
    session.commit()
    employee.membership_epoch += 1
    session.add(employee)
    session.commit()
    with pytest.raises(NotFoundError):
        get_assignment_notification(session, pid, notification_id, eid)


def test_reporting_migration_round_trip(test_engine):
    previous = "0020_task_collaboration"
    reporting = "0021_reporting_notifications"
    with _isolated_schema(test_engine) as (conn, _schema):

        def assert_reporting_schema():
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
                reporting
            )
            for table in ("notification_events", "recipient_notifications"):
                assert conn.execute(
                    text("SELECT to_regclass(:table)"), {"table": table}
                ).scalar_one()

        _upgrade(conn, previous)
        _upgrade(conn, reporting)
        assert_reporting_schema()
        command.downgrade(_config(conn), previous)
        assert conn.execute(text("SELECT to_regclass('notification_events')")).scalar_one() is None
        _upgrade(conn, reporting)
        assert_reporting_schema()
        # Alembic compares against current ORM metadata only on the current head.
        _upgrade(conn, "head")
        command.check(_config(conn))


def test_reporting_downgrade_refuses_notification_history(test_engine):
    with _isolated_schema(test_engine) as (conn, _schema):
        _upgrade(conn, "0021_reporting_notifications")
        conn.execute(
            text(
                "INSERT INTO security_protocol_state "
                "(singleton_id, protocol_version, schema_capability, identity_key_version, "
                "state, updated_at) VALUES "
                "(1, 1, 'account_security_v4', 1, 'prepared', clock_timestamp()) "
                "ON CONFLICT (singleton_id) DO NOTHING"
            )
        )
        conn.commit()
        # Use ordinary service functions for the source and recipient rows.
        with Session(bind=conn, join_transaction_mode="create_savepoint") as session:
            owner, project, _, _ = _tasks(session)
            employee = _user(session)
            add_project_member(session, owner.id, project.id, employee.id, ProjectRole.STUDENT)
            task = create_task(
                session,
                owner.id,
                project.id,
                TaskCreate(
                    title="Assignment history",
                    assignee_user_id=employee.id,
                ),
            )
            activity = session.exec(
                select(TaskActivity.id).where(TaskActivity.task_id == task.id)
            ).one()
            assert project_assignment_event(session, project.id, activity, owner.id) is not None
            session.commit()
        with pytest.raises(RuntimeError, match="Refusing downgrade with notification history"):
            command.downgrade(_config(conn), "0020_task_collaboration")
