from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _tasks, _user

from alembic import command
from backend.app.models import ProjectRole, TaskActivity
from backend.app.notifications import mark_assignment_notification_read, project_assignment_event
from backend.app.schemas import TaskCreate
from backend.app.services import add_project_member, create_task


def test_catalogue_migration_preserves_assignment_state(test_engine):
    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, "0023_milestone_status_history")
        connection.execute(
            text("""
            INSERT INTO security_protocol_state
                (singleton_id, protocol_version, schema_capability, identity_key_version,
                 state, updated_at)
            VALUES (1, 1, 'account_security_v4', 1, 'prepared', clock_timestamp())
            ON CONFLICT (singleton_id) DO NOTHING
        """)
        )
        connection.commit()
        with Session(bind=connection) as session:
            owner, project, _, _ = _tasks(session)
            recipient = _user(session)
            oid, pid, uid = owner.id, project.id, recipient.id
            membership = add_project_member(session, oid, pid, uid, ProjectRole.STUDENT)
            membership_id = membership.id
            task = create_task(
                session, oid, pid, TaskCreate(title="Retained", assignee_user_id=uid)
            )
            aid = session.exec(select(TaskActivity.id).where(TaskActivity.task_id == task.id)).one()
            notice = project_assignment_event(session, pid, aid, oid)
            mark_assignment_notification_read(session, pid, notice, uid)
            session.commit()

        def snapshot():
            return tuple(
                connection.exec_driver_sql(statement).all()
                for statement in (
                    "SELECT id, project_id, task_id, activity_id, kind FROM notification_events",
                    "SELECT event_id, project_id, membership_id, user_id, state, attempts, "
                    "next_attempt_at FROM notification_jobs",
                    "SELECT id, event_id, membership_id, user_id, read_at "
                    "FROM recipient_notifications",
                )
            )

        before = snapshot()
        assert all(len(rows) == 1 for rows in before)
        assert before[2][0].read_at is not None
        connection.commit()
        _upgrade(connection, "0024_notification_catalogue")
        assert snapshot() == before
        with pytest.raises(IntegrityError, match="fk_notice_src_membership_source_id"):
            with connection.begin_nested():
                connection.execute(
                    text("""
                    INSERT INTO notification_events
                        (id, project_id, membership_source_id, actor_user_id, occurred_at, kind)
                    VALUES (:id, :project, :member, :actor,
                            clock_timestamp(), 'project_member_added')
                """),
                    {"id": uuid4(), "project": uuid4(), "member": membership_id, "actor": oid},
                )
        connection.commit()
        _upgrade(connection, "0025_notification_fanout_retry")
        _upgrade(connection, "0026_deadline_reminders")
        assert snapshot() == before
        command.downgrade(_config(connection), "0025_notification_fanout_retry")
        assert snapshot() == before
        connection.commit()
        command.downgrade(_config(connection), "0023_milestone_status_history")
        assert snapshot() == before
