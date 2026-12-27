import pytest
from sqlalchemy import text
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _tasks, _user

from alembic import command
from backend.app.models import ProjectRole, TaskActivity
from backend.app.notifications import mark_assignment_notification_read, project_assignment_event
from backend.app.schemas import MilestoneCreate, MilestoneUpdate, TaskCreate
from backend.app.services import add_project_member, create_milestone, create_task, update_milestone


def test_history_migration_preserves_populated_assignment_tables(test_engine):
    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, "0022_notification_jobs")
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
            owner_id, project_id, recipient_id = owner.id, project.id, recipient.id
            add_project_member(session, owner_id, project_id, recipient_id, ProjectRole.STUDENT)
            task = create_task(
                session,
                owner_id,
                project_id,
                TaskCreate(title="Preserved assignment", assignee_user_id=recipient_id),
            )
            activity = session.exec(
                select(TaskActivity.id).where(TaskActivity.task_id == task.id)
            ).one()
            notice = project_assignment_event(session, project_id, activity, owner_id)
            mark_assignment_notification_read(session, project_id, notice, recipient_id)
            session.commit()

        def snapshot():
            return (
                connection.exec_driver_sql("SELECT * FROM notification_events ORDER BY id").all(),
                connection.exec_driver_sql(
                    "SELECT * FROM notification_jobs ORDER BY event_id"
                ).all(),
                connection.exec_driver_sql(
                    "SELECT * FROM recipient_notifications ORDER BY id"
                ).all(),
            )

        before = snapshot()
        assert all(len(rows) == 1 for rows in before)
        assert before[2][0]._mapping["read_at"] is not None
        connection.commit()
        _upgrade(connection, "0023_milestone_status_history")
        assert snapshot() == before

        connection.commit()
        with Session(bind=connection) as session:
            milestone = create_milestone(
                session, owner_id, project_id, MilestoneCreate(name="Signoff")
            )
            update_milestone(
                session, owner_id, project_id, milestone.id, MilestoneUpdate(status="completed")
            )

        with pytest.raises(
            RuntimeError, match="Refusing downgrade with milestone transition history"
        ):
            command.downgrade(_config(connection), "0022_notification_jobs")
