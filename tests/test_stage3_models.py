from datetime import date
from uuid import uuid4

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlmodel import Session, select

from alembic import command
from backend.app.models import (
    Milestone,
    MilestoneStatus,
    Project,
    Task,
    TaskActivity,
    TaskActivityType,
    TaskPriority,
    TaskStatus,
    User,
)
from backend.app.schemas import ProjectCreate
from backend.app.services import create_project_with_leader


def make_project(session: Session, email: str) -> tuple[User, Project]:
    leader = User(email=email, password_hash="not-a-real-password-hash")
    session.add(leader)
    session.commit()
    session.refresh(leader)
    project, _ = create_project_with_leader(session, leader, ProjectCreate(name="Stage 3 project"))
    return leader, project


def test_milestone_task_and_activity_records_persist(session):
    leader, project = make_project(session, "milestone-owner@example.edu")
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="Prototype",
        target_date=date(2027, 3, 1),
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="Build frame",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
        due_date=date(2027, 2, 15),
    )
    session.add(task)
    session.flush()
    activity = TaskActivity(
        task_id=task.id,
        actor_user_id=leader.id,
        event_type=TaskActivityType.CREATED,
        old_values={},
        new_values={
            "status": TaskStatus.TODO.value,
            "assignee_user_id": str(leader.id),
        },
    )
    session.add(activity)
    session.commit()
    session.refresh(milestone)
    session.refresh(task)
    session.refresh(activity)

    assert milestone.status == MilestoneStatus.PLANNED
    assert milestone.target_date == date(2027, 3, 1)
    assert milestone.created_at.tzinfo is not None
    assert milestone.updated_at.tzinfo is not None
    assert task.status == TaskStatus.TODO
    assert task.priority == TaskPriority.MEDIUM
    assert task.due_date == date(2027, 2, 15)
    assert task.completed_at is None
    assert task.created_at.tzinfo is not None
    assert activity.created_at.tzinfo is not None
    assert activity.old_values == {}
    assert activity.new_values["assignee_user_id"] == str(leader.id)


def test_database_rejects_invalid_milestone_task_status_and_priority(session):
    leader, project = make_project(session, "constraints@example.edu")
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="Planning",
    )
    session.add(milestone)
    task = Task(
        project_id=project.id,
        title="Prepare plan",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()

    invalid_updates = (
        ("milestones", "status", milestone.id),
        ("tasks", "status", task.id),
        ("tasks", "priority", task.id),
    )
    for table, column, record_id in invalid_updates:
        with pytest.raises(IntegrityError):
            session.execute(
                text(f"UPDATE {table} SET {column} = 'invalid' WHERE id = :record_id"),
                {"record_id": record_id},
            )
            session.commit()
        session.rollback()


@pytest.mark.parametrize("invalid_name", ["", "   ", " padded "])
def test_database_rejects_empty_or_untrimmed_milestone_names(session, invalid_name):
    leader, project = make_project(session, f"milestone-name-{uuid4()}@example.edu")
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="Valid name",
    )
    session.add(milestone)
    session.commit()

    with pytest.raises(IntegrityError):
        session.execute(
            text("UPDATE milestones SET name = :name WHERE id = :record_id"),
            {"name": invalid_name, "record_id": milestone.id},
        )
        session.commit()
    session.rollback()


@pytest.mark.parametrize("invalid_title", ["", "   ", " padded "])
def test_database_rejects_empty_or_untrimmed_task_titles(session, invalid_title):
    leader, project = make_project(session, f"task-title-{uuid4()}@example.edu")
    task = Task(
        project_id=project.id,
        title="Valid title",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()

    with pytest.raises(IntegrityError):
        session.execute(
            text("UPDATE tasks SET title = :title WHERE id = :record_id"),
            {"title": invalid_title, "record_id": task.id},
        )
        session.commit()
    session.rollback()


def test_database_rejects_invalid_task_activity_event_type(session):
    leader, project = make_project(session, f"invalid-event-{uuid4()}@example.edu")
    task = Task(
        project_id=project.id,
        title="Event type constraint",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()

    with pytest.raises(IntegrityError):
        session.execute(
            text(
                "INSERT INTO task_activities "
                "(id, task_id, actor_user_id, event_type, old_values, new_values, created_at) "
                "VALUES (:id, :task_id, :actor_id, 'invented', '{}'::jsonb, '{}'::jsonb, now())"
            ),
            {"id": uuid4(), "task_id": task.id, "actor_id": leader.id},
        )
        session.commit()
    session.rollback()


def test_task_milestone_composite_foreign_key_rejects_cross_project_link(session):
    first_leader, first_project = make_project(session, "first@example.edu")
    second_leader, second_project = make_project(session, "second@example.edu")
    milestone = Milestone(
        project_id=first_project.id,
        created_by_user_id=first_leader.id,
        name="First project milestone",
    )
    session.add(milestone)
    session.commit()

    session.add(
        Task(
            project_id=second_project.id,
            milestone_id=milestone.id,
            title="Cross-project task",
            assignee_user_id=second_leader.id,
            created_by_user_id=second_leader.id,
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_restrict_foreign_keys_preserve_task_and_activity_history(session):
    leader, project = make_project(session, "history-owner@example.edu")
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=leader.id,
        name="History milestone",
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="Retained task",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.flush()
    activity = TaskActivity(
        task_id=task.id,
        actor_user_id=leader.id,
        event_type=TaskActivityType.CREATED,
        old_values={},
        new_values={"title": task.title},
    )
    session.add(activity)
    session.commit()

    with pytest.raises(IntegrityError):
        session.execute(
            text("DELETE FROM milestones WHERE id = :record_id"),
            {"record_id": milestone.id},
        )
        session.commit()
    session.rollback()
    with pytest.raises(IntegrityError):
        session.execute(
            text("DELETE FROM tasks WHERE id = :record_id"),
            {"record_id": task.id},
        )
        session.commit()
    session.rollback()
    with pytest.raises(IntegrityError):
        session.execute(
            text("DELETE FROM users WHERE id = :record_id"),
            {"record_id": leader.id},
        )
        session.commit()
    session.rollback()

    assert session.get(Task, task.id) is not None
    assert session.get(TaskActivity, activity.id) is not None
    assert session.get(Milestone, milestone.id) is not None


def test_task_activity_is_append_only(session):
    leader, project = make_project(session, "append-only@example.edu")
    task = Task(
        project_id=project.id,
        title="Immutable event task",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.flush()
    activity = TaskActivity(
        task_id=task.id,
        actor_user_id=leader.id,
        event_type=TaskActivityType.CREATED,
        old_values={},
        new_values={"title": task.title},
    )
    session.add(activity)
    session.commit()

    with pytest.raises(DBAPIError):
        session.execute(
            text("UPDATE task_activities SET event_type = 'updated' WHERE id = :record_id"),
            {"record_id": activity.id},
        )
        session.commit()
    session.rollback()
    with pytest.raises(DBAPIError):
        session.execute(
            text("DELETE FROM task_activities WHERE id = :record_id"),
            {"record_id": activity.id},
        )
        session.commit()
    session.rollback()
    assert (
        session.exec(select(TaskActivity).where(TaskActivity.id == activity.id)).one().event_type
        == TaskActivityType.CREATED
    )


def test_task_activity_restricts_deleting_actor_user(session):
    leader, project = make_project(session, f"activity-owner-{uuid4()}@example.edu")
    task = Task(
        project_id=project.id,
        title="Retained actor reference",
        assignee_user_id=leader.id,
        created_by_user_id=leader.id,
    )
    actor = User(
        email=f"activity-actor-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    session.add_all([task, actor])
    session.flush()
    activity = TaskActivity(
        task_id=task.id,
        actor_user_id=actor.id,
        event_type=TaskActivityType.UPDATED,
        old_values={"title": "Old"},
        new_values={"title": "New"},
    )
    session.add(activity)
    session.commit()

    with pytest.raises(IntegrityError):
        session.execute(
            text("DELETE FROM users WHERE id = :record_id"),
            {"record_id": actor.id},
        )
        session.commit()
    session.rollback()
    assert session.get(User, actor.id) is not None
    assert session.get(TaskActivity, activity.id) is not None


def test_connected_alembic_metadata_and_upgrade_revision(test_engine):
    config = Config("alembic.ini")
    with test_engine.connect() as connection:
        revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        assert revision == "0025_notification_fanout_retry"
        config.attributes["connection"] = connection
        command.check(config)


def test_migration_upgrade_and_downgrade_in_isolated_test_schema(test_engine):
    schema_name = f"stage3_migration_test_{uuid4().hex}"
    with test_engine.connect() as connection:
        connection.exec_driver_sql(f'CREATE SCHEMA "{schema_name}"')
        connection.commit()
        try:
            connection.exec_driver_sql(f'SET search_path TO "{schema_name}"')
            connection.commit()
            config = Config("alembic.ini")
            config.attributes["connection"] = connection

            command.upgrade(config, "head")
            connection.commit()
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0025_notification_fanout_retry"
            assert connection.execute(text("SELECT to_regclass('task_activities')")).scalar_one()

            # Exercise the trigger installed by this fresh migration, not only
            # the already-migrated shared test schema.
            user_id, project_id, membership_id, task_id, activity_id = [uuid4() for _ in range(5)]
            connection.execute(
                text(
                    "INSERT INTO users (id, email, password_hash, is_active, created_at, "
                    "email_verification_state) VALUES (:id, :email, 'hash', true, now(), "
                    "'legacy_unverified')"
                ),
                {"id": user_id, "email": f"fresh-{user_id}@example.edu"},
            )
            connection.execute(
                text(
                    "INSERT INTO projects (id, name, description, created_by_user_id, created_at) "
                    "VALUES (:id, 'Fresh migration', '', :user_id, now())"
                ),
                {"id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO memberships (id, project_id, user_id, role, joined_at) "
                    "VALUES (:id, :project_id, :user_id, 'leader', now())"
                ),
                {"id": membership_id, "project_id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO tasks "
                    "(id, project_id, title, description, status, priority, assignee_user_id, "
                    "created_by_user_id, created_at, updated_at) "
                    "VALUES (:id, :project_id, 'Fresh trigger task', '', 'todo', 'medium', "
                    ":user_id, :user_id, now(), now())"
                ),
                {"id": task_id, "project_id": project_id, "user_id": user_id},
            )
            connection.execute(
                text(
                    "INSERT INTO task_activities "
                    "(id, task_id, actor_user_id, event_type, old_values, new_values, created_at) "
                    "VALUES (:id, :task_id, :user_id, 'created', '{}'::jsonb, '{}'::jsonb, now())"
                ),
                {"id": activity_id, "task_id": task_id, "user_id": user_id},
            )
            connection.commit()
            for statement in (
                "UPDATE task_activities SET event_type = 'updated' WHERE id = :id",
                "DELETE FROM task_activities WHERE id = :id",
            ):
                with pytest.raises(DBAPIError):
                    connection.execute(text(statement), {"id": activity_id})
                    connection.commit()
                connection.rollback()
            assert (
                connection.execute(
                    text("SELECT count(*) FROM task_activities WHERE id = :id"),
                    {"id": activity_id},
                ).scalar_one()
                == 1
            )

            command.downgrade(config, "0001_foundation")
            connection.commit()
            assert connection.execute(text("SELECT to_regclass('milestones')")).scalar_one() is None
            assert connection.execute(text("SELECT to_regclass('tasks')")).scalar_one() is None
            assert connection.execute(text("SELECT to_regclass('projects')")).scalar_one()

            command.upgrade(config, "head")
            connection.commit()
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0025_notification_fanout_retry"
            )

            command.downgrade(config, "base")
            connection.commit()
            assert connection.execute(text("SELECT to_regclass('users')")).scalar_one() is None
        finally:
            connection.exec_driver_sql("RESET search_path")
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
            connection.commit()
