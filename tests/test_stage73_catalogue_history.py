import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks

from backend.app.notification_models import MilestoneStatusTransition


def test_milestone_transition_history_is_attributed_and_immutable(session, monkeypatch):
    owner, project, _, _ = _tasks(session)
    owner_id, project_id = owner.id, project.id
    client = _client(session, monkeypatch, owner)
    base = f"/api/v1/projects/{project_id}/milestones"
    created = client.post(base, json={"name": "Field review"})
    assert created.status_code == 201
    url = f"{base}/{created.json()['id']}"
    for status in ("completed", "completed", "in_progress", "completed"):
        assert client.patch(url, json={"status": status}).status_code == 200
    transitions = session.exec(
        select(MilestoneStatusTransition).order_by(MilestoneStatusTransition.occurred_at)
    ).all()
    assert [(row.previous_status, row.new_status) for row in transitions] == [
        ("planned", "completed"),
        ("completed", "in_progress"),
        ("in_progress", "completed"),
    ]
    assert all(
        row.actor_user_id == owner_id and row.project_id == project_id for row in transitions
    )
    assert len({row.id for row in transitions}) == 3
    for mutation in (
        "UPDATE milestone_status_transitions SET new_status = 'planned'",
        "DELETE FROM milestone_status_transitions",
        # Include foreign-key dependents so PostgreSQL reaches the append-only trigger.
        "TRUNCATE milestone_status_transitions, notification_events, "
        "notification_jobs, recipient_notifications",
    ):
        with pytest.raises(IntegrityError, match="append-only"):
            with session.begin_nested():
                session.execute(text(mutation))


def test_milestone_history_empty_downgrade(test_engine):
    from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade

    from alembic import command

    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, "0023_milestone_status_history")
        command.downgrade(_config(connection), "0022_notification_jobs")
        assert (
            connection.exec_driver_sql(
                "SELECT to_regclass(current_schema() || '.milestone_status_transitions')"
            ).scalar_one()
            is None
        )
        _upgrade(connection, "0023_milestone_status_history")
        assert (
            connection.exec_driver_sql(
                "SELECT count(*) FROM milestone_status_transitions"
            ).scalar_one()
            == 0
        )
