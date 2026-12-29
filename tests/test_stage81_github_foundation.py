from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _client, _tasks, _user

from alembic import command
from backend.app import github_routes
from backend.app.config import get_settings
from backend.app.github_models import GitHubRepositoryConnection, RepositoryState
from backend.app.models import Membership, OrganizationType


def _connection(session, owner, project, **overrides):
    episode = session.exec(
        select(Membership).where(
            Membership.project_id == project.id, Membership.user_id == owner.id
        )
    ).one()
    return GitHubRepositoryConnection(
        **(
            dict(
                project_id=project.id,
                consent_membership_id=episode.id,
                consent_user_id=owner.id,
                app_id=1,
                installation_id=2,
                repository_id=3,
                owner_id=4,
                github_authorizer_id=5,
                repository_name="synthetic-private-repo",
                owner_login="synthetic-owner",
                private=True,
                state=RepositoryState.CONNECTED,
                authorized_at=datetime.now(UTC),
            )
            | overrides
        )
    )


@pytest.mark.parametrize(
    "mode",
    [
        pytest.param(None, id="independent"),
        pytest.param(OrganizationType.CORPORATE, id="corporate"),
    ],
)
def test_capability(session, monkeypatch, mode):
    owner, project, _, _ = _tasks(session, mode)
    other, other_project, _, _ = _tasks(session, mode)
    row = _connection(session, owner, project)
    session.add(row)
    session.commit()
    path = f"/api/v1/projects/{project.id}/integrations/github"
    other_path = f"/api/v1/projects/{other_project.id}/integrations/github"
    local_id = str(row.id)
    api = _client(session, monkeypatch, owner)
    response = api.get(path)
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "private, no-store"
    assert response.json()["capability"] == "disabled"
    [connection] = response.json()["connections"]
    assert connection["id"] == local_id
    assert connection["state"] == "connected"
    assert set(connection) == {"id", "state", "authorized_at", "ended_at"}
    assert api.get(other_path).status_code == 404
    assert api.get(f"{path}?limit=101").status_code == 422
    assert api.get(f"{path}?after={local_id}").json()["connections"] == []
    settings = get_settings().model_copy(update={"github_integration_enabled": True})
    monkeypatch.setattr(github_routes, "get_settings", lambda: settings)
    assert api.get(path).json()["capability"] == "unavailable"
    assert _client(session, monkeypatch, other).get(path).status_code == 404
    if mode is None:
        member = _user(session)
        assert (
            api.post(
                f"/api/v1/projects/{project.id}/memberships",
                json={"user_id": str(member.id), "role": "student"},
            ).status_code
            == 201
        )
        assert _client(session, monkeypatch, member).get(path).status_code == 403


def test_connection_integrity(session):
    owner, project, _, _ = _tasks(session)
    _, other, _, _ = _tasks(session)
    row = _connection(session, owner, project)
    session.add(row)
    session.flush()
    for overrides in ({}, {"repository_id": 0}, {"project_id": other.id}):
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(_connection(session, owner, project, **overrides))
            session.flush()
    with pytest.raises(IntegrityError, match="history is immutable"), session.begin_nested():
        row.repository_id = 42
        session.flush()
    row.state = RepositoryState.REVOKED
    row.ended_at = datetime.now(UTC)
    session.flush()
    session.add(_connection(session, owner, project))
    session.flush()
    with pytest.raises(IntegrityError, match="history is immutable"), session.begin_nested():
        session.delete(row)
        session.flush()


def test_migration_round_trip(test_engine):
    old = "0026_deadline_reminders"
    head = "0027_github_connections"
    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, old)
        with Session(bind=connection) as session:
            owner, project, task, _ = _tasks(session)
            owner_id, project_id, task_id = owner.id, project.id, task.id
        _upgrade(connection, head)
        command.downgrade(_config(connection), old)
        connection.commit()
        assert (
            connection.execute(
                text("SELECT project_id FROM tasks WHERE id = :id"), {"id": task_id}
            ).scalar_one()
            == project_id
        )
        connection.commit()
        _upgrade(connection, head)
        from backend.app.models import Project, User

        with Session(bind=connection) as session:
            session.add(
                _connection(session, session.get(User, owner_id), session.get(Project, project_id))
            )
            session.commit()
        connection.commit()
        with pytest.raises(RuntimeError, match="GitHub connection history"):
            command.downgrade(_config(connection), old)
        connection.rollback()
        assert (
            connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
            == head
        )
        assert (
            connection.exec_driver_sql(
                "SELECT count(*) FROM github_repository_connections"
            ).scalar_one()
            == 1
        )
