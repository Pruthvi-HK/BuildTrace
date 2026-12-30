import base64
import hashlib
from contextlib import contextmanager
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import event, text
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _client, _tasks
from test_stage81_github_foundation import _connection
from test_stage82_github_workflow import Provider
from test_stage83_github_webhooks import connect

from alembic import command
from backend.app import github_development_routes, github_identity_routes
from backend.app.github_contributors import contributor_profile, save_contributors
from backend.app.github_development_models import GitHubIdentityMapping, GitHubTaskLink
from backend.app.github_models import GitHubImportedResource
from backend.app.models import OrganizationType, Task

IDENTITY = "/api/v1/account/integrations/github/identity"
VERIFIER = "v" * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode()[:-1]


class IdentityProvider(Provider):
    login = "fixture-user"

    def authorization_url(self, state, challenge):
        assert challenge == CHALLENGE
        return f"https://github.com/login/oauth/authorize?state={state}"

    def exchange(self, code, verifier):
        assert code == "fixture-code"
        assert verifier == VERIFIER
        return self.installation_token(7, 31)

    def get(self, path, token, params=None):
        if path == "/user":
            return {"id": 93, "login": self.login, "type": "User"}, None
        return super().get(path, token, params)


def configure(monkeypatch, provider):
    @contextmanager
    def configured():
        yield provider

    monkeypatch.setattr(github_identity_routes, "configured_app", configured)
    monkeypatch.setattr(github_development_routes, "configured_app", configured)


def initiate(api):
    start = api.post(IDENTITY + "/authorization", json={"challenge": CHALLENGE})
    assert start.status_code == 200, start.text
    return parse_qs(urlsplit(start.json()["authorization_url"]).query)["state"][0]


def verify(api, state):
    return api.post(
        IDENTITY + "/authorization/callback",
        json={"state": state, "verifier": VERIFIER, "code": "fixture-code"},
    )


def test_owned_identity_conflict_rename_and_revocation(session, monkeypatch):
    provider = IdentityProvider()
    configure(monkeypatch, provider)
    owner, *_ = _tasks(session)
    outsider, *_ = _tasks(session, OrganizationType.CORPORATE)
    first, second = _client(session, monkeypatch, owner), _client(session, monkeypatch, outsider)
    state = initiate(first)
    assert verify(second, state).status_code == 404
    engine = session.get_bind()
    statements = []

    def count(_conn, _cursor, sql, _params, _context, _executemany):
        statements.append(sql.split(None, 1)[0])

    event.listen(engine, "before_cursor_execute", count)
    try:
        started = verify(first, state)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    print(f"GitHub identity verification callback SQL={len(statements)}")
    assert started.status_code == 200, started.text
    recorded = started.json()["id"]
    assert verify(first, state).status_code == 404
    assert verify(second, initiate(second)).status_code == 409
    provider.login = "renamed-user"
    assert verify(first, initiate(first)).json()["id"] == recorded
    assert (
        session.execute(text("SELECT login FROM github_contributors")).scalar_one()
        == "renamed-user"
    )
    session.rollback()
    assert first.delete(IDENTITY).status_code == 204
    assert first.get(IDENTITY).json() is None
    assert verify(second, initiate(second)).status_code == 200
    history = session.exec(select(GitHubIdentityMapping)).all()
    assert len(history) == 2
    assert sum(row.ended_at is not None for row in history) == 1


def test_link_history_isolation_and_register(session, monkeypatch):
    configure(monkeypatch, IdentityProvider())
    leader, project, task, _ = _tasks(session)
    outsider, private_project, *_ = _tasks(session, OrganizationType.CORPORATE)
    connection_id = connect(session, leader, project)
    hidden_id = connect(session, outsider, private_project)
    now = datetime.now(UTC)
    for connection in (connection_id, hidden_id):
        for kind, external in (("commit", "a" * 40), ("issue", "23")):
            session.add(
                GitHubImportedResource(
                    connection_id=connection,
                    kind=kind,
                    external_id=external,
                    actor_id=93 if kind == "issue" else None,
                    imported_at=now,
                    number=2 if kind == "issue" else None,
                    provenance="historical_api",
                )
            )
    session.commit()
    task_id, status, assignee = task.id, task.status, task.assignee_user_id
    task_url = f"/api/v1/projects/{project.id}/tasks/{task_id}/github-links"
    register = f"/api/v1/projects/{project.id}/integrations/github/connections/{connection_id}"
    owner_api = _client(session, monkeypatch, leader)
    stranger = _client(session, monkeypatch, outsider)
    assert verify(owner_api, initiate(owner_api)).status_code == 200
    body = {"connection_id": str(connection_id), "kind": "issue", "external_id": "23"}
    assert (
        owner_api.post(task_url, json=body | {"connection_id": str(hidden_id)}).status_code == 404
    )
    assert stranger.post(task_url, json=body).status_code == 404
    assert stranger.get(task_url).status_code == 404
    counts = []

    def record(_conn, _cursor, query, _params, _context, _executemany):
        counts.append(query.split(None, 1)[0].upper())

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", record)
    try:
        response = owner_api.post(task_url, json=body)
        link_sql = len(counts)
        counts.clear()
        result = owner_api.get(register + f"/development?linked_task_id={task_id}")
        linked_sql = len(counts)
        counts.clear()
        feed = owner_api.get(register + "/development?limit=1")
        feed_sql = len(counts)
    finally:
        event.remove(engine, "before_cursor_execute", record)
    print(f"Task link SQL={link_sql}, linked activity SQL={linked_sql}, register SQL={feed_sql}")
    assert response.status_code == 200, response.text
    link_id = response.json()["id"]
    assert owner_api.post(task_url, json=body).json()["id"] == link_id
    assert result.status_code == 200, result.text
    [item] = result.json()["items"]
    assert item["mapped_to_requester"] and item["description"] == "Issue #2"
    assert feed.json()["next_after"] == "commit:" + "a" * 40
    next_page = owner_api.get(
        register + "/development", params={"after": feed.json()["next_after"]}
    )
    assert [item["external_id"] for item in next_page.json()["items"]] == ["23"]
    assert owner_api.get(register + "/contributors").json()["items"][0]["login"] == "fixture-user"
    assert owner_api.delete(task_url + f"/{link_id}").status_code == 204
    [entry] = owner_api.get(task_url).json()["items"]
    assert entry["removed_at"] and entry["removed_by"] == str(leader.id)
    assert "external_id" not in entry
    session.rollback()
    assert session.get(Task, task_id).status == status
    assert session.get(Task, task_id).assignee_user_id == assignee


def test_migration_preserves_connection_and_blocks_history_loss(test_engine):
    old, head = "0029_github_webhooks", "0030_github_development"
    with _isolated_schema(test_engine) as (conn, _):
        _upgrade(conn, old)
        with Session(bind=conn) as session:
            owner, project, *_ = _tasks(session)
            row = _connection(session, owner, project)
            session.add(row)
            session.commit()
        conn.commit()
        _upgrade(conn, head)
        command.downgrade(_config(conn), old)
        conn.commit()
        count = conn.exec_driver_sql("SELECT count(*) FROM github_repository_connections")
        assert count.scalar_one() == 1
        conn.commit()
        _upgrade(conn, head)
        profile = contributor_profile({"id": 12, "login": "fixture[bot]", "type": "Bot"})
        with Session(bind=conn) as session:
            save_contributors(session, [profile], datetime.now(UTC), "webhook")
            session.commit()
        conn.commit()
        with pytest.raises(RuntimeError, match="GitHub development history"):
            command.downgrade(_config(conn), old)
        conn.rollback()
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == head


def test_unidentified_and_bot_observations():
    assert contributor_profile({"name": "synthetic", "email": "nobody@example.test"}) is None
    assert (
        contributor_profile({"id": 1, "login": "fixture[bot]", "type": "Bot"}).account_type == "Bot"
    )


def test_concurrent_links_and_provider_revocation(session, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    configure(monkeypatch, IdentityProvider())
    owner, project, task, second_task = _tasks(session)
    connection_id = connect(session, owner, project)
    for external_id in ("11", "12"):
        session.add(
            GitHubImportedResource(
                connection_id=connection_id,
                kind="issue",
                external_id=external_id,
                number=int(external_id),
                imported_at=datetime.now(UTC),
                provenance="state_snapshot",
            )
        )
    session.commit()
    first = f"/api/v1/projects/{project.id}/tasks/{task.id}/github-links"
    second = f"/api/v1/projects/{project.id}/tasks/{second_task.id}/github-links"
    conn = f"/api/v1/projects/{project.id}/integrations/github/connections/{connection_id}"
    api = _client(session, monkeypatch, owner)
    body = {"connection_id": str(connection_id), "kind": "issue", "external_id": "11"}
    other_client = _client(session, monkeypatch, owner)
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(client.post, first, json=body) for client in (api, other_client)]
        outcomes = [item.result(timeout=15) for item in requests]
    assert {result.status_code for result in outcomes} == {200}
    assert len({result.json()["id"] for result in outcomes}) == 1
    assert api.post(second, json=body).status_code == 200

    session.execute(text("SET LOCAL enable_seqscan = off"))
    plan = (
        session.execute(
            text("""
        EXPLAIN SELECT * FROM github_task_links
        WHERE task_id = :task_id AND connection_id = :connection
          AND kind = 'issue' AND external_id = '11' AND removed_at IS NULL
    """),
            {"task_id": task.id, "connection": connection_id},
        )
        .scalars()
        .all()
    )
    assert any("uq_github_link_active" in line for line in plan)
    plan = (
        session.execute(
            text("""
        EXPLAIN SELECT DISTINCT actor_id FROM github_imported_resources
        WHERE connection_id = :connection AND actor_id > 0 ORDER BY actor_id LIMIT 26
    """),
            {"connection": connection_id},
        )
        .scalars()
        .all()
    )
    assert any("ix_github_resource_contributor" in line for line in plan)
    session.rollback()

    real_current = github_development_routes.current_repository

    def disconnect_during_provider_check(app, connection):
        remote = real_current(app, connection)
        assert api.post(conn + "/disconnect").status_code == 200
        return remote

    monkeypatch.setattr(
        github_development_routes, "current_repository", disconnect_during_provider_check
    )
    assert api.post(first, json=body | {"external_id": "12"}).status_code == 404
    assert api.get(conn + "/development").status_code == 404
    assert api.get(first).json()["items"][0]["availability"] == "disconnected"
    assert len(session.exec(select(GitHubTaskLink)).all()) == 2


def test_identity_expiry_and_callback_revocation(session, monkeypatch):
    provider = IdentityProvider()
    configure(monkeypatch, provider)
    owner, *_ = _tasks(session)
    api = _client(session, monkeypatch, owner)
    state = initiate(api)
    session.execute(text("UPDATE github_identity_attempts SET expires_at = now()"))
    session.commit()
    assert verify(api, state).status_code == 404
    original = provider.get

    def revoke_during_provider_check(path, token, params=None):
        assert api.delete(IDENTITY).status_code == 204
        return original(path, token, params)

    monkeypatch.setattr(provider, "get", revoke_during_provider_check)
    replay = initiate(api)
    assert verify(api, replay).status_code == 404
    assert verify(api, replay).status_code == 404
    assert api.get(IDENTITY).json() is None


def test_role_change_during_provider_verification(session, monkeypatch):
    from test_stage5b_collaboration import _user

    from backend.app.services import transfer_project_leadership

    configure(monkeypatch, IdentityProvider())
    leader, project, task, _ = _tasks(session)
    successor = _user(session)
    connection = connect(session, leader, project)
    session.add(
        GitHubImportedResource(
            connection_id=connection,
            kind="issue",
            external_id="17",
            number=17,
            imported_at=datetime.now(UTC),
            provenance="state_snapshot",
        )
    )
    session.commit()
    leader_id, successor_id, project_id = leader.id, successor.id, project.id
    task_url = f"/api/v1/projects/{project_id}/tasks/{task.id}/github-links"
    register = f"/api/v1/projects/{project_id}/integrations/github/connections/{connection}"
    api = _client(session, monkeypatch, leader)
    second = _client(session, monkeypatch, successor)
    outcome = api.post(
        f"/api/v1/projects/{project_id}/memberships",
        json={"user_id": str(successor_id), "role": "student"},
    )
    assert outcome.status_code == 201, outcome.text
    assert second.get(task_url).status_code == 404
    current = github_development_routes.current_repository
    engine = session.get_bind()

    def change_role(app, row):
        result = current(app, row)
        with Session(engine) as concurrent:
            transfer_project_leadership(concurrent, leader_id, project_id, successor_id)
        return result

    monkeypatch.setattr(github_development_routes, "current_repository", change_role)
    response = api.post(
        task_url, json={"kind": "issue", "external_id": "17", "connection_id": str(connection)}
    )
    assert response.status_code == 403, response.text
    assert api.get(task_url).json() == {"items": [], "next_after": None}
    assert second.get(register + "/development").status_code == 404
    assert session.exec(select(GitHubTaskLink)).all() == []
