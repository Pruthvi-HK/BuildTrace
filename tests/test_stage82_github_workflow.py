from base64 import urlsafe_b64encode
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import text
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage81_github_foundation import _connection
from test_stage82_github_provider import _repo

from alembic import command
from backend.app import github_authorization, github_sync_routes
from backend.app.github_models import (
    GitHubImportedResource,
    GitHubRepositoryConnection,
    GitHubSyncJob,
)
from backend.app.github_provider import InstallationToken
from backend.app.github_sync import claim, run, settle

VERIFIER = "v" * 44
CHALLENGE = urlsafe_b64encode(sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
CODE = "synthetic-code"


class Provider:
    app_id = 1

    def __init__(self):
        self.inaccessible = False

    def authorization_url(self, state, challenge):
        assert challenge == CHALLENGE
        return f"https://github.com/login/oauth/authorize?state={state}"

    def exchange(self, code, verifier):
        assert code == CODE and verifier == VERIFIER
        return self.installation_token(7, 31)

    def installation_token(self, installation, repository):
        from backend.app.github_provider import ProviderFailure

        assert installation == 7 and repository == 31
        if self.inaccessible:
            raise ProviderFailure(access_lost=True)
        return InstallationToken("fixture_only", datetime.now(UTC) + timedelta(hours=1))

    def get(self, path, token, params=None):
        assert token == "fixture_only"
        if path == "/user":
            return {"id": 93}, None
        if path == "/installation/repositories":
            return {"repositories": [_repo(31)]}, None
        assert path == "/repos/workshop/plans"
        return _repo(31), None

    def page(self, path, token, page, **params):
        assert token == "fixture_only"
        assert page == 1
        if path == "/user/installations/7/repositories":
            return {"repositories": [_repo(31), _repo(32, admin=False)]}, None
        if path.endswith("/commits"):
            return [{"sha": "a" * 40, "commit": {"committer": {}}}], None
        if path.endswith("/pulls"):
            return [{"id": 10, "number": 1, "state": "open"}], None
        if path.endswith("/issues"):
            return [{"id": 20, "number": 2, "state": "closed"}], None
        assert path.endswith("/pulls/1/reviews")
        return [{"id": 30, "state": "APPROVED"}], None


def setup(session, monkeypatch):
    owner, project, *_ = _tasks(session)
    provider = Provider()

    @contextmanager
    def configured():
        try:
            yield provider
        except github_authorization.ProviderFailure as exc:
            from fastapi import HTTPException

            raise HTTPException(403) from exc

    monkeypatch.setattr(github_authorization, "configured_app", configured)
    monkeypatch.setattr(github_sync_routes, "configured_app", configured)
    return owner, project, provider, f"/api/v1/projects/{project.id}/integrations/github"


def start(client, root, **selection):
    response = client.post(
        root + "/authorization",
        json={"installation_id": 7, "challenge": CHALLENGE, **selection},
    )
    assert response.status_code == 200, response.text
    return parse_qs(urlsplit(response.json()["authorization_url"]).query)["state"][0]


def callback(client, root, state):
    return client.post(
        root + "/authorization/callback",
        json={"state": state, "verifier": VERIFIER, "code": CODE},
    )


def connect(api, root):
    state = start(api, root, selected_repository_id=31, approve_project_sharing=True)
    outcome = callback(api, root, state)
    assert outcome.status_code == 200, outcome.text
    return outcome.json()["id"]


def test_connection_and_sync(session, monkeypatch):
    owner, _, provider, root = setup(session, monkeypatch)
    api = _client(session, monkeypatch, owner)
    state = start(api, root)
    result = callback(api, root, state)
    assert [repo["id"] for repo in result.json()["repositories"]] == [31]
    assert callback(api, root, state).status_code == 404
    connection = connect(api, root)
    duplicate = start(api, root, selected_repository_id=31, approve_project_sharing=True)
    assert callback(api, root, duplicate).status_code == 409
    route = root + f"/connections/{connection}"
    for _ in range(2):
        outcome = api.post(route + "/synchronizations")
        assert outcome.status_code == 202, outcome.text
        job_id = outcome.json()["id"]
        assert run(session.get_bind(), provider) == 5
        result = api.get(route + f"/synchronizations/{job_id}")
        assert result.json()["state"] == "completed"
        rows = api.get(route + "/activity").json()["items"]
        assert {row["kind"] for row in rows} == {"commit", "issue", "review", "pull_request"}
        assert len(rows) == 4
        assert {row["provenance"] for row in rows} == {"historical_api", "state_snapshot"}
    disconnected = api.post(route + "/disconnect")
    assert disconnected.status_code == 200, disconnected.text
    assert disconnected.json()["state"] == "disconnected"
    assert api.get(route + "/activity").status_code == 404
    assert len(session.exec(select(GitHubImportedResource)).all()) == 4


def test_callback_binding_and_revocation(session, monkeypatch):
    owner, _, provider, root = setup(session, monkeypatch)
    outsider = _user(session)
    other_api = _client(session, monkeypatch, outsider)
    api = _client(session, monkeypatch, owner)
    state = start(api, root)
    assert callback(other_api, root, state).status_code == 404
    response = api.post(
        root + "/authorization/callback",
        json={"state": state, "verifier": VERIFIER, "code": "X" * 513},
    )
    assert response.status_code == 422
    assert "XXXX" not in response.text
    assert callback(api, root, state).status_code == 200
    connection = connect(api, root)
    route = root + f"/connections/{connection}"
    assert api.post(route + "/synchronizations").status_code == 202
    provider.inaccessible = True
    assert run(session.get_bind(), provider) == 1
    assert api.get(route + "/activity").status_code == 404
    assert api.get(root).json()["connections"][0]["state"] == "revoked"


def test_worker_leases(session, monkeypatch):
    owner, _, provider, root = setup(session, monkeypatch)
    engine = session.get_bind()
    api = _client(session, monkeypatch, owner)
    connection = connect(api, root)
    route = root + f"/connections/{connection}"
    assert api.post(route + "/synchronizations").status_code == 202
    first = claim(engine)
    assert first is not None
    assert claim(engine) is None
    session.execute(
        text("""
            UPDATE github_sync_jobs
            SET due_at = now() - interval '1 second', lease_until = now() - interval '1 second'
        """)
    )
    session.commit()
    second = claim(engine)
    assert second.fence != first.fence
    settle(engine, first, [], None, None, None, fetched=True)
    assert session.get(GitHubSyncJob, first.id).fence == second.fence
    session.rollback()
    assert api.post(route + "/disconnect").status_code == 200
    settle(engine, second, [], None, None, None, fetched=True)
    assert session.get(GitHubSyncJob, second.id).state == "cancelled"
    assert run(engine, provider) == 0


def test_additive_migration(test_engine):
    old = "0027_github_connections"
    with _isolated_schema(test_engine) as (connection, _):
        _upgrade(connection, old)
        with Session(bind=connection) as session:
            owner, project, *_ = _tasks(session)
            row = _connection(session, owner, project)
            session.add(row)
            session.flush()
            record_id = row.id
            session.commit()
        connection.commit()
        _upgrade(connection, "0028_github_authorization")
        command.downgrade(_config(connection), old)
        connection.commit()
        with Session(bind=connection) as session:
            assert session.get(GitHubRepositoryConnection, record_id).repository_id == 3


def test_retry_policy_and_query_plans(session, monkeypatch):
    from sqlalchemy import event

    from backend.app.github_provider import ProviderFailure

    owner, _, provider, root = setup(session, monkeypatch)
    engine = session.get_bind()
    api = _client(session, monkeypatch, owner)
    connection = connect(api, root)
    route = root + f"/connections/{connection}"
    assert api.post(route + "/synchronizations").status_code == 202

    def rate_limited(*_):
        raise ProviderFailure(retry_after=180)

    monkeypatch.setattr(provider, "installation_token", rate_limited)
    kinds = []

    def count_query(_conn, _cursor, statement, _params, _context, _executemany):
        kinds.append(statement.lstrip().split(None, 1)[0].upper())

    event.listen(engine, "before_cursor_execute", count_query)
    try:
        assert run(engine, provider, limit=1) == 1
    finally:
        event.remove(engine, "before_cursor_execute", count_query)
    print(f"Single failed page claim including two authorization checks: {len(kinds)} statements")
    job = session.exec(select(GitHubSyncJob)).one()
    remaining = (
        job.due_at - session.execute(text("SELECT clock_timestamp()")).scalar_one()
    ).total_seconds()
    assert job.state == "pending" and job.failures == 1 and remaining > 170
    session.rollback()
    for _ in range(4):
        session.execute(text("UPDATE github_sync_jobs SET due_at = now()"))
        session.commit()
        assert run(engine, provider, limit=1) == 1
    job = session.exec(select(GitHubSyncJob)).one()
    assert job.state == "failed" and job.failures == 5
    assert claim(engine) is None

    session.execute(text("SET LOCAL enable_seqscan = off"))
    claim_plan = (
        session.execute(
            text("""
        EXPLAIN SELECT id FROM github_sync_jobs
        WHERE state IN ('pending', 'running') AND due_at <= clock_timestamp()
        ORDER BY due_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
    """)
        )
        .scalars()
        .all()
    )
    activity_plan = (
        session.execute(
            text("""
        EXPLAIN SELECT * FROM github_imported_resources WHERE connection_id = :connection_id
        ORDER BY kind, external_id LIMIT 26
    """),
            {"connection_id": connection},
        )
        .scalars()
        .all()
    )
    assert any("ix_github_sync_ready" in line for line in claim_plan)
    assert any("github_imported_resources_pkey" in line for line in activity_plan)
    session.rollback()


def test_expired_attempt_and_cancellation(session, monkeypatch):
    owner, _, _, root = setup(session, monkeypatch)
    api = _client(session, monkeypatch, owner)
    state = start(api, root)
    session.execute(text("UPDATE github_authorization_attempts SET expires_at = now()"))
    session.commit()
    assert callback(api, root, state).status_code == 404
    state = start(api, root)
    cancelled = api.post(
        root + "/authorization/callback",
        json={"state": state, "verifier": VERIFIER},
    )
    assert cancelled.json() == {"status": "cancelled"}
    assert callback(api, root, state).status_code == 404
