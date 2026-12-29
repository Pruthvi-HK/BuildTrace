import hashlib
import hmac
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlmodel import Session, select
from test_stage5a_organization_migrations import _config, _isolated_schema, _upgrade
from test_stage5b_collaboration import _client, _tasks
from test_stage81_github_foundation import _connection
from test_stage82_github_workflow import Provider

from alembic import command
from backend.app import github_webhook_routes as receiver
from backend.app.config import get_settings
from backend.app.github_imports import normalize
from backend.app.github_models import (
    GitHubImportedResource,
    GitHubRepositoryConnection,
    GitHubSyncJob,
)
from backend.app.github_provider import ProviderFailure
from backend.app.github_sync import save_page
from backend.app.github_webhook_models import GitHubDelivery, GitHubDeliveryTarget
from backend.app.github_webhook_payload import envelope
from backend.app.github_webhook_worker import claim, run, settle
from backend.app.main import app
from backend.app.models import OrganizationType, Task

PATH = "/api/v1/integrations/github/webhook"
KEY = b"synthetic-only-webhook-key-8.3-long"


def enable(monkeypatch, **overrides):
    settings = get_settings().model_copy(
        update={
            "github_integration_enabled": True,
            "github_webhook_enabled": True,
            "github_app_id": 1,
        }
        | overrides
    )
    if "github_webhook_secret" not in overrides:
        from pydantic import SecretStr

        settings.github_webhook_secret = SecretStr(KEY.decode())
    monkeypatch.setattr(receiver, "get_settings", lambda: settings)


def payload(**data):
    return {
        "installation": {"id": 7, "app_id": 1},
        "repository": {"id": 31, "owner": {"id": 17}},
        "sender": {"id": 93, "login": "ignore-this-name"},
    } | data


def push(**data):
    return payload(
        **(
            {
                "ref": "refs/heads/main",
                "before": "0" * 40,
                "after": "a" * 40,
                "created": True,
                "deleted": False,
                "forced": False,
                "commits": [{"id": "a" * 40, "message": "private-body"}],
            }
            | data
        )
    )


def signed(client, data, *, event_name="push", delivery=None, overrides=None):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Delivery": str(delivery or uuid4()),
        "X-GitHub-Event": event_name,
        "X-Hub-Signature-256": "sha256=" + hmac.new(KEY, raw, hashlib.sha256).hexdigest(),
    }
    return client.post(PATH, content=raw, headers=headers | (overrides or {}))


def test_receiver_rejects_untrusted_and_oversize_requests(monkeypatch):
    client = TestClient(app)
    settings = get_settings().model_copy(update={"github_webhook_enabled": False})
    monkeypatch.setattr(receiver, "get_settings", lambda: settings)
    assert signed(client, push()).status_code == 404
    enable(monkeypatch, github_webhook_secret=None)
    assert signed(client, push()).status_code == 503
    enable(monkeypatch)
    assert signed(client, push(), overrides={"X-Hub-Signature-256": ""}).status_code == 401
    assert (
        signed(client, push(), overrides={"X-Hub-Signature-256": "sha256=" + "a" * 64}).status_code
        == 401
    )
    assert signed(client, push(), overrides={"X-GitHub-Delivery": "invalid"}).status_code == 400
    assert signed(client, push(), overrides={"Content-Type": "text/plain"}).status_code == 415
    assert signed(client, b"{" + b" " * receiver.MAX_BODY).status_code == 413
    response = signed(client, b"{bad-private-content")
    assert response.status_code == 400
    assert "bad-private-content" not in response.text
    assert signed(client, {}, event_name="ping").status_code == 204
    assert signed(client, payload(action="edited"), event_name="issues").status_code == 204


@pytest.mark.parametrize(
    ("name", "action", "resource", "state"),
    [
        ("pull_request", "reopened", "pull_request", "open"),
        ("issues", "closed", "issue", "closed"),
        ("pull_request_review", "dismissed", "review", "dismissed"),
    ],
)
def test_supported_resource_metadata(name, action, resource, state):
    data = payload(action=action, pull_request={"number": 2})
    data[resource] = {"id": 52, "number": 2, "state": state, "body": "secret body"}
    observed = envelope(name, data, 1).observation
    assert observed["action"] == action
    assert observed["snapshot_state"] == state
    assert "secret body" not in repr(observed)
    assert "provider_event_at" not in observed


def connect(session, owner, project, **kwargs):
    item = _connection(
        session, owner, project, installation_id=7, repository_id=31, owner_id=17, **kwargs
    )
    session.add(item)
    session.flush()
    return item.id


def test_durable_fanout_dedup_and_reconciliation(session, monkeypatch):
    enable(monkeypatch)
    owner, project, task, _ = _tasks(session)
    second_owner, second_project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    first_id = connect(session, owner, project)
    second_id = connect(session, second_owner, second_project)
    task_id, task_status = task.id, task.status
    task_owner = task.assignee_user_id
    session.commit()
    client = _client(session, monkeypatch, owner)
    provider = Provider()
    delivery = uuid4()
    engine = session.get_bind()
    statements = []

    def count(_conn, _cursor, sql, _params, _context, _executemany):
        statements.append(sql.strip().split(None, 1)[0])

    event.listen(engine, "before_cursor_execute", count)
    try:
        assert signed(client, push(), delivery=delivery).status_code == 202
        persistence_count = len(statements)
        statements.clear()
        assert signed(client, push(), delivery=delivery).status_code == 202
        duplicate_count = len(statements)
        statements.clear()
        assert run(engine, provider, limit=2) == 2
        worker_count = len(statements)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    print(
        f"Webhook two-target accept={persistence_count}, duplicate={duplicate_count}, "
        f"worker={worker_count} SQL statements"
    )
    assert signed(client, push(), delivery=uuid4()).status_code == 202
    assert signed(client, push(forced=True), delivery=delivery).status_code == 409
    [accepted] = session.exec(select(GitHubDelivery)).all()
    assert "private-body" not in repr(accepted.observation)
    assert accepted.observation["coverage"] == "listed_only"
    assert {row.connection_id for row in session.exec(select(GitHubDeliveryTarget)).all()} == {
        first_id,
        second_id,
    }
    assert {row.provenance for row in session.exec(select(GitHubImportedResource)).all()} == {
        "webhook"
    }
    session.rollback()
    late_owner, late_project, *_ = _tasks(session)
    late_id = connect(session, late_owner, late_project)
    session.commit()
    assert run(engine, provider) == 0
    assert session.get(GitHubImportedResource, (late_id, "commit", "a" * 40)) is None
    assert session.get(Task, task_id).status == task_status
    assert session.get(Task, task_id).assignee_user_id == task_owner
    session.rollback()

    job = GitHubSyncJob(
        connection_id=first_id,
        requested_at=datetime.now(UTC),
        due_at=datetime.now(UTC),
    )
    for state, time in (("closed", "2026-12-01T00:00:00Z"), ("open", "2026-11-01T00:00:00Z")):
        items = normalize("issue", [{"id": 23, "number": 2, "state": state, "updated_at": time}])
        save_page(session, job, items, None, None, datetime.now(UTC))
    session.commit()
    issue = session.get(GitHubImportedResource, (first_id, "issue", "23"))
    assert issue.state == "closed"


def test_concurrent_delivery_and_lifecycle_fencing(session, monkeypatch):
    enable(monkeypatch)
    owner, project, *_ = _tasks(session)
    connection_id = connect(session, owner, project)
    session.commit()
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    delivery = uuid4()
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(signed, client, push(), delivery=delivery) for _ in range(2)]
        assert [result.result(timeout=8).status_code for result in requests] == [202, 202]
    first = claim(engine)
    assert first and claim(engine) is None
    session.execute(text("UPDATE github_webhook_targets SET due_at = now()"))
    session.commit()
    second = claim(engine)
    assert second.fence != first.fence
    settle(engine, first, verified=True)
    assert session.get(GitHubDeliveryTarget, (first.delivery_id, connection_id)).state == "running"
    session.rollback()
    removal = payload(action="removed", repositories_removed=[{"id": 31}])
    assert signed(client, removal, event_name="installation_repositories").status_code == 202
    assert session.get(GitHubRepositoryConnection, connection_id).state == "revoked"
    session.rollback()
    settle(engine, second, verified=True)
    assert (
        session.get(GitHubDeliveryTarget, (first.delivery_id, connection_id)).state == "suppressed"
    )
    assert session.exec(select(GitHubImportedResource)).all() == []


def test_retry_and_atomic_failure(session, monkeypatch):
    enable(monkeypatch)
    owner, project, *_ = _tasks(session)
    connect(session, owner, project)
    session.commit()
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    assert signed(client, push()).status_code == 202
    first = claim(engine)
    import backend.app.github_webhook_worker as worker

    def failing(*_):
        raise RuntimeError("Synthetic normalization failure")

    with monkeypatch.context() as patch:
        patch.setattr(worker, "_resource_rows", failing)
        with pytest.raises(RuntimeError, match="Synthetic normalization"):
            settle(engine, first, verified=True)
    key = (first.delivery_id, first.connection_id)
    assert session.get(GitHubDeliveryTarget, key).state == "running"
    assert session.exec(select(GitHubImportedResource)).all() == []
    session.rollback()
    settle(engine, first, verified=False, error=ProviderFailure(retry_after=180))
    remaining = session.execute(
        text("SELECT EXTRACT(EPOCH FROM due_at - clock_timestamp()) FROM github_webhook_targets")
    ).scalar_one()
    assert remaining > 170
    session.rollback()
    for _ in range(4):
        session.execute(text("UPDATE github_webhook_targets SET due_at = now()"))
        session.commit()
        item = claim(engine)
        settle(engine, item, verified=False, error=ProviderFailure())
    assert session.get(GitHubDeliveryTarget, key).state == "failed"


def test_migration_preserves_sync_and_blocks_loss(test_engine):
    old, head = "0028_github_authorization", "0029_github_webhooks"
    with _isolated_schema(test_engine) as (conn, _):
        _upgrade(conn, old)
        with Session(bind=conn) as session:
            owner, project, *_ = _tasks(session)
            connection_id = connect(session, owner, project)
            now = datetime.now(UTC)
            job = GitHubSyncJob(connection_id=connection_id, requested_at=now, due_at=now, page=3)
            session.add(job)
            session.flush()
            job_id = job.id
            session.execute(
                text("""
                INSERT INTO github_imported_resources
                (connection_id, kind, external_id, provenance, imported_at)
                VALUES (:id, 'commit', :sha, 'historical_api', now())
            """),
                {"id": connection_id, "sha": "a" * 40},
            )
            session.commit()
        conn.commit()
        _upgrade(conn, head)
        command.downgrade(_config(conn), old)
        conn.commit()
        assert (
            conn.execute(
                text("SELECT page FROM github_sync_jobs WHERE id = :id"), {"id": job_id}
            ).scalar_one()
            == 3
        )
        assert (
            conn.exec_driver_sql("SELECT count(*) FROM github_imported_resources").scalar_one() == 1
        )
        conn.commit()
        _upgrade(conn, head)
        with Session(bind=conn) as session:
            session.add(
                GitHubDelivery(
                    app_id=1,
                    provider_id=uuid4(),
                    body_digest="a" * 64,
                    event="push",
                    installation_id=7,
                    received_at=now,
                    observation={},
                )
            )
            session.commit()
        conn.commit()
        with pytest.raises(RuntimeError, match="GitHub webhook history"):
            command.downgrade(_config(conn), old)
        conn.rollback()


def test_observation_reads_lifecycle_and_plans(session, monkeypatch):
    from contextlib import contextmanager

    from backend.app import github_sync_routes

    enable(monkeypatch)
    owner, project, *_ = _tasks(session)
    hidden_owner, hidden_project, *_ = _tasks(session, OrganizationType.CORPORATE)
    connection_id = connect(session, owner, project)
    session.commit()
    route = f"/api/v1/projects/{project.id}/integrations/github/connections/{connection_id}"
    reader = _client(session, monkeypatch, owner)
    other = _client(session, monkeypatch, hidden_owner)
    assert reader.get(route + "/webhook-observations").status_code != 200

    @contextmanager
    def configured():
        yield Provider()

    monkeypatch.setattr(github_sync_routes, "configured_app", configured)
    # An unmatched signed event must leave only a deduplication receipt.
    unmatched = push(repository={"id": 987, "owner": {"id": 17}})
    assert signed(reader, unmatched).status_code == 202
    [receipt] = session.exec(select(GitHubDelivery)).all()
    assert receipt.observation == {"action": None, "scope": "unmatched"}
    session.rollback()
    renamed = payload(action="renamed", repository={"id": 31, "owner": {"id": 17}, "name": "new"})
    assert signed(reader, renamed, event_name="repository").status_code == 202
    assert run(session.get_bind(), Provider()) == 1
    result = reader.get(route + "/webhook-observations")
    assert result.status_code == 200, result.text
    [observation] = result.json()["items"]
    assert observation["provenance"] == "webhook"
    assert observation["observation"]["action"] == "renamed"
    assert "new" not in observation["observation"].values()
    assert other.get(route + "/webhook-observations").status_code == 404

    # Force index consideration on the tiny fixture to prove query/index compatibility.
    session.execute(text("SET LOCAL enable_seqscan = off"))
    ready_plan = (
        session.execute(
            text("""
        EXPLAIN SELECT delivery_id, connection_id FROM github_webhook_targets
        WHERE state IN ('pending','running') AND due_at <= clock_timestamp()
        ORDER BY due_at, delivery_id, connection_id LIMIT 1 FOR UPDATE SKIP LOCKED
    """)
        )
        .scalars()
        .all()
    )
    routing_plan = (
        session.execute(
            text("""
        EXPLAIN SELECT id FROM github_repository_connections
        WHERE app_id=1 AND installation_id=7 AND repository_id=31 AND ended_at IS NULL
        ORDER BY id LIMIT 129
    """)
        )
        .scalars()
        .all()
    )
    assert any("ix_github_webhook_ready" in line for line in ready_plan)
    assert any("ix_github_webhook_installation" in line for line in routing_plan)
    session.rollback()
    narrowed = payload(action="removed", repository_selection="selected", repositories_removed=[])
    assert signed(reader, narrowed, event_name="installation_repositories").status_code == 202
    assert reader.get(route + "/webhook-observations").status_code == 404
    assert session.get(GitHubRepositoryConnection, connection_id).state == "revoked"
    session.rollback()
    route_cross_tenant = route.replace(str(project.id), str(hidden_project.id))
    session.rollback()
    assert other.get(route_cross_tenant + "/webhook-observations").status_code == 404


def test_push_cap_and_lifecycle_shapes():
    commits = [{"id": f"{count:040x}"} for count in range(1, 77)]
    result = envelope("push", push(commits=commits, forced=True), 1)
    assert result.observation["truncated"]
    assert result.observation["forced"]
    assert len(result.observation["commits"]) == 64
    assert envelope("push", push(ref="refs/tags/release"), 1) is None
    assert envelope("installation", payload(action="suspend"), 1).revoking
    assert envelope("installation", payload(action="unsuspend"), 1) is None
    assert envelope("repository", payload(action="transferred"), 1).revoking
