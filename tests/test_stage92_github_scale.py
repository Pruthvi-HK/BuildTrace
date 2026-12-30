"""Guarded scaling measurements for bounded GitHub activity reads."""

from datetime import UTC, datetime
from statistics import median
from time import perf_counter

from sqlalchemy import event
from test_stage5b_collaboration import _client, _tasks
from test_stage83_github_webhooks import connect
from test_stage84_github_development import IdentityProvider, configure

from backend.app.github_development_models import GitHubTaskLink
from backend.app.github_models import GitHubImportedResource, GitHubRepositoryConnection


def test_github_activity_scale(session, monkeypatch):
    class Provider(IdentityProvider):
        token_requests = 0
        metadata_requests = 0

        def installation_token(self, installation, repository):
            self.token_requests += 1
            return super().installation_token(installation, repository)

        def get(self, path, token, params=None):
            assert path == "/installation/repositories"
            self.metadata_requests += 1
            return super().get(path, token, params)

    provider = Provider()
    configure(monkeypatch, provider)
    owner, project, task, _ = _tasks(session)
    owner_id, project_id, task_id = owner.id, project.id, task.id
    connection = connect(session, owner, project)
    consent = session.get(GitHubRepositoryConnection, connection).consent_membership_id
    session.commit()
    client = _client(session, monkeypatch, owner)
    engine = session.get_bind()
    path = f"/api/v1/projects/{project_id}/integrations/github/connections/{connection}/development"
    now = datetime.now(UTC)
    lower = 0
    for size in (2, 25, 80):
        fields = [
            dict(connection_id=connection, kind="issue", external_id=str(number + 100))
            for number in range(lower, size)
        ]
        session.add_all(
            GitHubImportedResource(
                **field,
                number=int(field["external_id"]),
                imported_at=now,
                provenance="state_snapshot",
            )
            for field in fields
        )
        session.flush()
        session.add_all(
            GitHubTaskLink(
                **field,
                project_id=project_id,
                task_id=task_id,
                created_by=owner_id,
                created_membership_id=consent,
                created_at=now,
            )
            for field in fields
        )
        session.commit()
        lower = size
        for label, params in (("register", {}), ("linked", {"linked_task_id": str(task_id)})):
            expected = client.get(path, params=params)
            assert expected.status_code == 200
            page = expected.json()
            assert len(page["items"]) == min(25, size)
            assert len({item["external_id"] for item in page["items"]}) == len(page["items"])
            assert bool(page["next_after"]) == (size > 25)
            observations = []
            timings = []

            def count(_conn, _cursor, sql, _params, _context, _many, observations=observations):
                observations.append(sql.split(None, 1)[0])

            before = (provider.token_requests, provider.metadata_requests)
            event.listen(engine, "before_cursor_execute", count)
            try:
                for _ in range(5):
                    started = perf_counter()
                    actual = client.get(path, params=params)
                    timings.append((perf_counter() - started) * 1000)
                    assert actual.status_code == 200 and actual.json() == page
            finally:
                event.remove(engine, "before_cursor_execute", count)
            assert (
                provider.token_requests - before[0],
                provider.metadata_requests - before[1],
            ) == (5, 5)
            print(
                f"GitHub {label} records={size} SQL per request={len(observations) / 5:g} "
                f"median request ms={median(timings):.1f} token=1 metadata=1"
            )
