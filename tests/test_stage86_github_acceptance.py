"""Cross-feature authorization around a synchronized and webhook-observed repository."""

from contextlib import contextmanager
from uuid import uuid4

import pytest
from sqlmodel import select
from test_stage5b_collaboration import _client, _tasks, _user
from test_stage82_github_workflow import callback, connect, start
from test_stage83_github_webhooks import enable, payload, signed
from test_stage84_github_development import IdentityProvider, configure, initiate, verify

from backend.app import github_authorization, github_sync
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.github_webhook_worker import run as process_webhooks
from backend.app.models import (
    EvidenceReview,
    EvidenceSubmission,
    OrganizationRole,
    OrganizationType,
)
from backend.app.organization_services import accept_invitation, change_member, create_invitation
from backend.app.security import AuthenticatedPrincipal


def ok(response, status=200):
    assert response.status_code == status, response.text
    return response.json() if response.content else None


@pytest.mark.parametrize("mode", ["academic", "corporate"])
def test_development_authorization_across_workflows(session, monkeypatch, mode):
    owner, project, *_ = _tasks(
        session, OrganizationType.CORPORATE if mode == "corporate" else None
    )
    worker, reviewer, admin = (_user(session) for _ in range(3))
    project_id, organization = project.id, project.organization_id
    worker_id, reviewer_id = worker.id, reviewer.id
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    if organization:
        for member in (worker, reviewer, admin):
            capture = TestCaptureAdapter()
            create_invitation(session, organization, principal, member.email, "acceptance", capture)
            accept_invitation(
                session,
                capture.messages[0].token,
                AuthenticatedPrincipal(member.id, member.auth_version),
            )
        change_member(session, organization, admin.id, principal, "role", OrganizationRole.ADMIN)

    class Provider(IdentityProvider):
        def authorization_url(self, state, challenge):
            return f"https://github.com/login/oauth/authorize?state={state}"

        def exchange(self, code, verifier):
            assert code in {"fixture-code", "synthetic-code"}
            return self.installation_token(7, 31)

        def get(self, path, token, params=None):
            if path == "/user":
                return {"id": 93, "login": "acceptance-user", "type": "User"}, None
            return super().get(path, token, params)

    provider = Provider()
    configure(monkeypatch, provider)
    from backend.app import github_sync_routes

    @contextmanager
    def configured():
        yield provider

    monkeypatch.setattr(github_authorization, "configured_app", configured)
    monkeypatch.setattr(github_sync_routes, "configured_app", configured)
    enable(monkeypatch)
    manager, assignee, mentor, outsider = [
        _client(session, monkeypatch, account) for account in (owner, worker, reviewer, admin)
    ]
    root = f"/api/v1/projects/{project_id}"
    github = root + "/integrations/github"
    for account_id, role in ((worker_id, "student"), (reviewer_id, "faculty_mentor")):
        ok(
            manager.post(root + "/memberships", json={"user_id": str(account_id), "role": role}),
            201,
        )
    milestone = ok(manager.post(root + "/milestones", json={"name": "Field handover"}), 201)
    milestone_path = root + "/milestones/" + milestone["id"]
    task = ok(
        manager.post(
            root + "/tasks",
            json={
                "title": "Validate imported changes",
                "assignee_user_id": str(worker_id),
                "milestone_id": milestone["id"],
            },
        ),
        201,
    )
    task_path = root + "/tasks/" + task["id"]
    links = task_path + "/github-links"
    mapping = ok(verify(manager, initiate(manager)))
    assert mapping["provider_id"] == 93
    discovery = ok(callback(manager, github, start(manager, github)))
    assert [repository["id"] for repository in discovery["repositories"]] == [31]
    connection = connect(manager, github)
    repo = github + "/connections/" + connection
    engine = session.get_bind()
    job = ok(manager.post(repo + "/synchronizations"), 202)
    assert github_sync.run(engine, provider) == 5
    status = repo + "/synchronizations/" + job["id"]
    assert ok(manager.get(status))["state"] == "completed"

    for event, resource in (
        ("pull_request", {"id": 10, "number": 1, "state": "closed", "merged": True}),
        ("issues", {"id": 20, "number": 2, "state": "closed"}),
        ("pull_request_review", {"id": 30, "state": "approved"}),
    ):
        key = {"pull_request": "pull_request", "issues": "issue", "pull_request_review": "review"}[
            event
        ]
        action = "submitted" if key == "review" else "closed"
        body = payload(action=action, pull_request={"number": 1}) | {key: resource}
        delivery = uuid4()
        for _ in range(2):
            ok(signed(manager, body, event_name=event, delivery=delivery), 202)
    assert process_webhooks(engine, provider) == 3
    assert process_webhooks(engine, provider) == 0
    rows = ok(manager.get(repo + "/development"))["items"]
    assert {(row["kind"], row["external_id"]) for row in rows} == {
        ("commit", "a" * 40),
        ("pull_request", "10"),
        ("issue", "20"),
        ("review", "30"),
    }
    assert len(ok(manager.get(repo + "/webhook-observations"))["items"]) == 3
    link = ok(
        manager.post(
            links, json={"connection_id": connection, "kind": "issue", "external_id": "20"}
        )
    )
    protected = [
        repo + suffix
        for suffix in (
            "/repository",
            "/development",
            "/contributors",
            "/webhook-observations",
        )
    ]
    for member in (assignee, mentor):
        [history] = ok(member.get(links))["items"]
        assert history["id"] == link["id"]
        assert set(history) == {
            "id",
            "created_at",
            "created_by",
            "removed_at",
            "removed_by",
            "availability",
            "task_id",
        }
        for path in protected:
            assert member.get(path).status_code == 403
    for path in [github, status, links, *protected]:
        assert outsider.get(path).status_code == 404
    if organization:
        ok(outsider.get(f"/api/v1/organizations/{organization}/members"))
    ok(manager.delete(root + f"/members/{reviewer_id}"), 204)
    assert mentor.get(links).status_code == 404
    ok(
        manager.post(
            root + "/memberships", json={"user_id": str(reviewer_id), "role": "faculty_mentor"}
        ),
        201,
    )
    assert ok(mentor.get(links))["items"][0]["id"] == link["id"]
    assert mentor.get(repo + "/development").status_code == 403

    current = ok(manager.get(task_path))
    assert current["status"] == task["status"]
    assert current["assignee_user_id"] == task["assignee_user_id"]
    assert ok(manager.get(milestone_path))["status"] == milestone["status"]
    assert session.exec(select(EvidenceSubmission)).first() is None
    assert session.exec(select(EvidenceReview)).first() is None
