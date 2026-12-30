"""Guarded browser journey with a synthetic GitHub App and real application data."""

import hashlib
import json
import os
import secrets
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Semaphore
from urllib.parse import urlencode
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlmodel import select
from test_stage5b_collaboration import _tasks
from test_stage82_github_workflow import Provider
from test_stage83_github_webhooks import enable, push, signed

from backend.app import (
    github_authorization,
    github_development_routes,
    github_identity_routes,
    github_routes,
    github_sync_routes,
)
from backend.app.config import get_settings
from backend.app.github_development_models import GitHubIdentityMapping, GitHubTaskLink
from backend.app.github_models import GitHubRepositoryConnection
from backend.app.github_sync import run
from backend.app.github_webhook_worker import run as run_webhooks
from backend.app.main import app
from backend.app.models import EmailVerificationState, OrganizationType, ProjectRole, User
from backend.app.schemas import ProjectCreate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, hash_password
from backend.app.services import add_project_member, create_project_with_leader, create_task
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_github_development(session, tmp_path, monkeypatch):
    _development_journey(session, tmp_path, monkeypatch)


def _development_journey(session, tmp_path, monkeypatch, mode=None, integrated=False):
    owner, project, *_ = _tasks(session, mode)
    password = secrets.token_urlsafe(24)
    owner.email = f"stage85-{secrets.token_hex(8)}@example.com"
    owner.password_hash = hash_password(password)
    member = User(
        email=f"stage85-viewer-{secrets.token_hex(8)}@example.com",
        password_hash=hash_password(password),
        email_verified_at=datetime.now(UTC),
        email_verification_state=EmailVerificationState.VERIFIED,
    )
    session.add(member)
    session.commit()
    if mode:
        from backend.app.email_delivery import TestCaptureAdapter
        from backend.app.organization_services import accept_invitation, create_invitation

        capture = TestCaptureAdapter()
        create_invitation(
            session,
            project.organization_id,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            member.email,
            "stage8-acceptance",
            capture,
        )
        accept_invitation(
            session,
            capture.messages[0].token,
            AuthenticatedPrincipal(member.id, member.auth_version),
        )
    add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)
    task = create_task(
        session,
        owner.id,
        project.id,
        TaskCreate(title="Verify control survey", assignee_user_id=member.id),
    )
    manager, corporate, *_ = _tasks(session, OrganizationType.CORPORATE)
    manager.email = f"stage85-manager-{secrets.token_hex(8)}@example.com"
    manager.password_hash = hash_password(password)
    session.commit()
    switch_project = None
    if integrated and mode:
        switch_project, _ = create_project_with_leader(
            session,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            ProjectCreate(name="Independent verification workspace"),
        )
    owner_id, task_id = owner.id, task.id
    expected_status, expected_assignee = task.status, task.assignee_user_id
    engine = session.get_bind()
    axe = Path(os.environ["TEMP"]) / "BuildTrace-69-axe" / "package" / "axe.min.js"
    axe_path = None
    if axe.is_file():
        if hashlib.sha256(axe.read_bytes()).hexdigest() == (
            "b511cd9dec01c76f4b2ad1723b66b6db37d4c2eb4ed199076e1829d9ee7b75e3"
        ):
            axe_path = str(axe)
    authorization_gate = Semaphore(0)

    class BrowserProvider(Provider):
        app_id = 1
        origin = ""

        def authorization_url(self, state, challenge):
            assert authorization_gate.acquire(timeout=8), (
                "Browser did not prepare synthetic interception"
            )
            query = urlencode(
                {
                    "state": state,
                    "redirect_uri": self.origin + "/github/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }
            )
            return f"https://github.com/login/oauth/authorize?{query}"

        def exchange(self, code, verifier):
            assert code == "synthetic-browser-code" and len(verifier) == 43
            return self.installation_token(7, 31)

        def get(self, path, token, params=None):
            if path == "/user":
                return {"id": 93, "login": "survey-owner", "type": "User"}, None
            return super().get(path, token, params)

    provider = BrowserProvider()

    @contextmanager
    def configured():
        yield provider

    for module in (
        github_authorization,
        github_identity_routes,
        github_development_routes,
        github_sync_routes,
    ):
        monkeypatch.setattr(module, "configured_app", configured)
    monkeypatch.setattr(
        github_routes,
        "get_settings",
        lambda: get_settings().model_copy(update={"github_integration_enabled": True}),
    )
    monkeypatch.setattr(github_routes, "GitHubApp", lambda *_: provider)

    # The isolated browser can advance the explicit worker without starting a scheduler.
    before_routes = list(app.router.routes)

    @app.post("/api/v1/test-stage85/allow-authorization", include_in_schema=False)
    def release_test_authorization():
        authorization_gate.release()
        return {"ready": True}

    @app.post("/api/v1/test-stage85/run-synchronization", include_in_schema=False)
    def run_test_batch():
        return {"processed": run(engine, provider)}

    if integrated:
        enable(monkeypatch)

        @app.post("/api/v1/test-stage86/process-push", include_in_schema=False)
        def process_test_push():
            delivery = uuid4()
            client = TestClient(app)
            first = signed(client, push(), delivery=delivery)
            duplicate = signed(client, push(), delivery=delivery)
            client.close()
            assert first.status_code == duplicate.status_code == 202
            return {"processed": run_webhooks(engine, provider)}

    try:
        run_live_smoke(
            session,
            tmp_path,
            {},
            github_fixture={
                "project": str(project.id),
                "task": str(task.id),
                "email": owner.email,
                "password": password,
                "viewer_email": member.email,
                "corporate_project": None if integrated else str(corporate.id),
                "integrated": integrated,
                "switch_project": str(switch_project.id) if switch_project else None,
                "leader_role": "Project Manager" if mode else "Project Leader",
                "viewer_role": "Employee" if mode else "Student",
                "manager_email": manager.email,
                "axe_path": axe_path,
            },
            github_prepare=lambda origin: setattr(provider, "origin", origin),
        )
    finally:
        app.router.routes[:] = before_routes
    [link] = session.exec(select(GitHubTaskLink)).all()
    assert link.task_id == task_id and link.kind == "issue"
    if integrated:
        assert link.removed_at is not None and link.removed_by == owner_id
    [mapping] = session.exec(select(GitHubIdentityMapping)).all()
    assert mapping.user_id == owner_id and mapping.provider_id == 93
    [connection] = session.exec(select(GitHubRepositoryConnection)).all()
    assert connection.state == "disconnected"
    from backend.app.models import Task

    saved_task = session.get(Task, task_id)
    assert saved_task.status == expected_status
    assert saved_task.assignee_user_id == expected_assignee


def test_live_github_integrated_academic(session, tmp_path, monkeypatch):
    _development_journey(session, tmp_path, monkeypatch, integrated=True)


def test_live_github_integrated_corporate(session, tmp_path, monkeypatch):
    _development_journey(
        session, tmp_path, monkeypatch, OrganizationType.CORPORATE, integrated=True
    )


def test_live_github_zoom(session, tmp_path, monkeypatch):
    from test_stage83_github_webhooks import connect

    from backend.app.github_models import GitHubImportedResource

    password = secrets.token_urlsafe(24)
    owner, project, *_ = _tasks(session)
    owner.email = f"stage85-zoom-{secrets.token_hex(8)}@example.com"
    owner.password_hash = hash_password(password)
    connection = connect(session, owner, project)
    session.add(
        GitHubImportedResource(
            connection_id=connection,
            kind="issue",
            external_id="20",
            number=2,
            state="closed",
            imported_at=datetime.now(UTC),
            provenance="state_snapshot",
        )
    )
    session.commit()
    provider = Provider()

    @contextmanager
    def configured():
        yield provider

    monkeypatch.setattr(github_development_routes, "configured_app", configured)
    monkeypatch.setattr(github_sync_routes, "configured_app", configured)
    monkeypatch.setattr(
        github_routes,
        "get_settings",
        lambda: get_settings().model_copy(update={"github_integration_enabled": True}),
    )
    monkeypatch.setattr(github_routes, "GitHubApp", lambda *_: provider)
    zoom = tmp_path / "zoom-probe"
    zoom.mkdir()
    (zoom / "manifest.json").write_text(
        json.dumps(
            {
                "manifest_version": 3,
                "name": "Synthetic browser zoom probe",
                "version": "1.0",
                "permissions": ["tabs"],
                "background": {"service_worker": "worker.js"},
            }
        ),
        encoding="utf-8",
    )
    (zoom / "worker.js").write_text(
        "chrome.runtime.onInstalled.addListener(() => {});", encoding="utf-8"
    )
    before_routes = list(app.router.routes)
    try:
        run_live_smoke(
            session,
            tmp_path,
            {},
            github_fixture={
                "scenario": "githubzoom",
                "project": str(project.id),
                "email": owner.email,
                "password": password,
                "zoom": str(zoom),
            },
        )
    finally:
        app.router.routes[:] = before_routes
