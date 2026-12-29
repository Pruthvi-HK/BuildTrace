"""Cross-feature acceptance for the two supported project modes."""

import csv
import io
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from openpyxl import load_workbook
from pypdf import PdfReader
from sqlmodel import select
from test_stage4_api import _multipart, _test_storage
from test_stage5b_collaboration import _client, _tasks
from test_stage73_complete_catalogue import drain, inbox

from backend.app import routes
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import EmailVerificationState, OrganizationRole, OrganizationType, User
from backend.app.notification_policy import utc_today
from backend.app.organization_services import accept_invitation, change_member, create_invitation
from backend.app.reminder_scheduler import evaluate_reminders
from backend.app.security import AuthenticatedPrincipal, hash_password


def ok(response, status=200):
    assert response.status_code == status, response.text
    return response.json() if response.content else None


def run_journey(session, monkeypatch, tmp_path, mode):
    leader, project, _, _ = _tasks(
        session, OrganizationType.CORPORATE if mode == "corporate" else None
    )
    leader.email = leader.email.replace("@example.test", "@example.com")
    password = secrets.token_urlsafe(24)
    contributor, reviewer, outsider = [
        User(
            email=f"stg7-{secrets.token_hex(6)}@example.com",
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
            password_hash=hash_password(password),
        )
        for _ in range(3)
    ]
    session.add_all((contributor, reviewer, outsider))
    session.commit()
    pid, org = project.id, project.organization_id
    owner = AuthenticatedPrincipal(leader.id, leader.auth_version)
    if org:
        for member in (contributor, reviewer, outsider):
            delivery = TestCaptureAdapter()
            create_invitation(session, org, owner, member.email, "stage7-acceptance", delivery)
            accept_invitation(
                session,
                delivery.messages[0].token,
                AuthenticatedPrincipal(member.id, member.auth_version),
            )
        change_member(session, org, outsider.id, owner, "role", OrganizationRole.ADMIN)
    manager = _client(session, monkeypatch, leader)
    assignee = _client(session, monkeypatch, contributor)
    mentor = _client(session, monkeypatch, reviewer)
    denied = _client(session, monkeypatch, outsider)
    root = f"/api/v1/projects/{pid}"
    for account, role in ((contributor, "student"), (reviewer, "faculty_mentor")):
        ok(
            manager.post(f"{root}/memberships", json={"user_id": str(account.id), "role": role}),
            201,
        )
    today = session.exec(select(utc_today())).one()
    milestone = ok(
        manager.post(
            f"{root}/milestones",
            json={
                "name": "Field record handover",
                "target_date": (today - timedelta(days=7)).isoformat(),
            },
        ),
        201,
    )
    milestone_id = milestone["id"]
    title = "Survey field record"
    created = ok(
        manager.post(
            f"{root}/tasks",
            json={
                "title": title,
                "assignee_user_id": str(contributor.id),
                "milestone_id": milestone_id,
                "due_date": today.isoformat(),
                "priority": "high",
            },
        ),
        201,
    )
    task_id = created["id"]
    task = f"{root}/tasks/{task_id}"
    ok(mentor.post(f"{task}/watch"), 204)
    ok(
        assignee.post(
            f"{task}/comments",
            json={
                "body": "Field verification is ready",
                "mention_user_ids": [str(reviewer.id)],
            },
        ),
        201,
    )
    ok(assignee.patch(task, json={"status": "in_progress"}))
    engine = session.get_bind()
    session.rollback()
    assert evaluate_reminders(engine) == {"tasks": 1, "milestones": 1}
    assert evaluate_reminders(engine) == {"tasks": 0, "milestones": 0}
    drain(session)
    assert len(inbox(assignee, "project_member_added")) == 1
    assigned = inbox(assignee, "task_assigned")
    assert [row["task_id"] for row in assigned] == [task_id]
    assert assigned[0]["project_type"] == mode
    assert [row["task_id"] for row in inbox(mentor, "comment_mentioned")] == [task_id]
    assert [row["task_id"] for row in inbox(mentor, "watched_task_status")] == [task_id]
    assert [row["milestone_id"] for row in inbox(mentor, "milestone_escalated")] == [milestone_id]
    assert inbox(assignee, "milestone_escalated") == []
    assert inbox(denied, "milestone_escalated") == []
    assert inbox(denied, "task_assigned") == []
    notice = inbox(assignee, "task_due_soon")[0]
    assert notice["deadline_on"] == today.isoformat()
    before = ok(assignee.get("/api/v1/notifications/unread-count"))["unread"]
    ok(assignee.post(f"/api/v1/notifications/{notice['id']}/read"), 204)
    assert inbox(assignee, "task_due_soon")[0]["read_at"] is not None
    assert ok(assignee.get("/api/v1/notifications/unread-count"))["unread"] == before - 1

    with TemporaryDirectory(prefix="stage7-accepted-evidence-", dir=tmp_path) as directory:
        storage = Path(directory)
        _test_storage(session, storage)
        settings = routes.get_settings().model_copy(update={"evidence_storage_root": storage})
        with monkeypatch.context() as patch:
            patch.setattr(routes, "get_settings", lambda: settings)
            evidence = ok(
                assignee.post(
                    f"{task}/submissions",
                    files=_multipart("Verified field observations"),
                ),
                201,
            )
        assert not any((storage / ".staging").iterdir())
    assert not storage.exists()
    submission = evidence["id"]
    drain(session)
    assert [row["submission_id"] for row in inbox(mentor, "evidence_submitted")] == [submission]
    assert ok(mentor.get(f"{root}/dashboard"))["pending_count"] == 1
    ok(mentor.post(f"{root}/submissions/{submission}/reviews", json={"decision": "approved"}), 201)
    drain(session)
    assert [row["submission_id"] for row in inbox(assignee, "evidence_approved")] == [submission]
    assert inbox(mentor, "evidence_submitted") == []
    assert ok(mentor.get(f"{root}/dashboard"))["pending_count"] == 0
    assert ok(assignee.get(f"{root}/dashboard"))["metrics"]["completed"] == 0

    ok(assignee.patch(task, json={"status": "completed"}))
    ok(manager.patch(f"{root}/milestones/{milestone_id}", json={"status": "completed"}))
    drain(session)
    assert ok(assignee.get(f"{root}/dashboard"))["metrics"]["completed"] == 1
    assert inbox(assignee, "task_due_soon") == []
    assert [row["milestone_id"] for row in inbox(mentor, "milestone_completed")] == [milestone_id]
    ok(assignee.patch(task, json={"status": "in_progress"}))
    overdue = (today - timedelta(days=1)).isoformat()
    ok(manager.patch(task, json={"due_date": overdue}))
    session.rollback()
    evaluate_reminders(engine)
    drain(session)
    assert inbox(assignee, "task_due_soon") == []
    assert [row["deadline_on"] for row in inbox(assignee, "task_overdue")] == [overdue]
    metrics = ok(assignee.get(f"{root}/dashboard"))["metrics"]
    assert (metrics["total"], metrics["completed"], metrics["overdue"]) == (1, 0, 1)
    progress = ok(assignee.post(f"{root}/reports/progress/preview", json={}))
    assert progress["rows"][0] == [1, 0, 1, 0, 0, 1, 0]
    filters = {"status": "in_progress", "priority": "high"}
    preview = ok(assignee.post(f"{root}/reports/tasks/preview", json=filters))
    assert [row[0] for row in preview["rows"]] == [title]
    assert preview["rows"][0][-1] == overdue
    data = {}
    for format in ("csv", "xlsx", "pdf"):
        response = assignee.post(f"{root}/reports/tasks/export/{format}", json=filters)
        assert response.status_code == 200
        data[format] = response.content
        excluded = denied.post(f"{root}/reports/tasks/export/{format}", json=filters)
        assert excluded.status_code == 404 and "content-disposition" not in excluded.headers
    assert list(csv.reader(io.StringIO(data["csv"].decode("utf-8-sig"))))[1] == preview["rows"][0]
    with io.BytesIO(data["xlsx"]) as stream:
        book = load_workbook(stream)
        assert book["Records"]["A2"].value == title
        assert book["Records"]["E2"].value.date().isoformat() == overdue
        book.close()
    assert title in PdfReader(io.BytesIO(data["pdf"])).pages[0].extract_text()
    assert denied.get(f"{root}/dashboard").status_code == 404
    assert denied.post(f"{root}/reports/tasks/preview", json={}).status_code == 404
    if org:
        directory = ok(denied.post(f"/api/v1/organizations/{org}/reports/preview"))
        assert directory["rows"][0][1] == 4
        assert title not in str(directory) and str(pid) not in str(directory)
    history = ok(manager.post(f"{root}/reports/membership/preview", json={}))
    labels = (
        {"Project Manager", "Supervisor", "Employee"}
        if org
        else {"Project Leader", "Faculty Mentor", "Student"}
    )
    assert {row[1] for row in history["rows"]} == labels

    return {
        "scenario": "stage7integrated",
        "email": contributor.email,
        "outsider_email": outsider.email,
        "password": password,
        "project": str(pid),
        "report_path": f"/reports/{pid}",
        "task_path": f"/projects/{pid}/tasks/{task_id}",
        "task_title": title,
        "role": "Employee" if org else "Student",
        "leader_role": "Project Manager" if org else "Project Leader",
    }, (manager, mentor, reviewer, root, milestone_id)


@pytest.mark.parametrize("mode", ["academic", "corporate"])
def test_stage7_integrated_authorization(session, monkeypatch, tmp_path, mode):
    _, (manager, mentor, reviewer, root, milestone_id) = run_journey(
        session, monkeypatch, tmp_path, mode
    )
    archived_notice = inbox(mentor, "milestone_completed")[0]
    ok(manager.patch(f"{root}/members/{reviewer.id}/role", json={"role": "student"}))
    drain(session)
    assert len(inbox(mentor, "project_role_changed")) == 1
    assert inbox(mentor, "milestone_completed") == []
    ok(manager.delete(f"{root}/members/{reviewer.id}"), 204)
    assert mentor.get(f"{root}/dashboard").status_code == 404
    assert mentor.post(f"{root}/reports/tasks/preview", json={}).status_code == 404
    assert mentor.post(f"/api/v1/notifications/{archived_notice['id']}/read").status_code == 404
    ok(
        manager.post(
            f"{root}/memberships",
            json={
                "user_id": str(reviewer.id),
                "role": "faculty_mentor",
            },
        ),
        201,
    )
    drain(session)
    assert inbox(mentor, "milestone_completed") == []
    assert inbox(mentor, "comment_mentioned") == []
    assert inbox(mentor, "watched_task_status") == []
    ok(manager.post(f"{root}/milestones/{milestone_id}/archive"))
    ok(manager.post(f"{root}/archive"))
    assert ok(mentor.get(f"{root}/dashboard"))["metrics"]["overdue"] == 0
    assert ok(mentor.post(f"{root}/reports/deadlines/preview", json={}))["rows"] == []
    history = ok(mentor.post(f"{root}/reports/milestones/preview", json={"archived": True}))
    assert history["rows"][0][0] == "Field record handover"
