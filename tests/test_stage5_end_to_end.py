from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from backend.app.dependencies import get_session
from backend.app.email_delivery import decrypt_delivery
from backend.app.main import app
from backend.app.models import (
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    EvidenceReview,
    EvidenceStorageIdentity,
    EvidenceSubmission,
    EvidenceSubmissionStatus,
    Milestone,
    MilestoneStatus,
    ProjectRole,
    SecurityEmailOutbox,
    Task,
    TaskStatus,
)
from backend.app.storage import PrivateEvidenceStorage
from tests.test_stage4_api import _multipart, _settings


@pytest.fixture(autouse=True)
def clear_dependency_overrides():
    yield
    app.dependency_overrides.clear()


def test_end_to_end_submission_review_resubmission_and_archive(
    session, test_engine, tmp_path, monkeypatch
):
    import backend.app.routes as routes

    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    identity = session.get(EvidenceStorageIdentity, 1)
    if identity is None:
        identity = EvidenceStorageIdentity(identity=uuid4())
        session.add(identity)
        session.commit()
    PrivateEvidenceStorage.initialize_root(tmp_path / "private", identity.identity)

    def session_override():
        with Session(test_engine) as request_session:
            yield request_session

    app.dependency_overrides[get_session] = session_override
    client = TestClient(app, raise_server_exceptions=False)

    password = "BuildTrace-test-password-14!"
    registered = {}
    tokens = {}
    for role in ("leader", "mentor", "student_a", "student_b"):
        email = f"stage5-e2e-{role}-{uuid4().hex}@example.edu"
        response = client.post("/api/v1/auth/register", json={"email": email, "password": password})
        assert response.status_code == 201, response.text
        registered[role] = response.json()
        account_id = response.json()["id"]
        pending = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == account_id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == pending.id)
        ).one()
        claim_token = decrypt_delivery(session, outbox, pending).token
        claimed = client.post(
            "/api/v1/auth/email-claims",
            json={"token": claim_token, "new_password": password},
        )
        assert claimed.status_code == 204, claimed.text
        login = client.post("/api/v1/auth/login", data={"username": email, "password": password})
        assert login.status_code == 200, login.text
        tokens[role] = {"Authorization": f"Bearer {login.json()['access_token']}"}

    project_response = client.post(
        "/api/v1/projects",
        headers=tokens["leader"],
        json={"name": "Stage 5 end-to-end project"},
    )
    assert project_response.status_code == 201, project_response.text
    project_id = project_response.json()["id"]
    for role, membership_role in (
        ("mentor", ProjectRole.FACULTY_MENTOR.value),
        ("student_a", ProjectRole.STUDENT.value),
        ("student_b", ProjectRole.STUDENT.value),
    ):
        added = client.post(
            f"/api/v1/projects/{project_id}/memberships",
            headers=tokens["leader"],
            json={"user_id": registered[role]["id"], "role": membership_role},
        )
        assert added.status_code == 201, added.text

    milestone_response = client.post(
        f"/api/v1/projects/{project_id}/milestones",
        headers=tokens["leader"],
        json={"name": "Evidence milestone"},
    )
    assert milestone_response.status_code == 201, milestone_response.text
    milestone_id = milestone_response.json()["id"]
    started_milestone = client.patch(
        f"/api/v1/projects/{project_id}/milestones/{milestone_id}",
        headers=tokens["leader"],
        json={"status": MilestoneStatus.IN_PROGRESS.value},
    )
    assert started_milestone.status_code == 200, started_milestone.text
    task_response = client.post(
        f"/api/v1/projects/{project_id}/tasks",
        headers=tokens["leader"],
        json={
            "title": "Build and verify component",
            "milestone_id": milestone_id,
            "assignee_user_id": registered["student_a"]["id"],
        },
    )
    assert task_response.status_code == 201, task_response.text
    task_id = task_response.json()["id"]

    submissions_url = f"/api/v1/projects/{project_id}/tasks/{task_id}/submissions"
    first_response = client.post(
        submissions_url,
        headers=tokens["student_a"],
        files=_multipart("  First attempt  ", b"first private attachment"),
    )
    assert first_response.status_code == 201, first_response.text
    first = first_response.json()
    first_id = first["id"]
    assert first["explanation"] == "First attempt"
    assert first["status"] == first["review_status"] == "submitted"
    assert first["files"][0]["scan_status"] == "not_scanned"
    assert "storage_key" not in first["files"][0]

    queue_url = f"/api/v1/projects/{project_id}/review-queue"
    initial_queue = client.get(queue_url, headers=tokens["mentor"])
    assert initial_queue.status_code == 200
    assert initial_queue.json()["total"] == 1
    assert initial_queue.json()["items"][0]["submission_id"] == first_id
    review_url = f"/api/v1/projects/{project_id}/submissions/{first_id}/reviews"
    assert client.get(queue_url, headers=tokens["student_a"]).status_code == 403
    assert (
        client.post(
            review_url,
            headers=tokens["student_a"],
            json={"decision": "approved"},
        ).status_code
        == 403
    )

    changes_requested = client.post(
        review_url,
        headers=tokens["mentor"],
        json={"decision": "changes_requested", "feedback": "  Add test results  "},
    )
    assert changes_requested.status_code == 201, changes_requested.text
    first_review_snapshot = changes_requested.json()
    assert first_review_snapshot["decision"] == "changes_requested"
    assert first_review_snapshot["feedback"] == "Add test results"
    assert first_review_snapshot["review_status"] == "changes_requested"
    assert "storage_key" not in first_review_snapshot

    reassign = client.patch(
        f"/api/v1/projects/{project_id}/tasks/{task_id}",
        headers=tokens["leader"],
        json={"assignee_user_id": registered["student_b"]["id"]},
    )
    assert reassign.status_code == 200, reassign.text
    first_history_as_submitter = client.get(
        f"/api/v1/projects/{project_id}/submissions/{first_id}",
        headers=tokens["student_a"],
    )
    assert first_history_as_submitter.status_code == 200
    assert first_history_as_submitter.json()["review_status"] == "changes_requested"
    assert (
        client.get(
            f"/api/v1/projects/{project_id}/submissions/{first_id}",
            headers=tokens["student_b"],
        ).status_code
        == 404
    )
    assert (
        client.post(
            submissions_url,
            headers=tokens["student_a"],
            files=_multipart("No longer assigned"),
        ).status_code
        == 404
    )

    second_response = client.post(
        submissions_url,
        headers=tokens["student_b"],
        files=_multipart("Second independent attempt", b"second private attachment"),
    )
    assert second_response.status_code == 201, second_response.text
    second = second_response.json()
    second_id = second["id"]
    assert second_id != first_id
    assert second["status"] == second["review_status"] == "submitted"
    pending = client.get(queue_url, headers=tokens["leader"])
    assert pending.status_code == 200
    assert pending.json()["total"] == 1
    assert pending.json()["items"][0]["submission_id"] == second_id

    approved = client.post(
        f"/api/v1/projects/{project_id}/submissions/{second_id}/reviews",
        headers=tokens["leader"],
        json={"decision": "approved"},
    )
    assert approved.status_code == 201, approved.text
    assert approved.json()["review_status"] == "approved"
    assert approved.json()["feedback"] is None
    first_history = client.get(review_url, headers=tokens["leader"])
    assert first_history.status_code == 200
    assert first_history.json()["items"][0] == {
        key: first_review_snapshot[key]
        for key in (
            "id",
            "project_id",
            "submission_id",
            "reviewer_user_id",
            "decision",
            "feedback",
            "created_at",
        )
    }
    second_history = client.get(
        f"/api/v1/projects/{project_id}/submissions/{second_id}/reviews",
        headers=tokens["student_b"],
    )
    assert second_history.status_code == 200
    assert second_history.json()["items"][0]["decision"] == "approved"

    third_response = client.post(
        submissions_url,
        headers=tokens["student_b"],
        files=_multipart("Third attempt for rejection", b"third attachment"),
    )
    assert third_response.status_code == 201, third_response.text
    third_id = third_response.json()["id"]
    rejected = client.post(
        f"/api/v1/projects/{project_id}/submissions/{third_id}/reviews",
        headers=tokens["leader"],
        json={"decision": "rejected", "feedback": "Insufficient verification"},
    )
    assert rejected.status_code == 201, rejected.text
    assert rejected.json()["review_status"] == "rejected"

    # Remove the reviewer of the first attempt. Current access is revoked, but
    # the historical reviewer UUID and review snapshot remain available to members.
    removed = client.delete(
        f"/api/v1/projects/{project_id}/members/{registered['mentor']['id']}",
        headers=tokens["leader"],
    )
    assert removed.status_code == 204
    assert client.get(review_url, headers=tokens["mentor"]).status_code == 404
    preserved_history = client.get(review_url, headers=tokens["leader"])
    assert preserved_history.status_code == 200
    assert preserved_history.json()["items"][0]["reviewer_user_id"] == registered["mentor"]["id"]
    assert preserved_history.json()["items"][0]["decision"] == "changes_requested"
    assert (
        client.get(
            f"/api/v1/projects/{project_id}/submissions/{first_id}/files/"
            f"{first['files'][0]['id']}/download",
            headers=tokens["mentor"],
        ).status_code
        == 404
    )

    fourth_response = client.post(
        submissions_url,
        headers=tokens["student_b"],
        files=_multipart("Pending before archive"),
    )
    assert fourth_response.status_code == 201, fourth_response.text
    fourth_id = fourth_response.json()["id"]

    project_history = client.get(
        f"/api/v1/projects/{project_id}/submissions/{first_id}",
        headers=tokens["leader"],
    )
    assert project_history.status_code == 200
    assert project_history.json()["review_status"] == "changes_requested"
    project_submission_list = client.get(submissions_url, headers=tokens["leader"])
    assert project_submission_list.status_code == 200
    assert project_submission_list.json()["total"] == 4

    archived = client.post(f"/api/v1/projects/{project_id}/archive", headers=tokens["leader"])
    assert archived.status_code == 200, archived.text
    archived_history = client.get(review_url, headers=tokens["leader"])
    assert archived_history.status_code == 200
    archived_queue = client.get(queue_url, headers=tokens["leader"])
    assert archived_queue.status_code == 200
    assert archived_queue.json()["total"] == 1
    assert archived_queue.json()["items"][0]["submission_id"] == fourth_id
    assert (
        client.post(
            f"/api/v1/projects/{project_id}/submissions/{fourth_id}/reviews",
            headers=tokens["leader"],
            json={"decision": "approved"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            submissions_url,
            headers=tokens["student_b"],
            files=_multipart("Not accepted after archive"),
        ).status_code
        == 409
    )

    with Session(test_engine) as verify:
        submissions = verify.exec(
            select(EvidenceSubmission).where(EvidenceSubmission.project_id == project_id)
        ).all()
        reviews = verify.exec(
            select(EvidenceReview).where(EvidenceReview.project_id == project_id)
        ).all()
        assert len(submissions) == 4
        assert len(reviews) == 3
        assert all(item.status == EvidenceSubmissionStatus.SUBMITTED for item in submissions)
        assert {str(item.decision) for item in reviews} == {
            "changes_requested",
            "approved",
            "rejected",
        }
        current_task = verify.get(Task, task_id)
        current_milestone = verify.get(Milestone, milestone_id)
        assert current_task.status == TaskStatus.TODO
        assert current_milestone.status == MilestoneStatus.IN_PROGRESS
