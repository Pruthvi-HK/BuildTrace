from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlmodel import Session, select

from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EvidenceFile,
    EvidenceReview,
    EvidenceScanStatus,
    EvidenceSubmissionStatus,
    ProjectRole,
    TaskStatus,
    User,
)
from backend.app.schemas import EvidenceReviewCreate
from backend.app.security import create_access_token
from backend.app.services import archive_project, remove_project_member
from tests.test_stage5_review_services import _create_submission, _review_fixture


@pytest.fixture(autouse=True)
def clear_dependency_overrides():
    yield
    app.dependency_overrides.clear()


def _client(session: Session) -> TestClient:
    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    return TestClient(app)


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id)}"}


@pytest.mark.parametrize(
    ("decision", "feedback"),
    [
        ("approved", None),
        ("changes_requested", "  add more detail  "),
        ("rejected", "not sufficient"),
    ],
)
def test_create_review_http_contract_and_evidence_projection(session, decision, feedback):
    users, project, task, submission, milestone = _review_fixture(session, "http-create")
    reviewer = users[ProjectRole.FACULTY_MENTOR]
    body = {"decision": decision}
    if feedback is not None:
        body["feedback"] = feedback

    response = _client(session).post(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(reviewer),
        json=body,
    )

    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload == {
        "id": payload["id"],
        "project_id": str(project.id),
        "submission_id": str(submission.id),
        "reviewer_user_id": str(reviewer.id),
        "decision": decision,
        "feedback": EvidenceReviewCreate(decision=decision, feedback=feedback).feedback,
        "created_at": payload["created_at"],
        "review_status": decision,
    }
    assert set(payload) == {
        "id",
        "project_id",
        "submission_id",
        "reviewer_user_id",
        "decision",
        "feedback",
        "created_at",
        "review_status",
    }
    assert "storage_key" not in payload and "email" not in payload
    review = session.exec(select(EvidenceReview)).one()
    session.refresh(submission)
    session.refresh(task)
    session.refresh(milestone)
    assert str(review.decision) == decision
    assert submission.status == EvidenceSubmissionStatus.SUBMITTED
    assert task.status == TaskStatus.TODO

    evidence = _client(session).get(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(users[ProjectRole.LEADER]),
    )
    assert evidence.status_code == 200
    assert evidence.json()["items"][0]["review_status"] == decision
    assert evidence.json()["items"][0]["status"] == "submitted"
    detail = _client(session).get(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}",
        headers=_auth(users[ProjectRole.LEADER]),
    )
    assert detail.status_code == 200
    assert detail.json()["review_status"] == decision


def test_review_creation_openapi_and_history_contract_are_unchanged(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "openapi")
    client = _client(session)
    schema = client.get("/openapi.json").json()
    path = "/api/v1/projects/{project_id}/submissions/{submission_id}/reviews"
    operation = schema["paths"][path]["post"]
    assert operation["responses"]["201"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "/EvidenceReviewCreatedRead"
    )
    created_schema = schema["components"]["schemas"]["EvidenceReviewCreatedRead"]
    assert "review_status" in created_schema["required"]
    status_ref = created_schema["properties"]["review_status"]["$ref"].split("/")[-1]
    assert schema["components"]["schemas"][status_ref]["enum"] == [
        "approved",
        "changes_requested",
        "rejected",
    ]
    history_get = schema["paths"][path]["get"]
    assert history_get["responses"]["200"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("/EvidenceReviewHistoryRead")
    post = client.post(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(users[ProjectRole.LEADER]),
        json={"decision": "approved"},
    )
    assert post.status_code == 201
    history = client.get(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(users[ProjectRole.STUDENT]),
    )
    assert history.status_code == 200
    assert set(history.json()) == {"submission_id", "items"}
    assert set(history.json()["items"][0]) == {
        "id",
        "project_id",
        "submission_id",
        "reviewer_user_id",
        "decision",
        "feedback",
        "created_at",
    }
    assert "review_status" not in history.json()["items"][0]


def test_review_creation_rejects_unauthorized_and_invalid_requests(session):
    users, project, task, submission, _milestone = _review_fixture(session, "denials")
    client = _client(session)
    url = f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews"
    assert client.post(url, json={"decision": "approved"}).status_code == 401
    assert (
        client.post(
            url, headers=_auth(users[ProjectRole.STUDENT]), json={"decision": "approved"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            url,
            headers=_auth(users[ProjectRole.STUDENT]),
            json={"decision": "approved", "extra": 1},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/projects/{project.id}/submissions/not-a-uuid/reviews",
            headers=_auth(users[ProjectRole.LEADER]),
            json={"decision": "approved"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            url,
            headers=_auth(users[ProjectRole.LEADER]),
            json={
                "decision": "approved",
                "reviewer_user_id": str(users[ProjectRole.LEADER].id),
            },
        ).status_code
        == 422
    )

    own = _create_submission(session, project, task, users[ProjectRole.LEADER])
    assert (
        client.post(
            f"/api/v1/projects/{project.id}/submissions/{own.id}/reviews",
            headers=_auth(users[ProjectRole.LEADER]),
            json={"decision": "approved"},
        ).status_code
        == 403
    )
    absent = uuid4()
    assert (
        client.post(
            f"/api/v1/projects/{project.id}/submissions/{absent}/reviews",
            headers=_auth(users[ProjectRole.LEADER]),
            json={"decision": "approved"},
        ).status_code
        == 404
    )
    first = client.post(
        url, headers=_auth(users[ProjectRole.LEADER]), json={"decision": "approved"}
    )
    assert first.status_code == 201
    duplicate = client.post(
        url,
        headers=_auth(users[ProjectRole.FACULTY_MENTOR]),
        json={"decision": "rejected", "feedback": "no"},
    )
    assert duplicate.status_code == 409
    assert session.exec(select(EvidenceReview)).all().__len__() == 1


def test_review_timeout_response_is_retryable_and_sanitized(session, monkeypatch):
    from backend.app import routes
    from backend.app.services import EvidenceUnavailableError

    users, project, _task, submission, _milestone = _review_fixture(session, "timeout-http")

    def timeout(*_args, **_kwargs):
        raise EvidenceUnavailableError("Evidence service is temporarily busy; retry the request")

    monkeypatch.setattr(routes, "create_evidence_review", timeout)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(users[ProjectRole.LEADER]),
        json={"decision": "approved"},
    )
    assert response.status_code == 503
    assert response.json() == {"detail": "Evidence service is temporarily busy; retry the request"}
    assert session.exec(select(EvidenceReview)).all() == []


def test_review_creation_failure_does_not_return_success_or_persist_review(session, monkeypatch):
    from backend.app import routes
    from backend.app.services import EvidencePersistenceError

    users, project, _task, submission, _milestone = _review_fixture(session, "persist-failure-http")

    def fail_commit(*_args, **_kwargs):
        raise EvidencePersistenceError()

    monkeypatch.setattr(routes, "create_evidence_review", fail_commit)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(users[ProjectRole.LEADER]),
        json={"decision": "approved"},
    )
    assert response.status_code == 500
    assert session.exec(select(EvidenceReview)).all() == []


def test_review_routes_hide_foreign_resources_and_reject_inactive_accounts(session):
    users_a, project_a, _task_a, submission_a, _milestone_a = _review_fixture(session, "scope-a")
    users_b, project_b, _task_b, _submission_b, _milestone_b = _review_fixture(session, "scope-b")
    client = _client(session)
    foreign_url = f"/api/v1/projects/{project_b.id}/submissions/{submission_a.id}/reviews"
    assert (
        client.post(
            foreign_url,
            headers=_auth(users_b[ProjectRole.LEADER]),
            json={"decision": "approved"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/projects/{project_b.id}/submissions/{submission_a.id}/reviews",
            headers=_auth(users_b[ProjectRole.LEADER]),
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/projects/{project_b.id}/review-queue?task_id={_task_a.id}",
            headers=_auth(users_b[ProjectRole.LEADER]),
        ).status_code
        == 404
    )
    outsider = User(email=f"stage5-outsider-{uuid4()}@example.edu", password_hash="unused")
    session.add(outsider)
    session.commit()
    assert (
        client.get(
            f"/api/v1/projects/{project_a.id}/review-queue", headers=_auth(outsider)
        ).status_code
        == 404
    )
    inactive = users_a[ProjectRole.LEADER]
    inactive.is_active = False
    session.add(inactive)
    session.commit()
    assert (
        client.post(
            f"/api/v1/projects/{project_a.id}/submissions/{submission_a.id}/reviews",
            headers=_auth(inactive),
            json={"decision": "approved"},
        ).status_code
        == 401
    )


def test_review_access_archival_and_historical_student_access(session):
    users, project, task, submission, _milestone = _review_fixture(session, "history")
    client = _client(session)
    post = client.post(
        f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
        headers=_auth(users[ProjectRole.FACULTY_MENTOR]),
        json={"decision": "approved"},
    )
    assert post.status_code == 201
    task.assignee_user_id = users[ProjectRole.LEADER].id
    session.add(task)
    session.commit()
    history_url = f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews"
    assert client.get(history_url, headers=_auth(users[ProjectRole.STUDENT])).status_code == 200
    assert (
        client.get(history_url, headers=_auth(users[ProjectRole.FACULTY_MENTOR])).status_code == 200
    )
    remove_project_member(
        session, users[ProjectRole.LEADER].id, project.id, users[ProjectRole.STUDENT].id
    )
    assert client.get(history_url, headers=_auth(users[ProjectRole.STUDENT])).status_code == 404
    remove_project_member(
        session,
        users[ProjectRole.LEADER].id,
        project.id,
        users[ProjectRole.FACULTY_MENTOR].id,
    )
    leader_history = client.get(history_url, headers=_auth(users[ProjectRole.LEADER]))
    assert leader_history.status_code == 200
    assert leader_history.json()["items"][0]["reviewer_user_id"] == str(
        users[ProjectRole.FACULTY_MENTOR].id
    )


def test_review_queue_filters_paginates_and_hides_cross_project_task(session):
    users, project, task, first, _milestone = _review_fixture(session, "queue")
    second = _create_submission(session, project, task, users[ProjectRole.STUDENT])
    own = _create_submission(session, project, task, users[ProjectRole.LEADER])
    client = _client(session)
    url = f"/api/v1/projects/{project.id}/review-queue"
    response = client.get(url, headers=_auth(users[ProjectRole.LEADER]))
    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert [i["submission_id"] for i in response.json()["items"]] == [
        str(first.id),
        str(second.id),
        str(own.id),
    ]
    assert response.json()["limit"] == 50 and response.json()["offset"] == 0
    maximum_page = client.get(url + "?limit=100", headers=_auth(users[ProjectRole.LEADER]))
    assert maximum_page.status_code == 200 and maximum_page.json()["limit"] == 100
    assert (
        client.get(url + "?limit=101", headers=_auth(users[ProjectRole.LEADER])).status_code == 422
    )
    assert (
        client.get(url + "?offset=-1", headers=_auth(users[ProjectRole.LEADER])).status_code == 422
    )
    assert (
        client.get(
            url + f"?task_id={uuid4()}", headers=_auth(users[ProjectRole.LEADER])
        ).status_code
        == 404
    )
    assert client.get(url, headers=_auth(users[ProjectRole.STUDENT])).status_code == 403
    assert (
        client.get(url + "?offset=20", headers=_auth(users[ProjectRole.LEADER])).json()["total"]
        == 3
    )
    filtered = client.get(url + f"?task_id={task.id}", headers=_auth(users[ProjectRole.LEADER]))
    assert filtered.status_code == 200 and filtered.json()["total"] == 3

    client.post(
        f"/api/v1/projects/{project.id}/submissions/{first.id}/reviews",
        headers=_auth(users[ProjectRole.LEADER]),
        json={"decision": "approved"},
    )
    remaining = client.get(url, headers=_auth(users[ProjectRole.FACULTY_MENTOR])).json()
    assert remaining["total"] == 2
    assert [item["submission_id"] for item in remaining["items"]] == [str(second.id), str(own.id)]


def test_review_queue_includes_complete_attachment_metadata(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "queue-file")
    session.add(
        EvidenceFile(
            submission_id=submission.id,
            storage_key=uuid4(),
            original_filename="notes.txt",
            media_type="text/plain",
            byte_size=12,
            sha256="a" * 64,
            scan_status=EvidenceScanStatus.NOT_SCANNED,
        )
    )
    session.commit()
    result = _client(session).get(
        f"/api/v1/projects/{project.id}/review-queue",
        headers=_auth(users[ProjectRole.LEADER]),
    )
    assert result.status_code == 200
    file_data = result.json()["items"][0]["files"][0]
    assert file_data["original_filename"] == "notes.txt"
    assert file_data["media_type"] == "text/plain"
    assert file_data["byte_size"] == 12
    assert file_data["sha256"] == "a" * 64
    assert "storage_key" not in file_data


def test_review_creation_has_no_post_commit_database_query(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "snapshot-http")
    sql_count = 0
    count_at_commit = []

    def before_execute(*_args):
        nonlocal sql_count
        sql_count += 1

    def after_commit(_session):
        count_at_commit.append(sql_count)

    event.listen(test_engine, "before_cursor_execute", before_execute)
    event.listen(Session, "after_commit", after_commit)
    try:
        response = _client(session).post(
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            headers=_auth(users[ProjectRole.LEADER]),
            json={"decision": "approved"},
        )
        assert response.status_code == 201
        assert count_at_commit
        assert sql_count == count_at_commit[-1]
    finally:
        event.remove(test_engine, "before_cursor_execute", before_execute)
        event.remove(Session, "after_commit", after_commit)


def test_archived_projects_allow_history_and_queue_reads_but_not_reviews(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "archive-http")
    archive_project(session, users[ProjectRole.LEADER].id, project.id)
    client = _client(session)
    headers = _auth(users[ProjectRole.FACULTY_MENTOR])
    assert (
        client.get(f"/api/v1/projects/{project.id}/review-queue", headers=headers).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            headers=headers,
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            headers=headers,
            json={"decision": "approved"},
        ).status_code
        == 409
    )

    # In the opposite serialization order, the committed immutable review stays
    # readable after project archival.
    next_users, next_project, _next_task, next_submission, _next_milestone = (
        _review_fixture(session, "review-before-archive")
    )
    created = client.post(
        f"/api/v1/projects/{next_project.id}/submissions/{next_submission.id}/reviews",
        headers=_auth(next_users[ProjectRole.LEADER]),
        json={"decision": "approved"},
    )
    assert created.status_code == 201
    archive_project(session, next_users[ProjectRole.LEADER].id, next_project.id)
    history = client.get(
        f"/api/v1/projects/{next_project.id}/submissions/{next_submission.id}/reviews",
        headers=_auth(next_users[ProjectRole.FACULTY_MENTOR]),
    )
    assert history.status_code == 200 and len(history.json()["items"]) == 1

