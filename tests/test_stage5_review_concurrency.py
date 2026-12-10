from concurrent.futures import ThreadPoolExecutor, wait
from threading import Barrier, Event, Lock, local
from time import monotonic, sleep
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlmodel import Session, select

import backend.app.routes as routes
import backend.app.services as services
from backend.app.dependencies import get_session
from backend.app.main import app
from backend.app.models import (
    EvidenceFile,
    EvidenceReview,
    EvidenceScanStatus,
    EvidenceSubmissionStatus,
    Membership,
    Milestone,
    MilestoneStatus,
    ProjectRole,
    Task,
    TaskStatus,
    User,
)
from backend.app.security import create_access_token
from tests.test_stage5_review_services import _review_fixture


@pytest.fixture(autouse=True)
def clear_dependency_overrides():
    yield
    app.dependency_overrides.clear()


def test_concurrent_http_reviews_create_exactly_one_final_review(test_engine, session):
    users, project, task, submission, milestone = _review_fixture(session, "parallel-http")
    ids = (
        project.id,
        submission.id,
        users[ProjectRole.LEADER].id,
        users[ProjectRole.FACULTY_MENTOR].id,
        task.id,
        milestone.id,
    )

    def session_override():
        with Session(test_engine) as request_session:
            yield request_session

    app.dependency_overrides[get_session] = session_override
    barrier = Barrier(2)

    def post_review(reviewer_id, decision):
        client = TestClient(app, raise_server_exceptions=False)
        barrier.wait(timeout=5)
        response = client.post(
            f"/api/v1/projects/{ids[0]}/submissions/{ids[1]}/reviews",
            headers={"Authorization": f"Bearer {create_access_token(reviewer_id)}"},
            json={
                "decision": decision,
                **({"feedback": "not accepted"} if decision == "rejected" else {}),
            },
        )
        return response.status_code, response.json()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda args: post_review(*args),
                [
                    (ids[2], "approved"),
                    (ids[3], "rejected"),
                ],
            )
        )

    assert sorted(status for status, _ in results) == [201, 409]
    with Session(test_engine) as verify:
        reviews = verify.exec(select(EvidenceReview)).all()
        assert len(reviews) == 1
        persisted = verify.get(type(submission), ids[1])
        current_task = verify.get(Task, ids[4])
        current_milestone = verify.get(type(milestone), ids[5])
        assert persisted.status == EvidenceSubmissionStatus.SUBMITTED
        assert str(current_task.status) == "todo"
        assert str(current_milestone.status) == "in_progress"


def test_review_racing_project_archival_observes_serialized_state(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "archive-race")
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def send(method, path, actor, body=None):
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).request(
            method,
            path,
            headers={"Authorization": f"Bearer {create_access_token(actor.id)}"},
            json=body,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        review_future = executor.submit(
            send,
            "POST",
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            users[ProjectRole.FACULTY_MENTOR],
            {"decision": "approved"},
        )
        archive_future = executor.submit(
            send,
            "POST",
            f"/api/v1/projects/{project.id}/archive",
            users[ProjectRole.LEADER],
            None,
        )
        review_response, archive_response = (
            review_future.result(timeout=15),
            archive_future.result(timeout=15),
        )
    assert archive_response.status_code == 200
    assert review_response.status_code in {201, 409}
    with Session(test_engine) as verify:
        reviews = verify.exec(select(EvidenceReview)).all()
        assert len(reviews) == (1 if review_response.status_code == 201 else 0)
        if reviews:
            history = TestClient(app).get(
                f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
                headers={
                    "Authorization": f"Bearer {create_access_token(users[ProjectRole.LEADER].id)}"
                },
            )
            assert history.status_code == 200


def test_review_racing_membership_removal_never_uses_stale_membership(test_engine, session):
    users, project, task, submission, _milestone = _review_fixture(session, "member-race")
    task.assignee_user_id = users[ProjectRole.LEADER].id
    session.add(task)
    session.commit()
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def request(method, path, actor, body=None):
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).request(
            method,
            path,
            headers={"Authorization": f"Bearer {create_access_token(actor.id)}"},
            json=body,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        review = executor.submit(
            request,
            "POST",
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            users[ProjectRole.FACULTY_MENTOR],
            {"decision": "approved"},
        )
        remove = executor.submit(
            request,
            "DELETE",
            f"/api/v1/projects/{project.id}/members/{users[ProjectRole.STUDENT].id}",
            users[ProjectRole.LEADER],
            None,
        )
        review_result, remove_result = review.result(timeout=15), remove.result(timeout=15)
    assert remove_result.status_code == 204
    assert review_result.status_code in {201, 404}
    with Session(test_engine) as verify:
        assert len(verify.exec(select(EvidenceReview)).all()) == (
            1 if review_result.status_code == 201 else 0
        )


def test_review_racing_reviewer_role_change_rechecks_role(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "role-race")
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def request(method, path, actor, body=None):
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).request(
            method,
            path,
            headers={"Authorization": f"Bearer {create_access_token(actor.id)}"},
            json=body,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        review = executor.submit(
            request,
            "POST",
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            users[ProjectRole.FACULTY_MENTOR],
            {"decision": "approved"},
        )
        change = executor.submit(
            request,
            "PATCH",
            f"/api/v1/projects/{project.id}/members/{users[ProjectRole.FACULTY_MENTOR].id}/role",
            users[ProjectRole.LEADER],
            {"role": "student"},
        )
        review_result, change_result = review.result(timeout=15), change.result(timeout=15)
    assert change_result.status_code == 200
    assert review_result.status_code in {201, 403}
    with Session(test_engine) as verify:
        assert len(verify.exec(select(EvidenceReview)).all()) == (
            1 if review_result.status_code == 201 else 0
        )


def test_review_racing_leadership_transfer_rechecks_leader_role(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "leader-race")
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def request(method, path, actor, body=None):
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).request(
            method,
            path,
            headers={"Authorization": f"Bearer {create_access_token(actor.id)}"},
            json=body,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        review = executor.submit(
            request,
            "POST",
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            users[ProjectRole.LEADER],
            {"decision": "approved"},
        )
        transfer = executor.submit(
            request,
            "POST",
            f"/api/v1/projects/{project.id}/leadership-transfer",
            users[ProjectRole.LEADER],
            {"successor_user_id": str(users[ProjectRole.STUDENT].id)},
        )
        review_result = review.result(timeout=15)
        transfer_result = transfer.result(timeout=15)
    assert transfer_result.status_code == 200
    assert review_result.status_code in {201, 403}
    with Session(test_engine) as verify:
        assert len(verify.exec(select(EvidenceReview)).all()) == (
            1 if review_result.status_code == 201 else 0
        )
        leader_count = len(
            verify.exec(
                select(Membership).where(
                    Membership.project_id == project.id,
                    Membership.left_at.is_(None),
                    Membership.role == ProjectRole.LEADER,
                )
            ).all()
        )
        assert leader_count == 1


def test_review_racing_account_deactivation_rechecks_active_state(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "account-race")
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def post_review():
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).post(
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            headers={
                "Authorization": f"Bearer {create_access_token(users[ProjectRole.LEADER].id)}"
            },
            json={"decision": "approved"},
        )

    def deactivate_account():
        barrier.wait(timeout=5)
        with Session(test_engine) as independent:
            actor = independent.get(User, users[ProjectRole.LEADER].id)
            actor.is_active = False
            independent.add(actor)
            independent.commit()

    with ThreadPoolExecutor(max_workers=2) as executor:
        review = executor.submit(post_review)
        deactivation = executor.submit(deactivate_account)
        response = review.result(timeout=15)
        deactivation.result(timeout=15)
    assert response.status_code in {201, 401}
    with Session(test_engine) as verify:
        assert len(verify.exec(select(EvidenceReview)).all()) == (
            1 if response.status_code == 201 else 0
        )


def test_concurrent_queue_read_is_a_valid_snapshot_around_review(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(session, "queue-read-race")
    _install_request_sessions(test_engine)
    barrier = Barrier(2)

    def request(method, path, actor, body=None):
        barrier.wait(timeout=5)
        return TestClient(app, raise_server_exceptions=False).request(
            method,
            path,
            headers={"Authorization": f"Bearer {create_access_token(actor.id)}"},
            json=body,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        queue = executor.submit(
            request,
            "GET",
            f"/api/v1/projects/{project.id}/review-queue",
            users[ProjectRole.FACULTY_MENTOR],
        )
        review = executor.submit(
            request,
            "POST",
            f"/api/v1/projects/{project.id}/submissions/{submission.id}/reviews",
            users[ProjectRole.LEADER],
            {"decision": "approved"},
        )
        queue_response = queue.result(timeout=15)
        review_response = review.result(timeout=15)
    assert review_response.status_code == 201
    assert queue_response.status_code == 200
    page = queue_response.json()
    assert page["total"] == len(page["items"]) and page["total"] in {0, 1}
    if page["total"]:
        assert page["items"][0]["submission_id"] == str(submission.id)


def _install_request_sessions(test_engine):
    def session_override():
        with Session(test_engine) as request_session:
            yield request_session

    app.dependency_overrides[get_session] = session_override


def _install_request_sessions_with_factory(test_engine, factory):
    def session_override():
        with factory() as request_session:
            yield request_session

    app.dependency_overrides[get_session] = session_override


def _postgres_backend_pid(session):
    return session.exec(text("SELECT pg_backend_pid()")).one()[0]


def _wait_until_blocked_by(test_engine, blocker_pid, *, waiting_pid=None, timeout=5):
    """Observe a real PostgreSQL lock wait, with a bounded polling deadline."""
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        waiting_filter = " AND activity.pid = :waiting_pid" if waiting_pid is not None else ""
        with test_engine.connect() as connection:
            blocked = (
                connection.execute(
                    text(
                        "SELECT activity.pid "
                        "FROM pg_stat_activity AS activity "
                        "WHERE activity.wait_event_type = 'Lock' "
                        "AND :blocker_pid = ANY(pg_blocking_pids(activity.pid)) " + waiting_filter
                    ),
                    {
                        "blocker_pid": blocker_pid,
                        **({"waiting_pid": waiting_pid} if waiting_pid is not None else {}),
                    },
                )
                .scalars()
                .all()
            )
        if blocked:
            return blocked
        sleep(0.025)
    return []


def _finish_workers(executor, futures, timeout):
    """Collect completed workers and bound exceptional executor cleanup."""
    _done, pending = wait(futures, timeout=timeout)
    if pending:
        executor.shutdown(wait=False, cancel_futures=True)
        raise TimeoutError(f"test workers did not finish within {timeout} seconds")
    try:
        return [future.result() for future in futures]
    finally:
        executor.shutdown(wait=True, cancel_futures=True)


def _review_read_urls(project_id, task_id, submission_id):
    return {
        "queue": f"/api/v1/projects/{project_id}/review-queue",
        "history": f"/api/v1/projects/{project_id}/submissions/{submission_id}/reviews",
        "detail": f"/api/v1/projects/{project_id}/submissions/{submission_id}",
        "list": f"/api/v1/projects/{project_id}/tasks/{task_id}/submissions",
    }


@pytest.mark.parametrize(
    "read_names",
    [("queue", "history"), ("detail", "list")],
    ids=["queue-history", "evidence-projections"],
)
def test_http_reads_during_uncommitted_review_are_valid_snapshots(
    test_engine, session, monkeypatch, read_names
):
    users, project, task, submission, _milestone = _review_fixture(
        session, f"read-during-review-{read_names[0]}"
    )
    file = EvidenceFile(
        submission_id=submission.id,
        storage_key=UUID("11111111-1111-4111-8111-111111111111"),
        original_filename="proof.pdf",
        media_type="application/pdf",
        byte_size=1234,
        sha256="a" * 64,
        scan_status=EvidenceScanStatus.CLEAN,
    )
    session.add(file)
    session.commit()

    review_at_commit = Event()
    permit_commit = Event()
    review_pid = {}
    original_commit = Session.commit

    class PausingReviewSession(Session):
        def commit(self):
            if not self.info.get("review_commit_paused") and any(
                isinstance(item, EvidenceReview) for item in self.identity_map.values()
            ):
                self.info["review_commit_paused"] = True
                review_pid["pid"] = _postgres_backend_pid(self)
                review_at_commit.set()
                if not permit_commit.wait(timeout=10):
                    raise TimeoutError("test did not release the review commit gate")
            return original_commit(self)

    def request_session_factory():
        # Every HTTP request gets its own transaction. Only the review's session
        # pauses, after the real service flushed the immutable review row.
        return PausingReviewSession(test_engine)

    _install_request_sessions_with_factory(test_engine, request_session_factory)
    urls = _review_read_urls(project.id, task.id, submission.id)

    def post_review():
        return TestClient(app, raise_server_exceptions=False).post(
            urls["history"],
            headers={
                "Authorization": f"Bearer {create_access_token(users[ProjectRole.LEADER].id)}"
            },
            json={"decision": "approved"},
        )

    def get_read(name):
        path = urls[name]
        if name == "list":
            path += "?limit=50&offset=0"
        mentor_token = create_access_token(users[ProjectRole.FACULTY_MENTOR].id)
        return name, TestClient(app, raise_server_exceptions=False).get(
            path,
            headers={"Authorization": f"Bearer {mentor_token}"},
        )

    executor = ThreadPoolExecutor(max_workers=3)
    futures = []
    try:
        review_future = executor.submit(post_review)
        futures.append(review_future)
        assert review_at_commit.wait(timeout=10), "review did not reach its uncommitted state"
        reads = [executor.submit(get_read, name) for name in read_names]
        futures.extend(reads)
        blocked = _wait_until_blocked_by(test_engine, review_pid["pid"], timeout=1.5)
        assert blocked, "HTTP reads did not overlap the uncommitted review transaction"
    finally:
        permit_commit.set()
        results = _finish_workers(executor, futures, timeout=15)

    review_response = results[0]
    assert review_response.status_code == 201, review_response.text
    read_responses = dict(results[1:])
    for name, response in read_responses.items():
        assert response.status_code == 200, (name, response.text)

    queue = read_responses.get("queue")
    if queue:
        payload = queue.json()
        assert payload["total"] == len(payload["items"])
        assert payload["total"] == 0

    history = read_responses.get("history")
    if history:
        payload = history.json()
        assert payload["submission_id"] == str(submission.id)
        assert len(payload["items"]) == 1
        assert payload["items"][0]["decision"] == "approved"
        assert payload["items"][0]["reviewer_user_id"] == str(users[ProjectRole.LEADER].id)

    evidence_items = []
    detail = read_responses.get("detail")
    if detail:
        evidence_items.append(detail.json())
    listing = read_responses.get("list")
    if listing:
        page = listing.json()
        assert page["total"] == len(page["items"]) == 1
        evidence_items.extend(page["items"])
    for evidence in evidence_items:
        assert evidence["review_status"] == "approved"
        assert evidence["status"] == "submitted"
        assert len(evidence["files"]) == 1
        file_payload = evidence["files"][0]
        assert file_payload["id"] == str(file.id)
        assert file_payload["original_filename"] == "proof.pdf"
        assert file_payload["byte_size"] == 1234
        assert "storage_key" not in file_payload
        assert "email" not in evidence and "storage_key" not in evidence

    with Session(test_engine) as verify:
        assert len(verify.exec(select(EvidenceReview)).all()) == 1
        assert (
            verify.get(type(submission), submission.id).status == EvidenceSubmissionStatus.SUBMITTED
        )


def test_review_http_uses_real_postgres_lock_timeout_and_can_retry(test_engine, session):
    users, project, task, submission, milestone = _review_fixture(
        session, "real-review-lock-timeout"
    )
    reviewer_id = users[ProjectRole.LEADER].id
    project_id = project.id
    submission_id = submission.id
    task_id = task.id
    milestone_id = milestone.id
    blocker = Session(test_engine)
    blocker_pid = None
    executor = ThreadPoolExecutor(max_workers=1)
    future = None
    listener_installed = False
    timeout_sqlstates = []

    def capture_database_error(context):
        sqlstate = getattr(context.original_exception, "sqlstate", None)
        if sqlstate is not None:
            timeout_sqlstates.append(sqlstate)

    try:
        blocker.exec(
            select(type(project)).where(type(project).id == project_id).with_for_update()
        ).one()
        blocker_pid = _postgres_backend_pid(blocker)
        _install_request_sessions(test_engine)
        event.listen(test_engine, "handle_error", capture_database_error)
        listener_installed = True

        def post_review():
            return TestClient(app, raise_server_exceptions=False).post(
                f"/api/v1/projects/{project_id}/submissions/{submission_id}/reviews",
                headers={"Authorization": f"Bearer {create_access_token(reviewer_id)}"},
                json={"decision": "approved"},
            )

        future = executor.submit(post_review)
        assert _wait_until_blocked_by(test_engine, blocker_pid, timeout=2.0), (
            "review request never entered a PostgreSQL lock wait"
        )
        response = future.result(timeout=12)
        assert response.status_code == 503, response.text
        body = response.json()
        assert body["detail"] == "Evidence service is temporarily busy; retry the request"
        for secret in ("SELECT", "lock_timeout", "buildtrace_test", "password", "psycopg"):
            assert secret.lower() not in response.text.lower()
        # The blocking transaction remained open through the actual server timeout.
        assert blocker.in_transaction()
    finally:
        blocker.rollback()
        blocker.close()
        try:
            if future is not None:
                _finish_workers(executor, [future], timeout=12)
            else:
                executor.shutdown(wait=False, cancel_futures=True)
        finally:
            if listener_installed:
                event.remove(test_engine, "handle_error", capture_database_error)

    assert "55P03" in timeout_sqlstates, (
        f"expected PostgreSQL lock_timeout SQLSTATE 55P03, observed {timeout_sqlstates}"
    )

    with Session(test_engine) as verify:
        assert verify.exec(select(EvidenceReview)).first() is None
        persisted = verify.get(type(submission), submission_id)
        assert persisted.status == EvidenceSubmissionStatus.SUBMITTED
        assert verify.get(Task, task_id).status == TaskStatus.TODO
        assert verify.get(Milestone, milestone_id).status == MilestoneStatus.IN_PROGRESS

    failed_projection = TestClient(app, raise_server_exceptions=False).get(
        f"/api/v1/projects/{project_id}/submissions/{submission_id}",
        headers={"Authorization": f"Bearer {create_access_token(reviewer_id)}"},
    )
    assert failed_projection.status_code == 200
    assert failed_projection.json()["review_status"] == "submitted"

    retry = TestClient(app, raise_server_exceptions=False).post(
        f"/api/v1/projects/{project_id}/submissions/{submission_id}/reviews",
        headers={"Authorization": f"Bearer {create_access_token(reviewer_id)}"},
        json={"decision": "approved"},
    )
    assert retry.status_code == 201, retry.text
    with Session(test_engine) as verify:
        reviews = verify.exec(select(EvidenceReview)).all()
        assert len(reviews) == 1
        assert str(reviews[0].decision) == "approved"
        assert (
            verify.get(type(submission), submission_id).status == EvidenceSubmissionStatus.SUBMITTED
        )


@pytest.mark.parametrize(
    ("first_operation", "second_operation", "first_status", "second_status"),
    [
        ("archive", "review", 200, 409),
        ("review", "archive", 201, 200),
    ],
    ids=["archive-first", "review-first"],
)
def test_review_and_archive_observe_both_forced_project_lock_orders(
    test_engine,
    session,
    monkeypatch,
    first_operation,
    second_operation,
    first_status,
    second_status,
):
    users, project, task, submission, milestone = _review_fixture(
        session, f"ordered-archive-{first_operation}"
    )
    project_id = project.id
    submission_id = submission.id
    leader = users[ProjectRole.LEADER]
    mentor = users[ProjectRole.FACULTY_MENTOR]
    operation_local = local()
    state_lock = Lock()
    pids = {}
    attempted = {"archive": Event(), "review": Event()}
    acquired = {"archive": Event(), "review": Event()}
    permit_first = Event()

    original_lock_project = services._lock_project
    original_archive = routes.archive_project
    original_create_review = routes.create_evidence_review

    def observed_lock_project(request_session, requested_project_id, *args, **kwargs):
        kind = getattr(operation_local, "kind", None)
        if requested_project_id == project_id and kind in pids:
            with state_lock:
                pids[kind] = _postgres_backend_pid(request_session)
            attempted[kind].set()
        result = original_lock_project(request_session, requested_project_id, *args, **kwargs)
        if requested_project_id == project_id and kind in acquired:
            acquired[kind].set()
            if kind == first_operation and not permit_first.wait(timeout=10):
                raise TimeoutError("test did not release the first project lock")
        return result

    # Keys are registered up front so instrumentation only observes these
    # two target operations; each wrapper still calls the actual production service.
    pids.update({"archive": None, "review": None})

    def call_as(kind, fn, *args):
        operation_local.kind = kind
        try:
            return fn(*args)
        finally:
            operation_local.kind = None

    def archive_wrapper(*args):
        return call_as("archive", original_archive, *args)

    def review_wrapper(*args):
        return call_as("review", original_create_review, *args)

    monkeypatch.setattr(services, "_lock_project", observed_lock_project)
    monkeypatch.setattr(routes, "archive_project", archive_wrapper)
    monkeypatch.setattr(routes, "create_evidence_review", review_wrapper)
    _install_request_sessions(test_engine)

    def post_archive():
        return TestClient(app, raise_server_exceptions=False).post(
            f"/api/v1/projects/{project_id}/archive", headers=_auth_header(leader)
        )

    def post_review():
        return TestClient(app, raise_server_exceptions=False).post(
            f"/api/v1/projects/{project_id}/submissions/{submission_id}/reviews",
            headers=_auth_header(mentor),
            json={"decision": "approved"},
        )

    calls = {"archive": post_archive, "review": post_review}
    executor = ThreadPoolExecutor(max_workers=2)
    futures = []
    try:
        first_future = executor.submit(calls[first_operation])
        futures.append(first_future)
        assert acquired[first_operation].wait(timeout=10), (
            "first operation did not acquire project lock"
        )
        second_future = executor.submit(calls[second_operation])
        futures.append(second_future)
        assert attempted[second_operation].wait(timeout=5), (
            "second operation did not approach project lock"
        )
        with state_lock:
            blocker_pid = pids[first_operation]
            waiting_pid = pids[second_operation]
        assert _wait_until_blocked_by(
            test_engine, blocker_pid, waiting_pid=waiting_pid, timeout=5
        ), "second operation was not observed waiting on the first project lock"
    finally:
        permit_first.set()
        results = _finish_workers(executor, futures, timeout=20)

    response_by_operation = dict(zip((first_operation, second_operation), results, strict=True))
    assert response_by_operation[first_operation].status_code == first_status
    assert response_by_operation[second_operation].status_code == second_status

    history = TestClient(app).get(
        f"/api/v1/projects/{project_id}/submissions/{submission_id}/reviews",
        headers=_auth_header(leader),
    )
    assert history.status_code == 200
    expected_reviews = 1 if first_operation == "review" else 0
    assert len(history.json()["items"]) == expected_reviews
    queue = TestClient(app).get(
        f"/api/v1/projects/{project_id}/review-queue", headers=_auth_header(leader)
    )
    assert queue.status_code == 200
    assert queue.json()["total"] == len(queue.json()["items"])
    if expected_reviews:
        assert history.json()["items"][0]["decision"] == "approved"
        assert history.json()["items"][0]["reviewer_user_id"] == str(mentor.id)
        assert queue.json()["total"] == 0
    else:
        assert queue.json()["total"] == 1
        assert queue.json()["items"][0]["submission_id"] == str(submission_id)
    with Session(test_engine) as verify:
        reviews = verify.exec(select(EvidenceReview)).all()
        assert len(reviews) == expected_reviews
        assert (
            verify.get(type(submission), submission_id).status == EvidenceSubmissionStatus.SUBMITTED
        )
        assert verify.get(Task, task.id).status == TaskStatus.TODO
        assert verify.get(Milestone, milestone.id).status == MilestoneStatus.IN_PROGRESS
        assert verify.get(type(project), project_id).archived_at is not None


def _auth_header(user):
    return {"Authorization": f"Bearer {create_access_token(user.id)}"}
