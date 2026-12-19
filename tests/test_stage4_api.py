import asyncio
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from io import BytesIO
from threading import Event
from types import SimpleNamespace
from uuid import UUID, uuid4

import anyio
import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, text, update
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, select
from starlette.requests import ClientDisconnect, Request

import backend.app.evidence_db as evidence_db_module
import backend.app.routes as routes
import backend.app.services as service_module
from backend.app.dependencies import get_session
from backend.app.evidence_recovery import recover_orphaned_evidence
from backend.app.main import app
from backend.app.models import (
    EvidenceFile,
    EvidenceScanStatus,
    EvidenceStorageIdentity,
    EvidenceSubmission,
    Milestone,
    MilestoneStatus,
    ProjectRole,
    Task,
    TaskStatus,
    User,
)
from backend.app.schemas import ProjectCreate, TaskUpdate
from backend.app.security import create_access_token
from backend.app.services import (
    EvidenceUnavailableError,
    ServiceError,
    UnauthorizedError,
    add_project_member,
    archive_project,
    authorize_evidence_submission,
    change_member_role,
    create_evidence_submission,
    create_project_with_leader,
    get_evidence_download,
    get_evidence_submission,
    list_evidence_submissions,
    remove_project_member,
    update_task,
)
from backend.app.storage import (
    DevelopmentUnscannedScanner,
    EvidenceStorageError,
    PrivateEvidenceStorage,
)


class ApprovedScanner:
    def scan(self, path):
        return EvidenceScanStatus.CLEAN if path.exists() else None


class FailingScanner:
    def scan(self, path):
        raise RuntimeError(f"private scanner failure: {path}")


def _user(session: Session, tag: str) -> User:
    value = User(email=f"stage4-{tag}-{uuid4().hex}@example.edu", password_hash="unused")
    session.add(value)
    session.commit()
    session.refresh(value)
    return value


def _setup(session: Session, *, task_status=TaskStatus.TODO):
    leader = _user(session, "leader")
    student = _user(session, "student")
    successor = _user(session, "successor")
    mentor = _user(session, "mentor")
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name="Evidence project")
    )
    add_project_member(session, leader.id, project.id, student.id, ProjectRole.STUDENT)
    add_project_member(session, leader.id, project.id, successor.id, ProjectRole.STUDENT)
    add_project_member(
        session, leader.id, project.id, mentor.id, ProjectRole.FACULTY_MENTOR
    )
    task = Task(
        project_id=project.id,
        title="Submit proof",
        status=task_status,
        assignee_user_id=student.id,
        created_by_user_id=leader.id,
    )
    session.add(task)
    session.commit()
    session.refresh(task)
    return leader, student, successor, mentor, project, task


def _client(session: Session, *, raise_server_exceptions=True):
    identity = session.get(EvidenceStorageIdentity, 1)
    if identity is None:
        identity = EvidenceStorageIdentity(identity=uuid4())
        session.add(identity)
        session.commit()
    PrivateEvidenceStorage.initialize_root(
        routes.get_settings().evidence_storage_root, identity.identity
    )

    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    return TestClient(app, raise_server_exceptions=raise_server_exceptions)


@pytest.fixture(autouse=True)
def _reset_overrides():
    yield
    app.dependency_overrides.clear()


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id)}"}


def _settings(root):
    return SimpleNamespace(
        app_environment="development",
        evidence_scanner_mode="development_unscanned",
        evidence_scanner_timeout_seconds=5.0,
        evidence_storage_root=root,
        evidence_max_attachments=5,
        evidence_max_file_size_bytes=10_485_760,
        evidence_max_aggregate_size_bytes=31_457_280,
        evidence_multipart_overhead_bytes=1_048_576,
        evidence_orphan_grace_seconds=3600,
    )


def _test_storage(session, root):
    identity = session.get(EvidenceStorageIdentity, 1)
    if identity is None:
        identity = EvidenceStorageIdentity(identity=uuid4())
        session.add(identity)
        session.commit()
    PrivateEvidenceStorage.initialize_root(root, identity.identity)
    return PrivateEvidenceStorage(root, identity.identity)


def _multipart(explanation: str, attachment: bytes | None = None):
    parts = [("explanation", (None, explanation))]
    if attachment is not None:
        parts.append(("files", ("proof.txt", attachment, "text/plain")))
    return parts


def _multipart_bytes(boundary: str, fields: list[tuple[str, str]]) -> bytes:
    parts = []
    for name, value in fields:
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'
            f"\r\n\r\n{value}\r\n".encode()
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts)


def _chunks(data: bytes, chunk_size: int = 1024):
    for offset in range(0, len(data), chunk_size):
        yield data[offset : offset + chunk_size]


def test_submission_download_and_task_status_are_unchanged(session, tmp_path, monkeypatch):
    leader, student, _successor, mentor, project, task = _setup(session)
    milestone = Milestone(
        project_id=project.id,
        name="Evidence milestone",
        status=MilestoneStatus.IN_PROGRESS,
        created_by_user_id=leader.id,
    )
    session.add(milestone)
    session.commit()
    task.milestone_id = milestone.id
    session.add(task)
    session.commit()
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    response = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("  completed work  ", b"my evidence"),
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["explanation"] == "completed work"
    assert payload["status"] == "submitted"
    assert payload["files"][0]["scan_status"] == "not_scanned"
    assert "storage_key" not in payload["files"][0]
    assert session.get(Task, task.id).status == TaskStatus.TODO
    assert session.get(Milestone, milestone.id).status == MilestoneStatus.IN_PROGRESS

    file_id = payload["files"][0]["id"]
    stored_file = session.exec(
        select(EvidenceFile).where(EvidenceFile.submission_id == UUID(payload["id"]))
    ).one()
    with _test_storage(session, tmp_path / "private").open_object(
        stored_file.storage_key
    ) as stored_stream:
        assert stored_stream.read() == b"my evidence"
    download = client.get(
        f"/api/v1/projects/{project.id}/submissions/{payload['id']}/files/{file_id}/download",
        headers=_auth(mentor),
    )
    assert download.status_code == 200
    assert download.content == b"my evidence"
    assert download.headers["x-content-type-options"] == "nosniff"
    assert download.headers["cache-control"] == "private, no-store"
    assert "attachment;" in download.headers["content-disposition"]


def _create_downloadable_attachment(
    session, tmp_path, monkeypatch, *, raise_server_exceptions=True
):
    _leader, student, _successor, mentor, project, task = _setup(session)
    root = tmp_path / "private-download-failure"
    storage = _test_storage(session, root)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(root))
    monkeypatch.setattr(routes, "get_private_evidence_storage", lambda _root, _identity: storage)
    client = _client(session, raise_server_exceptions=raise_server_exceptions)
    submitted = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("authorized download", b"private bytes"),
    )
    assert submitted.status_code == 201, submitted.text
    return client, mentor, project.id, submitted.json(), storage


def test_download_closes_real_handle_when_post_open_rollback_fails(
    session, tmp_path, monkeypatch
):
    client, mentor, project_id, submission, storage = _create_downloadable_attachment(
        session, tmp_path, monkeypatch, raise_server_exceptions=False
    )
    actual_open = storage.open_object
    opened_handles = []
    failure_injected = False

    def observe_open(storage_key):
        handle = actual_open(storage_key)
        opened_handles.append(handle)
        return handle

    original_rollback = Session.rollback

    def fail_once_after_open(request_session):
        nonlocal failure_injected
        if opened_handles and not failure_injected:
            failure_injected = True
            raise OperationalError(
                "controlled post-open rollback failure", {}, RuntimeError("connection lost")
            )
        return original_rollback(request_session)

    monkeypatch.setattr(storage, "open_object", observe_open)
    monkeypatch.setattr(Session, "rollback", fail_once_after_open)

    response = client.get(
        f"/api/v1/projects/{project_id}/submissions/{submission['id']}"
        f"/files/{submission['files'][0]['id']}/download",
        headers=_auth(mentor),
    )

    assert failure_injected
    assert len(opened_handles) == 1
    assert opened_handles[0].closed
    assert response.status_code == 500
    assert response.json() == {"detail": "The request could not be completed"}
    assert b"private bytes" not in response.content
    assert str(tmp_path) not in response.text


def test_download_closes_real_handle_when_streaming_response_construction_fails(
    session, tmp_path, monkeypatch
):
    client, mentor, project_id, submission, storage = _create_downloadable_attachment(
        session, tmp_path, monkeypatch, raise_server_exceptions=False
    )
    actual_open = storage.open_object
    opened_handles = []

    def observe_open(storage_key):
        handle = actual_open(storage_key)
        opened_handles.append(handle)
        return handle

    def fail_response_construction(*_args, **_kwargs):
        raise RuntimeError("controlled response construction failure")

    monkeypatch.setattr(storage, "open_object", observe_open)
    monkeypatch.setattr(routes, "StreamingResponse", fail_response_construction)

    response = client.get(
        f"/api/v1/projects/{project_id}/submissions/{submission['id']}"
        f"/files/{submission['files'][0]['id']}/download",
        headers=_auth(mentor),
    )

    assert len(opened_handles) == 1
    assert opened_handles[0].closed
    assert response.status_code == 500
    assert b"private bytes" not in response.content
    assert str(tmp_path) not in response.text


def test_completed_task_text_only_submission_and_mentor_read_only(
    session, tmp_path, monkeypatch
):
    leader, student, _successor, mentor, project, task = _setup(
        session, task_status=TaskStatus.COMPLETED
    )
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    submitted = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("No attachments"),
    )
    assert submitted.status_code == 201
    assert submitted.json()["files"] == []
    assert client.get(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(mentor),
    ).json()["total"] == 1
    assert client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(mentor),
        files=_multipart("forbidden"),
    ).status_code == 403


def test_student_keeps_own_history_after_reassignment_but_not_new_assignee_history(
    session, tmp_path, monkeypatch
):
    leader, student, successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    submitted = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("First submission"),
    )
    assert submitted.status_code == 201
    submission_id = submitted.json()["id"]
    update_task(
        session,
        leader.id,
        project.id,
        task.id,
        TaskUpdate(assignee_user_id=successor.id),
    )
    assert client.get(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
    ).json()["total"] == 1
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submission_id}",
        headers=_auth(student),
    ).status_code == 200
    assert client.get(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(successor),
    ).json()["total"] == 0


def test_unauthenticated_and_cross_project_evidence_access_are_rejected(
    session, tmp_path, monkeypatch
):
    _leader, _student, _successor, _mentor, project, task = _setup(session)
    _other_leader, other_student, _other_successor, _other_mentor, other_project, other_task = (
        _setup(session)
    )
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    first_task_path = f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions"
    assert client.get(first_task_path).status_code == 401
    other_submission = client.post(
        f"/api/v1/projects/{other_project.id}/tasks/{other_task.id}/submissions",
        headers=_auth(other_student),
        files=_multipart("private project evidence", b"other project"),
    )
    assert other_submission.status_code == 201
    submission = other_submission.json()
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submission['id']}",
        headers=_auth(_leader),
    ).status_code == 404
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submission['id']}/files/"
        f"{submission['files'][0]['id']}/download",
        headers=_auth(_leader),
    ).status_code == 404


def test_student_can_download_historical_attachment_after_reassignment(
    session, tmp_path, monkeypatch
):
    leader, student, successor, mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    submitted = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("Historical proof", b"still available"),
    ).json()
    update_task(
        session,
        leader.id,
        project.id,
        task.id,
        TaskUpdate(assignee_user_id=successor.id),
    )
    file_id = submitted["files"][0]["id"]
    response = client.get(
        f"/api/v1/projects/{project.id}/submissions/{submitted['id']}/files/{file_id}/download",
        headers=_auth(student),
    )
    assert response.status_code == 200
    assert response.content == b"still available"
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submitted['id']}",
        headers=_auth(mentor),
    ).status_code == 200


def test_removed_member_loses_historical_evidence_access(session, tmp_path, monkeypatch):
    leader, student, successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    submitted = client.post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("Historical proof", b"private"),
    ).json()
    update_task(
        session,
        leader.id,
        project.id,
        task.id,
        TaskUpdate(assignee_user_id=successor.id),
    )
    remove_project_member(session, leader.id, project.id, student.id)
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submitted['id']}",
        headers=_auth(student),
    ).status_code == 404
    assert client.get(
        f"/api/v1/projects/{project.id}/submissions/{submitted['id']}/files/"
        f"{submitted['files'][0]['id']}/download",
        headers=_auth(student),
    ).status_code == 404


def test_submit_requires_assignment_and_archived_project_is_read_only(
    session, tmp_path, monkeypatch
):
    leader, student, successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    path = f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions"
    assert (
        client.post(path, headers=_auth(successor), files=_multipart("wrong user")).status_code
        == 404
    )
    update_task(
        session,
        leader.id,
        project.id,
        task.id,
        TaskUpdate(assignee_user_id=leader.id),
    )
    assert (
        client.post(path, headers=_auth(leader), files=_multipart("leader assigned")).status_code
        == 201
    )
    project.archived_at = datetime.now(UTC)
    session.add(project)
    session.commit()
    assert client.get(path, headers=_auth(leader)).status_code == 200
    assert client.post(path, headers=_auth(leader), files=_multipart("archived")).status_code == 409


@pytest.mark.parametrize("explanation", ["", "   ", "x" * 5001])
def test_explanation_boundaries_are_enforced(session, tmp_path, monkeypatch, explanation):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart(explanation),
    )
    assert response.status_code == 422


@pytest.mark.parametrize("explanation", ["x", "x" * 5000])
def test_explanation_length_boundaries_are_accepted(session, tmp_path, monkeypatch, explanation):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart(explanation),
    )
    assert response.status_code == 201, response.text
    assert response.json()["explanation"] == explanation


def test_invalid_multipart_and_filename_header_injection_are_safe(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    client = _client(session)
    path = f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions"
    malformed = client.post(path, headers=_auth(student), content=b"not multipart")
    assert malformed.status_code == 400
    injected = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "safe")),
            ("files", ("..\\proof\r\nX-Evil.txt", b"text", "text/plain")),
        ],
    )
    assert injected.status_code == 201, injected.text
    filename = injected.json()["files"][0]["original_filename"]
    assert "\r" not in filename and "\n" not in filename and "\\" not in filename


def test_chunked_multipart_without_content_length_is_accepted(session, tmp_path, monkeypatch):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    boundary = "buildtrace-chunked"
    body = _multipart_bytes(boundary, [("explanation", "chunked text-only submission")])
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers={
            **_auth(student),
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        content=_chunks(body, 7),
    )
    assert response.status_code == 201, response.text


@pytest.mark.parametrize("content_length", [None, "1"])
def test_actual_stream_limit_rejects_missing_or_understated_length(
    session, tmp_path, monkeypatch, content_length
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    settings.evidence_max_aggregate_size_bytes = 10_000
    settings.evidence_max_file_size_bytes = 100_000
    settings.evidence_multipart_overhead_bytes = 1
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    boundary = "buildtrace-bounded"
    file_headers = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="explanation"'
        "\r\n\r\nok\r\n"
        f'--{boundary}\r\nContent-Disposition: form-data; name="files"; '
        'filename="large.txt"\r\nContent-Type: text/plain\r\n\r\n'
    ).encode()
    body = file_headers + b"a" * 35_000 + f"\r\n--{boundary}--\r\n".encode()
    headers = {
        **_auth(student),
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    if content_length is not None:
        headers["Content-Length"] = content_length
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=headers,
        content=_chunks(body),
    )
    assert response.status_code == 413, response.text
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []


@pytest.mark.parametrize(
    "fields",
    [
        [("explanation", "first"), ("explanation", "second")],
        [("explanation", "ok"), ("extra", "one"), ("other", "two")],
    ],
)
def test_duplicate_explanation_and_excessive_fields_are_rejected(
    session, tmp_path, monkeypatch, fields
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    monkeypatch.setattr(routes, "get_settings", lambda: _settings(tmp_path / "private"))
    boundary = "buildtrace-fields"
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers={
            **_auth(student),
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        content=_chunks(_multipart_bytes(boundary, fields)),
    )
    assert response.status_code in {400, 422}


def test_interrupted_multipart_stream_closes_parser_temporary_files(tmp_path, monkeypatch):
    import starlette.formparsers

    boundary = "buildtrace-interrupted"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/upload",
        "raw_path": b"/upload",
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"content-type", f"multipart/form-data; boundary={boundary}".encode())
        ],
        "client": ("test", 1234),
        "server": ("test", 80),
    }
    partial = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="files"; '
        'filename="partial.txt"\r\nContent-Type: text/plain\r\n\r\npartial'
    ).encode()
    receives = 0

    async def receive():
        nonlocal receives
        receives += 1
        if receives == 1:
            return {"type": "http.request", "body": partial, "more_body": True}
        return {"type": "http.disconnect"}

    request = Request(scope, receive)
    opened = []
    original_spooled_file = starlette.formparsers.SpooledTemporaryFile

    def record_spooled_file(*args, **kwargs):
        file_obj = original_spooled_file(*args, **kwargs)
        opened.append(file_obj)
        return file_obj

    monkeypatch.setattr(
        starlette.formparsers, "SpooledTemporaryFile", record_spooled_file
    )
    with pytest.raises(ClientDisconnect):
        anyio.run(routes._read_evidence_multipart, request, _settings(tmp_path / "private"))
    assert opened
    assert all(file_obj.closed for file_obj in opened)


def test_cancelled_multipart_parser_closes_temporary_files(tmp_path, monkeypatch):
    import starlette.formparsers

    boundary = "buildtrace-cancelled-parser"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/upload",
        "raw_path": b"/upload",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"content-type", f"multipart/form-data; boundary={boundary}".encode())],
        "client": ("test", 1234),
        "server": ("test", 80),
    }
    partial = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="files"; '
        'filename="partial.txt"\r\nContent-Type: text/plain\r\n\r\npartial'
    ).encode()
    blocked = asyncio.Event()
    opened = []
    original_spooled_file = starlette.formparsers.SpooledTemporaryFile

    def record_spooled_file(*args, **kwargs):
        file_obj = original_spooled_file(*args, **kwargs)
        opened.append(file_obj)
        return file_obj

    monkeypatch.setattr(starlette.formparsers, "SpooledTemporaryFile", record_spooled_file)

    async def receive():
        if not getattr(receive, "sent", False):
            receive.sent = True
            return {"type": "http.request", "body": partial, "more_body": True}
        blocked.set()
        await asyncio.Event().wait()

    request = Request(scope, receive)

    async def cancel_parser():
        parser_task = asyncio.create_task(
            routes._read_evidence_multipart(request, _settings(tmp_path / "private"))
        )
        await blocked.wait()
        parser_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await parser_task

    anyio.run(cancel_parser)
    assert opened
    assert all(file_obj.closed for file_obj in opened)


def test_multipart_form_close_finishes_before_cancellation_propagates():
    started = asyncio.Event()
    release = asyncio.Event()

    class SlowCloseForm:
        closed = False

        async def close(self):
            started.set()
            await release.wait()
            self.closed = True

    form = SlowCloseForm()

    async def cancel_close():
        close_task = asyncio.create_task(routes._close_form_cancellation_safe(form))
        await started.wait()
        close_task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await close_task

    anyio.run(cancel_close)
    assert form.closed


@pytest.mark.parametrize("boundary", ["authorization", "identity", "storage_adapter"])
def test_cancellation_waits_for_initial_evidence_worker(
    session, tmp_path, monkeypatch, boundary
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / f"cancel-{boundary}")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    started = Event()
    release = Event()
    finished = Event()

    def blocked_worker(*args, **kwargs):
        del args, kwargs
        started.set()
        if not release.wait(timeout=10):
            raise TimeoutError("test did not release evidence worker")
        finished.set()
        return uuid4()

    if boundary == "authorization":
        monkeypatch.setattr(routes, "authorize_evidence_submission", blocked_worker)
    elif boundary == "identity":
        monkeypatch.setattr(routes, "get_database_storage_identity", blocked_worker)
    else:
        monkeypatch.setattr(routes, "get_database_storage_identity", lambda _session: uuid4())
        monkeypatch.setattr(routes, "get_private_evidence_storage", blocked_worker)

    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session

    async def cancel_request():
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            request_task = asyncio.create_task(
                client.post(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
                    headers=_auth(student),
                    files=_multipart("cancellation boundary"),
                )
            )
            assert await anyio.to_thread.run_sync(started.wait, 10)
            request_task.cancel()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await request_task

    anyio.run(cancel_request)
    assert finished.is_set()


def test_scanner_cancellation_cleans_staged_files(session, tmp_path, monkeypatch):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)

    def cancel_after_staging(_scanner, _path, _timeout):
        raise asyncio.CancelledError

    monkeypatch.setattr(routes, "scan_with_deadline", cancel_after_staging)
    response = _client(session, raise_server_exceptions=False).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("cancel while scanning", b"private bytes"),
    )
    assert response.status_code == 500
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []


def test_request_cancellation_waits_for_worker_then_cleans_staged_upload(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    storage = _test_storage(session, settings.evidence_storage_root)

    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    worker_started = Event()
    release_worker = Event()

    def controlled_scanner(_scanner, path, _timeout):
        worker_started.set()
        if not release_worker.wait(timeout=10):
            raise TimeoutError("test did not release scanner worker")
        assert path.exists()
        return EvidenceScanStatus.NOT_SCANNED

    monkeypatch.setattr(routes, "scan_with_deadline", controlled_scanner)

    async def cancel_request():
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            request_task = asyncio.create_task(
                client.post(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
                    headers=_auth(student),
                    files=_multipart("cancel during scan", b"private"),
                )
            )
            assert await anyio.to_thread.run_sync(worker_started.wait, 10)
            request_task.cancel()
            release_worker.set()
            with pytest.raises(asyncio.CancelledError):
                await request_task

    anyio.run(cancel_request)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []
    assert session.exec(
        select(EvidenceSubmission).where(EvidenceSubmission.task_id == task.id)
    ).first() is None


def test_request_cancellation_during_response_snapshot_preserves_committed_evidence(
    session, test_engine, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "cancel-response-snapshot")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    storage = _test_storage(session, settings.evidence_storage_root)

    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    monkeypatch.setattr(
        app.state, "evidence_scanner", DevelopmentUnscannedScanner(), raising=False
    )
    entered_snapshot = Event()
    release_snapshot = Event()
    original_snapshot = service_module._evidence_submission_response

    def pause_snapshot(submission, files):
        entered_snapshot.set()
        if not release_snapshot.wait(timeout=15):
            raise TimeoutError("test did not release response snapshot")
        return original_snapshot(submission, files)

    monkeypatch.setattr(service_module, "_evidence_submission_response", pause_snapshot)
    monkeypatch.setattr(
        routes, "get_private_evidence_storage", lambda _root, _identity: storage
    )

    async def cancel_request():
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            request_task = asyncio.create_task(
                client.post(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
                    headers=_auth(student),
                    files=_multipart("cancel while building response", b"keep this file"),
                )
            )
            assert await anyio.to_thread.run_sync(entered_snapshot.wait, 15)
            request_task.cancel()
            release_snapshot.set()
            with pytest.raises(asyncio.CancelledError):
                await request_task

    anyio.run(cancel_request)
    with Session(test_engine) as verify:
        evidence_file = verify.exec(
            select(EvidenceFile)
            .join(EvidenceSubmission)
            .where(EvidenceSubmission.task_id == task.id)
        ).one()
    with storage.open_object(evidence_file.storage_key) as stream:
        assert stream.read() == b"keep this file"


def test_evidence_lock_wait_cancellation_is_bounded_and_retryable(
    session, test_engine, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "lock-timeout")
    settings.evidence_db_lock_timeout_ms = 2_000
    settings.evidence_db_statement_timeout_ms = 4_000
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    monkeypatch.setattr(evidence_db_module, "get_settings", lambda: settings)
    storage = _test_storage(session, settings.evidence_storage_root)

    with Session(test_engine) as timeout_session:
        evidence_db_module.configure_evidence_transaction(timeout_session)
        configured_timeout = timeout_session.exec(
            text("SELECT current_setting('lock_timeout')")
        ).one()[0]
        assert configured_timeout == "2s"

    session.rollback()
    blocker = Session(test_engine)
    blocker.exec(
        text("SELECT id FROM projects WHERE id = :project_id FOR UPDATE"),
        params={"project_id": project.id},
    ).one()
    with Session(test_engine) as timeout_probe:
        evidence_db_module.configure_evidence_transaction(timeout_probe)
        with pytest.raises(Exception) as lock_error:
            timeout_probe.exec(
                text("SELECT id FROM projects WHERE id = :project_id FOR UPDATE"),
                params={"project_id": project.id},
            ).one()
        assert evidence_db_module.is_evidence_database_timeout(lock_error.value)
        timeout_probe.rollback()
    authorization_started = Event()

    def authorize_in_independent_session():
        authorization_started.set()
        with Session(test_engine) as worker_session:
            routes.authorize_evidence_submission(
                worker_session, student.id, project.id, task.id
            )

    async def exercise_cancellation_and_timeout():
        async def canceled_worker():
            return await routes._run_threadpool_cancellation_safe(
                authorize_in_independent_session
            )

        worker_task = asyncio.create_task(canceled_worker())
        assert await anyio.to_thread.run_sync(authorization_started.wait, 5)
        started = time.monotonic()
        worker_task.cancel()
        completed, _pending = await asyncio.wait({worker_task}, timeout=5)
        assert worker_task in completed, "database worker exceeded its configured deadline"
        with pytest.raises(asyncio.CancelledError):
            await worker_task
        elapsed = time.monotonic() - started
        assert 1.5 <= elapsed < 3.5

        started = time.monotonic()
        with pytest.raises(EvidenceUnavailableError) as timeout_error:
            await anyio.to_thread.run_sync(authorize_in_independent_session)
        assert timeout_error.value.detail == (
            "Evidence service is temporarily busy; retry the request"
        )
        assert time.monotonic() - started < 3.5

    try:
        anyio.run(exercise_cancellation_and_timeout)
        with Session(test_engine) as verify:
            assert verify.exec(
                select(EvidenceSubmission).where(EvidenceSubmission.task_id == task.id)
            ).first() is None
        assert list(storage.staging_root.iterdir()) == []
        assert list(storage.objects_root.iterdir()) == []
    finally:
        blocker.rollback()
        blocker.close()

    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("submission succeeds after lock release"),
    )
    assert response.status_code == 201, response.text


@pytest.mark.parametrize("cancel_phase", ["promotion", "database_commit"])
def test_request_cancellation_never_deletes_a_committed_attachment(
    session, test_engine, tmp_path, monkeypatch, cancel_phase
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / f"committed-{cancel_phase}")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    storage = _test_storage(session, settings.evidence_storage_root)

    def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    monkeypatch.setattr(
        app.state, "evidence_scanner", DevelopmentUnscannedScanner(), raising=False
    )
    entered_commit_boundary = Event()
    release_commit_boundary = Event()
    original_commit = Session.commit
    original_promote = storage.promote

    def pause_promote(item):
        original_promote(item)
        entered_commit_boundary.set()
        if not release_commit_boundary.wait(timeout=10):
            raise TimeoutError("test did not release promotion")

    def pause_commit(db_session):
        entered_commit_boundary.set()
        if not release_commit_boundary.wait(timeout=10):
            raise TimeoutError("test did not release database commit")
        original_commit(db_session)

    monkeypatch.setattr(routes, "get_private_evidence_storage", lambda _root, _identity: storage)
    if cancel_phase == "promotion":
        monkeypatch.setattr(storage, "promote", pause_promote)
    else:
        monkeypatch.setattr(Session, "commit", pause_commit)

    async def cancel_request():
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            request_task = asyncio.create_task(
                client.post(
                    f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
                    headers=_auth(student),
                    files=_multipart("commit despite disconnect", b"keep this file"),
                )
            )
            assert await anyio.to_thread.run_sync(entered_commit_boundary.wait, 15)
            request_task.cancel()
            release_commit_boundary.set()
            with pytest.raises(asyncio.CancelledError):
                await request_task

    anyio.run(cancel_request)
    with Session(test_engine) as verify:
        committed_file = verify.exec(
            select(EvidenceFile)
            .join(EvidenceSubmission)
            .where(EvidenceSubmission.task_id == task.id)
        ).one()
    with storage.open_object(committed_file.storage_key) as stored:
        assert stored.read() == b"keep this file"


def test_upload_limits_exact_file_aggregate_count_empty_and_partial_cleanup(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    settings.evidence_max_file_size_bytes = 4
    settings.evidence_max_aggregate_size_bytes = 6
    settings.evidence_max_attachments = 2
    settings.evidence_multipart_overhead_bytes = 100_000
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    client = _client(session)
    path = f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions"
    exact = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "exact")),
            ("files", ("a.txt", b"abc", "text/plain")),
            ("files", ("b.txt", b"def", "text/plain")),
        ],
    )
    assert exact.status_code == 201, exact.text
    assert [item["byte_size"] for item in exact.json()["files"]] == [3, 3]
    committed_file_ids = {item["id"] for item in exact.json()["files"]}

    too_large_file = client.post(
        path,
        headers=_auth(student),
        files=[("explanation", (None, "too large")), ("files", ("a.txt", b"12345", "text/plain"))],
    )
    assert too_large_file.status_code == 413
    too_large_aggregate = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "aggregate")),
            ("files", ("a.txt", b"1234", "text/plain")),
            ("files", ("b.txt", b"123", "text/plain")),
        ],
    )
    assert too_large_aggregate.status_code == 413
    too_many = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "count")),
            ("files", ("a.txt", b"a", "text/plain")),
            ("files", ("b.txt", b"b", "text/plain")),
            ("files", ("c.txt", b"c", "text/plain")),
        ],
    )
    assert too_many.status_code == 413
    empty = client.post(
        path,
        headers=_auth(student),
        files=[("explanation", (None, "empty")), ("files", ("empty.txt", b"", "text/plain"))],
    )
    assert empty.status_code == 422
    partial = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "partial")),
            ("files", ("valid.txt", b"abc", "text/plain")),
            ("files", ("not-allowed.exe", b"x", "application/octet-stream")),
        ],
    )
    assert partial.status_code == 415
    settings.evidence_multipart_overhead_bytes = 1
    oversized_body = client.post(
        path,
        headers=_auth(student),
        files=[
            ("explanation", (None, "bounded")),
            ("files", ("large.txt", b"x" * 21_000, "text/plain")),
        ],
    )
    assert oversized_body.status_code == 413
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert len(list(storage.objects_root.iterdir())) == len(committed_file_ids)


def test_production_attachment_without_operational_scanner_fails_closed(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    settings.app_environment = "production"
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("cannot scan", b"private bytes"),
    )
    assert response.status_code == 503
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []


def test_production_text_only_submission_does_not_require_scanner(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    settings.app_environment = "production"
    settings.evidence_scanner_mode = "disabled"
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("text-only evidence"),
    )
    assert response.status_code == 201, response.text
    assert response.json()["files"] == []


def test_production_accepts_attachment_only_after_configured_scanner_approves(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    settings.app_environment = "production"
    settings.evidence_scanner_mode = "configured"
    # Use the production default here: Windows spawn startup is included in
    # scan_with_deadline's budget. Tight scanner-deadline behavior is exercised
    # by the dedicated timeout tests.
    settings.evidence_scanner_timeout_seconds = 30.0
    monkeypatch.setattr(routes, "get_settings", lambda: settings)

    # Preserve sanitized causes behind the route's generic 503 if a full-suite
    # scanner failure recurs. This keeps the success assertion unchanged.
    diagnostics = []
    scan = routes.scan_with_deadline
    submit = routes.create_evidence_submission

    def observe_scan(*args, **kwargs):
        try:
            return scan(*args, **kwargs)
        except Exception as exc:
            cause = exc.__cause__
            diagnostic = (
                "scan",
                type(exc).__name__,
                type(cause).__name__ if cause else None,
                getattr(cause, "errno", None),
                getattr(exc, "termination_confirmed", None),
                str(exc),
            )
            diagnostics.append(diagnostic)
            raise

    def observe_submit(*args, **kwargs):
        try:
            return submit(*args, **kwargs)
        except Exception as exc:
            diagnostics.append(("submit", type(exc).__name__))
            raise

    monkeypatch.setattr(routes, "scan_with_deadline", observe_scan)
    monkeypatch.setattr(routes, "create_evidence_submission", observe_submit)

    monkeypatch.setattr(app.state, "evidence_scanner", ApprovedScanner(), raising=False)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("approved by scanner", b"private"),
    )
    assert response.status_code == 201, f"{response.text}; diagnostics={diagnostics!r}"
    assert response.json()["files"][0]["scan_status"] == "clean"


def test_scanner_failure_is_sanitized_and_removes_staged_files(session, tmp_path, monkeypatch):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)

    monkeypatch.setattr(app.state, "evidence_scanner", FailingScanner(), raising=False)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("scanner error", b"private"),
    )
    assert response.status_code == 503
    assert "private scanner failure" not in response.text
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []


def test_flush_failure_cleans_promoted_bytes_and_database_rows(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    original_flush = Session.flush

    def fail_evidence_flush(db_session, *args, **kwargs):
        if any(isinstance(item, EvidenceFile) for item in db_session.new):
            raise RuntimeError("simulated flush error")
        return original_flush(db_session, *args, **kwargs)

    monkeypatch.setattr(Session, "flush", fail_evidence_flush)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("flush failure", b"private"),
    )
    assert response.status_code == 503
    with Session(session.get_bind()) as verify:
        assert verify.exec(
            select(EvidenceSubmission).where(EvidenceSubmission.task_id == task.id)
        ).first() is None
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []


def test_partial_file_promotion_failure_cleans_all_staged_objects(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    original_promote = PrivateEvidenceStorage.promote
    promoted_count = 0

    def fail_second_promotion(storage, item):
        nonlocal promoted_count
        promoted_count += 1
        if promoted_count == 2:
            raise EvidenceStorageError("simulated promotion failure")
        return original_promote(storage, item)

    monkeypatch.setattr(PrivateEvidenceStorage, "promote", fail_second_promotion)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=[
            ("explanation", (None, "partial promotion")),
            ("files", ("one.txt", b"first", "text/plain")),
            ("files", ("two.txt", b"second", "text/plain")),
        ],
    )
    assert response.status_code == 503
    storage = _test_storage(session, settings.evidence_storage_root)
    assert list(storage.staging_root.iterdir()) == []
    assert list(storage.objects_root.iterdir()) == []
    assert session.exec(
        select(EvidenceSubmission).where(EvidenceSubmission.task_id == task.id)
    ).first() is None


def test_ambiguous_commit_keeps_bytes_for_reference_recovery(
    session, tmp_path, monkeypatch
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    settings = _settings(tmp_path / "private")
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    original_commit = Session.commit

    def commit_then_report_connection_loss(db_session):
        original_commit(db_session)
        raise RuntimeError("simulated uncertain commit acknowledgement")

    monkeypatch.setattr(Session, "commit", commit_then_report_connection_loss)
    response = _client(session).post(
        f"/api/v1/projects/{project.id}/tasks/{task.id}/submissions",
        headers=_auth(student),
        files=_multipart("ambiguous commit", b"committed bytes"),
    )
    assert response.status_code == 503
    with Session(session.get_bind()) as verify:
        committed = verify.exec(
            select(EvidenceFile)
            .join(EvidenceSubmission)
            .where(EvidenceSubmission.task_id == task.id)
        ).one()
        assert (
            tmp_path
            / "private"
            / "objects"
            / str(committed.storage_key)
        ).read_bytes() == b"committed bytes"


@pytest.mark.parametrize(
    ("mutation", "expected_status"),
    [("reassign", 404), ("remove", 404), ("role", 403), ("archive", 409)],
)
def test_submission_rechecks_concurrent_project_mutations(
    session, test_engine, tmp_path, mutation, expected_status
):
    leader, student, successor, _mentor, project, task = _setup(session)
    storage = _test_storage(session, tmp_path / f"race-{mutation}")
    staged = storage.stage_upload(
        BytesIO(b"staged bytes"), "proof.txt", "text/plain", max_bytes=100
    )
    with Session(test_engine) as initial:
        authorize_evidence_submission(initial, student.id, project.id, task.id)
        initial.rollback()

    promoted = Event()
    continue_request = Event()
    original_promote = storage.promote

    def pause_after_staging(item):
        original_promote(item)
        promoted.set()
        if not continue_request.wait(timeout=10):
            raise AssertionError("test synchronization timed out")

    storage.promote = pause_after_staging

    def submit_from_independent_session():
        with Session(test_engine) as submit_session:
            return create_evidence_submission(
                submit_session,
                student.id,
                project.id,
                task.id,
                "Race submission",
                [staged],
                storage,
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(submit_from_independent_session)
        assert promoted.wait(timeout=10)
        with Session(test_engine) as mutation_session:
            if mutation == "reassign":
                update_task(
                    mutation_session,
                    leader.id,
                    project.id,
                    task.id,
                    TaskUpdate(assignee_user_id=successor.id),
                )
            elif mutation == "remove":
                update_task(
                    mutation_session,
                    leader.id,
                    project.id,
                    task.id,
                    TaskUpdate(assignee_user_id=successor.id),
                )
                remove_project_member(mutation_session, leader.id, project.id, student.id)
            elif mutation == "role":
                update_task(
                    mutation_session,
                    leader.id,
                    project.id,
                    task.id,
                    TaskUpdate(assignee_user_id=successor.id),
                )
                change_member_role(
                    mutation_session,
                    leader.id,
                    project.id,
                    student.id,
                    ProjectRole.FACULTY_MENTOR,
                )
            else:
                archive_project(mutation_session, leader.id, project.id)
        continue_request.set()
        with pytest.raises(ServiceError) as error:
            pending.result(timeout=10)
        assert error.value.status_code == expected_status

    with Session(test_engine) as verify:
        assert verify.exec(
            select(EvidenceSubmission).where(EvidenceSubmission.task_id == task.id)
        ).first() is None
    assert not (storage.objects_root / str(staged.storage_key)).exists()


@pytest.mark.skipif(
    os.name == "nt",
    reason="Windows locks are process-scoped; the Linux process-crash test covers lease handoff",
)
def test_recovery_rechecks_reference_after_concurrent_submission_commits(
    session, test_engine, tmp_path, monkeypatch
):
    import backend.app.evidence_recovery as recovery

    leader, student, _successor, _mentor, project, task = _setup(session)
    root = tmp_path / "recovery-race"
    storage = _test_storage(session, root)
    staged = storage.stage_upload(
        BytesIO(b"committed while recovery waits"),
        "proof.txt",
        "text/plain",
        max_bytes=100,
    )
    old_time = datetime.now(UTC).timestamp() - 100
    os.utime(storage._staging_path(staged.storage_key), (old_time, old_time))
    pause_recovery = Event()
    resume_recovery = Event()
    original_lock = PrivateEvidenceStorage._try_lock_existing_lease

    def pause_before_lease_lock(adapter, lease_path):
        if lease_path == storage._lease_path(staged.storage_key):
            pause_recovery.set()
            if not resume_recovery.wait(timeout=10):
                raise TimeoutError("test did not resume recovery")
        return original_lock(adapter, lease_path)

    monkeypatch.setattr(
        PrivateEvidenceStorage, "_try_lock_existing_lease", pause_before_lease_lock
    )
    monkeypatch.setattr(
        recovery,
        "get_settings",
        lambda: SimpleNamespace(evidence_orphan_grace_seconds=1),
    )
    with ThreadPoolExecutor(max_workers=1) as executor:
        recovery_future = executor.submit(
            recover_orphaned_evidence,
            storage_root=root,
            database_engine=test_engine,
        )
        assert pause_recovery.wait(timeout=10)
        with Session(test_engine) as writer_session:
            response = create_evidence_submission(
                writer_session,
                student.id,
                project.id,
                task.id,
                "Concurrent committed evidence",
                [staged],
                storage,
            )
        assert response.files[0].sha256
        resume_recovery.set()
        recovery_future.result(timeout=15)

    with storage.open_object(staged.storage_key) as stored:
        assert stored.read() == b"committed while recovery waits"


@pytest.mark.parametrize("read_kind", ["list", "detail", "download"])
def test_account_deactivation_winning_race_denies_evidence_reads(
    session, test_engine, read_kind
):
    _leader, student, _successor, _mentor, project, task = _setup(session)
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=student.id,
        explanation="Retained evidence",
    )
    session.add(submission)
    session.commit()
    session.refresh(submission)
    evidence_file = EvidenceFile(
        submission_id=submission.id,
        storage_key=uuid4(),
        original_filename="proof.txt",
        media_type="text/plain",
        byte_size=4,
        sha256="a" * 64,
    )
    session.add(evidence_file)
    session.commit()

    if read_kind == "list":
        def read_operation(read_session):
            return list_evidence_submissions(
                read_session, project.id, task.id, student.id, limit=50, offset=0
            )
    elif read_kind == "detail":
        def read_operation(read_session):
            return get_evidence_submission(
                read_session, project.id, student.id, submission.id
            )
    else:
        def read_operation(read_session):
            return get_evidence_download(
                read_session, project.id, student.id, submission.id, evidence_file.id
            )

    reader_at_account_check = Event()
    allow_account_check = Event()

    def pause_account_check(connection, cursor, statement, parameters, context, executemany):
        del connection, cursor, parameters, context, executemany
        if "FROM users" in statement and "FOR SHARE" in statement:
            reader_at_account_check.set()
            if not allow_account_check.wait(timeout=10):
                raise TimeoutError("test did not release account authorization check")

    event.listen(test_engine, "before_cursor_execute", pause_account_check)
    deactivator = Session(test_engine)
    try:
        deactivator.execute(
            update(User).where(User.id == student.id).values(is_active=False)
        )

        def perform_read():
            with Session(test_engine) as read_session:
                try:
                    read_operation(read_session)
                except UnauthorizedError:
                    return "denied"
                return "allowed"

        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(perform_read)
            assert reader_at_account_check.wait(timeout=10)
            deactivator.commit()
            allow_account_check.set()
            assert pending.result(timeout=10) == "denied"
    finally:
        allow_account_check.set()
        deactivator.close()
        event.remove(test_engine, "before_cursor_execute", pause_account_check)


def test_download_releases_project_lock_before_slow_stream(
    session, test_engine, tmp_path, monkeypatch
):
    leader, student, _successor, _mentor, project, task = _setup(session)
    root = tmp_path / "slow-download"
    storage = _test_storage(session, root)
    staged = storage.stage_upload(
        BytesIO(b"private download contents"),
        "proof.txt",
        "text/plain",
        max_bytes=100,
    )
    submission = create_evidence_submission(
        session,
        student.id,
        project.id,
        task.id,
        "Download proof",
        [staged],
        storage,
    )
    settings = _settings(root)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    monkeypatch.setattr(
        routes, "get_private_evidence_storage", lambda _root, _identity: storage
    )
    read_started = Event()
    resume_stream = Event()
    real_stream = storage.open_object(staged.storage_key)

    class PausedFile:
        def read(self, size=-1):
            read_started.set()
            if not resume_stream.wait(timeout=10):
                raise TimeoutError("test did not resume download stream")
            return real_stream.read(size)

        def close(self):
            real_stream.close()

    monkeypatch.setattr(storage, "open_object", lambda _key: PausedFile())
    response = routes.download_evidence_file(
        project.id,
        submission.id,
        submission.files[0].id,
        student,
        session,
    )
    assert response.headers["cache-control"] == "private, no-store"

    async def consume_response():
        output = bytearray()
        async for chunk in response.body_iterator:
            output.extend(chunk)
        return bytes(output)

    with ThreadPoolExecutor(max_workers=2) as executor:
        stream_future = executor.submit(anyio.run, consume_response)
        assert read_started.wait(timeout=10)

        def archive_during_download():
            with Session(test_engine) as mutation_session:
                archive_project(mutation_session, leader.id, project.id)

        mutation_future = executor.submit(archive_during_download)
        try:
            mutation_future.result(timeout=5)
        finally:
            resume_stream.set()
        assert stream_future.result(timeout=10) == b"private download contents"
