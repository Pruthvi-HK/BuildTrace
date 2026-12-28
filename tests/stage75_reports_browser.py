import csv
import secrets
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from openpyxl import load_workbook
from pypdf import PdfReader
from test_stage5b_collaboration import _client, _tasks

from backend.app.models import EmailVerificationState, User
from backend.app.security import hash_password
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_project_reports(session, tmp_path, monkeypatch):
    leader, project, _, _ = _tasks(session)
    leader.email = leader.email.replace("@example.test", "@example.com")
    password = secrets.token_urlsafe(24)
    employee, outsider = [
        User(
            email=f"report-{secrets.token_hex(8)}@example.com",
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
            password_hash=hash_password(password),
        )
        for _ in range(2)
    ]
    session.add_all([employee, outsider])
    session.commit()
    root = f"/api/v1/projects/{project.id}"
    client = _client(session, monkeypatch, leader)
    assert (
        client.post(
            f"{root}/memberships",
            json={
                "user_id": str(employee.id),
                "role": "student",
            },
        ).status_code
        == 201
    )
    task_title = "Café north embankment"
    response = client.post(
        f"{root}/tasks",
        json={
            "title": task_title,
            "assignee_user_id": str(employee.id),
            "due_date": "2026-12-31",
        },
    )
    assert response.status_code == 201, response.text
    with TemporaryDirectory(prefix="reports-downloads-", dir=tmp_path) as downloads:
        run_live_smoke(
            session,
            tmp_path,
            {},
            notification_fixture={
                "scenario": "projectreports",
                "email": employee.email,
                "outsider_email": outsider.email,
                "password": password,
                "report_path": f"/reports/{project.id}",
                "task_title": task_title,
                "downloads": downloads,
            },
        )
        path = Path(downloads)
        with (path / "buildtrace-tasks.csv").open(encoding="utf-8-sig", newline="") as stream:
            records = list(csv.DictReader(stream))
        assert [record["Task"] for record in records] == [task_title]
        book = load_workbook(path / "buildtrace-tasks.xlsx")
        assert book["Records"]["A2"].value == task_title
        assert book["Records"]["E2"].value.date().isoformat() == "2026-12-31"
        book.close()
        pdf = PdfReader(path / "buildtrace-tasks.pdf")
        assert task_title in pdf.pages[0].extract_text()
    assert not Path(downloads).exists()
