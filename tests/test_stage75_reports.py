"""Verification for report format integrity and ordinary route authorization."""

import csv
import io
import subprocess
import sys
import textwrap
from datetime import UTC, date, datetime

import pytest
from openpyxl import load_workbook
from pypdf import PdfReader
from test_stage5b_collaboration import _client, _tasks, _user

from backend.app.report_catalogue import Snapshot
from backend.app.report_exports import csv_cell, render_report


@pytest.mark.parametrize("value", [" =1+2", "\u200b@sum(A1)", "\t-1", "\r\n+1", "\uff1d1+4"])
def test_report_csv_neutralizes_formula_prefixes(value):
    assert csv_cell(value) == "'" + value


def test_report_files_have_typed_data_and_readable_pagination():
    today = date(2026, 12, 28)
    rows = tuple((f'Café <survey>, "datum {i}"', today, i) for i in range(100))
    snapshot = Snapshot(
        "Task register",
        "Harbor project",
        "corporate",
        datetime(2026, 12, 28, tzinfo=UTC),
        {},
        ("Task", "Due", "Count"),
        rows,
        False,
    )
    csv_rows = list(csv.reader(io.StringIO(render_report(snapshot, "csv").decode("utf-8-sig"))))
    assert csv_rows[1] == [rows[0][0], "2026-12-28", "0"]
    book = load_workbook(io.BytesIO(render_report(snapshot, "xlsx")))
    assert book.sheetnames == ["Report details", "Records"]
    assert book["Records"].freeze_panes == "A2"
    assert book["Records"]["B2"].value.date() == today
    assert book["Records"]["C2"].value == 0
    assert book["Records"]["A2"].data_type == "s"
    pdf = PdfReader(io.BytesIO(render_report(snapshot, "pdf")))
    assert len(pdf.pages) > 1
    assert all("Page " in (page.extract_text() or "") for page in pdf.pages)
    assert 'Café <survey>, "datum 0"' in pdf.pages[0].extract_text()
    assert "Task" in pdf.pages[-1].extract_text()


def test_pdf_report_renders_without_imagemath_import():
    # In a fresh interpreter, disable ImageMath before ReportLab is imported.
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            textwrap.dedent("""
                import sys
                from datetime import UTC, datetime
                from io import BytesIO

                sys.modules["PIL.ImageMath"] = None
                sys.modules["PIL._imagingmath"] = None
                from pypdf import PdfReader
                from backend.app.report_catalogue import Snapshot
                from backend.app.report_exports import render_report

                snapshot = Snapshot(
                    "Tasks", "Harbor", "corporate", datetime.now(UTC),
                    {}, ("Task",), (("<img src='local-image.tiff' />",),), False,
                )
                document = PdfReader(BytesIO(render_report(snapshot, "pdf")))
                assert "<img src='local-image.tiff' />" in document.pages[0].extract_text()
            """),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr


def test_project_report_preview_export_and_isolation(session, monkeypatch):
    leader, project, _, _ = _tasks(session)
    worker, outsider = _user(session), _user(session)
    leader_api = _client(session, monkeypatch, leader)
    worker_api = _client(session, monkeypatch, worker)
    outsider_api = _client(session, monkeypatch, outsider)
    project_path = f"/api/v1/projects/{project.id}"
    report = f"{project_path}/reports"
    assert (
        leader_api.post(
            f"{project_path}/memberships",
            json={
                "user_id": str(worker.id),
                "role": "student",
            },
        ).status_code
        == 201
    )
    task = leader_api.post(
        f"{project_path}/tasks",
        json={
            "title": "Café field review",
            "assignee_user_id": str(worker.id),
            "priority": "high",
        },
    )
    assert task.status_code == 201, task.text
    preview = worker_api.post(f"{report}/tasks/preview", json={"priority": "high"})
    assert preview.status_code == 200, preview.text
    assert [row[0] for row in preview.json()["rows"]] == ["Café field review"]
    for format in ("csv", "xlsx", "pdf"):
        result = worker_api.post(f"{report}/tasks/export/{format}", json={"priority": "high"})
        assert result.status_code == 200, result.text
        assert (
            result.headers["content-disposition"]
            == f'attachment; filename="buildtrace-tasks.{format}"'
        )
        assert "no-store" in result.headers["cache-control"]
        assert outsider_api.post(f"{report}/tasks/export/{format}", json={}).status_code == 404
    forbidden = worker_api.post(f"{report}/membership/preview", json={})
    assert forbidden.status_code == 403
    assert (
        worker_api.post(f"{report}/progress/preview", json={"priority": "high"}).status_code == 422
    )
    for category in (
        "progress",
        "milestones",
        "workload",
        "deadlines",
        "blocked",
        "evidence",
        "reviews",
        "activity",
    ):
        response = worker_api.post(f"{report}/{category}/preview", json={})
        assert response.status_code == 200, response.text


def test_export_revalidates_episode_after_render(session, monkeypatch):
    from backend.app import report_routes

    leader, project, _, _ = _tasks(session)
    mentor = _user(session)
    leader_api = _client(session, monkeypatch, leader)
    mentor_api = _client(session, monkeypatch, mentor)
    project_path = f"/api/v1/projects/{project.id}"
    assert (
        leader_api.post(
            f"{project_path}/memberships",
            json={
                "user_id": str(mentor.id),
                "role": "faculty_mentor",
            },
        ).status_code
        == 201
    )
    real_render = report_routes.render_report

    def revoke_then_render(snapshot, format):
        result = leader_api.patch(
            f"{project_path}/members/{mentor.id}/role", json={"role": "student"}
        )
        assert result.status_code == 200, result.text
        return real_render(snapshot, format)

    monkeypatch.setattr(report_routes, "render_report", revoke_then_render)
    rejected = mentor_api.post(f"{project_path}/reports/tasks/export/csv", json={})
    assert rejected.status_code == 404
    assert "content-disposition" not in rejected.headers


def test_report_limits_are_exact_and_preview_order_is_stable(session, monkeypatch):
    from time import perf_counter

    from sqlalchemy import event

    from backend.app.models import Task

    leader, project, _, _ = _tasks(session)
    actor_id, project_id = leader.id, project.id
    session.add_all(
        [
            Task(
                project_id=project_id,
                title=f"Bounded record {index}",
                priority="high",
                assignee_user_id=actor_id,
                created_by_user_id=actor_id,
            )
            for index in range(500)
        ]
    )
    session.commit()
    client = _client(session, monkeypatch, leader)
    root = f"/api/v1/projects/{project_id}/reports/tasks"
    engine = session.get_bind()
    reads = []
    plans = []

    def record(connection, cursor, sql, params, context, many):
        if not sql.startswith("SELECT"):
            return
        reads.append(sql)
        if "FROM tasks" in sql and "LIMIT" in sql:
            with connection.connection.driver_connection.cursor() as probe:
                probe.execute("EXPLAIN (FORMAT JSON) " + sql, params)
                plans.append(probe.fetchone()[0][0]["Plan"]["Node Type"])

    event.listen(engine, "before_cursor_execute", record)
    try:
        start = perf_counter()
        page = client.post(f"{root}/preview?limit=25", json={"priority": "high"})
        assert page.status_code == 200 and page.json()["more"]
        assert len(page.json()["rows"]) == 25
        print("Preview ms and SELECTs", round((perf_counter() - start) * 1000), len(reads), plans)
        next_page = client.post(f"{root}/preview?limit=25&offset=25", json={"priority": "high"})
        assert not (
            {row[0] for row in page.json()["rows"]} & {row[0] for row in next_page.json()["rows"]}
        )
        for format in ("csv", "xlsx", "pdf"):
            reads.clear()
            start = perf_counter()
            payload = client.post(f"{root}/export/{format}", json={"priority": "high"})
            assert payload.status_code == 200, payload.text
            print(
                format,
                "ms, bytes, SELECTs",
                round((perf_counter() - start) * 1000),
                len(payload.content),
                len(reads),
            )
        rejected = client.post(f"{root}/export/csv", json={})
        assert rejected.status_code == 413
        assert "content-disposition" not in rejected.headers
    finally:
        event.remove(engine, "before_cursor_execute", record)


def test_personal_and_organization_report_scopes(session, monkeypatch):
    from backend.app.email_delivery import TestCaptureAdapter
    from backend.app.models import OrganizationRole, OrganizationType
    from backend.app.organization_services import (
        accept_invitation,
        change_member,
        create_invitation,
    )
    from backend.app.security import AuthenticatedPrincipal

    leader, project, _, _ = _tasks(session, OrganizationType.CORPORATE)
    organization_id, project_id = project.organization_id, project.id
    admin = _user(session)
    owner = AuthenticatedPrincipal(leader.id, leader.auth_version)
    adapter = TestCaptureAdapter()
    create_invitation(session, organization_id, owner, admin.email, "reports", adapter)
    accept_invitation(
        session, adapter.messages[0].token, AuthenticatedPrincipal(admin.id, admin.auth_version)
    )
    change_member(session, organization_id, admin.id, owner, "role", OrganizationRole.ADMIN)
    admin_api = _client(session, monkeypatch, admin)
    leader_api = _client(session, monkeypatch, leader)
    summary = admin_api.post(f"/api/v1/organizations/{organization_id}/reports/preview")
    assert summary.status_code == 200, summary.text
    assert summary.json()["rows"][0][:2] == ["active", 2]
    assert summary.json()["columns"] == [
        "State",
        "Active members",
        "Suspended members",
        "Active departments",
        "Active teams",
    ]
    assert (
        admin_api.post(f"/api/v1/projects/{project_id}/reports/tasks/preview", json={}).status_code
        == 404
    )
    assert (
        admin_api.post(f"/api/v1/organizations/{organization_id}/reports/export/csv").status_code
        == 200
    )
    assert admin_api.post("/api/v1/reports/personal/preview").json()["rows"][0][:2] == [0, 0]
    assert leader_api.post("/api/v1/reports/personal/preview").json()["rows"][0][:2] == [1, 2]
    assert leader_api.post("/api/v1/reports/personal/export/xlsx").status_code == 200
