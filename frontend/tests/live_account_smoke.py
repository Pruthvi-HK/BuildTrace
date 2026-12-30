"""Opt-in, guarded browser smoke. The owner runner loads the existing conftest."""

import os
import secrets
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest


@pytest.fixture
def evidence_browser_files(session, tmp_path, monkeypatch):
    if os.environ.get("BT_LIVE_SCENARIO") not in {"evidence", "corporateevidence"}:
        yield {}
        return

    from backend.app import routes
    from backend.app.evidence_storage_admin import get_database_storage_identity
    from backend.app.main import app
    from backend.app.storage import DevelopmentUnscannedScanner, PrivateEvidenceStorage

    assert os.environ.get("APP_ENVIRONMENT") == "test"
    assert os.environ.get("DATABASE_URL") == os.environ["BUILDTRACE_TEST_DATABASE_URL"]
    identity = get_database_storage_identity(session)
    with TemporaryDirectory(prefix="evidence-smoke-", dir=tmp_path) as directory:
        root = Path(directory)
        storage = root / "storage"
        PrivateEvidenceStorage.initialize_root(storage, identity)
        settings = routes.get_settings().model_copy(update={"evidence_storage_root": storage})
        monkeypatch.setattr(routes, "get_settings", lambda: settings)
        monkeypatch.setattr(
            app.state, "evidence_scanner", DevelopmentUnscannedScanner(), raising=False
        )
        proof = root / "field-notes.txt"
        contents = "Synthetic BuildTrace field notes.\n"
        proof.write_bytes(contents.encode())
        downloads = root / "downloads"
        downloads.mkdir()
        yield {"attachment": str(proof), "contents": contents, "downloads": str(downloads)}
        assert not any((storage / ".staging").iterdir()), "Staged upload residue remains"
    assert not root.exists(), "Isolated browser storage was not removed"


def test_live_account_smoke(session, tmp_path, evidence_browser_files):
    run_live_smoke(session, tmp_path, evidence_browser_files)


def run_live_smoke(
    session,
    tmp_path,
    evidence_browser_files,
    *,
    dashboard_fixture=None,
    notification_fixture=None,
    github_fixture=None,
    github_prepare=None,
):
    import uvicorn
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    from backend.app.main import app
    from backend.app.models import EmailVerificationState, User
    from backend.app.security import hash_password

    root = Path.cwd()
    assets = root / "frontend" / "dist"
    assert (assets / "index.html").is_file()
    email = f"phase62-{secrets.token_hex(8)}@example.com"
    password = secrets.token_urlsafe(24)
    replacement = secrets.token_urlsafe(24)
    session.add(
        User(
            email=email,
            password_hash=hash_password(password),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
    )
    scenario = os.environ.get("BT_LIVE_SCENARIO", "account")
    if dashboard_fixture:
        scenario = "dashboards"
    if notification_fixture:
        scenario = "notifications"
    if github_fixture:
        scenario = "githubdevelopment"
    member = None
    member_password = secrets.token_urlsafe(24)
    if scenario in {"projects", "collaboration", "evidence", "corporateevidence"}:
        member = User(
            email=f"phase64-{secrets.token_hex(8)}@example.com",
            password_hash=hash_password(member_password),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
        session.add(member)
        session.flush()
    member_id = str(member.id) if member else None
    member_email = member.email if member else None
    reviewer = scenario in {"evidence", "corporateevidence"}
    employee_details = {}
    if scenario == "corporateevidence":
        employee_password = secrets.token_urlsafe(24)
        employee = User(
            email=f"phase610-{secrets.token_hex(8)}@example.com",
            password_hash=hash_password(employee_password),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
        session.add(employee)
        session.flush()
        employee_details = {
            "employee_id": str(employee.id),
            "employee_email": employee.email,
            "employee_password": employee_password,
        }
    session.commit()
    session.close()
    app.mount("/assets", StaticFiles(directory=assets / "assets"), name="smoke-assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend_entry(path: str):
        if path.startswith("api/"):
            from fastapi import HTTPException

            raise HTTPException(status_code=404)
        return FileResponse(assets / "index.html")

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        if github_prepare:
            github_prepare(f"http://127.0.0.1:{port}")
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="critical"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started, "Guarded API did not start"
            import json

            public_env = {
                key: os.environ[key]
                for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "ProgramFiles")
                if key in os.environ
            }
            result = subprocess.run(
                ["node", str(root / "frontend/tests/live-account-smoke.mjs")],
                env=public_env,
                input=json.dumps(
                    {
                        **dict(
                            origin=f"http://127.0.0.1:{port}",
                            profile=str(tmp_path / "chromium"),
                            email=email,
                            password=password,
                            replacement=replacement,
                            scenario=scenario,
                            member=member_id,
                            reviewer_email=member_email if reviewer else None,
                            reviewer_password=member_password if reviewer else None,
                            **employee_details,
                            **evidence_browser_files,
                        ),
                        **(dashboard_fixture or {}),
                        **(notification_fixture or {}),
                        **(github_fixture or {}),
                    }
                ),
                text=True,
                timeout=75,
                capture_output=True,
                check=False,
            )
            if github_fixture and result.returncode:
                pytest.fail("GitHub Chromium checkpoint: " + result.stderr.strip(), pytrace=False)
            if github_fixture:
                assert "GITHUB DEVELOPMENT PASS" in result.stdout
                for line in result.stdout.splitlines():
                    if line.startswith(("GITHUB SCREENSHOT ", "GITHUB MEASURE ", "GITHUB AXE ")):
                        print(line)
                print("GITHUB DEVELOPMENT PASS")
            if notification_fixture and result.returncode:
                pytest.fail(
                    "Notification Chromium checkpoint: " + result.stderr.strip(), pytrace=False
                )
            if dashboard_fixture and result.returncode:
                detail = result.stderr.strip()
                pytest.fail("Dashboard Chromium checkpoint: " + detail, pytrace=False)
            assert result.returncode == 0, "Chromium failed a live account checkpoint"
            assert "LIVE BROWSER PASS" in result.stdout
            if dashboard_fixture:
                assert "LIVE DASHBOARDS PASS" in result.stdout
                print("LIVE DASHBOARDS PASS")
            if notification_fixture:
                assert "LIVE NOTIFICATIONS PASS" in result.stdout
                print("LIVE NOTIFICATIONS PASS")
            if scenario == "corporateevidence":
                assert "CORPORATE EVIDENCE PASS" in result.stdout
                print("CORPORATE EVIDENCE PASS")
            print("LIVE BROWSER PASS")
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive(), "Guarded API did not stop"
