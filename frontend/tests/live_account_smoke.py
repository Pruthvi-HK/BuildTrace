"""Opt-in, guarded browser smoke. The owner runner loads the existing conftest."""

import os
import secrets
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path


def test_live_account_smoke(session, tmp_path):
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
    member = None
    if scenario in {"projects", "collaboration"}:
        member = User(
            email=f"phase64-{secrets.token_hex(8)}@example.com",
            password_hash=hash_password(secrets.token_urlsafe(24)),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
        session.add(member)
        session.flush()
    member_id = str(member.id) if member else None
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
                    dict(
                        origin=f"http://127.0.0.1:{port}",
                        profile=str(tmp_path / "chromium"),
                        email=email,
                        password=password,
                        replacement=replacement,
                        scenario=scenario,
                        member=member_id,
                    )
                ),
                text=True,
                timeout=75,
                capture_output=True,
                check=False,
            )
            assert result.returncode == 0, "Chromium failed a live account checkpoint"
            assert "LIVE BROWSER PASS" in result.stdout
            print("LIVE BROWSER PASS")
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive(), "Guarded API did not stop"
