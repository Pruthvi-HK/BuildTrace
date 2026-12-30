from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.config import Settings
from backend.app.local_scanner import LocalClamdScanner
from backend.app.models import EvidenceScanStatus
from backend.app.production_http import ProductionHTTPPolicy
from backend.app.storage import ScannerUnavailable


def production_settings(tmp_path, **changes):
    return Settings(
        _env_file=None,
        **(
            {
                "app_environment": "production",
                "database_url": (
                    "postgresql+psycopg://fixture:fixture@db.example.test/buildtrace"
                    "?sslmode=verify-full"
                ),
                "frontend_origin": "https://app.example.test",
                "jwt_secret": "fixture-signing-material-" * 3,
                "evidence_storage_root": tmp_path / "private",
                "evidence_scanner_mode": "configured",
                "evidence_scanner_socket": tmp_path / "scanner.sock",
                "account_identity_hmac_key": "01" * 32,
                "account_rate_limit_hmac_key": "02" * 32,
                "account_outbox_aead_key": "03" * 32,
            }
            | changes
        ),
    )


def test_restoration_delivery_fails_closed_in_production(tmp_path, monkeypatch):
    from backend.app import email_delivery

    settings = production_settings(tmp_path)
    monkeypatch.setattr(email_delivery, "get_settings", lambda: settings)
    session = MagicMock()
    adapter = MagicMock()
    with pytest.raises(email_delivery.DeliveryUnavailable, match="Restricted restoration"):
        email_delivery.deliver_emergency_restoration(session, adapter)
    assert session.mock_calls == []
    assert adapter.mock_calls == []


@pytest.mark.parametrize(
    "changes,setting",
    [
        ({"database_url": "bad-fixture-secret"}, "DATABASE_URL"),
        ({"frontend_origin": "https://app.example.test/a"}, "FRONTEND_ORIGIN"),
        ({"frontend_origin": "https://bad host.example.test"}, "FRONTEND_ORIGIN"),
        ({"access_token_minutes": 1440}, "ACCESS_TOKEN_MINUTES"),
        ({"evidence_storage_root": Path("relative")}, "EVIDENCE_STORAGE_ROOT"),
        ({"evidence_scanner_socket": None}, "Evidence scanning"),
        ({"account_identity_hmac_key": None}, "account identity"),
    ],
)
def test_production_rejects_unsafe_settings_without_reflecting_values(tmp_path, changes, setting):
    with pytest.raises(ValidationError, match=setting) as error:
        production_settings(tmp_path, **changes)
    assert "bad-fixture-secret" not in str(error.value)


def test_production_http_uses_scope_scheme_and_applies_private_headers(tmp_path):
    settings = production_settings(tmp_path)
    assert not settings.github_integration_enabled
    app = FastAPI()
    app.add_middleware(ProductionHTTPPolicy)

    @app.get("/api/probe")
    def probe():
        return {"result": "ok"}

    with TestClient(app) as insecure:
        blocked = insecure.get("/api/probe", headers={"X-Forwarded-Proto": "https"})
    assert blocked.status_code == 400
    assert "strict-transport-security" not in blocked.headers
    with TestClient(app, base_url="https://app.example.test") as secure:
        allowed = secure.get("/api/probe")
    assert allowed.status_code == 200
    assert allowed.headers["cache-control"] == "private, no-store"
    assert allowed.headers["referrer-policy"] == "no-referrer"
    assert allowed.headers["x-content-type-options"] == "nosniff"
    assert allowed.headers["strict-transport-security"] == "max-age=31536000"


@pytest.mark.parametrize(
    "reply,approved",
    [
        ([b"stream: ", b"OK\x00"], True),
        ([b"stream: fixture FOUND\x00"], False),
        ([b"stream: OK"], False),
        ([b"stream: OK\x00junk"], False),
        ([b"x" * 4096], False),
    ],
)
def test_local_scanner_demands_complete_definite_clean_reply(
    tmp_path, monkeypatch, reply, approved
):
    payload = tmp_path / "synthetic-evidence"
    payload.write_bytes(b"fixture")
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.recv.side_effect = [*reply, b""]
    scanner = LocalClamdScanner(tmp_path / "scanner.sock", timeout=1)
    monkeypatch.setattr(LocalClamdScanner, "_connect", lambda _scanner: connection)
    if approved:
        assert scanner.scan(payload) == EvidenceScanStatus.CLEAN
    else:
        with pytest.raises(ScannerUnavailable):
            scanner.scan(payload)
    assert [call.args[0] for call in connection.sendall.call_args_list] == [
        b"zINSTREAM\x00",
        b"\x00\x00\x00\x07",
        b"fixture",
        b"\x00" * 4,
    ]


def test_smtp_requires_validated_tls_and_does_not_expose_provider_failure(monkeypatch):
    from pydantic import SecretStr

    from backend.app.email_delivery import DeliveryUnavailable
    from backend.app.smtp_delivery import SMTPDeliveryAdapter

    transport = MagicMock()
    client = transport.return_value.__enter__.return_value
    client.send_message.return_value = {}
    monkeypatch.setattr("smtplib.SMTP_SSL", transport)
    adapter = SMTPDeliveryAdapter(
        "smtp.example.test", "fixture-user", SecretStr("fixture-password"), "sender@example.test"
    )
    token = "x" * 43
    adapter.send("recipient@example.test", "password_recovery", token)
    context = transport.call_args.kwargs["context"]
    assert context.check_hostname and transport.call_args.kwargs["timeout"] == 5
    assert token in client.send_message.call_args.args[0].get_content()
    client.send_message.side_effect = TimeoutError(token)
    with pytest.raises(DeliveryUnavailable, match="SMTP delivery failed") as error:
        adapter.send("recipient@example.test", "password_recovery", token)
    assert token not in str(error.value)
    assert "fixture-password" not in repr(adapter)


def test_runtime_database_role_gate(test_engine, protocol_activation_role_engines):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    from sqlmodel import Session

    from backend.app.production_database import validate_runtime_database_role

    with Session(test_engine) as migrator:
        with pytest.raises(RuntimeError, match="runtime privileges"):
            validate_runtime_database_role(migrator)
    for key in ("executor", "attestor"):
        with Session(protocol_activation_role_engines[key]) as privileged:
            with pytest.raises(RuntimeError, match="runtime privileges"):
                validate_runtime_database_role(privileged)
    with Session(protocol_activation_role_engines["ordinary"]) as ordinary:
        validate_runtime_database_role(ordinary)
        assert ordinary.execute(text("SELECT state FROM security_protocol_state")).scalar_one() == (
            "prepared"
        )
        for statement in (
            "CREATE TABLE public.stage93_prohibited_probe (id integer)",
            "SET ROLE buildtrace_protocol_readiness_attestor",
            "UPDATE public.account_security_events SET metadata = '{}' WHERE false",
        ):
            with pytest.raises(DBAPIError) as denied:
                with ordinary.begin_nested():
                    ordinary.execute(text(statement))
                    # Roll back the savepoint even if a security regression allowed it.
                    raise AssertionError("ordinary role obtained a prohibited privilege")
            assert denied.value.orig.sqlstate == "42501"


def test_production_request_limit_rejects_stream_before_calling_route(monkeypatch):
    from fastapi import Request

    monkeypatch.setattr("backend.app.production_http._JSON_BODY_LIMIT", 8)
    calls = []
    app = FastAPI()
    app.add_middleware(ProductionHTTPPolicy)

    @app.post("/api/probe")
    async def probe(request: Request):
        calls.append(await request.body())
        return {"accepted": len(calls[-1])}

    with TestClient(app, base_url="https://app.example.test") as client:
        allowed = client.post("/api/probe", content=b"12345678")
        rejected = client.post("/api/probe", content=iter((b"12345", b"67890")))
    assert allowed.json() == {"accepted": 8}
    assert rejected.status_code == 413
    assert rejected.headers["cache-control"] == "private, no-store"
    assert calls == [b"12345678"]


@pytest.mark.parametrize("reply", [b"PONG\x00", b"ERROR\x00", b"PONG"])
def test_clamd_readiness_requires_framed_pong(tmp_path, monkeypatch, reply):
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.recv.side_effect = [reply, b""]
    scanner = LocalClamdScanner(tmp_path / "scanner.sock", timeout=1)
    monkeypatch.setattr(LocalClamdScanner, "_connect", lambda _scanner: connection)
    if reply == b"PONG\x00":
        scanner.check_ready()
    else:
        with pytest.raises(ScannerUnavailable):
            scanner.check_ready()
    connection.sendall.assert_called_once_with(b"zPING\x00")


def test_production_host_validation_does_not_use_forwarded_host():
    from starlette.middleware.trustedhost import TrustedHostMiddleware

    app = FastAPI()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["app.example.test"])
    app.add_middleware(ProductionHTTPPolicy)

    @app.get("/api/probe")
    def probe():
        return {"ok": True}

    with TestClient(app, base_url="https://app.example.test") as client:
        assert client.get("/api/probe").status_code == 200
        response = client.get(
            "/api/probe",
            headers={"Host": "untrusted.example.test", "X-Forwarded-Host": "app.example.test"},
        )
    assert response.status_code == 400
    assert response.headers["cache-control"] == "private, no-store"
