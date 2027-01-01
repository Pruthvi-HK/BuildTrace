from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from backend.app import demonstration
from backend.app.config import Settings

DEMO = {
    "app_environment": "demonstration",
    "demonstration_api_origin": "https://api.example.org",
    "frontend_origin": "https://pages.example.org",
    "database_url": (
        "postgresql+psycopg://restricted:fixture@postgres.example.org/"
        "buildtrace_demonstration?sslmode=verify-full"
    ),
    "jwt_secret": "synthetic-test-only-key-" * 2,
    "account_identity_hmac_key": "12" * 32,
    "account_rate_limit_hmac_key": "34" * 32,
    "account_outbox_aead_key": None,
}


def test_explicit_demonstration_settings():
    settings = Settings(_env_file=None, **DEMO)
    assert settings.app_environment == "demonstration"
    assert settings.evidence_scanner_mode == "disabled"
    assert settings.database_pool_size == 4


@pytest.mark.parametrize(
    "override",
    [
        {"app_environment": "demo"},
        {"app_environment": "development", "demonstration_api_origin": None},
        {"app_environment": "production"},
        {"demonstration_api_origin": None},
        {"demonstration_api_origin": "https://pages.example.org"},
        {"demonstration_api_origin": "http://api.example.org"},
        {"database_url": DEMO["database_url"].replace("buildtrace_demonstration", "buildtrace")},
        {"database_url": DEMO["database_url"].replace("verify-full", "require")},
        {"smtp_host": "mail.example.org"},
        {"evidence_scanner_mode": "development_unscanned"},
        {"github_integration_enabled": True},
        {"account_rate_limit_hmac_key": None},
        {"account_outbox_aead_key": "45" * 32},
        {"database_pool_size": 5},
    ],
)
def test_conflicts_fail_closed(override):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **(DEMO | override))


def test_production_still_requires_scanner():
    values = DEMO | {
        "app_environment": "production",
        "demonstration_api_origin": None,
        "database_url": DEMO["database_url"].replace("buildtrace_demonstration", "production"),
        "evidence_storage_root": "/private/evidence",
        "account_outbox_aead_key": "45" * 32,
    }
    # Provide a path that is absolute on both Linux and Windows.
    from pathlib import Path

    values["evidence_storage_root"] = Path.cwd()
    with pytest.raises(ValidationError, match="local scanner socket"):
        Settings(_env_file=None, **values)
    settings = Settings(
        _env_file=None,
        **values,
        evidence_scanner_mode="configured",
        evidence_scanner_socket=Path.cwd() / "clamd.sock",
    )
    assert settings.app_environment == "production"


def test_restricted_service_entry_rejects_before_session_access(monkeypatch):
    from backend.app.evidence_recovery import recover_orphaned_evidence
    from backend.app.notification_worker import process_notification_batch
    from backend.app.reminder_scheduler import evaluate_reminders
    from backend.app.services import authorize_evidence_submission, register_user

    monkeypatch.setattr(
        demonstration, "get_settings", lambda: SimpleNamespace(app_environment="demonstration")
    )
    with pytest.raises(HTTPException) as registration:
        register_user(None, "fixture@example.org", "unused")
    assert registration.value.status_code == 403
    with pytest.raises(HTTPException) as evidence:
        authorize_evidence_submission(None, None, None, None)
    assert evidence.value.status_code == 403
    for worker in (evaluate_reminders, process_notification_batch):
        with pytest.raises(HTTPException) as blocked:
            worker(None)
        assert blocked.value.status_code == 403
    with pytest.raises(HTTPException) as recovery:
        recover_orphaned_evidence(database_engine=None)
    assert recovery.value.status_code == 403


def test_pdf_download_is_rejected_before_data_access(monkeypatch):
    from backend.app.report_routes import _download

    monkeypatch.setattr(
        demonstration, "get_settings", lambda: SimpleNamespace(app_environment="demonstration")
    )

    def load():
        raise AssertionError("source data accessed for disabled PDF format")

    with pytest.raises(HTTPException) as blocked:
        _download(None, None, "project", None, "progress", "pdf", load, load)
    assert blocked.value.status_code == 403


@pytest.mark.parametrize(
    ("path", "method", "allowed"),
    [
        ("/api/v1/auth/portfolio-session", "POST", True),
        ("/api/v1/projects/{project_id}/tasks", "GET", True),
        ("/api/v1/projects/{project_id}/tasks", "POST", False),
        ("/api/v1/projects/{project_id}/tasks/{task_id}", "PATCH", False),
        ("/api/v1/projects/{project_id}/submissions", "GET", False),
        ("/api/v1/reports/personal/export/{format}", "POST", True),
        ("/api/v1/auth/login", "POST", False),
        ("/api/v1/auth/password", "PATCH", False),
    ],
)
def test_portfolio_route_boundary(monkeypatch, path, method, allowed):
    monkeypatch.setattr(
        demonstration,
        "get_settings",
        lambda: SimpleNamespace(app_environment="demonstration", portfolio_guest_id="synthetic"),
    )
    request = SimpleNamespace(
        scope={"route": SimpleNamespace(path=path)}, method=method, path_params={}
    )
    if allowed:
        demonstration.restrict_route(request)
    else:
        with pytest.raises(HTTPException) as rejected:
            demonstration.restrict_route(request)
        assert rejected.value.status_code == 403


def test_production_cannot_enable_portfolio_access():
    with pytest.raises(ValidationError, match="PORTFOLIO_GUEST_ID"):
        Settings(
            _env_file=None,
            portfolio_guest_id="98efa590-3c48-4eb4-8a7f-4fdc4187dd14",
            app_environment="production",
            jwt_secret=DEMO["jwt_secret"],
        )


def test_public_token_becomes_invalid_when_portfolio_is_disabled(monkeypatch):
    from uuid import uuid4

    import jwt

    from backend.app import security

    guest = uuid4()
    settings = Settings(_env_file=None, portfolio_guest_id=guest, **DEMO)
    monkeypatch.setattr(security, "get_settings", lambda: settings)
    ordinary_token = security.create_access_token(guest)
    with pytest.raises(jwt.InvalidTokenError):
        security.decode_access_token(ordinary_token)
    token = security.create_access_token(guest, auth_version=2, portfolio=True)
    assert security.decode_access_token(token).user_id == guest
    settings.portfolio_guest_id = None
    with pytest.raises(jwt.InvalidTokenError):
        security.decode_access_token(token)
