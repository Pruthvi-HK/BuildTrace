from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from sqlalchemy import text, update
from sqlalchemy.exc import OperationalError
from sqlmodel import Session as DatabaseSession

from backend.app import security
from backend.app.models import SecurityProtocolState
from backend.app.security import AuthenticatedPrincipal, create_access_token, decode_access_token

TEST_SECRET = "test-secret-that-is-long-enough-for-hs256-000000"


@pytest.fixture(autouse=True)
def _clear_app_overrides():
    yield
    from backend.app.main import app

    app.dependency_overrides.clear()


def _settings(monkeypatch):
    monkeypatch.setattr(
        security,
        "get_settings",
        lambda: SimpleNamespace(
            jwt_secret=TEST_SECRET,
            access_token_minutes=30,
        ),
    )


def test_versioned_access_token_round_trips_immutable_principal(monkeypatch):
    _settings(monkeypatch)
    user_id = uuid4()

    principal = decode_access_token(create_access_token(user_id, 7))

    assert principal == AuthenticatedPrincipal(user_id=user_id, auth_version=7)
    with pytest.raises((AttributeError, TypeError)):
        principal.auth_version = 8


@pytest.mark.parametrize("version", [None, True, False, "1", 0, -1, 2**63])
def test_access_token_rejects_missing_or_invalid_version(monkeypatch, version):
    _settings(monkeypatch)
    payload = {"sub": str(uuid4()), "exp": datetime.now(UTC) + timedelta(minutes=1)}
    if version is not None:
        payload["auth_version"] = version
    token = jwt.encode(payload, TEST_SECRET, algorithm="HS256")

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(token)


@pytest.mark.parametrize("subject", [None, 4, "not-a-uuid"])
def test_access_token_rejects_malformed_subject(monkeypatch, subject):
    _settings(monkeypatch)
    token = jwt.encode(
        {
            "sub": subject,
            "auth_version": 1,
            "exp": datetime.now(UTC) + timedelta(minutes=1),
        },
        TEST_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(token)


def test_access_token_rejects_bad_signature_and_expiration(monkeypatch):
    _settings(monkeypatch)
    payload = {
        "sub": str(uuid4()),
        "auth_version": 1,
        "exp": datetime.now(UTC) - timedelta(seconds=1),
    }
    expired = jwt.encode(payload, TEST_SECRET, algorithm="HS256")
    wrong_signature = jwt.encode(
        {**payload, "exp": datetime.now(UTC) + timedelta(minutes=1)},
        "other-secret-that-is-long-enough-for-hs256-000000",
        algorithm="HS256",
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(expired)
    with pytest.raises(jwt.InvalidSignatureError):
        decode_access_token(wrong_signature)


@pytest.mark.parametrize(
    ("state", "capability", "activation_case_id"),
    [
        ("prepared", "account_security_v1", None),
        ("prepared", "account_security_v4", None),
        ("active", "account_security_v4", uuid4()),
    ],
)
def test_startup_accepts_only_supported_compatibility_states(
    monkeypatch, state, capability, activation_case_id
):
    from backend.app import main

    row = SecurityProtocolState(
        singleton_id=1,
        protocol_version=1,
        schema_capability=capability,
        state=state,
        activation_case_id=activation_case_id,
        activation_attestation_id=uuid4() if state == "active" else None,
    )

    class FakeResult:
        def first(self):
            return row

        def scalar_one_or_none(self):
            return "0019_project_tenant_integrity"

    class FakeSession:
        def __init__(self, _engine):
            self.rolled_back = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, statement):
            if "alembic_version" in str(statement):
                return FakeResult()
            return FakeResult()

        def execute(self, _statement):
            class ScalarResult:
                def scalar_one(self):
                    return 1

                def scalar_one_or_none(self):
                    return "0019_project_tenant_integrity"

            return ScalarResult()

        def rollback(self):
            self.rolled_back = True

    monkeypatch.setattr(main, "Session", FakeSession)
    assert main.validate_security_compatibility() == state


def test_startup_rejects_active_protocol_on_unsupported_schema_revision(monkeypatch):
    from backend.app import main

    class FakeResult:
        def first(self):
            return SecurityProtocolState(
                singleton_id=1,
                protocol_version=1,
                schema_capability="account_security_v4",
                state="active",
                activation_case_id=uuid4(),
                activation_attestation_id=uuid4(),
            )

    class FakeSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, statement):
            class RevisionResult:
                def scalar_one_or_none(self):
                    return "0013_emergency_security"

            return RevisionResult() if "alembic_version" in str(statement) else FakeResult()

        def execute(self, _statement):
            class ScalarResult:
                def scalar_one_or_none(self):
                    return "0013_emergency_security"

            return ScalarResult()

    monkeypatch.setattr(main, "Session", FakeSession)
    with pytest.raises(RuntimeError, match="unavailable or unsupported"):
        main.validate_security_compatibility()


def test_startup_rejects_pre_phase6_schema_for_phase6_binary(monkeypatch):
    from backend.app import main

    row = SecurityProtocolState(
        singleton_id=1,
        protocol_version=1,
        schema_capability="account_security_v4",
        state="prepared",
    )

    class FakeResult:
        def first(self):
            return row

        def scalar_one_or_none(self):
            return "0018_invitation_integrity"

    class FakeSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, _statement):
            return FakeResult()

    monkeypatch.setattr(main, "Session", FakeSession)
    with pytest.raises(RuntimeError, match="unavailable or unsupported"):
        main.validate_security_compatibility()


def test_startup_keeps_supported_v3_prepared_schema_compatible(monkeypatch):
    from backend.app import main

    class RevisionResult:
        def scalar_one_or_none(self):
            return "0018_invitation_integrity"

    class ProtocolResult:
        def first(self):
            return SecurityProtocolState(
                singleton_id=1,
                protocol_version=1,
                schema_capability="account_security_v3",
                state="prepared",
            )

    class FakeSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, statement):
            return RevisionResult() if "alembic_version" in str(statement) else ProtocolResult()

        def execute(self, _statement):
            class KeyVersion:
                def scalar_one(self):
                    return 1

            return KeyVersion()

        def rollback(self):
            return None

    monkeypatch.setattr(main, "Session", FakeSession)
    assert main.validate_security_compatibility() == "prepared"


@pytest.mark.parametrize(
    "row",
    [
        None,
        SecurityProtocolState(
            singleton_id=1,
            protocol_version=2,
            schema_capability="account_security_v1",
            state="prepared",
        ),
        SecurityProtocolState(
            singleton_id=1,
            protocol_version=1,
            schema_capability="unsupported",
            state="prepared",
        ),
        SecurityProtocolState(
            singleton_id=1,
            protocol_version=1,
            schema_capability="account_security_v1",
            state="invalid",
        ),
        SecurityProtocolState(
            singleton_id=1,
            protocol_version=1,
            schema_capability="account_security_v3",
            state="active",
            activation_case_id=uuid4(),
        ),
        SecurityProtocolState(
            singleton_id=1,
            protocol_version=1,
            schema_capability="account_security_v4",
            state="active",
            activation_case_id=None,
        ),
    ],
)
def test_startup_fails_closed_for_missing_or_unsupported_state(monkeypatch, row):
    from backend.app import main

    class FakeResult:
        def first(self):
            return row

        def scalar_one_or_none(self):
            return "0014_protocol_activation"

    class FakeSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, statement):
            if "alembic_version" in str(statement):
                return FakeResult()
            return FakeResult()

    monkeypatch.setattr(main, "Session", FakeSession)
    with pytest.raises(RuntimeError, match="unavailable or unsupported"):
        main.validate_security_compatibility()


def test_startup_fails_closed_when_compatibility_state_read_fails(monkeypatch):
    import anyio

    from backend.app import main

    read_attempts = []

    class UnreadableSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def exec(self, statement):
            read_attempts.append(statement)
            raise OperationalError(
                "security protocol read failed", {}, RuntimeError("database unavailable")
            )

    monkeypatch.setattr(main, "Session", UnreadableSession)
    if hasattr(main.app.state, "security_protocol_state"):
        delattr(main.app.state, "security_protocol_state")

    async def start_application():
        async with main.lifespan(main.app):
            pytest.fail("Application startup must not continue without readable protocol state")

    with pytest.raises(OperationalError, match="security protocol read failed"):
        anyio.run(start_application)

    assert len(read_attempts) == 1
    assert not hasattr(main.app.state, "security_protocol_state")


def test_login_rejects_credentials_changed_after_password_verification(
    session, test_engine, monkeypatch
):
    from fastapi.testclient import TestClient
    from sqlmodel import Session as DatabaseSession

    from backend.app.dependencies import get_session
    from backend.app.main import app
    from backend.app.models import User

    user = User(
        email=f"login-race-{uuid4()}@example.edu",
        password_hash="snapshot-hash",
    )
    session.add(user)
    session.commit()
    session.refresh(user)

    def request_session():
        with DatabaseSession(test_engine) as request:
            yield request

    app.dependency_overrides[get_session] = request_session
    monkeypatch.setattr(
        security,
        "get_settings",
        lambda: SimpleNamespace(jwt_secret=TEST_SECRET, access_token_minutes=30),
    )
    import backend.app.routes as routes

    def change_credentials_during_verification(_password, _encoded):
        with DatabaseSession(test_engine) as concurrent:
            changed = concurrent.get(User, user.id)
            changed.password_hash = "new-hash"
            changed.auth_version += 1
            concurrent.add(changed)
            concurrent.commit()
        return True

    monkeypatch.setattr(routes, "verify_password", change_credentials_during_verification)
    try:
        response = TestClient(app).post(
            "/api/v1/auth/login",
            data={"username": user.email, "password": "submitted-password"},
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 401
    assert response.json() == {"detail": "Email or password is incorrect"}


def test_login_holds_authoritative_account_lock_until_versioned_token_commit(
    session, test_engine, monkeypatch
):
    from fastapi.testclient import TestClient

    from backend.app.dependencies import get_session
    from backend.app.main import app
    from backend.app.models import EmailVerificationState, User

    user = User(
        email=f"login-lock-{uuid4()}@example.edu",
        password_hash="stored-hash",
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    request_sessions: list[DatabaseSession] = []

    def request_session():
        with DatabaseSession(test_engine) as request:
            request_sessions.append(request)
            yield request

    app.dependency_overrides[get_session] = request_session
    monkeypatch.setattr(
        security,
        "get_settings",
        lambda: SimpleNamespace(jwt_secret=TEST_SECRET, access_token_minutes=30),
    )
    import backend.app.routes as routes

    monkeypatch.setattr(routes, "verify_password", lambda _password, _encoded: True)
    original_issue = routes.create_access_token
    token_ready = Event()
    release_login = Event()
    login_pid: list[int] = []

    def pause_token_issue(user_id, auth_version):
        token = original_issue(user_id, auth_version)
        login_pid.append(request_sessions[-1].exec(text("SELECT pg_backend_pid()")).one()[0])
        token_ready.set()
        assert release_login.wait(timeout=10)
        return token

    monkeypatch.setattr(routes, "create_access_token", pause_token_issue)

    def login():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.post(
                "/api/v1/auth/login",
                data={"username": user.email, "password": "correct-password"},
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        login_future = executor.submit(login)
        assert token_ready.wait(timeout=10)
        writer_pid: list[int] = []
        writer_started = Event()
        writer_done = Event()

        def advance_auth_version():
            with DatabaseSession(test_engine) as writer:
                writer_pid.append(writer.exec(text("SELECT pg_backend_pid()")).one()[0])
                writer_started.set()
                writer.execute(update(User).where(User.id == user.id).values(auth_version=2))
                writer.commit()
                writer_done.set()

        update_future = executor.submit(advance_auth_version)
        assert writer_started.wait(timeout=5)
        deadline = monotonic() + 5
        blocked = False
        while monotonic() < deadline:
            with test_engine.connect() as connection:
                blocked = connection.execute(
                    text(
                        "SELECT :blocker = ANY(pg_blocking_pids(:waiter)) "
                        "AND wait_event_type = 'Lock' "
                        "FROM pg_stat_activity WHERE pid=:waiter"
                    ),
                    {"blocker": login_pid[0], "waiter": writer_pid[0]},
                ).scalar_one_or_none()
            if blocked:
                break
            sleep(0.025)
        assert blocked and not writer_done.is_set()
        release_login.set()
        login_response = login_future.result(timeout=10)
        update_future.result(timeout=10)

    assert login_response.status_code == 200
    body = login_response.json()
    assert set(body) == {"access_token", "token_type"}
    assert body["token_type"] == "bearer"
    with TestClient(app, raise_server_exceptions=False) as client:
        protected = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
    assert protected.status_code == 401
