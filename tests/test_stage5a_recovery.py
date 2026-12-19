import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError
from sqlmodel import Session as DatabaseSession
from sqlmodel import select

from backend.app.account_security import (
    AccountSecurityRejected,
    AccountSecurityUnavailable,
    confirm_email_change,
    email_identity_digest,
    get_or_create_email_identity,
    issue_account_token,
    redeem_recovery_or_claim,
    request_account_token,
    request_email_change,
)
from backend.app.config import get_settings
from backend.app.dependencies import get_current_user, get_session
from backend.app.email_delivery import (
    DeliveryUnavailable,
    TestCaptureAdapter,
    _finalize_delivery,
    _register_key,
    decrypt_delivery,
    deliver_one,
)
from backend.app.main import app
from backend.app.models import (
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityEvent,
    EmailIdentityGeneration,
    EmailVerificationState,
    Membership,
    Project,
    ProjectRole,
    SecurityEmailOutbox,
    SecurityRateLimitBucket,
    User,
)
from backend.app.rate_limits import (
    keyed_digest,
    reserve_redemption_attempt,
    settle_redemption_attempt,
)
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password


def _client_session(test_engine):
    def request_session():
        with DatabaseSession(test_engine) as session:
            yield session

    app.dependency_overrides[get_session] = request_session
    return request_session


def test_ordinary_token_issuance_rejects_emergency_restoration_purpose(session):
    user = User(
        email=f"ordinary-token-purpose-{uuid4()}@example.edu",
        password_hash=hash_password("ordinary-token-purpose-test-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()

    assert not request_account_token(
        session, user.email, AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION
    )
    assert session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user.id)
    ).all() == []
    assert session.exec(
        select(SecurityEmailOutbox).join(
            AccountRecoveryToken, AccountRecoveryToken.id == SecurityEmailOutbox.token_id
        ).where(AccountRecoveryToken.user_id == user.id)
    ).all() == []
    with pytest.raises(AccountSecurityUnavailable):
        issue_account_token(
            session,
            user=user,
            email=user.email,
            purpose=AccountRecoveryTokenPurpose.ACCOUNT_EMERGENCY_RESTORATION,
        )
    session.rollback()


def _install_audit_failure_trigger(test_engine, event_type: str) -> None:
    with test_engine.begin() as connection:
        connection.execute(
            text(
                "DROP TRIGGER IF EXISTS phase24_test_reject_security_audit "
                "ON account_security_events"
            )
        )
        connection.execute(text("DROP FUNCTION IF EXISTS phase24_test_reject_security_audit()"))
        connection.execute(
            text(
                "CREATE FUNCTION phase24_test_reject_security_audit() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN "
                f"IF NEW.event_type = '{event_type}' THEN "
                "RAISE EXCEPTION 'controlled audit insertion failure' "
                "USING ERRCODE = 'check_violation'; END IF; RETURN NEW; END $$"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER phase24_test_reject_security_audit "
                "BEFORE INSERT ON account_security_events "
                "FOR EACH ROW EXECUTE FUNCTION phase24_test_reject_security_audit()"
            )
        )


def _remove_audit_failure_trigger(test_engine) -> None:
    with test_engine.begin() as connection:
        connection.execute(
            text(
                "DROP TRIGGER IF EXISTS phase24_test_reject_security_audit "
                "ON account_security_events"
            )
        )
        connection.execute(text("DROP FUNCTION IF EXISTS phase24_test_reject_security_audit()"))


def _wait_until_lock_waiting(test_engine, blocker_pid: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with test_engine.connect() as observer:
            waiting = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                    "WHERE :blocker_pid = ANY(pg_blocking_pids(pid)))"
                ),
                {"blocker_pid": blocker_pid},
            ).scalar_one()
        if waiting:
            return
        time.sleep(0.02)
    raise AssertionError(f"No PostgreSQL lock wait observed on backend {blocker_pid}")


def test_pending_registration_requires_fresh_password_claim(session, test_engine):
    _client_session(test_engine)
    email = f"claim-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        created = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "old-unverified-password"},
        )
        assert created.status_code == 201
        user = session.exec(select(User).where(User.email == email)).one()
        assert user.email_verification_state == EmailVerificationState.PENDING_CLAIM
        old_login = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": "old-unverified-password"},
        )
        assert old_login.status_code == 401

        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw_token = decrypt_delivery(session, outbox, token).token
        claimed = client.post(
            "/api/v1/auth/email-claims",
            json={"token": raw_token, "new_password": "new-verified-password"},
        )
        assert claimed.status_code == 204
        session.expire_all()
        user = session.get(User, user.id)
        assert user.email_verification_state == EmailVerificationState.VERIFIED
        assert user.auth_version == 2
        assert verify_password("new-verified-password", user.password_hash)
        assert not verify_password("old-unverified-password", user.password_hash)
        assert (
            session.exec(
                select(AccountRecoveryToken.consumed_at).where(AccountRecoveryToken.id == token.id)
            ).one()
            is not None
        )
        old_login = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": "old-unverified-password"},
        )
        assert old_login.status_code == 401
        new_login = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": "new-verified-password"},
        )
        assert new_login.status_code == 200
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    ("path", "body", "secrets"),
    [
        (
            "/api/v1/auth/recovery-redemptions",
            {"token": "DUMMY_RECOVERY_SECRET", "new_password": "DUMMY_SHORT_PASSWORD"},
            ["DUMMY_RECOVERY_SECRET", "DUMMY_SHORT_PASSWORD"],
        ),
        (
            "/api/v1/auth/email-claims",
            {"token": 42, "new_password": {"secret": "DUMMY_PASSWORD_SECRET"}},
            ["DUMMY_PASSWORD_SECRET"],
        ),
        (
            "/api/v1/auth/email-change-confirmations",
            {"token": "DUMMY_CONFIRMATION_SECRET", "new_email": "not-an-email"},
            ["DUMMY_CONFIRMATION_SECRET"],
        ),
        (
            "/api/v1/auth/email-change-requests",
            {"new_email": "not-an-email", "current_password": {"secret": "DUMMY_CURRENT_SECRET"}},
            ["DUMMY_CURRENT_SECRET"],
        ),
        (
            "/api/v1/auth/register",
            {"email": "not-an-email", "password": {"secret": "DUMMY_REGISTER_SECRET"}},
            ["DUMMY_REGISTER_SECRET"],
        ),
        (
            "/api/v1/auth/login",
            {"username": "dummy-user", "password": {"secret": "DUMMY_LOGIN_SECRET"}},
            ["DUMMY_LOGIN_SECRET"],
        ),
    ],
)
def test_secret_bearing_validation_errors_never_reflect_submitted_values(
    test_engine, caplog, path, body, secrets
):
    _client_session(test_engine)
    from backend.app.security import AuthenticatedPrincipal

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedPrincipal(
        user_id=uuid4(), auth_version=1
    )
    try:
        response = TestClient(app).post(path, json=body)
        assert response.status_code == 422
        rendered = response.text + caplog.text
        for secret in secrets:
            assert secret not in rendered
        assert '"input"' not in response.text
        assert '"ctx"' not in response.text
    finally:
        app.dependency_overrides.clear()


def test_malformed_secret_bearing_json_does_not_reflect_body_or_log(caplog):
    marker = "DUMMY_MALFORMED_TOKEN_SECRET"
    response = TestClient(app).post(
        "/api/v1/auth/recovery-redemptions",
        content='{"token":"' + marker + '","new_password":"unterminated',
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422
    assert marker not in response.text + caplog.text
    assert '"input"' not in response.text


def test_crypto_configuration_rejects_effective_key_reuse_and_accepts_independent_keys():
    from backend.app.config import Settings

    jwt, identity, rate, aead = "j" * 32, "11" * 32, "22" * 32, "33" * 32
    Settings(
        jwt_secret=jwt,
        account_identity_hmac_key=identity,
        account_rate_limit_hmac_key=rate,
        account_outbox_aead_key=aead,
    )
    effective = {
        "jwt_signing": jwt.encode(),
        "email_identity_hmac": bytes.fromhex(identity),
        "rate_limit_hmac": bytes.fromhex(rate),
        "outbox_aead": bytes.fromhex(aead),
    }
    settings_field = {
        "jwt_signing": "jwt_secret",
        "email_identity_hmac": "account_identity_hmac_key",
        "rate_limit_hmac": "account_rate_limit_hmac_key",
        "outbox_aead": "account_outbox_aead_key",
    }
    for index, first in enumerate(effective):
        for second in list(effective)[index + 1 :]:
            shared = effective[first]
            values = {
                "jwt_secret": jwt,
                "account_identity_hmac_key": identity,
                "account_rate_limit_hmac_key": rate,
                "account_outbox_aead_key": aead,
            }
            for purpose in (first, second):
                field = settings_field[purpose]
                values[field] = shared.decode() if purpose == "jwt_signing" else shared.hex()
            with pytest.raises(ValueError, match="independent"):
                Settings(**values)
    with pytest.raises(ValueError, match="Invalid outbox_aead"):
        Settings(jwt_secret=jwt, account_outbox_aead_key="not-hex")
    with pytest.raises(ValueError, match="Invalid outbox_aead"):
        Settings(jwt_secret=jwt, account_outbox_aead_key="44" * 31)


def test_settings_key_validation_error_does_not_render_secret_material():
    from backend.app.config import Settings

    secret = "55" * 32
    with pytest.raises(ValueError) as caught:
        Settings(
            jwt_secret="j" * 32,
            account_identity_hmac_key=secret,
            account_rate_limit_hmac_key=secret,
        )
    assert secret not in str(caught.value)


def test_crypto_key_registry_rejects_duplicate_material_and_versions(session):
    key = bytes.fromhex("66" * 32)
    _register_key(session, "outbox_aead", 1, key)
    session.commit()
    with pytest.raises(DeliveryUnavailable):
        _register_key(session, "outbox_aead", 2, key)
    session.rollback()
    with pytest.raises(DeliveryUnavailable):
        _register_key(session, "email_identity_hmac", 1, key)
    session.rollback()


def test_public_response_padding_uses_bounded_worker_sleep(monkeypatch):
    import backend.app.routes as routes

    times, sleeps = iter((10.07,)), []
    monkeypatch.setattr(routes.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(routes.time, "sleep", sleeps.append)
    routes._pad_public_account_security_response(10.0)
    assert sleeps == [pytest.approx(0.13)]
    monkeypatch.setattr(routes.time, "monotonic", lambda: 11.0)
    monkeypatch.setattr(routes.time, "sleep", lambda _delay: pytest.fail("unexpected sleep"))
    routes._pad_public_account_security_response(10.0)


def _pending_test_delivery(session, email_prefix):
    user = User(
        email=f"{email_prefix}-{uuid4()}@example.edu",
        password_hash=hash_password("delivery-worker-test-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    assert request_account_token(
        session, user.email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    outbox = session.exec(select(SecurityEmailOutbox)).one()
    return outbox.id


def test_competing_delivery_workers_lease_one_item_exclusively(session, test_engine):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from backend.app.email_delivery import CapturedMessage

    outbox_id = _pending_test_delivery(session, "delivery-compete")
    entered_send, release_send = Event(), Event()
    adapter = TestCaptureAdapter()

    def paused_send(recipient, purpose, token):
        entered_send.set()
        if not release_send.wait(8):
            raise TimeoutError("first delivery worker was not released")
        adapter.messages.append(CapturedMessage(recipient, purpose, token))

    adapter.send = paused_send
    executor = ThreadPoolExecutor(max_workers=2)
    first = None
    try:
        def first_worker():
            with DatabaseSession(test_engine) as worker:
                return deliver_one(worker, adapter)

        first = executor.submit(first_worker)
        assert entered_send.wait(8)
        with DatabaseSession(test_engine) as second_session:
            assert deliver_one(second_session, TestCaptureAdapter()) is False
        release_send.set()
        assert first.result(timeout=10) is True
        with DatabaseSession(test_engine) as verify:
            verify.expire_all()
            outbox = verify.get(SecurityEmailOutbox, outbox_id)
            assert outbox.state == "sent"
            assert outbox.attempt_count == 1
            assert outbox.ciphertext is None
    finally:
        release_send.set()
        executor.shutdown(wait=True, cancel_futures=True)


def test_expired_delivery_lease_reclamation_fences_live_stale_worker(session, test_engine):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event, Lock

    outbox_id = _pending_test_delivery(session, "delivery-fence")
    first_entered, release_first, second_entered = Event(), Event(), Event()
    calls_lock, calls = Lock(), []
    adapter = TestCaptureAdapter()

    def controlled_send(recipient, purpose, token):
        with calls_lock:
            calls.append((recipient, purpose, token))
            number = len(calls)
        if number == 1:
            first_entered.set()
            if not release_first.wait(8):
                raise TimeoutError("stale delivery worker was not released")
        else:
            second_entered.set()

    adapter.send = controlled_send
    executor = ThreadPoolExecutor(max_workers=2)
    try:
        def run_worker():
            with DatabaseSession(test_engine) as worker:
                return deliver_one(worker, adapter)

        first = executor.submit(run_worker)
        assert first_entered.wait(8)
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE security_email_outbox SET lease_expires_at = "
                    "clock_timestamp() - interval '1 second' WHERE id = :id"
                ),
                {"id": outbox_id},
            )
        second = executor.submit(run_worker)
        assert second_entered.wait(8)
        assert second.result(timeout=10) is True
        release_first.set()
        assert first.result(timeout=10) is True
        with DatabaseSession(test_engine) as verify:
            outbox = verify.get(SecurityEmailOutbox, outbox_id)
            assert outbox.state == "sent"
            assert outbox.attempt_count == 2
            assert outbox.ciphertext is None
            assert outbox.lease_token is None
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("winner", ["success", "terminal_failure"])
def test_competing_delivery_finalizers_serialize_terminal_and_success_outcomes(
    session, test_engine, winner
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from backend.app.email_delivery import MAX_DELIVERY_ATTEMPTS

    outbox_id = _pending_test_delivery(session, f"delivery-finalize-{winner}")
    outbox = session.get(SecurityEmailOutbox, outbox_id)
    token = session.get(AccountRecoveryToken, outbox.token_id)
    user_id, token_id = token.user_id, token.id
    lease = uuid4()
    outbox.state = "leased"
    outbox.lease_token = lease
    outbox.lease_expires_at = datetime.now(UTC) + timedelta(minutes=1)
    outbox.attempt_count = MAX_DELIVERY_ATTEMPTS
    outbox.last_attempt_at = datetime.now(UTC)
    session.commit()

    # This second, independently valid token proves terminal handling is scoped.
    assert request_account_token(
        session,
        session.get(User, user_id).email,
        AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
    )
    unrelated = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user_id,
            AccountRecoveryToken.id != token_id,
        )
    ).one()

    first_succeeded = winner == "success"
    entered_flush, release_first = Event(), Event()
    first_pid: list[int] = []
    outcomes: list[str] = []
    executor = ThreadPoolExecutor(max_workers=2)

    def finalize(succeeded: bool, pause: bool) -> None:
        with DatabaseSession(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def hold_winner(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, SecurityEmailOutbox)
                        and row.id == outbox_id
                        and row.state in {"sent", "terminal"}
                        for row in db_session.dirty
                    ):
                        first_pid.append(
                            db_session.connection()
                            .exec_driver_sql("SELECT pg_backend_pid()")
                            .scalar_one()
                        )
                        entered_flush.set()
                        if not release_first.wait(8):
                            raise TimeoutError("winning finalizer was not released")
            _finalize_delivery(worker, outbox_id, token_id, lease, succeeded)
            outcomes.append("finished")

    first = executor.submit(finalize, first_succeeded, True)
    second = None
    try:
        assert entered_flush.wait(8)
        second = executor.submit(finalize, not first_succeeded, False)
        _wait_until_lock_waiting(test_engine, first_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        assert outcomes == ["finished", "finished"]

        with DatabaseSession(test_engine) as verify:
            final_row = verify.get(SecurityEmailOutbox, outbox_id)
            final_token = verify.get(AccountRecoveryToken, token_id)
            unrelated_after = verify.get(AccountRecoveryToken, unrelated.id)
            terminal_events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user_id,
                    AccountSecurityEvent.event_type == "account.security_delivery_terminated",
                )
            ).all()
            assert final_row.state == ("sent" if first_succeeded else "terminal")
            assert final_row.attempt_count == MAX_DELIVERY_ATTEMPTS
            assert final_row.ciphertext is None
            assert final_row.lease_token is None
            assert final_row.lease_expires_at is None
            assert (final_token.revoked_at is not None) is (not first_succeeded)
            assert unrelated_after.revoked_at is None
            assert len(terminal_events) == (0 if first_succeeded else 1)
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


def test_v2_registration_fails_closed_when_production_delivery_is_unconfigured(
    session, test_engine, monkeypatch
):
    from backend.app import config, services

    _client_session(test_engine)
    email = f"production-delivery-disabled-{uuid4()}@example.edu"
    production_settings = config.get_settings().model_copy(
        update={"app_environment": "production"}
    )
    monkeypatch.setattr(
        services, "get_settings", lambda: production_settings
    )
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "must-not-create-without-delivery"},
        )
        assert response.status_code == 503
        assert response.json() == {"detail": {"code": "account_security_unavailable"}}
        assert session.exec(select(User).where(User.email == email)).all() == []
    finally:
        session.rollback()
        app.dependency_overrides.clear()


def test_unsupported_identity_key_version_fails_closed_without_new_generation(
    session, monkeypatch
):
    import backend.app.account_security as account_security

    settings = get_settings()
    monkeypatch.setattr(
        account_security,
        "get_settings",
        lambda: SimpleNamespace(
            jwt_secret=settings.jwt_secret,
            account_identity_hmac_key=settings.account_identity_hmac_key,
            account_rate_limit_hmac_key=settings.account_rate_limit_hmac_key,
            account_outbox_aead_key=settings.account_outbox_aead_key,
            account_identity_hmac_key_version=2,
            account_rate_limit_hmac_key_version=settings.account_rate_limit_hmac_key_version,
            account_outbox_aead_key_version=settings.account_outbox_aead_key_version,
        ),
    )
    email = f"unsupported-identity-key-{uuid4()}@example.edu"
    with pytest.raises(AccountSecurityUnavailable):
        get_or_create_email_identity(session, email)
    assert session.exec(select(EmailIdentityGeneration)).all() == []


def test_test_delivery_worker_leases_sends_and_clears_ciphertext(session, test_engine):
    _client_session(test_engine)
    email = f"delivery-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        created = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "initial-unverified-password"},
        )
        assert created.status_code == 201
        user_id = created.json()["id"]
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user_id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        adapter = TestCaptureAdapter()
        assert deliver_one(session, adapter) is True
        assert len(adapter.messages) == 1
        assert adapter.messages[0].recipient == email
        assert adapter.messages[0].purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
        persisted = session.get(SecurityEmailOutbox, outbox.id)
        assert persisted.state == "sent"
        assert persisted.ciphertext is None
        assert persisted.attempt_count == 1
        assert persisted.lease_token is None
        assert persisted.lease_expires_at is None
    finally:
        app.dependency_overrides.clear()


def test_registration_audit_insert_failure_rolls_back_account_token_and_identity(
    session, test_engine
):
    _client_session(test_engine)
    email = f"audit-failure-registration-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        _install_audit_failure_trigger(test_engine, "account.claim_token_issued")
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "pending-audit-failure-password"},
        )
        assert response.status_code == 503
        assert response.json() == {"detail": {"code": "account_security_unavailable"}}
        assert session.exec(select(User).where(User.email == email)).all() == []
        assert session.exec(select(AccountRecoveryToken)).all() == []
        assert session.exec(select(SecurityEmailOutbox)).all() == []
        assert session.exec(
            select(EmailIdentityGeneration).where(
                EmailIdentityGeneration.identifier_digest
                == email_identity_digest(
                    email, bytes.fromhex(get_settings().account_identity_hmac_key)
                )
            )
        ).all() == []
        assert session.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.event_type == "account.claim_token_issued"
            )
        ).all() == []
    finally:
        session.rollback()
        app.dependency_overrides.clear()
        _remove_audit_failure_trigger(test_engine)


@pytest.mark.parametrize(
    ("purpose", "event_type", "verification_state"),
    [
        (
            AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            "account.recovery_token_issued",
            EmailVerificationState.VERIFIED,
        ),
        (
            AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            "account.claim_token_issued",
            EmailVerificationState.LEGACY_UNVERIFIED,
        ),
    ],
)
def test_token_issuance_audit_failure_rolls_back_token_outbox_and_identity(
    session, test_engine, purpose, event_type, verification_state
):
    email = f"issuance-audit-rollback-{uuid4()}@example.edu"
    user = User(
        email=email,
        password_hash=hash_password("issuance-audit-original-password"),
        email_verification_state=verification_state,
        email_verified_at=(
            datetime.now(UTC)
            if verification_state == EmailVerificationState.VERIFIED
            else None
        ),
    )
    session.add(user)
    session.commit()
    user_id = user.id
    try:
        _install_audit_failure_trigger(test_engine, event_type)
        with pytest.raises(DBAPIError):
            request_account_token(session, email, purpose)
        with DatabaseSession(test_engine) as verify:
            assert verify.exec(
                select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
            ).all() == []
            assert verify.exec(select(SecurityEmailOutbox)).all() == []
            assert verify.exec(
                select(EmailIdentityGeneration).where(
                    EmailIdentityGeneration.identifier_digest
                    == email_identity_digest(
                        email, bytes.fromhex(get_settings().account_identity_hmac_key)
                    )
                )
            ).all() == []
            assert verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type == event_type
                )
            ).all() == []
    finally:
        session.rollback()
        _remove_audit_failure_trigger(test_engine)


def test_email_change_issuance_audit_failure_rolls_back_target_identity_and_delivery(
    session, test_engine
):
    user = User(
        email=f"change-issuance-rollback-{uuid4()}@example.edu",
        password_hash=hash_password("change-issuance-current-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, old_email = user.id, user.email
    target = f"change-issuance-target-{uuid4()}@example.edu"
    try:
        _install_audit_failure_trigger(test_engine, "account.email_change_token_issued")
        with pytest.raises(DBAPIError):
            request_email_change(
                session,
                AuthenticatedPrincipal(user_id, user.auth_version),
                new_email=target,
                current_password="change-issuance-current-password",
            )
        with DatabaseSession(test_engine) as verify:
            current = verify.get(User, user_id)
            assert current.email == old_email
            assert verify.exec(
                select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
            ).all() == []
            assert verify.exec(select(SecurityEmailOutbox)).all() == []
            assert verify.exec(
                select(EmailIdentityGeneration).where(
                    EmailIdentityGeneration.identifier_digest
                    == email_identity_digest(
                        target, bytes.fromhex(get_settings().account_identity_hmac_key)
                    )
                )
            ).all() == []
            assert verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type == "account.email_change_token_issued"
                )
            ).all() == []
    finally:
        session.rollback()
        _remove_audit_failure_trigger(test_engine)


@pytest.mark.parametrize(
    ("purpose", "event_type", "verification_state"),
    [
        (
            AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            "account.recovery_completed",
            EmailVerificationState.VERIFIED,
        ),
        (
            AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            "account.email_claimed",
            EmailVerificationState.LEGACY_UNVERIFIED,
        ),
    ],
)
def test_claim_and_recovery_audit_failure_rolls_back_credential_and_token_mutations(
    session, test_engine, purpose, event_type, verification_state
):
    email = f"redemption-audit-rollback-{uuid4()}@example.edu"
    original_password = "redemption-audit-original-password"
    user = User(
        email=email,
        password_hash=hash_password(original_password),
        email_verification_state=verification_state,
        email_verified_at=(
            datetime.now(UTC)
            if verification_state == EmailVerificationState.VERIFIED
            else None
        ),
    )
    session.add(user)
    session.commit()
    user_id, old_hash, old_version = user.id, user.password_hash, user.auth_version
    assert request_account_token(session, email, purpose)
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    token_id = token.id
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw = decrypt_delivery(session, outbox, token).token
    try:
        _install_audit_failure_trigger(test_engine, event_type)
        with pytest.raises(DBAPIError):
            redeem_recovery_or_claim(
                session,
                raw_token=raw,
                new_password="redemption-audit-new-password",
                purpose=purpose,
            )
        with DatabaseSession(test_engine) as verify:
            current = verify.get(User, user_id)
            current_token = verify.get(AccountRecoveryToken, token_id)
            assert current.password_hash == old_hash
            assert current.auth_version == old_version
            assert current.email_verification_state == verification_state
            assert current_token.consumed_at is None
            assert current_token.revoked_at is None
            assert verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type == event_type
                )
            ).all() == []
    finally:
        session.rollback()
        _remove_audit_failure_trigger(test_engine)


def test_email_change_confirmation_audit_failure_rolls_back_email_identity_and_token(
    session, test_engine
):
    original_email = f"change-confirm-audit-{uuid4()}@example.edu"
    target_email = f"change-confirm-target-{uuid4()}@example.edu"
    password = "change-confirm-current-password"
    user = User(
        email=original_email,
        password_hash=hash_password(password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, old_auth_version = user.id, user.auth_version
    assert request_email_change(
        session,
        AuthenticatedPrincipal(user_id, old_auth_version),
        new_email=target_email,
        current_password=password,
    )
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    token_id = token.id
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token_id)
    ).one()
    raw = decrypt_delivery(session, outbox, token).token
    try:
        _install_audit_failure_trigger(test_engine, "account.email_changed")
        with pytest.raises(DBAPIError):
            confirm_email_change(
                session,
                AuthenticatedPrincipal(user_id, old_auth_version),
                raw_token=raw,
                new_email=target_email,
            )
        with DatabaseSession(test_engine) as verify:
            current = verify.get(User, user_id)
            current_token = verify.get(AccountRecoveryToken, token_id)
            assert current.email == original_email
            assert current.auth_version == old_auth_version
            assert current_token.consumed_at is None
            assert current_token.revoked_at is None
            assert verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type == "account.email_changed"
                )
            ).all() == []
            identity_rows = verify.exec(select(EmailIdentityGeneration)).all()
            assert all(row.generation == 1 for row in identity_rows)
    finally:
        session.rollback()
        _remove_audit_failure_trigger(test_engine)


def test_terminal_delivery_audit_failure_rolls_back_revocation_and_ciphertext_clear(
    session, test_engine
):
    user = User(
        email=f"terminal-audit-{uuid4()}@example.edu",
        password_hash=hash_password("terminal-audit-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id = user.id
    assert request_account_token(
        session, user.email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    token_id, outbox_id, ciphertext = token.id, outbox.id, bytes(outbox.ciphertext)
    session.execute(
        text(
            "UPDATE security_email_outbox SET attempt_count = 8, "
            "last_attempt_at = clock_timestamp() WHERE id = :id"
        ),
        {"id": outbox_id},
    )
    session.commit()
    try:
        _install_audit_failure_trigger(test_engine, "account.security_delivery_terminated")
        with pytest.raises(DBAPIError):
            deliver_one(session, TestCaptureAdapter())
        session.rollback()
        with DatabaseSession(test_engine) as verify:
            current_token = verify.get(AccountRecoveryToken, token_id)
            current_outbox = verify.get(SecurityEmailOutbox, outbox_id)
            assert current_token.revoked_at is None
            assert current_outbox.state == "pending"
            assert current_outbox.ciphertext == ciphertext
            assert current_outbox.terminal_at is None
            assert verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type
                    == "account.security_delivery_terminated"
                )
            ).all() == []
    finally:
        session.rollback()
        _remove_audit_failure_trigger(test_engine)


def test_expired_delivery_lease_is_reclaimed_and_completed(session, test_engine):
    _client_session(test_engine)
    email = f"delivery-lease-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "pending-lease-account-password"},
        )
        assert response.status_code == 201
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == response.json()["id"]
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        old_lease = uuid4()
        now = datetime.now(UTC)
        outbox.state = "leased"
        outbox.lease_token = old_lease
        outbox.lease_expires_at = now - timedelta(seconds=1)
        outbox.attempt_count = 1
        outbox.last_attempt_at = now - timedelta(minutes=1)
        session.commit()

        adapter = TestCaptureAdapter()
        assert deliver_one(session, adapter) is True
        persisted = session.get(SecurityEmailOutbox, outbox.id)
        assert persisted.state == "sent"
        assert persisted.attempt_count == 2
        assert persisted.lease_token is None
        assert persisted.ciphertext is None
        assert len(adapter.messages) == 1
    finally:
        app.dependency_overrides.clear()


def test_stale_delivery_worker_cannot_finalize_reclaimed_lease(session, test_engine):
    _client_session(test_engine)
    email = f"delivery-stale-worker-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "pending-stale-worker-password"},
        )
        assert response.status_code == 201
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == response.json()["id"]
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        current_lease = uuid4()
        outbox.state = "leased"
        outbox.lease_token = current_lease
        outbox.lease_expires_at = datetime.now(UTC) + timedelta(minutes=1)
        outbox.attempt_count = 1
        outbox.last_attempt_at = datetime.now(UTC)
        session.commit()
        original_ciphertext = outbox.ciphertext

        _finalize_delivery(session, outbox.id, token.id, uuid4(), succeeded=True)

        persisted = session.get(SecurityEmailOutbox, outbox.id)
        assert persisted.state == "leased"
        assert persisted.lease_token == current_lease
        assert persisted.ciphertext == original_ciphertext
        assert persisted.sent_at is None
    finally:
        app.dependency_overrides.clear()


def test_authenticated_ciphertext_corruption_terminalizes_without_delivery(
    session, test_engine
):
    _client_session(test_engine)
    email = f"delivery-corrupt-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "pending-corruption-password"},
        )
        assert response.status_code == 201
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == response.json()["id"]
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        outbox.ciphertext = bytes([outbox.ciphertext[0] ^ 1]) + outbox.ciphertext[1:]
        session.commit()

        adapter = TestCaptureAdapter()
        assert deliver_one(session, adapter) is False
        persisted = session.get(SecurityEmailOutbox, outbox.id)
        persisted_token = session.get(AccountRecoveryToken, token.id)
        assert adapter.messages == []
        assert persisted.state == "terminal"
        assert persisted.safe_failure_code == "payload_invalid"
        assert persisted.ciphertext is None
        assert persisted_token.revoked_at is not None
    finally:
        app.dependency_overrides.clear()


def test_missing_delivery_key_fails_closed_without_mutating_outbox(
    session, test_engine, monkeypatch
):
    import backend.app.email_delivery as email_delivery

    _client_session(test_engine)
    email = f"delivery-key-missing-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "pending-missing-key-password"},
        )
        assert response.status_code == 201
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == response.json()["id"]
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        original_ciphertext = outbox.ciphertext

        def missing_key():
            raise email_delivery.DeliveryUnavailable("Account email delivery is unavailable")

        monkeypatch.setattr(email_delivery, "_aead_key", missing_key)
        with pytest.raises(email_delivery.DeliveryUnavailable):
            decrypt_delivery(session, outbox, token)

        persisted = session.get(SecurityEmailOutbox, outbox.id)
        assert persisted.ciphertext == original_ciphertext
        assert persisted.state == "pending"
    finally:
        app.dependency_overrides.clear()


def test_shared_recipient_budget_counts_only_committed_issuances(session):
    user = User(
        email=f"budget-{uuid4()}@example.edu",
        password_hash="legacy-hash",
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    purpose = AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    assert request_account_token(session, user.email, purpose)
    assert request_account_token(session, user.email, purpose)
    assert request_account_token(session, user.email, purpose)
    assert not request_account_token(session, user.email, purpose)
    assert (
        session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose == purpose,
            )
        )
        .all()
        .__len__()
        == 3
    )


def test_failed_redemption_reservations_are_persisted_and_success_is_not(session):
    source = f"192.0.2.{uuid4().int % 250 + 1}"
    for _ in range(5):
        reservation = reserve_redemption_attempt(session, source)
        assert reservation is not None
        settle_redemption_attempt(session, reservation, failed=True)
    assert reserve_redemption_attempt(session, source) is None

    other_source = f"198.51.100.{uuid4().int % 250 + 1}"
    reservation = reserve_redemption_attempt(session, other_source)
    assert reservation is not None
    settle_redemption_attempt(session, reservation, failed=False)
    assert reserve_redemption_attempt(session, other_source) is not None


def test_http_failed_redemption_rolls_back_credentials_but_persists_failure_counter(
    session, test_engine
):
    _client_session(test_engine)
    user = User(
        email=f"http-failed-redemption-{uuid4()}@example.edu",
        password_hash=hash_password("unchanged-account-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, old_hash = user.id, user.password_hash
    assert request_account_token(session, user.email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY)
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    response = TestClient(app).post(
        "/api/v1/auth/recovery-redemptions",
        json={"token": "x" * 43, "new_password": "should-not-be-committed-password"},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": {"code": "account_token_invalid"}}
    with DatabaseSession(test_engine) as verify:
        current_user = verify.get(User, user_id)
        current_token = verify.get(AccountRecoveryToken, token.id)
        assert current_user.password_hash == old_hash
        assert current_user.auth_version == 1
        assert current_token.consumed_at is None
        # TestClient's synthetic hostname is not a trusted address and maps to "unknown".
        version, digest = keyed_digest(verify, "redeem", "unknown")
        bucket = verify.exec(
            select(SecurityRateLimitBucket).where(
                SecurityRateLimitBucket.scope == "redeem_15m",
                SecurityRateLimitBucket.key_version == version,
                SecurityRateLimitBucket.key_digest == digest,
            )
        ).one()
        assert bucket.counter == 1
    app.dependency_overrides.clear()


def test_http_counter_store_failure_fails_closed_without_credential_mutation(
    session, test_engine
):
    _client_session(test_engine)
    user = User(
        email=f"counter-failure-{uuid4()}@example.edu",
        password_hash=hash_password("counter-failure-original-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, old_hash = user.id, user.password_hash
    try:
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE FUNCTION phase24_fail_redemption_counter() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.scope = 'redeem_15m' THEN "
                    "RAISE EXCEPTION 'controlled counter-store failure' "
                    "USING ERRCODE = 'check_violation'; END IF; RETURN NEW; END $$"
                )
            )
            connection.execute(
                text(
                    "CREATE TRIGGER phase24_fail_redemption_counter BEFORE INSERT OR UPDATE "
                    "ON security_rate_limit_buckets FOR EACH ROW "
                    "EXECUTE FUNCTION phase24_fail_redemption_counter()"
                )
            )
        response = TestClient(app).post(
            "/api/v1/auth/recovery-redemptions",
            json={"token": "x" * 43, "new_password": "must-not-change-password"},
        )
        assert response.status_code == 500
        assert response.json() == {"detail": "The request could not be completed"}
        with DatabaseSession(test_engine) as verify:
            current_user = verify.get(User, user_id)
            assert current_user.password_hash == old_hash
            assert current_user.auth_version == 1
            assert verify.exec(select(AccountRecoveryToken)).all() == []
    finally:
        with test_engine.begin() as connection:
            connection.execute(
                text(
                    "DROP TRIGGER IF EXISTS phase24_fail_redemption_counter "
                    "ON security_rate_limit_buckets"
                )
            )
            connection.execute(text("DROP FUNCTION IF EXISTS phase24_fail_redemption_counter()"))
        app.dependency_overrides.clear()


def test_delivery_terminal_failure_revokes_only_its_token(session, test_engine):
    _client_session(test_engine)
    email = f"delivery-fail-{uuid4()}@example.edu"
    client = TestClient(app)
    try:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": "initial-unverified-password"},
        )
        assert response.status_code == 201
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == response.json()["id"],
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        adapter = TestCaptureAdapter()
        adapter.fail = True
        for attempt in range(8):
            assert deliver_one(session, adapter) is True
            session.refresh(outbox)
            if attempt < 7:
                assert outbox.state == "pending"
                session.execute(
                    text("UPDATE security_email_outbox SET available_at = now() WHERE id = :id"),
                    {"id": outbox.id},
                )
                session.commit()
        session.refresh(token)
        session.refresh(outbox)
        assert outbox.state == "terminal"
        assert outbox.safe_failure_code == "delivery_exhausted"
        assert outbox.ciphertext is None
        assert outbox.attempt_count == 8
        assert token.revoked_at is not None
        assert token.consumed_at is None
    finally:
        app.dependency_overrides.clear()


def test_eligible_legacy_claim_replaces_unverified_password(session, test_engine):
    _client_session(test_engine)
    email = f"legacy-claim-{uuid4()}@example.edu"
    old_password = "legacy-unverified-password"
    user = User(
        email=email,
        password_hash=hash_password(old_password),
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add(user)
    session.commit()
    try:
        assert request_account_token(session, email, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM)
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw = decrypt_delivery(session, outbox, token).token
        response = TestClient(app).post(
            "/api/v1/auth/email-claims",
            json={"token": raw, "new_password": "fresh-claimed-password"},
        )
        assert response.status_code == 204
        session.refresh(user)
        assert user.email_verification_state == EmailVerificationState.VERIFIED
        assert user.auth_version == 2
        assert not verify_password(old_password, user.password_hash)
        assert verify_password("fresh-claimed-password", user.password_hash)
    finally:
        app.dependency_overrides.clear()


def test_claim_redemption_rechecks_protected_history_added_after_issuance(session, test_engine):
    _client_session(test_engine)
    email = f"history-claim-{uuid4()}@example.edu"
    old_password = "legacy-unverified-password"
    user = User(
        email=email,
        password_hash=hash_password(old_password),
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add(user)
    session.commit()
    try:
        assert request_account_token(session, email, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM)
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw = decrypt_delivery(session, outbox, token).token
        leader = User(email=f"leader-{uuid4()}@example.edu", password_hash="hash")
        project = Project(name="Protected history", created_by_user_id=user.id)
        session.add_all([leader, project])
        session.flush()
        session.add(
            Membership(
                project_id=project.id,
                user_id=leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=leader.membership_epoch,
            )
        )
        session.commit()
        response = TestClient(app).post(
            "/api/v1/auth/email-claims",
            json={"token": raw, "new_password": "must-not-be-installed"},
        )
        assert response.status_code == 400
        session.refresh(user)
        session.refresh(token)
        assert user.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED
        assert user.auth_version == 1
        assert verify_password(old_password, user.password_hash)
        assert token.consumed_at is None
        assert token.revoked_at is None
    finally:
        app.dependency_overrides.clear()


def test_email_change_reauthenticates_preserves_account_and_advances_old_generation(session):
    email = f"email-change-{uuid4()}@example.edu"
    user = User(
        email=email,
        password_hash=hash_password("current-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    account_id = user.id
    principal = AuthenticatedPrincipal(user_id=user.id, auth_version=user.auth_version)
    try:
        try:
            request_email_change(
                session,
                principal,
                new_email=f"next-{uuid4()}@example.edu",
                current_password="wrong-password",
            )
        except AccountSecurityRejected:
            pass
        else:
            raise AssertionError("wrong current password was accepted")

        target = f"next-{uuid4()}@example.edu"
        assert request_email_change(
            session, principal, new_email=target, current_password="current-password"
        )
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose
                == AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw = decrypt_delivery(session, outbox, token).token
        confirm_email_change(session, principal, raw_token=raw, new_email=target)
        session.refresh(user)
        assert user.id == account_id
        assert user.email == target
        assert user.auth_version == 2
        assert user.email_verification_state == EmailVerificationState.VERIFIED
        old_identity = session.exec(
            select(EmailIdentityGeneration).where(
                EmailIdentityGeneration.identifier_digest
                == email_identity_digest(
                    email, bytes.fromhex(get_settings().account_identity_hmac_key)
                )
            )
        ).one()
        assert old_identity.generation == 2
    finally:
        session.rollback()


def test_recovery_requests_are_non_enumerating_and_preserve_prior_tokens(session, test_engine):
    _client_session(test_engine)
    user = User(
        email=f"recover-{uuid4()}@example.edu",
        password_hash="legacy-hash",
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    client = TestClient(app)
    try:
        known = client.post("/api/v1/auth/recovery-requests", json={"email": user.email})
        unknown = client.post(
            "/api/v1/auth/recovery-requests",
            json={"email": f"unknown-{uuid4()}@example.edu"},
        )
        assert known.status_code == unknown.status_code == 202
        assert known.json() == unknown.json() == {"accepted": True}
        tokens = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == user.id,
                AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            )
        ).all()
        assert len(tokens) == 1
        assert tokens[0].issued_auth_version == user.auth_version
        assert tokens[0].expires_at - tokens[0].created_at == timedelta(minutes=15)
        assert (
            session.execute(
                text(
                    "SELECT octet_length(token_digest) FROM account_recovery_tokens WHERE id = :id"
                ),
                {"id": tokens[0].id},
            ).scalar_one()
            == 32
        )
    finally:
        app.dependency_overrides.clear()
