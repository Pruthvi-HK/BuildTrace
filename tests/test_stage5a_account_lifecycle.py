import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier, Event
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session as DatabaseSession
from sqlmodel import select

from backend.app import account_lifecycle as lifecycle_module
from backend.app.account_lifecycle import (
    AccountSecurityRejected,
    LifecycleConflict,
    anonymize_account,
    change_password,
    cleanup_one,
    deactivate_account,
    lease_cleanup_operation,
    process_cleanup_operation,
    redeem_reactivation,
    request_reactivation,
)
from backend.app.account_security import get_or_create_email_identity
from backend.app.dependencies import get_session
from backend.app.email_delivery import decrypt_delivery
from backend.app.main import app
from backend.app.models import (
    AccountLifecycleOperation,
    AccountRecoveryToken,
    AccountRecoveryTokenPurpose,
    AccountSecurityEvent,
    EmailIdentityGeneration,
    EmailVerificationState,
    Membership,
    Project,
    ProjectRole,
    SecurityEmailOutbox,
    Task,
    User,
)
from backend.app.security import (
    AuthenticatedPrincipal,
    create_access_token,
    hash_password,
    verify_password,
)


def _ordered_recovery_token_ids(count: int) -> list[UUID]:
    """Return one collision-resistant, monotonically ordered UUID block."""
    if count < 0 or count > 1 << 32:
        raise ValueError("recovery-token fixture count is outside the ordered UUID block")
    namespace = uuid4().int & ~((1 << 32) - 1)
    return [UUID(int=namespace + index) for index in range(count)]


def _seed_historical_recovery_backlog(session, user: User, count: int, processed_prefix: int = 0):
    """Build valid pre-transition token and encrypted-outbox history for cleanup tests.

    Rows are created through the ORM and the production AEAD writer, with matching
    account, identity generation, digest, purpose, timestamps, and audit metadata.
    This models accumulated historical issuance without bypassing the recipient
    issuance counter by pretending hundreds of requests happened in one hour.
    """
    from backend.app.account_tokens import generate_token, token_expiry
    from backend.app.email_delivery import encrypt_delivery
    from backend.app.security_audit import AccountAuditType, append_account_security_event

    identity = get_or_create_email_identity(session, user.email)
    created_at = datetime.now(UTC) - timedelta(days=2)
    tokens = []
    outboxes = []
    token_ids = _ordered_recovery_token_ids(count)
    for index, token_id in enumerate(token_ids):
        raw, digest = generate_token()
        issued_at = created_at + timedelta(seconds=index)
        token = AccountRecoveryToken(
            # IDs remain ordered inside this invocation but cannot overlap a
            # different fixture invocation's independently owned backlog.
            id=token_id,
            user_id=user.id,
            email_identity_id=identity.id,
            recipient_generation=identity.generation,
            issued_auth_version=user.auth_version,
            purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
            token_digest=digest,
            created_at=issued_at,
            expires_at=token_expiry(issued_at),
        )
        session.add(token)
        session.flush()
        outbox = encrypt_delivery(session, token, user.email, raw)
        outbox.created_at = issued_at
        outbox.available_at = issued_at
        tokens.append(token)
        outboxes.append(outbox)
        append_account_security_event(
            session,
            event_type=AccountAuditType.RECOVERY_TOKEN_ISSUED,
            subject_user_id=user.id,
            actor_user_id=None,
            correlation_id=uuid4(),
            metadata={
                "purpose": AccountRecoveryTokenPurpose.PASSWORD_RECOVERY.value,
                "identity_generation": identity.generation,
            },
        )
    for token, outbox in zip(tokens[:processed_prefix], outboxes[:processed_prefix], strict=True):
        token.revoked_at = datetime.now(UTC)
        outbox.state = "terminal"
        outbox.terminal_at = datetime.now(UTC)
        outbox.safe_failure_code = "token_ineligible"
        outbox.ciphertext = None
    session.commit()
    return tokens, outboxes


def test_historical_recovery_backlog_fixture_uses_isolated_ordered_ids(session):
    from backend.app.account_tokens import generate_token, token_expiry
    from backend.app.email_delivery import encrypt_delivery
    from backend.app.security_audit import AccountAuditType, append_account_security_event

    existing_owner = _verified_user(session)
    fixture_owner = _verified_user(session)
    identity = get_or_create_email_identity(session, existing_owner.email)
    raw, digest = generate_token()
    issued_at = datetime.now(UTC) - timedelta(days=2)
    existing_token = AccountRecoveryToken(
        # This is the first ID in the legacy fixed range that collided across
        # otherwise independent fixture invocations.
        id=UUID(int=1 << 120),
        user_id=existing_owner.id,
        email_identity_id=identity.id,
        recipient_generation=identity.generation,
        issued_auth_version=existing_owner.auth_version,
        purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        token_digest=digest,
        created_at=issued_at,
        expires_at=token_expiry(issued_at),
    )
    session.add(existing_token)
    session.flush()
    existing_outbox = encrypt_delivery(session, existing_token, existing_owner.email, raw)
    existing_outbox.created_at = issued_at
    existing_outbox.available_at = issued_at
    append_account_security_event(
        session,
        event_type=AccountAuditType.RECOVERY_TOKEN_ISSUED,
        subject_user_id=existing_owner.id,
        actor_user_id=None,
        correlation_id=uuid4(),
        metadata={
            "purpose": AccountRecoveryTokenPurpose.PASSWORD_RECOVERY.value,
            "identity_generation": identity.generation,
        },
    )
    session.commit()

    first = _seed_historical_recovery_backlog(
        session, fixture_owner, count=17, processed_prefix=3
    )
    second = _seed_historical_recovery_backlog(
        session, fixture_owner, count=5, processed_prefix=1
    )

    first_ids = [token.id for token in first[0]]
    second_ids = [token.id for token in second[0]]
    assert first_ids == sorted(first_ids)
    assert second_ids == sorted(second_ids)
    assert set(first_ids).isdisjoint(second_ids)
    assert existing_token.id not in set(first_ids + second_ids)
    assert session.get(AccountRecoveryToken, existing_token.id) is not None
    assert session.get(SecurityEmailOutbox, existing_outbox.id) is not None
    for tokens, outboxes in (first, second):
        assert {row.token_id for row in outboxes} == {row.id for row in tokens}
        assert all(session.get(AccountRecoveryToken, row.id) is not None for row in tokens)
        assert all(session.get(SecurityEmailOutbox, row.id) is not None for row in outboxes)


def _verified_user(
    session, *, email: str | None = None, password: str = "old-password-123"
) -> User:
    user = User(
        email=email or f"lifecycle-{uuid4()}@example.edu",
        password_hash=hash_password(password),
        is_active=True,
        auth_version=1,
        membership_epoch=1,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    get_or_create_email_identity(session, user.email)
    session.commit()
    return user


def _principal(user: User) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user.id, auth_version=user.auth_version)


def _client_session(test_engine):
    def request_session():
        with DatabaseSession(test_engine) as session:
            yield session

    app.dependency_overrides[get_session] = request_session


def _install_audit_failure(test_engine, event_type: str) -> None:
    with test_engine.begin() as connection:
        connection.execute(
            text(
                "CREATE FUNCTION lifecycle_test_audit_failure() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN "
                f"IF NEW.event_type = '{event_type}' THEN "
                "RAISE EXCEPTION 'controlled lifecycle audit failure' "
                "USING ERRCODE='check_violation'; END IF; RETURN NEW; END $$"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER lifecycle_test_audit_failure BEFORE INSERT "
                "ON account_security_events FOR EACH ROW "
                "EXECUTE FUNCTION lifecycle_test_audit_failure()"
            )
        )


def _remove_audit_failure(test_engine) -> None:
    with test_engine.begin() as connection:
        connection.execute(
            text("DROP TRIGGER IF EXISTS lifecycle_test_audit_failure ON account_security_events")
        )
        connection.execute(text("DROP FUNCTION IF EXISTS lifecycle_test_audit_failure()"))


def test_authenticated_password_change_advances_auth_only_and_old_jwt_fails(session, test_engine):
    _client_session(test_engine)
    user = _verified_user(session)
    old_token = create_access_token(user.id, user.auth_version)
    try:
        response = TestClient(app).patch(
            "/api/v1/auth/password",
            headers={"Authorization": f"Bearer {old_token}"},
            json={"current_password": "old-password-123", "new_password": "fresh-password-456"},
        )
        assert response.status_code == 204
        session.expire_all()
        changed = session.get(User, user.id)
        assert changed.auth_version == 2
        assert changed.membership_epoch == 1
        assert verify_password("fresh-password-456", changed.password_hash)
        assert not verify_password("old-password-123", changed.password_hash)
        stale = TestClient(app).get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {old_token}"}
        )
        assert stale.status_code == 401
        assert session.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == user.id,
                AccountSecurityEvent.event_type == "account.password_changed",
            )
        ).one()
    finally:
        app.dependency_overrides.clear()


def test_wrong_current_password_rejects_password_change_without_mutation(session):
    user = _verified_user(session)
    with pytest.raises(AccountSecurityRejected):
        change_password(
            session,
            _principal(user),
            current_password="wrong-password-123",
            new_password="fresh-password-456",
        )
    session.expire_all()
    unchanged = session.get(User, user.id)
    assert unchanged.auth_version == 1
    assert verify_password("old-password-123", unchanged.password_hash)


def test_deactivation_requires_delivery_and_commits_security_fence_and_receipt(session):
    user = _verified_user(session)
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    session.expire_all()
    deactivated = session.get(User, user.id)
    operation = session.get(AccountLifecycleOperation, operation_id)
    assert not deactivated.is_active
    assert deactivated.deactivated_at is not None
    assert deactivated.auth_version == 2
    assert deactivated.membership_epoch == 2
    assert operation.state == "pending"
    assert operation.source_auth_version == 1 and operation.target_auth_version == 2
    assert operation.source_membership_epoch == 1 and operation.target_membership_epoch == 2
    assert session.exec(
        select(AccountSecurityEvent).where(
            AccountSecurityEvent.subject_user_id == user.id,
            AccountSecurityEvent.event_type == "account.deactivated",
            AccountSecurityEvent.correlation_id == operation_id,
        )
    ).one()


def test_deactivation_is_blocked_by_structural_leader_even_with_stale_epoch(session):
    user = _verified_user(session)
    project = Project(name="Lifecycle responsibility", created_by_user_id=user.id)
    session.add(project)
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=user.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=99,
        )
    )
    session.commit()
    with pytest.raises(LifecycleConflict, match="account_responsibilities_unresolved"):
        deactivate_account(session, _principal(user), current_password="old-password-123")
    session.expire_all()
    unchanged = session.get(User, user.id)
    assert unchanged.is_active and unchanged.auth_version == 1 and unchanged.membership_epoch == 1
    assert (
        session.exec(
            select(AccountSecurityEvent).where(
                AccountSecurityEvent.subject_user_id == user.id,
                AccountSecurityEvent.event_type == "account.deactivated",
            )
        ).first()
        is None
    )


def test_completed_task_in_nonarchived_project_blocks_deactivation(session):
    user = _verified_user(session)
    project_owner = _verified_user(session)
    project = Project(name="Assigned task blocker", created_by_user_id=project_owner.id)
    session.add(project)
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=project_owner.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=project_owner.membership_epoch,
        )
    )
    task = Task(
        project_id=project.id,
        title="Completed but assigned",
        assignee_user_id=user.id,
        created_by_user_id=project_owner.id,
        status="completed",
    )
    session.add(task)
    session.commit()
    with pytest.raises(LifecycleConflict, match="account_responsibilities_unresolved"):
        deactivate_account(session, _principal(user), current_password="old-password-123")


def test_reactivation_uses_bound_token_fresh_password_and_does_not_revive_memberships(session):
    user = _verified_user(session)
    project_owner = _verified_user(session)
    # Historical ended episode demonstrates no reopening; it remains ended.
    project = Project(name="Past membership", created_by_user_id=project_owner.id)
    session.add(project)
    session.flush()
    session.add(
        Membership(
            project_id=project.id,
            user_id=project_owner.id,
            role=ProjectRole.LEADER,
            user_membership_epoch=project_owner.membership_epoch,
        )
    )
    membership = Membership(
        project_id=project.id,
        user_id=user.id,
        role=ProjectRole.STUDENT,
        user_membership_epoch=1,
        left_at=datetime.now(UTC),
    )
    session.add(membership)
    session.commit()
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    assert request_reactivation(session, user.email)
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
        )
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    redeem_reactivation(session, raw_token=raw_token, new_password="reactivated-password-789")
    session.expire_all()
    active = session.get(User, user.id)
    assert active.is_active and active.deactivated_at is None
    assert active.auth_version == 3 and active.membership_epoch == 3
    assert verify_password("reactivated-password-789", active.password_hash)
    assert not verify_password("old-password-123", active.password_hash)
    assert session.get(Membership, membership.id).left_at is not None
    assert (
        session.exec(
            select(AccountLifecycleOperation).where(AccountLifecycleOperation.id == operation_id)
        )
        .one()
        .state
        == "pending"
    )


def test_old_deactivation_cleanup_preserves_new_reactivation_token(session):
    user = _verified_user(session)
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    assert request_reactivation(session, user.email)
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
        )
    ).one()
    lease = session.exec(
        select(AccountLifecycleOperation.id).where(AccountLifecycleOperation.id == operation_id)
    ).one()
    assert cleanup_one(session)
    session.expire_all()
    still_valid = session.get(AccountRecoveryToken, token.id)
    assert still_valid.revoked_at is None and still_valid.consumed_at is None
    operation = session.get(AccountLifecycleOperation, lease)
    assert operation.state == "completed"


def test_lifecycle_operation_timestamps_use_authoritative_database_clock(session, monkeypatch):
    user = _verified_user(session)
    with monkeypatch.context() as skewed_app_clock:
        skewed_app_clock.setattr(
            lifecycle_module,
            "utc_now",
            lambda: datetime.now(UTC) + timedelta(seconds=25),
        )
        operation_id = deactivate_account(
            session, _principal(user), current_password="old-password-123"
        )

    session.expire_all()
    operation = session.get(AccountLifecycleOperation, operation_id)
    assert operation is not None
    assert operation.created_at <= operation.updated_at
    assert operation.available_at >= operation.created_at

    assert request_reactivation(session, user.email)
    assert cleanup_one(session)
    session.expire_all()
    operation = session.get(AccountLifecycleOperation, operation_id)
    assert operation is not None and operation.state == "completed"
    assert operation.completed_at is not None
    assert operation.completed_at >= operation.created_at
    assert operation.updated_at >= operation.created_at


def test_cleanup_drains_large_historical_token_backlog_without_reprocessing_prefix(
    session, test_engine
):
    from backend.app.account_security import request_account_token

    user = _verified_user(session)
    unrelated = _verified_user(session)
    assert request_account_token(
        session, unrelated.email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    unrelated_token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == unrelated.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    ).one()
    unrelated_delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == unrelated_token.id)
    ).one()
    tokens, outboxes = _seed_historical_recovery_backlog(
        session, user, count=425, processed_prefix=25
    )
    identity = get_or_create_email_identity(session, user.email)
    identity_id, initial_generation = identity.id, identity.generation
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    with DatabaseSession(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None and lease[0] == operation_id

    with DatabaseSession(test_engine) as worker:
        assert process_cleanup_operation(worker, *lease)

    with DatabaseSession(test_engine) as verify:
        persisted_tokens = [verify.get(AccountRecoveryToken, token.id) for token in tokens]
        persisted_outboxes = [verify.get(SecurityEmailOutbox, row.id) for row in outboxes]
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert all(token is not None and token.revoked_at is not None for token in persisted_tokens)
        assert all(
            row is not None and row.state == "terminal" and row.ciphertext is None
            for row in persisted_outboxes
        )
        assert operation is not None and operation.state == "completed"
        assert operation.attempt_count == 1
        cleaned_user = verify.get(User, user.id)
        assert cleaned_user.auth_version == 2 and cleaned_user.membership_epoch == 2
        assert verify.get(EmailIdentityGeneration, identity_id).generation == initial_generation
        assert verify.get(AccountRecoveryToken, unrelated_token.id).revoked_at is None
        unaffected_delivery = verify.get(SecurityEmailOutbox, unrelated_delivery.id)
        assert unaffected_delivery.state == "pending" and unaffected_delivery.ciphertext is not None


@pytest.mark.parametrize("count", [17, 200])
def test_cleanup_completes_with_small_and_exact_batch_backlogs(session, test_engine, count):
    user = _verified_user(session)
    tokens, outboxes = _seed_historical_recovery_backlog(
        session, user, count=count, processed_prefix=min(7, count)
    )
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    with DatabaseSession(test_engine) as lease_session:
        lease = lease_cleanup_operation(lease_session)
    assert lease is not None and lease[0] == operation_id
    with DatabaseSession(test_engine) as worker:
        assert process_cleanup_operation(worker, *lease)
    with DatabaseSession(test_engine) as verify:
        assert all(
            verify.get(AccountRecoveryToken, row.id).revoked_at is not None for row in tokens
        )
        assert all(
            (row := verify.get(SecurityEmailOutbox, item.id)).state == "terminal"
            and row.ciphertext is None
            for item in outboxes
        )
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert operation.state == "completed" and operation.attempt_count == 1


def test_cleanup_resumes_committed_partial_batch_after_reclamation_and_fences_old_worker(
    session, test_engine, monkeypatch
):
    user = _verified_user(session)
    tokens, outboxes = _seed_historical_recovery_backlog(
        session, user, count=425, processed_prefix=25
    )
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    with DatabaseSession(test_engine) as lease_session:
        first_lease = lease_cleanup_operation(lease_session)
    assert first_lease is not None and first_lease[0] == operation_id

    with DatabaseSession(test_engine) as interrupted:
        commit = interrupted.commit
        committed = False

        def commit_then_interrupt():
            nonlocal committed
            commit()
            if not committed:
                committed = True
                raise RuntimeError("controlled worker interruption after committed batch")

        monkeypatch.setattr(interrupted, "commit", commit_then_interrupt)
        with pytest.raises(RuntimeError, match="controlled worker interruption"):
            process_cleanup_operation(interrupted, *first_lease)

    with test_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE account_lifecycle_operations "
                "SET lease_expires_at = clock_timestamp() - interval '1 second' "
                "WHERE id = :operation_id AND state = 'leased'"
            ),
            {"operation_id": operation_id},
        )
    with DatabaseSession(test_engine) as lease_session:
        reclaimed = lease_cleanup_operation(lease_session)
    assert reclaimed is not None and reclaimed[0] == operation_id
    assert reclaimed[1] != first_lease[1]
    with DatabaseSession(test_engine) as stale_worker:
        assert not process_cleanup_operation(stale_worker, *first_lease)
    with DatabaseSession(test_engine) as current_worker:
        assert process_cleanup_operation(current_worker, *reclaimed)

    with DatabaseSession(test_engine) as verify:
        assert all(
            verify.get(AccountRecoveryToken, row.id).revoked_at is not None for row in tokens
        )
        assert all(
            (row := verify.get(SecurityEmailOutbox, item.id)).state == "terminal"
            and row.ciphertext is None
            for item in outboxes
        )
        operation = verify.get(AccountLifecycleOperation, operation_id)
        assert operation.state == "completed" and operation.attempt_count == 2
        assert not process_cleanup_operation(verify, *reclaimed)
        verify.rollback()


def test_anonymization_is_irreversible_and_preserves_uuid(session):
    user = _verified_user(session)
    old_email = user.email
    old_identity = get_or_create_email_identity(session, old_email)
    identity_id = old_identity.id
    previous_generation = old_identity.generation
    session.commit()
    operation_id = anonymize_account(session, _principal(user), current_password="old-password-123")
    session.expire_all()
    anonymized = session.get(User, user.id)
    assert anonymized.id == user.id
    assert not anonymized.is_active
    assert anonymized.anonymized_at is not None
    assert anonymized.email.endswith("@accounts.invalid")
    assert anonymized.email != old_email
    assert anonymized.email_verification_state is None
    assert anonymized.email_verified_at is None
    assert anonymized.auth_version == 2 and anonymized.membership_epoch == 2
    assert not request_reactivation(session, anonymized.email)
    session.expire_all()
    assert session.get(EmailIdentityGeneration, identity_id).generation == previous_generation + 1
    assert session.get(AccountLifecycleOperation, operation_id).state == "pending"


def test_synthetic_address_namespace_is_rejected_by_registration(session):
    from backend.app.services import DuplicateEmailError, register_user

    with pytest.raises(DuplicateEmailError):
        register_user(
            session,
            f"reserved-{uuid4()}@accounts.invalid",
            hash_password("valid-password-123"),
        )


@pytest.mark.parametrize(
    ("event_type", "operation"),
    [
        ("account.password_changed", "password"),
        ("account.deactivated", "deactivate"),
        ("account.anonymized", "anonymize"),
    ],
)
def test_lifecycle_audit_insert_failure_rolls_back_mutation(
    session, test_engine, event_type, operation
):
    from backend.app.account_lifecycle import anonymize_account, change_password

    user = _verified_user(session)
    _install_audit_failure(test_engine, event_type)
    try:
        with pytest.raises(IntegrityError):
            if operation == "password":
                change_password(
                    session,
                    _principal(user),
                    current_password="old-password-123",
                    new_password="new-password-456",
                )
            elif operation == "deactivate":
                deactivate_account(session, _principal(user), current_password="old-password-123")
            else:
                anonymize_account(session, _principal(user), current_password="old-password-123")
        session.expire_all()
        persisted = session.get(User, user.id)
        assert persisted.is_active and persisted.auth_version == 1
        assert persisted.membership_epoch == 1
        assert persisted.email_verification_state == EmailVerificationState.VERIFIED
        assert (
            session.exec(
                select(AccountLifecycleOperation).where(
                    AccountLifecycleOperation.user_id == user.id
                )
            ).first()
            is None
        )
        assert (
            session.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user.id,
                    AccountSecurityEvent.event_type == event_type,
                )
            ).first()
            is None
        )
    finally:
        session.rollback()
        _remove_audit_failure(test_engine)


def test_reactivation_audit_insert_failure_rolls_back_and_token_remains_usable(
    session, test_engine
):
    from backend.app.account_security import request_account_token
    from backend.app.email_delivery import decrypt_delivery

    user = _verified_user(session)
    assert request_account_token(session, user.email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY)
    obsolete_token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    ).one()
    obsolete_delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == obsolete_token.id)
    ).one()
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    assert request_reactivation(session, user.email)
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.ACCOUNT_REACTIVATION,
        )
    ).one()
    delivery = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, delivery, token).token
    _install_audit_failure(test_engine, "account.reactivated")
    try:
        with pytest.raises(IntegrityError):
            redeem_reactivation(
                session, raw_token=raw_token, new_password="reactivated-password-456"
            )
        session.rollback()
        with DatabaseSession(test_engine) as verify:
            persisted = verify.get(User, user.id)
            assert not persisted.is_active and persisted.deactivated_at is not None
            assert persisted.password_hash == user.password_hash
            assert persisted.auth_version == 2 and persisted.membership_epoch == 2
            assert persisted.email_verification_state == EmailVerificationState.VERIFIED
            assert persisted.email_verified_at == user.email_verified_at
            persisted_token = verify.get(AccountRecoveryToken, token.id)
            assert persisted_token.consumed_at is None and persisted_token.revoked_at is None
            persisted_delivery = verify.get(SecurityEmailOutbox, delivery.id)
            assert persisted_delivery.state == "pending"
            assert persisted_delivery.ciphertext is not None
            persisted_obsolete = verify.get(AccountRecoveryToken, obsolete_token.id)
            assert persisted_obsolete.revoked_at is None
            assert verify.get(SecurityEmailOutbox, obsolete_delivery.id).ciphertext is not None
            assert verify.get(AccountLifecycleOperation, operation_id).state == "pending"
            assert (
                verify.exec(
                    select(AccountSecurityEvent).where(
                        AccountSecurityEvent.subject_user_id == user.id,
                        AccountSecurityEvent.event_type == "account.reactivated",
                    )
                ).first()
                is None
            )
    finally:
        session.rollback()
        _remove_audit_failure(test_engine)

    with DatabaseSession(test_engine) as retry:
        redeem_reactivation(retry, raw_token=raw_token, new_password="reactivated-password-456")
    with DatabaseSession(test_engine) as verify:
        active = verify.get(User, user.id)
        assert active.is_active and active.deactivated_at is None
        assert active.auth_version == 3 and active.membership_epoch == 3
        assert verify_password("reactivated-password-456", active.password_hash)
        persisted_token = verify.get(AccountRecoveryToken, token.id)
        assert persisted_token.consumed_at is not None
        persisted_obsolete = verify.get(AccountRecoveryToken, obsolete_token.id)
        assert persisted_obsolete.revoked_at is not None
        cleared_obsolete_delivery = verify.get(SecurityEmailOutbox, obsolete_delivery.id)
        assert cleared_obsolete_delivery.state == "terminal"
        assert cleared_obsolete_delivery.ciphertext is None
        assert (
            len(
                verify.exec(
                    select(AccountSecurityEvent).where(
                        AccountSecurityEvent.subject_user_id == user.id,
                        AccountSecurityEvent.event_type == "account.reactivated",
                    )
                ).all()
            )
            == 1
        )


def test_lifecycle_route_reauthentication_uses_persistent_source_abuse_control(
    session, test_engine, monkeypatch
):
    from backend.app import routes
    from backend.app.models import SecurityRateLimitBucket
    from backend.app.rate_limits import keyed_digest

    _client_session(test_engine)
    user = _verified_user(session)
    token = create_access_token(user.id, user.auth_version)
    source = ["192.0.2.81"]
    monkeypatch.setattr(routes, "_account_security_source", lambda _request: source[0])
    client = TestClient(app)
    try:
        for _ in range(5):
            response = client.patch(
                "/api/v1/auth/password",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "current_password": "incorrect-current-password",
                    "new_password": "replacement-password-456",
                },
            )
            assert response.status_code == 401
            assert response.json() == {"detail": {"code": "current_password_invalid"}}
        limited = client.patch(
            "/api/v1/auth/password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "current_password": "incorrect-current-password",
                "new_password": "replacement-password-456",
            },
        )
        assert limited.status_code == 429
        with DatabaseSession(test_engine) as verify:
            version, digest = keyed_digest(verify, "redeem", source[0])
            quarter_bucket = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "redeem_15m",
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == digest,
                )
            ).one()
            assert quarter_bucket.counter == 5
            unchanged = verify.get(User, user.id)
            assert unchanged.password_hash == user.password_hash
            assert unchanged.auth_version == 1

        # A different source can still authenticate the same account; no account-wide lockout.
        source[0] = "198.51.100.82"
        accepted = client.patch(
            "/api/v1/auth/password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "current_password": "old-password-123",
                "new_password": "replacement-password-456",
            },
        )
        assert accepted.status_code == 204
        with DatabaseSession(test_engine) as verify:
            version, digest = keyed_digest(verify, "redeem", source[0])
            success_bucket = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "redeem_15m",
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == digest,
                )
            ).one()
            assert success_bucket.counter == 0
            assert verify_password(
                "replacement-password-456", verify.get(User, user.id).password_hash
            )
    finally:
        app.dependency_overrides.clear()


def test_lifecycle_route_counter_store_failure_fails_closed_before_mutation(
    session, test_engine, monkeypatch
):
    from backend.app import routes

    _client_session(test_engine)
    user = _verified_user(session)
    token = create_access_token(user.id, user.auth_version)
    old_hash = user.password_hash
    monkeypatch.setattr(routes, "_account_security_source", lambda _request: "203.0.113.83")
    trigger_name = "phase25_lifecycle_counter_failure"
    function_name = "phase25_lifecycle_counter_failure_fn"
    with test_engine.begin() as connection:
        connection.execute(
            text(
                f"CREATE FUNCTION {function_name}() RETURNS trigger LANGUAGE plpgsql AS $$ "
                "BEGIN IF NEW.scope = 'source_minute' THEN "
                "RAISE EXCEPTION 'controlled counter failure' USING ERRCODE='check_violation'; "
                "END IF; RETURN NEW; END $$"
            )
        )
        connection.execute(
            text(
                f"CREATE TRIGGER {trigger_name} BEFORE INSERT OR UPDATE "
                "ON security_rate_limit_buckets FOR EACH ROW "
                f"EXECUTE FUNCTION {function_name}()"
            )
        )
    try:
        response = TestClient(app).patch(
            "/api/v1/auth/password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "current_password": "old-password-123",
                "new_password": "replacement-password-456",
            },
        )
        assert response.status_code == 503
        assert response.json() == {"detail": {"code": "account_security_unavailable"}}
        with DatabaseSession(test_engine) as verify:
            unchanged = verify.get(User, user.id)
            assert unchanged.password_hash == old_hash
            assert unchanged.auth_version == 1 and unchanged.membership_epoch == 1
    finally:
        with test_engine.begin() as connection:
            connection.execute(
                text(f"DROP TRIGGER IF EXISTS {trigger_name} ON security_rate_limit_buckets")
            )
            connection.execute(text(f"DROP FUNCTION IF EXISTS {function_name}()"))
        app.dependency_overrides.clear()


@pytest.mark.parametrize("winner", ["deactivation", "project_creation"])
def test_deactivation_serializes_with_first_project_creation(
    session, test_engine, monkeypatch, winner
):
    """A project writer either commits first and creates a blocker, or sees the fence."""
    from backend.app import account_lifecycle, authorization, services
    from backend.app.schemas import ProjectCreate
    from backend.app.services import UnauthorizedError

    user = _verified_user(session)
    ready, release = Event(), Event()
    lifecycle_pid: list[int] = []
    project_pid: list[int] = []
    original_lifecycle_lock = account_lifecycle._locked_account
    original_authz_locks = authorization.lock_accounts

    def observed_lifecycle_lock(request, principal):
        lifecycle_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        row = original_lifecycle_lock(request, principal)
        if winner == "deactivation":
            ready.set()
            assert release.wait(5), "deactivation lock holder was not released"
        return row

    monkeypatch.setattr(account_lifecycle, "_locked_account", observed_lifecycle_lock)
    if winner == "deactivation":
        pass
    else:

        def paused_authz_locks(request, account_ids):
            rows = original_authz_locks(request, account_ids)
            if user.id in account_ids:
                ready.set()
                assert release.wait(5), "project writer lock holder was not released"
            return rows

        monkeypatch.setattr(authorization, "lock_accounts", paused_authz_locks)

    def deactivate():
        with DatabaseSession(test_engine) as request:
            return deactivate_account(
                request,
                _principal(user),
                current_password="old-password-123",
            )

    def create_project():
        with DatabaseSession(test_engine) as request:
            request.info["authenticated_principal"] = _principal(user)
            project_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
            return services.create_project_with_leader(
                request, _principal(user), ProjectCreate(name="Lifecycle race")
            )

    executor = ThreadPoolExecutor(max_workers=2)
    lifecycle_future = project_future = None
    try:
        if winner == "deactivation":
            lifecycle_future = executor.submit(deactivate)
        else:
            project_future = executor.submit(create_project)
        assert ready.wait(5), f"{winner} did not acquire its account lock"
        if winner == "deactivation":
            project_future = executor.submit(create_project)
            waiter_pid = project_pid
            blocker_pid = lifecycle_pid[0]
        else:
            lifecycle_future = executor.submit(deactivate)
            waiter_pid = lifecycle_pid
            blocker_pid = project_pid[0]

        deadline = time.monotonic() + 5
        observed = False
        while time.monotonic() < deadline:
            if not waiter_pid:
                time.sleep(0.02)
                continue
            with test_engine.connect() as observer:
                observed = observer.execute(
                    text("SELECT :blocker = ANY(pg_blocking_pids(:waiter))"),
                    {"blocker": blocker_pid, "waiter": waiter_pid[0]},
                ).scalar_one()
            if observed:
                break
            time.sleep(0.02)
        assert observed, "account serialization wait was not visible in PostgreSQL"
        release.set()
        if winner == "deactivation":
            lifecycle_future.result(timeout=8)
            with pytest.raises(UnauthorizedError):
                project_future.result(timeout=8)
        else:
            project, _membership = project_future.result(timeout=8)
            with pytest.raises(LifecycleConflict, match="account_responsibilities_unresolved"):
                lifecycle_future.result(timeout=8)
            assert session.get(Project, project.id) is not None

        with DatabaseSession(test_engine) as verify:
            authoritative = verify.get(User, user.id)
            if winner == "deactivation":
                assert authoritative is not None and not authoritative.is_active
                assert authoritative.auth_version == 2
                assert (
                    verify.exec(
                        select(Project).where(Project.created_by_user_id == user.id)
                    ).first()
                    is None
                )
            else:
                assert authoritative is not None and authoritative.is_active
                assert authoritative.auth_version == 1
                assert (
                    verify.exec(
                        select(Project).where(Project.created_by_user_id == user.id)
                    ).first()
                    is not None
                )
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)


def test_competing_cleanup_workers_lease_one_operation_once(test_engine, session):
    user = _verified_user(session)
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    barrier = Barrier(3)
    pids: list[int] = []

    def lease():
        with DatabaseSession(test_engine) as worker:
            pids.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            worker.rollback()
            barrier.wait(timeout=5)
            return lease_cleanup_operation(worker)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(lease)
        second = executor.submit(lease)
        barrier.wait(timeout=5)
        results = [first.result(timeout=8), second.result(timeout=8)]

    leases = [item for item in results if item is not None]
    assert len(set(pids)) == 2
    assert len(leases) == 1
    assert leases[0][0] == operation_id
    with DatabaseSession(test_engine) as verify:
        row = verify.get(AccountLifecycleOperation, operation_id)
        assert row.state == "leased" and row.attempt_count == 1
        assert row.lease_token == leases[0][1]


def test_expired_cleanup_lease_reclaims_with_new_fence_and_rejects_stale_worker(
    test_engine, session
):
    user = _verified_user(session)
    operation_id = deactivate_account(
        session, _principal(user), current_password="old-password-123"
    )
    first_lease = lease_cleanup_operation(session)
    assert first_lease is not None
    first_fence = first_lease[1]
    with DatabaseSession(test_engine) as setup:
        setup.execute(
            text(
                "UPDATE account_lifecycle_operations "
                "SET lease_expires_at=now()-interval '1 second' "
                "WHERE id=:id"
            ),
            {"id": operation_id},
        )
        setup.commit()

    reclaimed = lease_cleanup_operation(session)
    assert reclaimed is not None and reclaimed[0] == operation_id
    assert reclaimed[1] != first_fence
    assert process_cleanup_operation(session, operation_id, first_fence) is False
    assert process_cleanup_operation(session, operation_id, reclaimed[1]) is True
    with DatabaseSession(test_engine) as verify:
        row = verify.get(AccountLifecycleOperation, operation_id)
        assert row.state == "completed" and row.attempt_count == 2
        assert row.lease_token is None and row.lease_expires_at is None


@pytest.mark.parametrize("winner", ["deactivation", "task_assignment"])
def test_deactivation_serializes_with_task_assignment(session, test_engine, monkeypatch, winner):
    from backend.app import account_lifecycle, services
    from backend.app.schemas import TaskCreate
    from backend.app.services import NotFoundError

    target = _verified_user(session)
    leader = _verified_user(session)
    project = Project(name="Lifecycle assignment race", created_by_user_id=leader.id)
    session.add(project)
    session.flush()
    session.add_all(
        [
            Membership(
                project_id=project.id,
                user_id=leader.id,
                role=ProjectRole.LEADER,
                user_membership_epoch=leader.membership_epoch,
            ),
            Membership(
                project_id=project.id,
                user_id=target.id,
                role=ProjectRole.STUDENT,
                user_membership_epoch=target.membership_epoch,
            ),
        ]
    )
    session.commit()

    ready, release = Event(), Event()
    deactivation_pid: list[int] = []
    assignment_pid: list[int] = []
    original_lifecycle_lock = account_lifecycle._locked_account
    original_service_locks = services.lock_accounts

    def observe_lifecycle_lock(request, principal):
        deactivation_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        row = original_lifecycle_lock(request, principal)
        if winner == "deactivation":
            ready.set()
            assert release.wait(5), "deactivation lock holder was not released"
        return row

    monkeypatch.setattr(account_lifecycle, "_locked_account", observe_lifecycle_lock)

    def observe_assignment_locks(request, account_ids):
        if target.id in account_ids:
            assignment_pid.append(request.execute(text("SELECT pg_backend_pid()")).scalar_one())
        rows = original_service_locks(request, account_ids)
        if target.id in account_ids:
            if winner == "task_assignment":
                ready.set()
                assert release.wait(5), "task assignment lock holder was not released"
        return rows

    monkeypatch.setattr(services, "lock_accounts", observe_assignment_locks)

    def deactivate():
        with DatabaseSession(test_engine) as request:
            return deactivate_account(
                request,
                _principal(target),
                current_password="old-password-123",
            )

    def assign():
        with DatabaseSession(test_engine) as request:
            request.info["authenticated_principal"] = _principal(leader)
            return services.create_task(
                request,
                leader.id,
                project.id,
                TaskCreate(title="Assigned during lifecycle", assignee_user_id=target.id),
            )

    executor = ThreadPoolExecutor(max_workers=2)
    deactivation_future = assignment_future = None
    try:
        if winner == "deactivation":
            deactivation_future = executor.submit(deactivate)
        else:
            assignment_future = executor.submit(assign)
        assert ready.wait(5), f"{winner} did not acquire its serialization lock"
        if winner == "deactivation":
            assignment_future = executor.submit(assign)
            waiter_pid, blocker_pid = assignment_pid, deactivation_pid[0]
        else:
            deactivation_future = executor.submit(deactivate)
            waiter_pid, blocker_pid = deactivation_pid, assignment_pid[0]

        deadline = time.monotonic() + 5
        observed = False
        while time.monotonic() < deadline:
            if not waiter_pid:
                time.sleep(0.02)
                continue
            with test_engine.connect() as observer:
                observed = observer.execute(
                    text("SELECT :blocker = ANY(pg_blocking_pids(:waiter))"),
                    {"blocker": blocker_pid, "waiter": waiter_pid[0]},
                ).scalar_one()
            if observed:
                break
            time.sleep(0.02)
        assert observed, "account lock wait was not visible in PostgreSQL"
        release.set()
        if winner == "deactivation":
            deactivation_future.result(timeout=8)
            with pytest.raises(NotFoundError):
                assignment_future.result(timeout=8)
        else:
            task_result = assignment_future.result(timeout=8)
            assert task_result.id
            with pytest.raises(LifecycleConflict, match="account_responsibilities_unresolved"):
                deactivation_future.result(timeout=8)

        with DatabaseSession(test_engine) as verify:
            persisted = verify.get(User, target.id)
            task_rows = verify.exec(select(Task).where(Task.project_id == project.id)).all()
            if winner == "deactivation":
                assert not persisted.is_active and persisted.auth_version == 2
                assert task_rows == []
            else:
                assert persisted.is_active and persisted.auth_version == 1
                assert len(task_rows) == 1 and task_rows[0].assignee_user_id == target.id
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)
