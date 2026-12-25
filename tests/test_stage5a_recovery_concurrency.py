import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier, Event
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlmodel import Session, select

from backend.app.account_security import (
    AccountAddressConflict,
    AccountSecurityRejected,
    confirm_email_change,
    get_or_create_email_identity,
    redeem_recovery_or_claim,
    request_account_token,
    request_email_change,
)
from backend.app.account_tokens import generate_token
from backend.app.email_delivery import decrypt_delivery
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
    SecurityRedemptionReservation,
    Task,
    User,
)
from backend.app.rate_limits import (
    _window,
    admit_source_request,
    cleanup_expired_buckets,
    keyed_digest,
    reserve_redemption_attempt,
    settle_redemption_attempt,
)
from backend.app.schemas import ProjectCreate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, hash_password, verify_password
from backend.app.services import (
    DuplicateEmailError,
    NotFoundError,
    add_project_member,
    create_evidence_submission,
    create_project_with_leader,
    create_task,
    register_user,
)


@pytest.mark.usefixtures("session")
def test_concurrent_email_identity_initialization_is_single_generation(test_engine):
    address = f"identity-race-{uuid4()}@example.edu"
    initialized = Event()
    release = Event()
    blocker_pid: list[int] = []
    outcomes: list[tuple[str, object]] = []
    executor = ThreadPoolExecutor(max_workers=2)

    def initialize_first():
        with Session(test_engine) as worker:
            identity = get_or_create_email_identity(worker, address)
            blocker_pid.append(
                worker.connection().exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
            )
            initialized.set()
            if not release.wait(8):
                raise TimeoutError("identity initializer was not released")
            worker.commit()
            outcomes.append(("first", identity.id))

    def initialize_second():
        with Session(test_engine) as worker:
            identity = get_or_create_email_identity(worker, address)
            worker.commit()
            outcomes.append(("second", identity.id))

    first = executor.submit(initialize_first)
    try:
        assert initialized.wait(5)
        second = executor.submit(initialize_second)
        _wait_until_lock_waiting(test_engine, blocker_pid[0])
        release.set()
        first.result(timeout=10)
        second.result(timeout=10)
        assert len(outcomes) == 2
        assert outcomes[0][1] == outcomes[1][1]
        with Session(test_engine) as verify:
            rows = verify.exec(
                select(EmailIdentityGeneration).where(
                    EmailIdentityGeneration.identifier_digest.is_not(None)
                )
            ).all()
            matching = [row for row in rows if row.id == outcomes[0][1]]
            assert len(matching) == 1
            assert matching[0].generation == 1
    finally:
        release.set()
        executor.shutdown(wait=True, cancel_futures=True)


def test_concurrent_recovery_redemption_consumes_token_once(session, test_engine):
    email = f"recovery-once-{uuid4()}@example.edu"
    initial_password = "single-use-original-password"
    user = User(
        email=email,
        password_hash=hash_password(initial_password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id = user.id
    assert request_account_token(
        session, email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    first_locked = Event()
    release_first = Event()
    second_started = Event()
    first_pid: list[int] = []
    outcomes: list[str] = []
    executor = ThreadPoolExecutor(max_workers=2)

    def redeem(password: str, pause: bool) -> None:
        with Session(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def pause_before_commit(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, User) and row.password_hash != user.password_hash
                        for row in db_session.dirty
                    ):
                        first_pid.append(
                            db_session.connection()
                            .exec_driver_sql("SELECT pg_backend_pid()")
                            .scalar_one()
                        )
                        first_locked.set()
                        if not release_first.wait(8):
                            raise TimeoutError("first redemption was not released")
            else:
                second_started.set()
            try:
                redeem_recovery_or_claim(
                    worker,
                    raw_token=raw_token,
                    new_password=password,
                    purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
                )
                outcomes.append("committed")
            except AccountSecurityRejected:
                outcomes.append("rejected")

    first = executor.submit(redeem, "first-recovery-password", True)
    try:
        assert first_locked.wait(10)
        second = executor.submit(redeem, "second-recovery-password", False)
        assert second_started.wait(5)
        _wait_until_lock_waiting(test_engine, first_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        assert sorted(outcomes) == ["committed", "rejected"]
        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            final_token = verify.get(AccountRecoveryToken, token.id)
            events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user_id,
                    AccountSecurityEvent.event_type == "account.recovery_completed",
                )
            ).all()
            assert final_token.consumed_at is not None
            assert len(events) == 1
            assert verify_password("first-recovery-password", final_user.password_hash)
            assert not verify_password("second-recovery-password", final_user.password_hash)
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


def test_recovery_token_expiring_during_account_lock_wait_is_rejected(session, test_engine):
    email = f"expires-while-locked-{uuid4()}@example.edu"
    password = "expiration-race-original-password"
    user = User(
        email=email,
        password_hash=hash_password(password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    identity = get_or_create_email_identity(session, email)
    raw_token, digest = generate_token()
    issued_at = datetime.now(UTC)
    token = AccountRecoveryToken(
        user_id=user.id,
        email_identity_id=identity.id,
        recipient_generation=identity.generation,
        issued_auth_version=user.auth_version,
        purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        token_digest=digest,
        created_at=issued_at,
        expires_at=issued_at + timedelta(seconds=1),
    )
    session.add(token)
    session.commit()
    user_id, token_id = user.id, token.id

    holder = test_engine.connect()
    holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(
        text("SELECT id FROM users WHERE id = :id FOR UPDATE"), {"id": user_id}
    ).one()
    worker_pid: list[int] = []
    executor = ThreadPoolExecutor(max_workers=1)

    def redeem():
        with Session(test_engine) as worker:
            worker_pid.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            with pytest.raises(AccountSecurityRejected):
                redeem_recovery_or_claim(
                    worker,
                    raw_token=raw_token,
                    new_password="must-not-be-committed",
                    purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
                )

    future = executor.submit(redeem)
    try:
        deadline = time.monotonic() + 5
        while not worker_pid and time.monotonic() < deadline:
            time.sleep(0.01)
        assert worker_pid
        _wait_until_lock_waiting(test_engine, holder_pid)
        with test_engine.connect() as clock:
            deadline_clock = time.monotonic() + 3
            while time.monotonic() < deadline_clock:
                expired = clock.execute(
                    text("SELECT clock_timestamp() >= :expiry"),
                    {"expiry": issued_at + timedelta(seconds=1)},
                ).scalar_one()
                if expired:
                    break
                time.sleep(0.01)
            assert expired, "database clock did not reach the token expiry boundary"
        holder.commit()
        future.result(timeout=10)
        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            final_token = verify.get(AccountRecoveryToken, token_id)
            assert verify_password(password, final_user.password_hash)
            assert final_token.consumed_at is None
            assert final_token.revoked_at is None
            assert final_user.auth_version == 1
    finally:
        holder.rollback()
        holder.close()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("serialization", ["claim_first", "project_first"])
def test_legacy_claim_serializes_with_project_creation(session, test_engine, serialization):
    email = f"claim-project-race-{uuid4()}@example.edu"
    old_password = "legacy-before-claim-password"
    user = User(
        email=email,
        password_hash=hash_password(old_password),
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add(user)
    session.commit()
    user_id = user.id
    assert request_account_token(session, email, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM)
    token = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    first_pid: list[int] = []
    first_ready = Event()
    release_first = Event()
    second_started = Event()
    outcomes: list[str] = []
    executor = ThreadPoolExecutor(max_workers=2)

    def claim():
        with Session(test_engine) as worker:
            second_started.set()
            @event.listens_for(worker, "before_flush")
            def pause_claim(db_session, _flush_context, _instances):
                if any(
                    isinstance(row, User) and row.password_hash != old_password
                    for row in db_session.dirty
                ):
                    first_pid.append(
                        db_session.connection()
                        .exec_driver_sql("SELECT pg_backend_pid()")
                        .scalar_one()
                    )
                    first_ready.set()
                    if not release_first.wait(8):
                        raise TimeoutError("claim transaction was not released")
            try:
                redeem_recovery_or_claim(
                    worker,
                    raw_token=raw_token,
                    new_password="freshly-established-claim-password",
                    purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
                )
                outcomes.append("claim_committed")
            except AccountSecurityRejected:
                outcomes.append("claim_rejected")

    def create_project():
        with Session(test_engine) as worker:
            @event.listens_for(worker, "before_flush")
            def pause_project(db_session, _flush_context, _instances):
                if any(isinstance(row, Project) for row in db_session.new):
                    first_pid.append(
                        db_session.connection()
                        .exec_driver_sql("SELECT pg_backend_pid()")
                        .scalar_one()
                    )
                    first_ready.set()
                    if not release_first.wait(8):
                        raise TimeoutError("project transaction was not released")
            second_started.set()
            create_project_with_leader(
                worker,
                user,
                ProjectCreate(name=f"claim-race-{uuid4()}", description="race test"),
            )
            outcomes.append("project_committed")

    first = executor.submit(claim if serialization == "claim_first" else create_project)
    second = None
    try:
        if not first_ready.wait(10):
            first.result()
            pytest.fail("first transaction did not reach its commit boundary")
        second = executor.submit(create_project if serialization == "claim_first" else claim)
        assert second_started.wait(5)
        _wait_until_lock_waiting(test_engine, first_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            final_token = verify.get(AccountRecoveryToken, token.id)
            projects = verify.exec(
                select(Project).where(Project.created_by_user_id == user_id)
            ).all()
            claim_events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user_id,
                    AccountSecurityEvent.event_type == "account.email_claimed",
                )
            ).all()
            assert len(projects) == 1
            if serialization == "claim_first":
                assert sorted(outcomes) == ["claim_committed", "project_committed"]
                assert final_user.email_verification_state == EmailVerificationState.VERIFIED
                assert final_token.consumed_at is not None
                assert len(claim_events) == 1
                assert verify_password(
                    "freshly-established-claim-password", final_user.password_hash
                )
            else:
                assert sorted(outcomes) == ["claim_rejected", "project_committed"]
                assert (
                    final_user.email_verification_state
                    == EmailVerificationState.LEGACY_UNVERIFIED
                )
                assert final_token.consumed_at is None
                assert claim_events == []
                assert verify_password(old_password, final_user.password_hash)
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("serialization", ["claim_first", "membership_first"])
def test_legacy_claim_serializes_with_membership_grant(session, test_engine, serialization):
    leader = User(
        email=f"claim-membership-leader-{uuid4()}@example.edu",
        password_hash=hash_password("membership-leader-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    target = User(
        email=f"claim-membership-target-{uuid4()}@example.edu",
        password_hash=hash_password("membership-old-password"),
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add_all([leader, target])
    session.commit()
    project, _leader_membership = create_project_with_leader(
        session,
        leader,
        ProjectCreate(name=f"claim-membership-{uuid4()}", description=""),
    )
    target_id, leader_id, project_id = target.id, leader.id, project.id
    assert request_account_token(
        session, target.email, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
    )
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == target_id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        )
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    first_ready, release_first = Event(), Event()
    blocker_pid, outcomes = [], []
    executor = ThreadPoolExecutor(max_workers=2)

    def claim(pause):
        with Session(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def pause_claim(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, User)
                        and row.id == target_id
                        and row.email_verification_state == EmailVerificationState.VERIFIED
                        for row in db_session.dirty
                    ):
                        blocker_pid.append(
                            db_session.connection().exec_driver_sql(
                                "SELECT pg_backend_pid()"
                            ).scalar_one()
                        )
                        first_ready.set()
                        if not release_first.wait(8):
                            raise TimeoutError("claim transaction was not released")
            try:
                redeem_recovery_or_claim(
                    worker,
                    raw_token=raw_token,
                    new_password="new-claimed-account-password",
                    purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
                )
                outcomes.append("claim_committed")
            except AccountSecurityRejected:
                outcomes.append("claim_rejected")

    def grant(pause):
        with Session(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def pause_grant(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, Membership) and row.user_id == target_id
                        for row in db_session.new
                    ):
                        blocker_pid.append(
                            db_session.connection().exec_driver_sql(
                                "SELECT pg_backend_pid()"
                            ).scalar_one()
                        )
                        first_ready.set()
                        if not release_first.wait(8):
                            raise TimeoutError("membership transaction was not released")
            add_project_member(
                worker, leader_id, project_id, target_id, ProjectRole.STUDENT
            )
            outcomes.append("membership_committed")

    first = executor.submit(
        claim if serialization == "claim_first" else grant,
        True,
    )
    second = None
    try:
        assert first_ready.wait(10)
        second = executor.submit(
            grant if serialization == "claim_first" else claim,
            False,
        )
        _wait_until_lock_waiting(test_engine, blocker_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        with Session(test_engine) as verify:
            final_user = verify.get(User, target_id)
            final_token = verify.get(AccountRecoveryToken, token.id)
            memberships = verify.exec(
                select(Membership).where(
                    Membership.project_id == project_id, Membership.user_id == target_id
                )
            ).all()
            events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == target_id,
                    AccountSecurityEvent.event_type == "account.email_claimed",
                )
            ).all()
            assert len(memberships) == 1
            if serialization == "claim_first":
                assert sorted(outcomes) == ["claim_committed", "membership_committed"]
                assert final_user.email_verification_state == EmailVerificationState.VERIFIED
                assert final_user.auth_version == 2
                assert final_token.consumed_at is not None
                assert len(events) == 1
                assert verify_password("new-claimed-account-password", final_user.password_hash)
            else:
                assert sorted(outcomes) == ["claim_rejected", "membership_committed"]
                assert (
                    final_user.email_verification_state
                    == EmailVerificationState.LEGACY_UNVERIFIED
                )
                assert final_user.auth_version == 1
                assert final_token.consumed_at is None
                assert events == []
                assert verify_password("membership-old-password", final_user.password_hash)
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("protected_writer", ["task_assignment", "evidence_submission"])
@pytest.mark.parametrize("serialization", ["writer_first", "claim_first"])
def test_claim_eligibility_requires_membership_before_task_or_evidence_writer(
    session, protected_writer, serialization
):
    """These project writers cannot create claimant history without prior membership.

    The membership grant is itself durable protected history and is already covered by
    test_legacy_claim_serializes_with_membership_grant in both transaction orders.
    This service-path test proves the dependent task/evidence writers cannot bypass it.
    """
    leader = User(
        email=f"claim-writer-leader-{uuid4()}@example.edu",
        password_hash=hash_password("claim-writer-leader-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    target = User(
        email=f"claim-writer-target-{uuid4()}@example.edu",
        password_hash=hash_password("claim-writer-original-password"),
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
    )
    session.add_all([leader, target])
    session.commit()
    project, _ = create_project_with_leader(
        session, leader, ProjectCreate(name=f"claim-writer-{uuid4()}", description="")
    )
    leader_task = create_task(
        session,
        leader.id,
        project.id,
        TaskCreate(title="Leader-owned task", assignee_user_id=leader.id),
    )
    assert request_account_token(
        session, target.email, AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM
    )
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == target.id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        )
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token

    def attempt_protected_write():
        if protected_writer == "task_assignment":
            create_task(
                session,
                leader.id,
                project.id,
                TaskCreate(title="Cannot assign before membership", assignee_user_id=target.id),
            )
        else:
            create_evidence_submission(
                session,
                target.id,
                project.id,
                leader_task.id,
                "The target has no project membership",
                [],
                object(),
            )

    if serialization == "writer_first":
        with pytest.raises(NotFoundError):
            attempt_protected_write()
        redeem_recovery_or_claim(
            session,
            raw_token=raw_token,
            new_password="claim-writer-fresh-password",
            purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        )
    else:
        redeem_recovery_or_claim(
            session,
            raw_token=raw_token,
            new_password="claim-writer-fresh-password",
            purpose=AccountRecoveryTokenPurpose.NEW_ACCOUNT_CLAIM,
        )
        with pytest.raises(NotFoundError):
            attempt_protected_write()

    session.expire_all()
    final_target = session.get(User, target.id)
    final_token = session.get(AccountRecoveryToken, token.id)
    assert final_target.email_verification_state == EmailVerificationState.VERIFIED
    assert final_target.auth_version == 2
    assert verify_password("claim-writer-fresh-password", final_target.password_hash)
    assert final_token.consumed_at is not None
    assert session.exec(
        select(Membership).where(Membership.user_id == target.id)
    ).all() == []
    assert session.exec(select(Task).where(Task.assignee_user_id == target.id)).all() == []
    assert session.exec(
        select(AccountSecurityEvent).where(
            AccountSecurityEvent.subject_user_id == target.id,
            AccountSecurityEvent.event_type.in_(("account.email_claimed",)),
        )
    ).all()


@pytest.mark.usefixtures("session")
def test_concurrent_source_admission_enforces_exact_minute_limit(test_engine):
    source = "192.0.2.42"
    instant = datetime.now(UTC)
    with Session(test_engine) as setup:
        version, digest = keyed_digest(setup, "source_minute", source)
        minute_start, minute_end = _window(instant, 60)
        setup.add(
            SecurityRateLimitBucket(
                scope="source_minute",
                key_version=version,
                key_digest=digest,
                window_start=minute_start,
                window_end=minute_end,
                counter=0,
                counter_limit=10,
                expires_at=minute_end + timedelta(hours=24),
                created_at=instant,
            )
        )
        setup.commit()

    holder = test_engine.connect()
    holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(
        text(
            "UPDATE security_rate_limit_buckets SET counter = 0 "
            "WHERE scope = 'source_minute' AND key_version = :version "
            "AND key_digest = :digest AND window_start = :window_start"
        ),
        {"version": version, "digest": digest, "window_start": minute_start},
    )
    barrier = Barrier(12)
    results: list[bool] = []
    worker_pids: list[int] = []
    executor = ThreadPoolExecutor(max_workers=12)

    def admit() -> bool:
        with Session(test_engine) as worker:
            worker_pids.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            barrier.wait(timeout=5)
            return admit_source_request(worker, source, instant)

    futures = [executor.submit(admit) for _ in range(12)]
    try:
        deadline = time.monotonic() + 5
        while len(worker_pids) < 12 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(worker_pids) == 12
        _wait_until_lock_waiting(test_engine, holder_pid)
        holder.commit()
        results.extend(future.result(timeout=10) for future in futures)
        assert sum(results) == 10
        with Session(test_engine) as verify:
            minute = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "source_minute",
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == digest,
                    SecurityRateLimitBucket.window_start == minute_start,
                )
            ).one()
            assert minute.counter == 10
            hour_start, _ = _window(instant, 3600)
            _, hour_digest = keyed_digest(verify, "source_hour", source)
            hour = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "source_hour",
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == hour_digest,
                    SecurityRateLimitBucket.window_start == hour_start,
                )
            ).one()
            assert hour.counter == 10
    finally:
        holder.rollback()
        holder.close()
        executor.shutdown(wait=True, cancel_futures=True)


def test_concurrent_failed_redemption_reservations_enforce_exact_limit(
    session, test_engine
):
    source = "2001:db8::42"
    now = datetime.now(UTC)
    version, digest = keyed_digest(session, "redeem", source)
    quarter_start, quarter_end = _window(now, 900)
    hour_start, hour_end = _window(now, 3600)
    for scope, start, end, limit in (
        ("redeem_15m", quarter_start, quarter_end, 5),
        ("redeem_hour", hour_start, hour_end, 20),
    ):
        session.add(
            SecurityRateLimitBucket(
                scope=scope,
                key_version=version,
                key_digest=digest,
                window_start=start,
                window_end=end,
                counter=0,
                counter_limit=limit,
                expires_at=end + timedelta(hours=24),
                created_at=now,
            )
        )
    session.commit()

    holder = test_engine.connect()
    holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(
        text(
            "SELECT id FROM security_rate_limit_buckets "
            "WHERE scope = 'redeem_15m' AND key_version = :version "
            "AND key_digest = :digest AND window_start = :window_start FOR UPDATE"
        ),
        {"version": version, "digest": digest, "window_start": quarter_start},
    ).one()
    barrier = Barrier(7)
    worker_pids: list[int] = []
    executor = ThreadPoolExecutor(max_workers=7)

    def reserve():
        with Session(test_engine) as worker:
            worker_pids.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            barrier.wait(timeout=5)
            return reserve_redemption_attempt(worker, source, now)

    futures = [executor.submit(reserve) for _ in range(7)]
    try:
        deadline = time.monotonic() + 5
        while len(worker_pids) < 7 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(worker_pids) == 7
        _wait_until_lock_waiting(test_engine, holder_pid)
        holder.commit()
        reservations = [future.result(timeout=10) for future in futures]
        assert sum(item is not None for item in reservations) == 5
        with Session(test_engine) as verify:
            active = verify.exec(
                select(SecurityRedemptionReservation).where(
                    SecurityRedemptionReservation.expires_at > now
                )
            ).all()
            assert len(active) == 5
            quarter = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "redeem_15m",
                    SecurityRateLimitBucket.key_digest == digest,
                    SecurityRateLimitBucket.window_start == quarter_start,
                )
            ).one()
            assert quarter.counter == 0
    finally:
        holder.rollback()
        holder.close()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.usefixtures("session")
def test_source_hour_limit_and_failed_redemption_hour_limit_boundaries(test_engine):
    source = f"hour-boundary-{uuid4()}"
    hour_start, hour_end = _window(datetime.now(UTC), 3600)
    with Session(test_engine) as worker:
        admitted = [
            admit_source_request(
                worker,
                source,
                hour_start + timedelta(minutes=index, seconds=10),
            )
            for index in range(30)
        ]
        assert all(admitted)
        assert not admit_source_request(worker, source, hour_start + timedelta(minutes=30))
        assert admit_source_request(worker, source, hour_end)

    redemption_source = f"hourly-redemption-boundary-{uuid4()}"
    instant = datetime.now(UTC)
    with Session(test_engine) as setup:
        version, digest = keyed_digest(setup, "redeem", redemption_source)
        quarter_start, quarter_end = _window(instant, 900)
        redemption_hour_start, redemption_hour_end = _window(instant, 3600)
        setup.add_all(
            [
                SecurityRateLimitBucket(
                    scope="redeem_15m",
                    key_version=version,
                    key_digest=digest,
                    window_start=quarter_start,
                    window_end=quarter_end,
                    counter=0,
                    counter_limit=5,
                    expires_at=quarter_end + timedelta(hours=24),
                    created_at=instant,
                ),
                SecurityRateLimitBucket(
                    scope="redeem_hour",
                    key_version=version,
                    key_digest=digest,
                    window_start=redemption_hour_start,
                    window_end=redemption_hour_end,
                    counter=19,
                    counter_limit=20,
                    expires_at=redemption_hour_end + timedelta(hours=24),
                    created_at=instant,
                ),
            ]
        )
        setup.commit()
    with Session(test_engine) as worker:
        reservation = reserve_redemption_attempt(worker, redemption_source, instant)
        assert reservation is not None
        settle_redemption_attempt(worker, reservation, failed=True)
        assert reserve_redemption_attempt(worker, redemption_source, datetime.now(UTC)) is None
    with Session(test_engine) as verify:
        _, digest = keyed_digest(verify, "redeem", redemption_source)
        assert verify.exec(
            select(SecurityRateLimitBucket.counter).where(
                SecurityRateLimitBucket.scope == "redeem_hour",
                SecurityRateLimitBucket.key_digest == digest,
                SecurityRateLimitBucket.window_start == redemption_hour_start,
            )
        ).one() == 20


@pytest.mark.parametrize("scope", ["source_hour", "redeem_hour"])
@pytest.mark.usefixtures("session")
def test_concurrent_hourly_limit_admits_exact_remaining_capacity(test_engine, scope):
    now = datetime.now(UTC)
    source = f"concurrent-hour-boundary-{scope}-{uuid4()}"
    hour_start, hour_end = _window(now, 3600)
    quarter_start, quarter_end = _window(now, 900)
    minute_start, minute_end = _window(now, 60)
    with Session(test_engine) as setup:
        if scope == "source_hour":
            version, hour_digest = keyed_digest(setup, "source_hour", source)
            _, minute_digest = keyed_digest(setup, "source_minute", source)
            specs = [
                ("source_minute", minute_digest, minute_start, minute_end, 0, 10),
                ("source_hour", hour_digest, hour_start, hour_end, 29, 30),
            ]
        else:
            version, digest = keyed_digest(setup, "redeem", source)
            specs = [
                ("redeem_15m", digest, quarter_start, quarter_end, 0, 5),
                ("redeem_hour", digest, hour_start, hour_end, 19, 20),
            ]
        setup.add_all(
            [
                SecurityRateLimitBucket(
                    scope=bucket_scope,
                    key_version=version,
                    key_digest=digest,
                    window_start=start,
                    window_end=end,
                    counter=count,
                    counter_limit=limit,
                    expires_at=end + timedelta(hours=24),
                    created_at=now,
                )
                for bucket_scope, digest, start, end, count, limit in specs
            ]
        )
        setup.commit()

    holder = test_engine.connect()
    holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    hour_digest = hour_digest if scope == "source_hour" else digest
    holder.execute(
        text(
            "SELECT id FROM security_rate_limit_buckets WHERE scope=:scope "
            "AND key_version=:version AND key_digest=:digest AND window_start=:start "
            "FOR UPDATE"
        ),
        {"scope": scope, "version": version, "digest": hour_digest, "start": hour_start},
    ).one()
    barrier = Barrier(6)
    worker_pids: list[int] = []
    executor = ThreadPoolExecutor(max_workers=6)

    def attempt():
        with Session(test_engine) as worker:
            worker_pids.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            barrier.wait(timeout=5)
            if scope == "source_hour":
                return admit_source_request(worker, source, now)
            return reserve_redemption_attempt(worker, source, now)

    futures = [executor.submit(attempt) for _ in range(6)]
    try:
        deadline = time.monotonic() + 5
        while len(worker_pids) < 6 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(worker_pids) == 6
        _wait_until_lock_waiting(test_engine, holder_pid)
        holder.commit()
        results = [future.result(timeout=10) for future in futures]
        assert sum(bool(result) for result in results) == 1
        with Session(test_engine) as verify:
            bucket = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == scope,
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == hour_digest,
                    SecurityRateLimitBucket.window_start == hour_start,
                )
            ).one()
            assert bucket.counter == (30 if scope == "source_hour" else 19)
            assert bucket.counter <= bucket.counter_limit
            if scope == "source_hour":
                assert admit_source_request(verify, source, hour_end + timedelta(seconds=1))
                verify.rollback()
            else:
                reservation = next(result for result in results if result is not None)
                settle_redemption_attempt(verify, reservation, failed=False)
                verify.expire_all()
                quarter = verify.exec(
                    select(SecurityRateLimitBucket).where(
                        SecurityRateLimitBucket.scope == "redeem_15m",
                        SecurityRateLimitBucket.key_version == version,
                        SecurityRateLimitBucket.key_digest == hour_digest,
                        SecurityRateLimitBucket.window_start == quarter_start,
                    )
                ).one()
                assert quarter.counter == 0
    finally:
        holder.rollback()
        holder.close()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.usefixtures("session")
def test_interrupted_redemption_reservation_remains_bounded_until_expiry(test_engine):
    source = f"interrupted-reservation-{uuid4()}"
    current = datetime.now(UTC)
    now = _window(current, 3600)[0] + timedelta(minutes=20)
    with Session(test_engine) as interrupted:
        abandoned = reserve_redemption_attempt(interrupted, source, now)
        assert abandoned is not None
        # The caller exits after reservation commit and never reaches settlement.
    with Session(test_engine) as worker:
        remaining = [reserve_redemption_attempt(worker, source, now) for _ in range(4)]
        assert all(reservation is not None for reservation in remaining)
        assert reserve_redemption_attempt(worker, source, now) is None
    with Session(test_engine) as verify:
        active = verify.exec(
            select(SecurityRedemptionReservation).where(
                SecurityRedemptionReservation.expires_at > now,
                SecurityRedemptionReservation.quarter_bucket_id.in_(
                    select(SecurityRateLimitBucket.id).where(
                        SecurityRateLimitBucket.key_digest
                        == keyed_digest(verify, "redeem", source)[1]
                    )
                ),
            )
        ).all()
        assert len(active) == 5
    with test_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE security_redemption_reservations "
                "SET created_at=:created, expires_at=:expired "
                "WHERE id=:id"
            ),
            {
                "created": current - timedelta(minutes=6),
                "expired": current - timedelta(seconds=1),
                "id": abandoned,
            },
        )
    with Session(test_engine) as cleanup:
        assert cleanup_expired_buckets(cleanup) >= 1
    with Session(test_engine) as recovered:
        assert reserve_redemption_attempt(recovered, source, now + timedelta(minutes=6))
        recovered.rollback()


@pytest.mark.usefixtures("session")
def test_successful_redemption_settlement_releases_without_failure_count(test_engine):
    source = f"successful-reservation-{uuid4()}"
    with Session(test_engine) as worker:
        reservation = reserve_redemption_attempt(worker, source)
        assert reservation is not None
        settle_redemption_attempt(worker, reservation, failed=False)
    with Session(test_engine) as verify:
        version, digest = keyed_digest(verify, "redeem", source)
        buckets = verify.exec(
            select(SecurityRateLimitBucket).where(
                SecurityRateLimitBucket.scope.in_(("redeem_15m", "redeem_hour")),
                SecurityRateLimitBucket.key_version == version,
                SecurityRateLimitBucket.key_digest == digest,
            )
        ).all()
        assert len(buckets) == 2
        assert all(bucket.counter == 0 for bucket in buckets)


@pytest.mark.parametrize("serialization", ["recovery_first", "email_change_first"])
def test_email_change_serializes_with_recovery_redemption(session, test_engine, serialization):
    email = f"email-recovery-race-{uuid4()}@example.edu"
    target = f"email-recovery-target-{uuid4()}@example.edu"
    old_password = "email-recovery-original-password"
    user = User(
        email=email,
        password_hash=hash_password(old_password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, auth_version = user.id, user.auth_version
    principal = AuthenticatedPrincipal(user_id=user_id, auth_version=auth_version)
    assert request_email_change(
        session, principal, new_email=target, current_password=old_password
    )
    assert request_account_token(
        session, email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    tokens = session.exec(
        select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user_id)
    ).all()
    raw_by_purpose: dict[AccountRecoveryTokenPurpose, str] = {}
    token_by_purpose = {token.purpose: token for token in tokens}
    for token in tokens:
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw_by_purpose[token.purpose] = decrypt_delivery(session, outbox, token).token

    first_pid: list[int] = []
    first_ready = Event()
    release_first = Event()
    second_started = Event()
    outcomes: list[str] = []
    executor = ThreadPoolExecutor(max_workers=2)

    def change_email():
        with Session(test_engine) as worker:
            second_started.set()
            @event.listens_for(worker, "before_flush")
            def pause_email_change(db_session, _flush_context, _instances):
                if any(isinstance(row, User) and row.email == target for row in db_session.dirty):
                    first_pid.append(
                        db_session.connection()
                        .exec_driver_sql("SELECT pg_backend_pid()")
                        .scalar_one()
                    )
                    first_ready.set()
                    if not release_first.wait(8):
                        raise TimeoutError("email-change transaction was not released")
            try:
                confirm_email_change(
                    worker,
                    principal,
                    raw_token=raw_by_purpose[
                        AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION
                    ],
                    new_email=target,
                )
                outcomes.append("email_change_committed")
            except AccountSecurityRejected:
                outcomes.append("email_change_rejected")

    def recover_password():
        with Session(test_engine) as worker:
            @event.listens_for(worker, "before_flush")
            def pause_recovery(db_session, _flush_context, _instances):
                if any(
                    isinstance(row, User) and row.password_hash != old_password
                    for row in db_session.dirty
                ):
                    first_pid.append(
                        db_session.connection()
                        .exec_driver_sql("SELECT pg_backend_pid()")
                        .scalar_one()
                    )
                    first_ready.set()
                    if not release_first.wait(8):
                        raise TimeoutError("recovery transaction was not released")
            second_started.set()
            try:
                redeem_recovery_or_claim(
                    worker,
                    raw_token=raw_by_purpose[AccountRecoveryTokenPurpose.PASSWORD_RECOVERY],
                    new_password="recovered-email-race-password",
                    purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
                )
                outcomes.append("recovery_committed")
            except AccountSecurityRejected:
                outcomes.append("recovery_rejected")

    first = executor.submit(
        change_email if serialization == "email_change_first" else recover_password
    )
    second = None
    try:
        assert first_ready.wait(10), "first account mutation did not reach its flush boundary"
        second = executor.submit(
            recover_password if serialization == "email_change_first" else change_email
        )
        assert second_started.wait(5)
        _wait_until_lock_waiting(test_engine, first_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            recovery_token = verify.get(
                AccountRecoveryToken,
                token_by_purpose[AccountRecoveryTokenPurpose.PASSWORD_RECOVERY].id,
            )
            email_token = verify.get(
                AccountRecoveryToken,
                token_by_purpose[AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION].id,
            )
            if serialization == "recovery_first":
                assert sorted(outcomes) == ["email_change_rejected", "recovery_committed"]
                assert final_user.email == email
                assert verify_password("recovered-email-race-password", final_user.password_hash)
                assert recovery_token.consumed_at is not None
                assert email_token.consumed_at is None
                assert email_token.revoked_at is not None
            else:
                assert sorted(outcomes) == ["email_change_committed", "recovery_rejected"]
                assert final_user.email == target
                assert verify_password(old_password, final_user.password_hash)
                assert email_token.consumed_at is not None
                assert recovery_token.consumed_at is None
                assert recovery_token.revoked_at is not None
            assert final_user.auth_version == auth_version + 1
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("serialization", ["registration_first", "email_change_first"])
def test_email_change_target_collision_serializes_with_registration(
    session, test_engine, serialization
):
    email = f"collision-source-{uuid4()}@example.edu"
    target = f"collision-target-{uuid4()}@example.edu"
    password = "email-collision-original-password"
    user = User(
        email=email,
        password_hash=hash_password(password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id = user.id
    principal = AuthenticatedPrincipal(user_id=user_id, auth_version=user.auth_version)
    assert request_email_change(
        session, principal, new_email=target, current_password=password
    )
    email_token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user_id,
            AccountRecoveryToken.purpose
            == AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
        )
    ).one()
    email_outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == email_token.id)
    ).one()
    raw_email_token = decrypt_delivery(session, email_outbox, email_token).token

    first_pid: list[int] = []
    first_ready = Event()
    release_first = Event()
    second_started = Event()
    outcomes: list[str] = []
    executor = ThreadPoolExecutor(max_workers=2)
    registration_hash = hash_password("fresh-registration-password")

    def register_target():
        with Session(test_engine) as worker:
            second_started.set()
            @event.listens_for(worker, "before_commit")
            def pause_registration(db_session):
                first_pid.append(
                    db_session.connection()
                    .exec_driver_sql("SELECT pg_backend_pid()")
                    .scalar_one()
                )
                first_ready.set()
                if not release_first.wait(8):
                    raise TimeoutError("registration transaction was not released")
            try:
                created = register_user(worker, target, registration_hash)
                outcomes.append(f"registration_committed:{created.id}")
            except DuplicateEmailError:
                worker.rollback()
                outcomes.append("registration_conflict")

    def confirm_change():
        with Session(test_engine) as worker:
            @event.listens_for(worker, "before_flush")
            def pause_change(db_session, _flush_context, _instances):
                if any(isinstance(row, User) and row.email == target for row in db_session.dirty):
                    first_pid.append(
                        db_session.connection()
                        .exec_driver_sql("SELECT pg_backend_pid()")
                        .scalar_one()
                    )
                    first_ready.set()
                    if not release_first.wait(8):
                        raise TimeoutError("email change transaction was not released")
            second_started.set()
            try:
                confirm_email_change(
                    worker,
                    principal,
                    raw_token=raw_email_token,
                    new_email=target,
                )
                outcomes.append("email_change_committed")
            except AccountAddressConflict:
                outcomes.append("email_change_conflict")

    first = executor.submit(
        register_target if serialization == "registration_first" else confirm_change
    )
    second = None
    try:
        assert first_ready.wait(10), "first target-address mutation missed its commit boundary"
        second = executor.submit(
            confirm_change if serialization == "registration_first" else register_target
        )
        assert second_started.wait(5)
        _wait_until_lock_waiting(test_engine, first_pid[0])
        release_first.set()
        first.result(timeout=15)
        second.result(timeout=15)
        with Session(test_engine) as verify:
            target_accounts = verify.exec(
                select(User).where(User.email == target)
            ).all()
            original = verify.get(User, user_id)
            assert len(target_accounts) == 1
            if serialization == "registration_first":
                assert any(item.startswith("registration_committed:") for item in outcomes)
                assert "email_change_conflict" in outcomes
                assert original.email == email
                assert original.auth_version == principal.auth_version
            else:
                assert "email_change_committed" in outcomes
                assert "registration_conflict" in outcomes
                assert original.email == target
                assert original.auth_version == principal.auth_version + 1
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("winner_index", [0, 1])
def test_concurrent_email_changes_to_same_address_have_one_authoritative_winner(
    session, test_engine, winner_index
):
    target = f"shared-email-target-{uuid4()}@example.edu"
    accounts = []
    raw_tokens = []
    for index in range(2):
        email = f"email-change-race-{uuid4()}@example.edu"
        account = User(
            email=email,
            password_hash=hash_password(f"original-password-{index}"),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
        session.add(account)
        session.commit()
        principal = AuthenticatedPrincipal(account.id, account.auth_version)
        request_email_change(
            session, principal, new_email=target, current_password=f"original-password-{index}"
        )
        token = session.exec(
            select(AccountRecoveryToken).where(
                AccountRecoveryToken.user_id == account.id,
                AccountRecoveryToken.purpose
                == AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
            )
        ).one()
        outbox = session.exec(
            select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
        ).one()
        raw_tokens.append(decrypt_delivery(session, outbox, token).token)
        accounts.append((account.id, email, account.auth_version, token.id))

    first_ready, release_first = Event(), Event()
    blocker_pid = []
    outcomes = []
    executor = ThreadPoolExecutor(max_workers=2)

    def confirm(item_index, pause):
        account_id, _old_email, auth_version, token_id = accounts[item_index]
        with Session(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def pause_before_commit(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, User) and row.email == target
                        for row in db_session.dirty
                    ):
                        blocker_pid.append(
                            db_session.connection().exec_driver_sql(
                                "SELECT pg_backend_pid()"
                            ).scalar_one()
                        )
                        first_ready.set()
                        if not release_first.wait(8):
                            raise TimeoutError("email-change winner was not released")
            try:
                confirm_email_change(
                    worker,
                    AuthenticatedPrincipal(account_id, auth_version),
                    raw_token=raw_tokens[item_index],
                    new_email=target,
                )
                outcomes.append((item_index, "committed"))
            except AccountAddressConflict:
                outcomes.append((item_index, "conflict"))
            finally:
                worker.rollback()

    first = executor.submit(confirm, winner_index, True)
    second = None
    try:
        assert first_ready.wait(10)
        other_index = 1 - winner_index
        second = executor.submit(confirm, other_index, False)
        time.sleep(0.05)
        _wait_until_lock_waiting(test_engine, blocker_pid[0])
        release_first.set()
        first.result(timeout=10)
        second.result(timeout=10)
        assert outcomes == [(winner_index, "committed"), (other_index, "conflict")]
        with Session(test_engine) as verify:
            rows = [verify.get(User, account[0]) for account in accounts]
            assert [row.email == target for row in rows].count(True) == 1
            assert rows[winner_index].email == target
            assert rows[other_index].email == accounts[other_index][1]
            assert rows[winner_index].auth_version == accounts[winner_index][2] + 1
            assert rows[other_index].auth_version == accounts[other_index][2]
            assert rows[0].id != rows[1].id
            assert verify.get(AccountRecoveryToken, accounts[winner_index][3]).consumed_at
            assert verify.get(AccountRecoveryToken, accounts[other_index][3]).consumed_at is None
            events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.event_type == "account.email_changed",
                    AccountSecurityEvent.subject_user_id.in_([account[0] for account in accounts]),
                )
            ).all()
            assert len(events) == 1
            assert events[0].subject_user_id == accounts[winner_index][0]
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("serialization", ["account_change_first", "email_change_first"])
@pytest.mark.parametrize("change", ["auth_version", "is_active"])
def test_email_change_confirmation_serializes_with_account_eligibility_change(
    session, test_engine, serialization, change
):
    old_email = f"email-change-eligibility-{uuid4()}@example.edu"
    new_email = f"email-change-target-{uuid4()}@example.edu"
    password = "email-change-current-password"
    user = User(
        email=old_email,
        password_hash=hash_password(password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id, auth_version = user.id, user.auth_version
    principal = AuthenticatedPrincipal(user_id, auth_version)
    request_email_change(
        session, principal, new_email=new_email, current_password=password
    )
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user_id,
            AccountRecoveryToken.purpose
            == AccountRecoveryTokenPurpose.EMAIL_CHANGE_VERIFICATION,
        )
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    executor = ThreadPoolExecutor(max_workers=2)
    release_first, first_ready = Event(), Event()
    blocker_pid = []
    outcomes = []
    holder = test_engine.connect()

    def mutate_account(connection):
        if change == "auth_version":
            connection.execute(
                text("UPDATE users SET auth_version = auth_version + 1 WHERE id = :id"),
                {"id": user_id},
            )
        else:
            connection.execute(
                text("UPDATE users SET is_active = false WHERE id = :id"),
                {"id": user_id},
            )

    def confirm(pause):
        with Session(test_engine) as worker:
            if pause:
                @event.listens_for(worker, "before_flush")
                def wait_after_confirmation(db_session, _flush_context, _instances):
                    if any(
                        isinstance(row, User) and row.email == new_email
                        for row in db_session.dirty
                    ):
                        blocker_pid.append(
                            db_session.connection().exec_driver_sql(
                                "SELECT pg_backend_pid()"
                            ).scalar_one()
                        )
                        first_ready.set()
                        if not release_first.wait(8):
                            raise TimeoutError("email confirmation was not released")
            try:
                confirm_email_change(
                    worker,
                    principal,
                    raw_token=raw_token,
                    new_email=new_email,
                )
                outcomes.append("confirmed")
            except AccountSecurityRejected:
                outcomes.append("rejected")

    try:
        if serialization == "account_change_first":
            mutate_account(holder)
            holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
            future = executor.submit(confirm, False)
            _wait_until_lock_waiting(test_engine, holder_pid)
            holder.commit()
            future.result(timeout=10)
        else:
            confirmation = executor.submit(confirm, True)
            assert first_ready.wait(10)

            def mutate_after_confirmation():
                with test_engine.connect() as connection:
                    connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                    started.set()
                    mutate_account(connection)
                    connection.commit()

            started = Event()
            mutation = executor.submit(mutate_after_confirmation)
            assert started.wait(5)
            _wait_until_lock_waiting(test_engine, blocker_pid[0])
            release_first.set()
            confirmation.result(timeout=10)
            mutation.result(timeout=10)

        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            final_token = verify.get(AccountRecoveryToken, token.id)
            change_events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user_id,
                    AccountSecurityEvent.event_type == "account.email_changed",
                )
            ).all()
            if serialization == "account_change_first":
                assert outcomes == ["rejected"]
                assert final_user.email == old_email
                assert final_token.consumed_at is None
                assert change_events == []
                expected_auth_version = (
                    auth_version + 1 if change == "auth_version" else auth_version
                )
                assert final_user.auth_version == expected_auth_version
                assert final_user.is_active is (change != "is_active")
            else:
                assert outcomes == ["confirmed"]
                assert final_user.email == new_email
                assert final_token.consumed_at is not None
                assert len(change_events) == 1
                expected_version = auth_version + 1 + (change == "auth_version")
                assert final_user.auth_version == expected_version
                assert final_user.is_active is (change != "is_active")
    finally:
        release_first.set()
        executor.shutdown(wait=True, cancel_futures=True)
        holder.rollback()
        holder.close()


def test_concurrent_recipient_issuance_never_exceeds_shared_budget(session, test_engine):
    email = f"recipient-budget-{uuid4()}@example.edu"
    user = User(
        email=email,
        password_hash=hash_password("recipient-budget-password"),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    holder = test_engine.connect()
    holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(
        text("SELECT id FROM users WHERE id = :id FOR UPDATE"), {"id": user.id}
    ).one()
    barrier = Barrier(6)
    outcomes: list[bool] = []
    worker_pids: list[int] = []
    executor = ThreadPoolExecutor(max_workers=6)

    def request() -> bool:
        with Session(test_engine) as worker:
            worker_pids.append(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            barrier.wait(timeout=5)
            return request_account_token(
                worker, email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
            )

    futures = [executor.submit(request) for _ in range(6)]
    try:
        deadline = time.monotonic() + 5
        while len(worker_pids) < 6 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(worker_pids) == 6
        _wait_until_lock_waiting(test_engine, holder_pid)
        holder.commit()
        outcomes = [future.result(timeout=15) for future in futures]
        assert sum(outcomes) == 3
        with Session(test_engine) as verify:
            tokens = verify.exec(
                select(AccountRecoveryToken).where(AccountRecoveryToken.user_id == user.id)
            ).all()
            outbox = verify.exec(
                select(SecurityEmailOutbox).where(
                    SecurityEmailOutbox.token_id.in_([token.id for token in tokens])
                )
            ).all()
            assert len(tokens) == 3
            assert len(outbox) == 3
            version, digest = keyed_digest(verify, "recipient_hour", email.strip().lower())
            start, _ = _window(datetime.now(UTC), 3600)
            bucket = verify.exec(
                select(SecurityRateLimitBucket).where(
                    SecurityRateLimitBucket.scope == "recipient_hour",
                    SecurityRateLimitBucket.key_version == version,
                    SecurityRateLimitBucket.key_digest == digest,
                    SecurityRateLimitBucket.window_start == start,
                )
            ).one()
            assert bucket.counter == 3
    finally:
        holder.rollback()
        holder.close()
        executor.shutdown(wait=True, cancel_futures=True)


def _wait_until_lock_waiting(engine, blocker_pid: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with engine.connect() as observer:
            waiting = observer.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                    "WHERE :blocker_pid = ANY(pg_blocking_pids(pid)))"
                ),
                {"blocker_pid": blocker_pid},
            ).scalar_one_or_none()
        if waiting:
            return
        time.sleep(0.02)
    raise AssertionError(
        f"No PostgreSQL backend entered an observable lock wait on {blocker_pid}"
    )


@pytest.mark.parametrize("serialization", ["account_first", "redemption_first"])
@pytest.mark.parametrize("change", ["auth_version", "is_active"])
def test_recovery_redemption_serializes_with_account_change(
    session, test_engine, serialization, change
):
    email = f"recovery-race-{uuid4()}@example.edu"
    old_password = "existing-verified-password"
    user = User(
        email=email,
        password_hash=hash_password(old_password),
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    user_id = user.id
    initial_hash = user.password_hash
    assert request_account_token(
        session, email, AccountRecoveryTokenPurpose.PASSWORD_RECOVERY
    )
    token = session.exec(
        select(AccountRecoveryToken).where(
            AccountRecoveryToken.user_id == user_id,
            AccountRecoveryToken.purpose == AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
        )
    ).one()
    outbox = session.exec(
        select(SecurityEmailOutbox).where(SecurityEmailOutbox.token_id == token.id)
    ).one()
    raw_token = decrypt_delivery(session, outbox, token).token
    holder = test_engine.connect()
    worker_ready = Event()
    locked = Event()
    release_worker = Event()
    mutation_pid: list[int] = []
    recovery_pid: list[int] = []
    mutation_started = Event()
    executor = ThreadPoolExecutor(max_workers=2)
    worker_outcome: list[str] = []

    try:
        if serialization == "account_first":
            if change == "auth_version":
                holder.execute(
                    text("UPDATE users SET auth_version = auth_version + 1 WHERE id = :id"),
                    {"id": user_id},
                )
            else:
                holder.execute(
                    text("UPDATE users SET is_active = false WHERE id = :id"), {"id": user_id}
                )
            holder_pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
            def redeem():
                with Session(test_engine) as worker:
                    pid = worker.execute(text("SELECT pg_backend_pid()")).scalar_one()
                    mutation_pid.append(pid)
                    worker_ready.set()
                    try:
                        redeem_recovery_or_claim(
                            worker,
                            raw_token=raw_token,
                            new_password="replacement-verified-password",
                            purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
                        )
                    except AccountSecurityRejected:
                        worker_outcome.append("rejected")

            future = executor.submit(redeem)
            assert worker_ready.wait(5)
            try:
                _wait_until_lock_waiting(test_engine, holder_pid)
            except AssertionError as exc:
                if future.done():
                    future.result()
                raise exc
            holder.commit()
            future.result(timeout=10)
        else:
            def redeem_first():
                with Session(test_engine) as worker:
                    @event.listens_for(worker, "before_flush")
                    def pause_before_commit(db_session, _flush_context, _instances):
                        if any(
                            isinstance(value, User)
                            and value.password_hash != initial_hash
                            for value in db_session.dirty
                        ):
                            recovery_pid.append(
                                db_session.connection()
                                .exec_driver_sql("SELECT pg_backend_pid()")
                                .scalar_one()
                            )
                            locked.set()
                            if not release_worker.wait(8):
                                raise TimeoutError("recovery-first transaction was not released")

                    redeem_recovery_or_claim(
                        worker,
                        raw_token=raw_token,
                        new_password="replacement-verified-password",
                        purpose=AccountRecoveryTokenPurpose.PASSWORD_RECOVERY,
                    )
                    worker_outcome.append("committed")

            recovery_future = executor.submit(redeem_first)
            assert locked.wait(10), "recovery did not reach its locked transaction before commit"

            def mutate_after_recovery():
                connection = test_engine.connect()
                try:
                    mutation_pid.append(
                        connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
                    )
                    mutation_started.set()
                    if change == "auth_version":
                        connection.execute(
                            text("UPDATE users SET auth_version = auth_version + 1 WHERE id = :id"),
                            {"id": user_id},
                        )
                    else:
                        connection.execute(
                            text("UPDATE users SET is_active = false WHERE id = :id"),
                            {"id": user_id},
                        )
                    connection.commit()
                finally:
                    connection.close()

            mutation_future = executor.submit(mutate_after_recovery)
            assert mutation_started.wait(5)
            _wait_until_lock_waiting(test_engine, recovery_pid[0])
            release_worker.set()
            recovery_future.result(timeout=10)
            mutation_future.result(timeout=10)

        with Session(test_engine) as verify:
            final_user = verify.get(User, user_id)
            final_token = verify.get(AccountRecoveryToken, token.id)
            completed_events = verify.exec(
                select(AccountSecurityEvent).where(
                    AccountSecurityEvent.subject_user_id == user_id,
                    AccountSecurityEvent.event_type == "account.recovery_completed",
                )
            ).all()
            if serialization == "account_first":
                assert worker_outcome == ["rejected"]
                assert final_token.consumed_at is None
                assert completed_events == []
                assert verify_password(old_password, final_user.password_hash)
                assert final_user.auth_version == (2 if change == "auth_version" else 1)
                assert final_user.is_active is (change != "is_active")
            else:
                assert worker_outcome == ["committed"]
                assert final_token.consumed_at is not None
                assert len(completed_events) == 1
                assert verify_password("replacement-verified-password", final_user.password_hash)
                assert final_user.auth_version == (3 if change == "auth_version" else 2)
                assert final_user.is_active is (change != "is_active")
    finally:
        release_worker.set()
        executor.shutdown(wait=True, cancel_futures=True)
        holder.rollback()
        holder.close()
