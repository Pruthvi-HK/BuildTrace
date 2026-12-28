from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import uuid4

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select, text

from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import (
    EmailVerificationState,
    Organization,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationInvitation,
    OrganizationInvitationState,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationType,
    Team,
    User,
)
from backend.app.organization_services import (
    accept_invitation,
    archive_division,
    cancel_invitation,
    change_division_membership,
    change_member,
    claim_invitation,
    create_department,
    create_invitation,
    create_organization,
    create_team,
    list_division_members,
    transfer_owner,
    update_division,
)
from backend.app.security import AuthenticatedPrincipal
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceError,
    UnauthorizedError,
)


def _user(session: Session, label: str) -> User:
    user = User(
        email=f"{label}-{uuid4()}@example.test",
        password_hash="test-only-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.flush()
    return user


def _set_verification_state(session: Session, user: User, state: EmailVerificationState) -> None:
    user.email_verification_state = state
    user.email_verified_at = datetime.now(UTC) if state == EmailVerificationState.VERIFIED else None
    session.add(user)
    session.commit()
    session.refresh(user)


def _wait_for_database_blocker(engine, blocker_pid: int, waiter_pid: int) -> None:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        with engine.connect() as observer:
            blockers = observer.execute(
                text("SELECT pg_blocking_pids(:waiter_pid)"), {"waiter_pid": waiter_pid}
            ).scalar_one()
        if blocker_pid in blockers:
            return
        sleep(0.01)
    raise AssertionError(
        f"expected PostgreSQL account-lock wait: blocker={blocker_pid}, waiter={waiter_pid}"
    )


def test_organization_creation_audit_divisions_and_tenant_binding(session: Session):
    owner = _user(session, "org-owner")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, principal, OrganizationType.ACADEMIC, "  Example University  "
    )
    department = create_department(session, organization.id, principal, "Computer Science")
    team = create_team(session, organization.id, principal, "Systems", department.id)

    assert organization.name == "Example University"
    assert team.department_id == department.id
    events = session.exec(
        select(OrganizationAuditEvent.event_type).where(
            OrganizationAuditEvent.organization_id == organization.id
        )
    ).all()
    assert "organization.created" in events
    assert "organization.department.changed" in events
    assert "organization.team.changed" in events


@pytest.mark.parametrize(
    ("state", "error_type"),
    [
        (EmailVerificationState.LEGACY_UNVERIFIED, ForbiddenError),
        (EmailVerificationState.PENDING_CLAIM, UnauthorizedError),
        (EmailVerificationState.MANUAL_REVIEW_REQUIRED, UnauthorizedError),
    ],
)
def test_organization_creation_requires_verified_email_and_leaves_no_history(
    session: Session, state: EmailVerificationState, error_type: type[Exception]
):
    actor = _user(session, "unverified-org-owner")
    _set_verification_state(session, actor, state)
    organization_name = f"Rejected organization {uuid4()}"

    with pytest.raises(error_type):
        create_organization(
            session,
            AuthenticatedPrincipal(actor.id, actor.auth_version),
            OrganizationType.ACADEMIC,
            organization_name,
        )

    assert (
        session.exec(select(Organization).where(Organization.name == organization_name)).first()
        is None
    )
    assert (
        session.exec(
            select(OrganizationMembership).where(OrganizationMembership.user_id == actor.id)
        ).all()
        == []
    )
    assert (
        session.exec(
            select(OrganizationAuditEvent).where(OrganizationAuditEvent.actor_user_id == actor.id)
        ).all()
        == []
    )


@pytest.mark.parametrize(
    ("state", "error_type"),
    [
        (EmailVerificationState.LEGACY_UNVERIFIED, ForbiddenError),
        (EmailVerificationState.PENDING_CLAIM, UnauthorizedError),
        (EmailVerificationState.MANUAL_REVIEW_REQUIRED, UnauthorizedError),
    ],
)
def test_unverified_invitation_actor_cannot_rotate_or_cancel_existing_invitation(
    session: Session, state: EmailVerificationState, error_type: type[Exception]
):
    owner = _user(session, "invitation-owner")
    recipient = _user(session, "invitation-recipient")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, principal, OrganizationType.ACADEMIC, f"Invitation org {uuid4()}"
    )
    adapter = TestCaptureAdapter()
    existing = create_invitation(
        session, organization.id, principal, recipient.email, "test-source", adapter
    )
    audit_count = len(
        session.exec(
            select(OrganizationAuditEvent).where(
                OrganizationAuditEvent.organization_id == organization.id
            )
        ).all()
    )
    _set_verification_state(session, owner, state)
    stale_principal = AuthenticatedPrincipal(owner.id, owner.auth_version)

    with pytest.raises(error_type):
        create_invitation(
            session, organization.id, stale_principal, recipient.email, "test-source", adapter
        )
    with pytest.raises(error_type):
        cancel_invitation(session, organization.id, existing.id, stale_principal)

    session.refresh(existing)
    assert existing.state == "pending"
    assert len(adapter.messages) == 1
    assert (
        len(
            session.exec(
                select(OrganizationInvitation).where(
                    OrganizationInvitation.organization_id == organization.id
                )
            ).all()
        )
        == 1
    )
    assert (
        len(
            session.exec(
                select(OrganizationAuditEvent).where(
                    OrganizationAuditEvent.organization_id == organization.id
                )
            ).all()
        )
        == audit_count
    )


def test_verified_member_without_invitation_role_cannot_issue_or_cancel(
    session: Session,
):
    owner = _user(session, "invitation-owner")
    member = _user(session, "invitation-member")
    recipient = _user(session, "invitation-recipient")
    owner_principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, owner_principal, OrganizationType.CORPORATE, f"Invitation roles {uuid4()}"
    )
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session, organization.id, owner_principal, member.email, "test-source", adapter
    )
    accept_invitation(
        session, adapter.messages[0].token, AuthenticatedPrincipal(member.id, member.auth_version)
    )
    recipient_invitation = create_invitation(
        session, organization.id, owner_principal, recipient.email, "test-source", adapter
    )

    with pytest.raises(ForbiddenError):
        create_invitation(
            session,
            organization.id,
            AuthenticatedPrincipal(member.id, member.auth_version),
            f"new-recipient-{uuid4()}@example.test",
            "test-source",
            adapter,
        )
    with pytest.raises(ForbiddenError):
        cancel_invitation(
            session,
            organization.id,
            recipient_invitation.id,
            AuthenticatedPrincipal(member.id, member.auth_version),
        )

    session.refresh(recipient_invitation)
    assert invitation.state == "accepted"
    assert recipient_invitation.state == "pending"
    assert len(adapter.messages) == 2


def test_legacy_unverified_account_retains_independent_project_creation(session: Session):
    from backend.app.models import Project
    from backend.app.schemas import ProjectCreate
    from backend.app.services import create_project_with_leader

    actor = _user(session, "legacy-independent-leader")
    _set_verification_state(session, actor, EmailVerificationState.LEGACY_UNVERIFIED)

    project, _ = create_project_with_leader(
        session, actor, ProjectCreate(name=f"Independent legacy project {uuid4()}")
    )

    assert session.get(Project, project.id).organization_id is None


def test_division_membership_is_explicit_historical_and_ends_on_archive(session: Session):
    owner = _user(session, "org-owner")
    member = _user(session, "org-member")
    owner_principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, owner_principal, OrganizationType.ACADEMIC, "Example University"
    )
    adapter = TestCaptureAdapter()
    create_invitation(
        session, organization.id, owner_principal, member.email, "test-source", adapter
    )
    accept_invitation(
        session, adapter.messages[0].token, AuthenticatedPrincipal(member.id, member.auth_version)
    )
    department = create_department(session, organization.id, owner_principal, "Computing")
    team = create_team(session, organization.id, owner_principal, "Systems", department.id)
    department_episode = change_division_membership(
        session,
        organization.id,
        department.id,
        member.id,
        owner_principal,
        kind="department",
        add=True,
    )
    team_episode = change_division_membership(
        session,
        organization.id,
        team.id,
        member.id,
        owner_principal,
        kind="team",
        add=True,
    )
    assert (
        len(list_division_members(session, organization.id, team.id, owner_principal, kind="team"))
        == 1
    )
    updated = update_division(
        session,
        organization.id,
        team.id,
        owner_principal,
        kind="team",
        name="Systems Engineering",
    )
    assert updated.name == "Systems Engineering"
    archive_division(session, organization.id, department.id, owner_principal, kind="department")
    session.refresh(department_episode)
    session.refresh(team_episode)
    assert department_episode.state == "ended"
    assert team_episode.state == "ended"
    assert session.get(Team, team.id).state == "archived"
    assert (
        list_division_members(session, organization.id, team.id, owner_principal, kind="team") == []
    )


def test_invitation_acceptance_binds_verified_identity_and_is_single_use(session: Session):
    owner = _user(session, "org-owner")
    recipient = _user(session, "invitee")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.CORPORATE,
        "Example Corp",
    )
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        recipient.email,
        "test-source",
        adapter,
    )
    assert invitation.state == "pending"
    assert adapter.messages[0].purpose == "organization_invitation"
    assert adapter.messages[0].token

    episode = accept_invitation(
        session,
        adapter.messages[0].token,
        AuthenticatedPrincipal(recipient.id, recipient.auth_version),
    )
    assert episode.role == OrganizationRole.MEMBER
    assert episode.state == OrganizationMembershipState.ACTIVE
    assert session.get(OrganizationInvitation, invitation.id).state == "accepted"
    with pytest.raises(NotFoundError):
        accept_invitation(
            session,
            adapter.messages[0].token,
            AuthenticatedPrincipal(recipient.id, recipient.auth_version),
        )


@pytest.mark.parametrize(
    "state",
    [
        EmailVerificationState.PENDING_CLAIM,
        EmailVerificationState.LEGACY_UNVERIFIED,
        EmailVerificationState.MANUAL_REVIEW_REQUIRED,
    ],
)
def test_unverified_account_cannot_accept_invitation_or_create_membership(
    session: Session, state: EmailVerificationState
):
    owner = _user(session, "verified-invitation-owner")
    recipient = _user(session, "unverified-invitee")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Verified acceptance {uuid4()}",
    )
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        recipient.email,
        "test-source",
        adapter,
    )
    _set_verification_state(session, recipient, state)
    audit_count = len(
        session.exec(
            select(OrganizationAuditEvent).where(
                OrganizationAuditEvent.organization_id == organization.id
            )
        ).all()
    )

    with pytest.raises(ServiceError):
        accept_invitation(
            session,
            adapter.messages[0].token,
            AuthenticatedPrincipal(recipient.id, recipient.auth_version),
        )

    session.refresh(invitation)
    assert invitation.state == "pending"
    assert (
        session.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.organization_id == organization.id,
                OrganizationMembershipEpisode.user_id == recipient.id,
            )
        ).all()
        == []
    )
    assert (
        len(
            session.exec(
                select(OrganizationAuditEvent).where(
                    OrganizationAuditEvent.organization_id == organization.id
                )
            ).all()
        )
        == audit_count
    )


def test_role_change_preserves_generation_and_owner_transfer_is_atomic(session: Session):
    owner = _user(session, "org-owner")
    member = _user(session, "org-member")
    organization = Organization(
        organization_type=OrganizationType.ACADEMIC,
        name=f"Org {uuid4()}",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add(organization)
    session.flush()
    owner_identity = OrganizationMembership(organization_id=organization.id, user_id=owner.id)
    member_identity = OrganizationMembership(organization_id=organization.id, user_id=member.id)
    session.add_all([owner_identity, member_identity])
    session.flush()
    owner_episode = OrganizationMembershipEpisode(
        organization_id=organization.id,
        membership_id=owner_identity.id,
        user_id=owner.id,
        generation=owner_identity.authorization_generation,
        role=OrganizationRole.OWNER,
    )
    member_episode = OrganizationMembershipEpisode(
        organization_id=organization.id,
        membership_id=member_identity.id,
        user_id=member.id,
        generation=member_identity.authorization_generation,
        role=OrganizationRole.MEMBER,
    )
    session.add_all([owner_episode, member_episode])
    session.commit()

    current = change_member(
        session,
        organization.id,
        member.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        "role",
        OrganizationRole.ADMIN,
    )
    assert current.generation == member_identity.authorization_generation
    old = session.get(OrganizationMembershipEpisode, member_episode.id)
    assert old.state == OrganizationMembershipState.OFFBOARDED
    assert current.id != old.id

    new_owner_episode, promoted_episode = transfer_owner(
        session,
        organization.id,
        member.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
    )
    assert new_owner_episode.role == OrganizationRole.ADMIN
    assert promoted_episode.role == OrganizationRole.OWNER
    current_owners = session.exec(
        select(OrganizationMembershipEpisode).where(
            OrganizationMembershipEpisode.organization_id == organization.id,
            OrganizationMembershipEpisode.role == OrganizationRole.OWNER,
            OrganizationMembershipEpisode.state.in_(
                [OrganizationMembershipState.ACTIVE, OrganizationMembershipState.SUSPENDED]
            ),
        )
    ).all()
    assert len(current_owners) == 1


def test_invitation_delivery_fails_closed_without_trusted_adapter(session: Session):
    owner = _user(session, "org-owner")
    recipient = _user(session, "invitee")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        "Example Org",
    )
    with pytest.raises(ServiceError):
        create_invitation(
            session,
            organization.id,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            recipient.email,
            "test-source",
            None,
        )
    assert (
        session.exec(
            select(OrganizationInvitation).where(
                OrganizationInvitation.organization_id == organization.id
            )
        ).first()
        is None
    )


def test_invitation_rotation_cancellation_and_expiry_fail_closed(session: Session, monkeypatch):
    import backend.app.organization_services as organization_services

    owner = _user(session, "org-owner")
    recipient = _user(session, "invitee")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, principal, OrganizationType.CORPORATE, "Example Corp"
    )
    adapter = TestCaptureAdapter()
    first = create_invitation(
        session, organization.id, principal, recipient.email, "test-source", adapter
    )
    second = create_invitation(
        session, organization.id, principal, recipient.email, "test-source", adapter
    )
    assert first.state == "cancelled"
    assert second.state == "pending"
    assert adapter.messages[0].token != adapter.messages[1].token
    cancelled = cancel_invitation(session, organization.id, second.id, principal)
    assert cancelled.state == "cancelled"
    with pytest.raises(NotFoundError):
        accept_invitation(
            session,
            adapter.messages[1].token,
            AuthenticatedPrincipal(recipient.id, recipient.auth_version),
        )

    expired = create_invitation(
        session, organization.id, principal, recipient.email, "test-source", adapter
    )
    monkeypatch.setattr(organization_services, "_now", lambda _session: expired.expires_at)
    with pytest.raises(NotFoundError):
        accept_invitation(
            session,
            adapter.messages[-1].token,
            AuthenticatedPrincipal(recipient.id, recipient.auth_version),
        )


@pytest.mark.usefixtures("session")
def test_concurrent_invitation_acceptance_is_single_use(test_engine):
    recipient_id = uuid4()
    barrier = Barrier(2)
    adapter = TestCaptureAdapter()
    with Session(test_engine) as setup:
        owner = _user(setup, "org-owner")
        recipient = _user(setup, "invitee")
        recipient_id = recipient.id
        organization = create_organization(
            setup,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            OrganizationType.ACADEMIC,
            "Concurrent acceptance",
        )
        create_invitation(
            setup,
            organization.id,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            recipient.email,
            "test-source",
            adapter,
        )
        organization_id = organization.id
        recipient_version = recipient.auth_version

    def accept_once():
        with Session(test_engine) as session:
            barrier.wait(timeout=5)
            try:
                accept_invitation(
                    session,
                    adapter.messages[0].token,
                    AuthenticatedPrincipal(recipient_id, recipient_version),
                )
                return "accepted"
            except ServiceError:
                return "rejected"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: accept_once(), range(2)))
    assert sorted(results) == ["accepted", "rejected"]
    with Session(test_engine) as verify:
        episodes = verify.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.organization_id == organization_id,
                OrganizationMembershipEpisode.user_id == recipient_id,
                OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
            )
        ).all()
        assert len(episodes) == 1


@pytest.mark.usefixtures("session")
def test_invitation_rechecks_owner_email_verification_after_account_lock_wait(test_engine):
    owner_id = uuid4()
    adapter = TestCaptureAdapter()
    with Session(test_engine) as setup:
        owner = _user(setup, "locked-invitation-owner")
        recipient = _user(setup, "locked-invitation-recipient")
        owner_id = owner.id
        organization = create_organization(
            setup,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            OrganizationType.ACADEMIC,
            f"Locked invitation {uuid4()}",
        )
        organization_id = organization.id
        owner_version = owner.auth_version
        recipient_email = recipient.email

    worker_started = Event()
    worker_pid: list[int] = []

    def issue_invitation() -> str:
        with Session(test_engine) as worker:
            worker_pid.append(worker.exec(text("SELECT pg_backend_pid()")).one()[0])
            worker_started.set()
            try:
                create_invitation(
                    worker,
                    organization_id,
                    AuthenticatedPrincipal(owner_id, owner_version),
                    recipient_email,
                    "test-source",
                    adapter,
                )
            except ForbiddenError:
                return "rejected"
            return "created"

    with Session(test_engine) as blocker:
        blocker_pid = blocker.exec(text("SELECT pg_backend_pid()")).one()[0]
        locked_owner = blocker.exec(
            select(User)
            .where(User.id == owner_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).one()
        locked_owner.email_verification_state = EmailVerificationState.LEGACY_UNVERIFIED
        locked_owner.email_verified_at = None
        blocker.flush()

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(issue_invitation)
            assert worker_started.wait(timeout=3), "invitation worker did not start"
            _wait_for_database_blocker(test_engine, blocker_pid, worker_pid[0])
            blocker.commit()
            assert future.result(timeout=8) == "rejected"

    with Session(test_engine) as verify:
        assert (
            verify.exec(
                select(OrganizationInvitation).where(
                    OrganizationInvitation.organization_id == organization_id
                )
            ).all()
            == []
        )
        assert (
            len(
                verify.exec(
                    select(OrganizationAuditEvent).where(
                        OrganizationAuditEvent.organization_id == organization_id
                    )
                ).all()
            )
            == 1
        )
    assert adapter.messages == []


def test_pre_registration_invitation_claim_creates_verified_member_atomically(session: Session):
    owner = _user(session, "org-owner")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        "Example Org",
    )
    email = f"pre-registration-{uuid4()}@example.test"
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        email,
        "test-source",
        adapter,
    )
    episode = claim_invitation(session, adapter.messages[0].token, email, "Complex-test-pass-2026!")
    account = session.get(User, episode.user_id)
    assert account.email == email
    assert account.email_verification_state == EmailVerificationState.VERIFIED
    assert session.get(OrganizationInvitation, invitation.id).state == "accepted"
    assert (
        session.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.user_id == account.id,
                OrganizationMembershipEpisode.organization_id == organization.id,
            )
        )
        .first()
        .role
        == OrganizationRole.MEMBER
    )


def test_pre_registration_invitation_claim_resets_existing_pending_account(session: Session):
    owner = _user(session, "pending-claim-inviter")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Pending invitation claim {uuid4()}",
    )
    email = f"pending-invitee-{uuid4()}@example.test"
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        email,
        "test-source",
        adapter,
    )
    pending = User(
        email=email,
        password_hash="possibly-attacker-selected-password-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.PENDING_CLAIM,
        email_verified_at=None,
    )
    session.add(pending)
    session.commit()
    session.refresh(pending)
    old_auth_version = pending.auth_version

    episode = claim_invitation(
        session, adapter.messages[0].token, email, "Mailbox-owner-selected-password-2026!"
    )

    session.refresh(pending)
    assert episode.user_id == pending.id
    assert pending.email_verification_state == EmailVerificationState.VERIFIED
    assert pending.email_verified_at is not None
    assert pending.password_hash != "possibly-attacker-selected-password-hash"
    assert pending.auth_version == old_auth_version + 1
    assert session.get(OrganizationInvitation, invitation.id).state == "accepted"
    assert episode.role == OrganizationRole.MEMBER
    assert (
        len(
            session.exec(
                select(OrganizationAuditEvent).where(
                    OrganizationAuditEvent.organization_id == organization.id,
                    OrganizationAuditEvent.event_type == OrganizationAuditType.INVITATION_ACCEPTED,
                )
            ).all()
        )
        == 1
    )


def test_pending_claim_mandatory_audit_failure_rolls_back_claim_atomically(session: Session):
    owner = _user(session, "pending-claim-audit-owner")
    pending = User(
        email=f"pending-claim-audit-{uuid4()}@example.test",
        password_hash="protected-pre-claim-password-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.PENDING_CLAIM,
        email_verified_at=None,
    )
    session.add(pending)
    session.commit()
    session.refresh(pending)
    owner_principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    org = create_organization(
        session,
        owner_principal,
        OrganizationType.CORPORATE,
        f"Claim audit rollback {uuid4()}",
    )
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        org.id,
        owner_principal,
        pending.email,
        "test-source",
        adapter,
    )
    original_password = pending.password_hash
    original_auth_version = pending.auth_version
    connection = session.connection()

    def reject_accept_audit(_conn, _cursor, statement, _parameters, _context, _many):
        if "INSERT INTO organization_audit_events" in statement:
            raise RuntimeError("injected claim audit failure")

    event.listen(connection, "before_cursor_execute", reject_accept_audit)
    try:
        with pytest.raises(RuntimeError, match="injected claim audit failure"):
            claim_invitation(
                session,
                adapter.messages[0].token,
                pending.email,
                "Mailbox-owner-selected-password-2026!",
            )
    finally:
        event.remove(connection, "before_cursor_execute", reject_accept_audit)

    session.refresh(pending)
    session.refresh(invitation)
    assert pending.password_hash == original_password
    assert pending.auth_version == original_auth_version
    assert pending.email_verification_state == EmailVerificationState.PENDING_CLAIM
    assert invitation.state == OrganizationInvitationState.PENDING
    assert (
        session.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.organization_id == org.id,
                OrganizationMembershipEpisode.user_id == pending.id,
            )
        ).all()
        == []
    )
    assert (
        session.exec(
            select(OrganizationAuditEvent).where(
                OrganizationAuditEvent.organization_id == org.id,
                OrganizationAuditEvent.event_type == OrganizationAuditType.INVITATION_ACCEPTED,
            )
        ).all()
        == []
    )
    from backend.app.notification_models import NotificationEvent, NotificationJob

    assert (
        session.exec(
            select(NotificationEvent.id).where(NotificationEvent.organization_id == org.id)
        ).all()
        == []
    )
    assert (
        session.exec(
            select(NotificationJob.event_id).where(NotificationJob.organization_id == org.id)
        ).all()
        == []
    )


def test_invitation_can_bind_existing_pending_recipient_for_mailbox_claim(session: Session):
    owner = _user(session, "pending-recipient-inviter")
    recipient = User(
        email=f"pending-before-invite-{uuid4()}@example.test",
        password_hash="possibly-attacker-selected-password-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.PENDING_CLAIM,
        email_verified_at=None,
    )
    session.add(recipient)
    session.commit()
    session.refresh(recipient)
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.CORPORATE,
        f"Pending recipient organization {uuid4()}",
    )
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        recipient.email,
        "test-source",
        adapter,
    )
    assert invitation.recipient_user_id == recipient.id

    episode = claim_invitation(
        session,
        adapter.messages[0].token,
        recipient.email,
        "Mailbox-owner-selected-password-2026!",
    )

    session.refresh(recipient)
    assert episode.user_id == recipient.id
    assert recipient.email_verification_state == EmailVerificationState.VERIFIED
    assert recipient.password_hash != "possibly-attacker-selected-password-hash"
    assert session.get(OrganizationInvitation, invitation.id).state == "accepted"


@pytest.mark.usefixtures("session")
def test_pre_registration_claim_rechecks_pending_account_after_lock_wait(test_engine):
    email = f"pending-race-{uuid4()}@example.test"
    with Session(test_engine) as setup:
        owner = _user(setup, "pending-claim-race-owner")
        organization = create_organization(
            setup,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            OrganizationType.ACADEMIC,
            f"Pending claim lock race {uuid4()}",
        )
        adapter = TestCaptureAdapter()
        invitation = create_invitation(
            setup,
            organization.id,
            AuthenticatedPrincipal(owner.id, owner.auth_version),
            email,
            "test-source",
            adapter,
        )
        pending = User(
            email=email,
            password_hash="pre-claim-password-hash",
            is_active=True,
            email_verification_state=EmailVerificationState.PENDING_CLAIM,
            email_verified_at=None,
        )
        setup.add(pending)
        setup.commit()
        organization_id = organization.id
        invitation_id = invitation.id
        pending_id = pending.id
        token = adapter.messages[0].token

    worker_started = Event()
    worker_pid: list[int] = []

    def claim() -> str:
        with Session(test_engine) as worker:
            worker_pid.append(worker.exec(text("SELECT pg_backend_pid()")).one()[0])
            worker_started.set()
            try:
                claim_invitation(worker, token, email, "Mailbox-owner-selected-password-2026!")
            except ConflictError:
                return "rejected"
            return "claimed"

    with Session(test_engine) as blocker:
        blocker_pid = blocker.exec(text("SELECT pg_backend_pid()")).one()[0]
        pending_account = blocker.exec(
            select(User)
            .where(User.id == pending_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).one()
        pending_account.email_verification_state = EmailVerificationState.LEGACY_UNVERIFIED
        blocker.flush()

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(claim)
            assert worker_started.wait(timeout=3), "claim worker did not start"
            _wait_for_database_blocker(test_engine, blocker_pid, worker_pid[0])
            blocker.commit()
            assert future.result(timeout=8) == "rejected"

    with Session(test_engine) as verify:
        current = verify.get(User, pending_id)
        assert current.email_verification_state == EmailVerificationState.LEGACY_UNVERIFIED
        assert current.password_hash == "pre-claim-password-hash"
        assert verify.get(OrganizationInvitation, invitation_id).state == "pending"
        assert (
            verify.exec(
                select(OrganizationMembershipEpisode).where(
                    OrganizationMembershipEpisode.organization_id == organization_id,
                    OrganizationMembershipEpisode.user_id == pending_id,
                )
            ).all()
            == []
        )
        assert (
            verify.exec(
                select(OrganizationAuditEvent).where(
                    OrganizationAuditEvent.organization_id == organization_id,
                    OrganizationAuditEvent.event_type == OrganizationAuditType.INVITATION_ACCEPTED,
                )
            ).all()
            == []
        )


def test_pre_registration_claim_cannot_replace_existing_legacy_account(session: Session):
    owner = _user(session, "claim-owner")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Claim legacy account {uuid4()}",
    )
    email = f"existing-legacy-{uuid4()}@example.test"
    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session,
        organization.id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        email,
        "test-source",
        adapter,
    )
    legacy = User(
        email=email,
        password_hash="legacy-test-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.LEGACY_UNVERIFIED,
        email_verified_at=None,
    )
    session.add(legacy)
    session.commit()
    session.refresh(legacy)

    with pytest.raises(ServiceError, match="authenticated account resolution"):
        claim_invitation(session, adapter.messages[0].token, email, "New-test-password-2026!")

    session.refresh(invitation)
    assert invitation.state == "pending"
    assert (
        session.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.organization_id == organization.id,
                OrganizationMembershipEpisode.user_id == legacy.id,
            )
        ).all()
        == []
    )


def test_cross_tenant_team_department_association_is_rejected(session: Session):
    owner_a = _user(session, "org-owner")
    owner_b = _user(session, "org-owner")
    org_a = create_organization(
        session,
        AuthenticatedPrincipal(owner_a.id, owner_a.auth_version),
        OrganizationType.ACADEMIC,
        "Org A",
    )
    org_b = create_organization(
        session,
        AuthenticatedPrincipal(owner_b.id, owner_b.auth_version),
        OrganizationType.CORPORATE,
        "Org B",
    )
    department = create_department(
        session,
        org_a.id,
        AuthenticatedPrincipal(owner_a.id, owner_a.auth_version),
        "Research",
    )
    with pytest.raises(IntegrityError):
        session.add(
            Team(
                organization_id=org_b.id,
                department_id=department.id,
                name="Invalid cross-tenant team",
                name_key="invalid cross-tenant team",
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
        session.flush()
    session.rollback()


def test_organization_creation_rolls_back_when_mandatory_audit_fails(session: Session):
    owner = _user(session, "org-owner")
    connection = session.connection()

    def reject_audit(_conn, _cursor, statement, _parameters, _context, _many):
        if "INSERT INTO organization_audit_events" in statement:
            raise RuntimeError("injected audit failure")

    event.listen(connection, "before_cursor_execute", reject_audit)
    try:
        with pytest.raises(RuntimeError, match="injected audit failure"):
            create_organization(
                session,
                AuthenticatedPrincipal(owner.id, owner.auth_version),
                OrganizationType.ACADEMIC,
                "Audit atomicity",
            )
    finally:
        event.remove(connection, "before_cursor_execute", reject_audit)
    assert (
        session.exec(select(Organization).where(Organization.name == "Audit atomicity")).first()
        is None
    )
