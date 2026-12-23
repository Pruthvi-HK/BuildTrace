from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app.email_delivery import TestCaptureAdapter
from backend.app.models import (
    EmailVerificationState,
    Organization,
    OrganizationAuditEvent,
    OrganizationInvitation,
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
from backend.app.services import NotFoundError, ServiceError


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
