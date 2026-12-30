"""Guarded invitation outbox and fail-closed production issuance cases."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe

from sqlalchemy import text
from sqlmodel import Session, select
from test_stage5b_collaboration import _tasks, _user

from backend.app.account_security import get_or_create_email_identity
from backend.app.email_delivery import MAX_DELIVERY_ATTEMPTS, TestCaptureAdapter
from backend.app.invitation_delivery import deliver_invitation, enqueue_invitation
from backend.app.invitation_delivery_models import InvitationDelivery
from backend.app.models import OrganizationInvitation, OrganizationType
from backend.app.organization_services import (
    accept_invitation,
    cancel_invitation,
    create_invitation,
)
from backend.app.security import AuthenticatedPrincipal


def test_durable_invitation_delivery_and_acceptance(session):
    owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    invite = create_invitation(
        session, project.organization_id, principal, recipient.email, "stage93", None, durable=True
    )
    job = session.exec(select(InvitationDelivery)).one()
    assert job.invitation_id == invite.id and job.state == "pending"
    assert job.ciphertext and recipient.email.encode() not in job.ciphertext
    adapter = TestCaptureAdapter()
    assert deliver_invitation(session, adapter)
    [message] = adapter.messages
    assert message.recipient == recipient.email
    assert message.purpose == "organization_invitation"
    assert message.token.encode() not in invite.token_digest
    assert job.state == "sent" and job.ciphertext is None and job.fence is None
    membership = accept_invitation(
        session, message.token, AuthenticatedPrincipal(recipient.id, recipient.auth_version)
    )
    assert membership.organization_id == project.organization_id
    assert not deliver_invitation(session, adapter)


def test_invitation_replacement_cancellation_and_exhaustion(session):
    owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    org_id, email = project.organization_id, recipient.email
    first_id, second = (
        create_invitation(session, org_id, principal, email, "stage93", None, durable=True)
        for _ in range(2)
    )
    first_id = first_id.id
    second_id = second.id
    cancel_invitation(session, org_id, second_id, principal)
    adapter = TestCaptureAdapter()
    assert deliver_invitation(session, adapter)
    assert deliver_invitation(session, adapter)
    assert not adapter.messages
    rows = {row.invitation_id: row for row in session.exec(select(InvitationDelivery))}
    for invite_id in (first_id, second_id):
        assert rows[invite_id].state == "terminal" and rows[invite_id].ciphertext is None

    third = create_invitation(session, org_id, principal, email, "stage93", None, durable=True)
    third_id = third.id
    adapter.fail = True
    job = session.exec(
        select(InvitationDelivery).where(InvitationDelivery.invitation_id == third_id)
    ).one()
    for _ in range(MAX_DELIVERY_ATTEMPTS):
        assert deliver_invitation(session, adapter)
        if job.state == "terminal":
            break
        job.due_at -= timedelta(minutes=5)
        session.commit()
    assert (
        job.state == "terminal" and job.ciphertext is None and job.attempts == MAX_DELIVERY_ATTEMPTS
    )


def test_stale_invitation_worker_cannot_finalize(session):
    owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    invite = create_invitation(
        session,
        project.organization_id,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        recipient.email,
        "stage93",
        None,
        durable=True,
    )
    job_id = session.exec(select(InvitationDelivery.id)).one()
    engine = session.get_bind()
    replacement = TestCaptureAdapter()

    class InterruptedAdapter(TestCaptureAdapter):
        def send(self, recipient, purpose, token):
            with Session(engine) as successor:
                job = successor.get(InvitationDelivery, job_id)
                now = successor.execute(text("SELECT clock_timestamp()")).scalar_one()
                job.lease_until = now - timedelta(seconds=1)
                successor.commit()
                assert deliver_invitation(successor, replacement)

    assert deliver_invitation(session, InterruptedAdapter())
    [message] = replacement.messages
    assert message.recipient == recipient.email
    job = session.get(InvitationDelivery, job_id)
    assert invite.id == job.invitation_id
    assert job.state == "sent" and job.attempts == 2 and job.ciphertext is None


def test_expired_invitation_clears_payload_without_sending(session):
    owner, project, *_ = _tasks(session, OrganizationType.CORPORATE)
    recipient = _user(session)
    identity = get_or_create_email_identity(session, recipient.email)
    token = token_urlsafe(32)
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    invite = OrganizationInvitation(
        organization_id=project.organization_id,
        inviter_user_id=owner.id,
        recipient_user_id=recipient.id,
        email_identity_id=identity.id,
        identity_generation=identity.generation,
        key_version=identity.key_version,
        recipient_digest=identity.identifier_digest,
        token_digest=hashlib.sha256(token.encode()).digest(),
        created_at=now - timedelta(days=4),
        expires_at=now - timedelta(days=1),
    )
    session.add(invite)
    enqueue_invitation(session, invite, recipient.email, token)
    session.commit()
    adapter = TestCaptureAdapter()
    assert deliver_invitation(session, adapter)
    assert adapter.messages == []
    job = session.exec(select(InvitationDelivery)).one()
    assert job.state == "terminal" and job.attempts == 0 and job.ciphertext is None
