"""Organization and division operations with tenant-scoped, post-lock authorization."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, or_, text, update
from sqlmodel import Session, select

from backend.app.authorization import (
    AccountAuthorizationFailure,
    apply_request_deadlines,
    lock_accounts,
    require_account_eligible,
)
from backend.app.config import get_settings
from backend.app.demonstration import require_full_deployment
from backend.app.models import (
    Department,
    DepartmentMembershipEpisode,
    EmailIdentityGeneration,
    EmailVerificationState,
    Organization,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationInvitation,
    OrganizationInvitationState,
    OrganizationLifecycleOperation,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationState,
    OrganizationType,
    Project,
    ProjectRole,
    Task,
    Team,
    TeamMembershipEpisode,
    User,
)
from backend.app.models import (
    Membership as ProjectMembership,
)
from backend.app.notification_catalogue import enqueue_organization_notice
from backend.app.notification_models import NotificationKind
from backend.app.project_access import (
    organization_projects_supported,
    structural_organization_owner_id,
)
from backend.app.security import AuthenticatedPrincipal, hash_password
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceError,
    UnauthorizedError,
)


class OrganizationInputError(ServiceError):
    status_code = 422


def _now(session: Session) -> datetime:
    return session.execute(text("SELECT clock_timestamp()")).scalar_one()


def _deadlines(session: Session) -> None:
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )


def _current_episode(
    session: Session, organization_id: UUID, user_id: UUID
) -> tuple[OrganizationMembership, OrganizationMembershipEpisode] | None:
    membership = session.exec(
        select(OrganizationMembership)
        .where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.user_id == user_id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if membership is None:
        return None
    episode = session.exec(
        select(OrganizationMembershipEpisode)
        .where(
            OrganizationMembershipEpisode.membership_id == membership.id,
            OrganizationMembershipEpisode.generation == membership.authorization_generation,
            OrganizationMembershipEpisode.state.in_(
                [OrganizationMembershipState.ACTIVE, OrganizationMembershipState.SUSPENDED]
            ),
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    return (membership, episode) if episode is not None else None


def _authorize(
    session: Session,
    org: Organization,
    principal: AuthenticatedPrincipal,
    roles: set[OrganizationRole] | None = None,
) -> tuple[User, OrganizationMembership, OrganizationMembershipEpisode]:
    try:
        actor = require_account_eligible(session, principal.user_id, principal=principal)
    except AccountAuthorizationFailure as exc:
        if exc.authentication:
            raise UnauthorizedError("Invalid or expired access token") from None
        raise ForbiddenError("Organization access denied") from None
    current = _current_episode(session, org.id, actor.id)
    if current is None or current[1].state != OrganizationMembershipState.ACTIVE:
        raise NotFoundError("Organization not found")
    membership, episode = current
    if roles is not None and episode.role not in roles:
        raise ForbiddenError("Organization action is not permitted")
    if org.state == OrganizationState.ARCHIVED and roles is not None:
        raise ConflictError("Organization is archived")
    return actor, membership, episode


def _require_verified_email(user: User) -> None:
    """Require verified mailbox ownership for organization onboarding actions."""
    if user.email_verification_state != EmailVerificationState.VERIFIED:
        raise ForbiddenError("Verified email is required")


def _lock_owner_and_accounts(
    session: Session, org: Organization, account_ids: set[UUID]
) -> tuple[User | None, dict[UUID, User]]:
    owner_id = structural_organization_owner_id(session, org.id)
    accounts = lock_accounts(session, account_ids | ({owner_id} if owner_id is not None else set()))
    return accounts.get(owner_id) if owner_id is not None else None, accounts


def _require_unheld_owner(owner: User | None) -> None:
    if owner is None or owner.security_held_at is not None:
        raise ForbiddenError("Organization is limited to containment operations")


def _lock_org(session: Session, organization_id: UUID, *, update: bool = False) -> Organization:
    _deadlines(session)
    statement = (
        select(Organization)
        .where(Organization.id == organization_id)
        .execution_options(populate_existing=True)
    )
    if update:
        statement = statement.with_for_update()
    else:
        statement = statement.with_for_update(read=True)
    org = session.exec(statement).first()
    if org is None:
        raise NotFoundError("Organization not found")
    return org


def _audit(
    session: Session,
    org: Organization,
    actor_id: UUID,
    actor_episode: OrganizationMembershipEpisode,
    event: OrganizationAuditType,
    *,
    target: OrganizationMembershipEpisode | None = None,
    metadata: dict[str, object] | None = None,
) -> OrganizationAuditEvent:
    event_row = OrganizationAuditEvent(
        organization_id=org.id,
        actor_kind="member",
        actor_user_id=actor_id,
        actor_membership_episode_id=actor_episode.id,
        actor_generation=actor_episode.generation,
        event_type=event,
        target_user_id=target.user_id if target else None,
        target_membership_episode_id=target.id if target else None,
        target_generation=target.generation if target else None,
        correlation_id=uuid4(),
        occurred_at=_now(session),
        event_metadata=metadata or {},
    )
    session.add(event_row)
    return event_row


def _commit(
    session: Session,
    *,
    notice: tuple[NotificationKind, UUID, OrganizationMembershipEpisode] | None = None,
) -> None:
    try:
        if notice is not None:
            enqueue_organization_notice(session, *notice)
        session.commit()
    except Exception:
        session.rollback()
        raise


def create_organization(
    session: Session,
    principal: AuthenticatedPrincipal,
    organization_type: OrganizationType,
    name: str,
) -> Organization:
    normalized = name.strip()
    if not normalized or len(normalized) > 160:
        raise OrganizationInputError("Organization name is invalid")
    _deadlines(session)
    try:
        actor = require_account_eligible(session, principal.user_id, principal=principal)
    except AccountAuthorizationFailure:
        raise UnauthorizedError("Invalid or expired access token") from None
    _require_verified_email(actor)
    now = _now(session)
    org = Organization(
        organization_type=organization_type, name=normalized, created_at=now, updated_at=now
    )
    session.add(org)
    session.flush()
    identity = OrganizationMembership(
        organization_id=org.id,
        user_id=actor.id,
        authorization_generation=1,
        created_at=now,
        updated_at=now,
    )
    session.add(identity)
    session.flush()
    episode = OrganizationMembershipEpisode(
        organization_id=org.id,
        membership_id=identity.id,
        user_id=actor.id,
        generation=1,
        role=OrganizationRole.OWNER,
        state=OrganizationMembershipState.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    session.add(episode)
    session.flush()
    _audit(
        session,
        org,
        actor.id,
        episode,
        OrganizationAuditType.CREATED,
        metadata={"organization_type": organization_type.value},
    )
    _commit(session)
    session.refresh(org)
    return org


def list_organizations(
    session: Session, principal: AuthenticatedPrincipal
) -> list[tuple[Organization, OrganizationRole]]:
    try:
        require_account_eligible(session, principal.user_id, principal=principal)
    except AccountAuthorizationFailure:
        raise UnauthorizedError("Invalid or expired access token") from None
    rows = session.exec(
        select(Organization, OrganizationMembershipEpisode.role)
        .join(OrganizationMembership, OrganizationMembership.organization_id == Organization.id)
        .join(
            OrganizationMembershipEpisode,
            OrganizationMembershipEpisode.membership_id == OrganizationMembership.id,
        )
        .where(
            OrganizationMembership.user_id == principal.user_id,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
        .order_by(Organization.created_at, Organization.id)
    ).all()
    session.rollback()
    return list(rows)


def get_organization(
    session: Session, organization_id: UUID, principal: AuthenticatedPrincipal
) -> tuple[Organization, OrganizationRole]:
    org = _lock_org(session, organization_id)
    _, _, episode = _authorize(session, org, principal)
    session.rollback()
    return org, episode.role


def update_organization(
    session: Session,
    organization_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    name: str | None = None,
    lifecycle: str | None = None,
) -> Organization:
    org, _ = _update_organization(
        session, organization_id, principal, name=name, lifecycle=lifecycle
    )
    return org


def transition_organization(
    session: Session,
    organization_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    lifecycle: str,
    reason_code: str,
) -> tuple[Organization, UUID]:
    org, event_id = _update_organization(
        session, organization_id, principal, lifecycle=lifecycle, reason_code=reason_code
    )
    assert event_id is not None
    return org, event_id


def _update_organization(
    session: Session,
    organization_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    name: str | None = None,
    lifecycle: str | None = None,
    reason_code: str | None = None,
) -> tuple[Organization, UUID | None]:
    org = _lock_org(session, organization_id, update=True)
    if lifecycle is None and org.state != OrganizationState.ACTIVE:
        raise ConflictError("Organization is not active")
    owner, _ = _lock_owner_and_accounts(session, org, {principal.user_id})
    actor, _, episode = _authorize(
        session,
        org,
        principal,
        {OrganizationRole.OWNER, OrganizationRole.ADMIN}
        if lifecycle is None
        else {OrganizationRole.OWNER},
    )
    _require_unheld_owner(owner)
    now = _now(session)
    prior_state = OrganizationState(org.state)
    if name is not None:
        normalized = name.strip()
        if not normalized or len(normalized) > 160:
            raise OrganizationInputError("Organization name is invalid")
    if lifecycle is not None:
        if lifecycle not in {"suspended", "active", "archived"}:
            raise OrganizationInputError("Organization lifecycle state is invalid")
        valid = (
            org.state == OrganizationState.ACTIVE and lifecycle in {"suspended", "archived"}
        ) or (org.state == OrganizationState.SUSPENDED and lifecycle in {"active", "archived"})
        if not valid:
            raise ConflictError("Organization lifecycle transition is invalid")
        if lifecycle == "archived":
            # Project writers acquire the organization lock before changing project
            # state. Read under that lock without taking a project lock in reverse.
            open_project = session.exec(
                select(Project.id)
                .where(Project.organization_id == org.id, Project.archived_at.is_(None))
                .limit(1)
            ).first()
            if open_project is not None:
                raise ConflictError("Archive active organization projects first")
        org.state = OrganizationState(lifecycle)
        org.suspended_at = now if lifecycle == "suspended" else None
        org.archived_at = now if lifecycle == "archived" else None
    if name is not None:
        org.name = normalized
    # Stage every field before audit construction can flush the archival update.
    org.updated_at = now
    event_id = None
    if lifecycle is not None or name is not None:
        metadata = {"from_state": prior_state.value, "to_state": lifecycle or prior_state.value}
        if reason_code is not None:
            metadata["reason_code"] = reason_code
        event_id = _audit(
            session,
            org,
            actor.id,
            episode,
            OrganizationAuditType.LIFECYCLE_CHANGED,
            metadata=metadata,
        ).id
    _commit(session)
    session.refresh(org)
    return org, event_id


def _member_for_update(
    session: Session, org_id: UUID, user_id: UUID
) -> tuple[OrganizationMembership, OrganizationMembershipEpisode]:
    result = _current_episode(session, org_id, user_id)
    if result is None:
        raise NotFoundError("Organization member not found")
    return result


def list_members(
    session: Session,
    organization_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    history: bool = False,
) -> list[OrganizationMembershipEpisode]:
    org = _lock_org(session, organization_id)
    _, _, actor_episode = _authorize(session, org, principal)
    if history and actor_episode.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise ForbiddenError("Organization action is not permitted")
    statement = select(OrganizationMembershipEpisode).where(
        OrganizationMembershipEpisode.organization_id == organization_id
    )
    if not history:
        statement = statement.where(
            OrganizationMembershipEpisode.generation
            == select(OrganizationMembership.authorization_generation)
            .where(OrganizationMembership.id == OrganizationMembershipEpisode.membership_id)
            .scalar_subquery(),
            OrganizationMembershipEpisode.state.in_(
                [OrganizationMembershipState.ACTIVE, OrganizationMembershipState.SUSPENDED]
            ),
        )
    result = list(
        session.exec(
            statement.order_by(
                OrganizationMembershipEpisode.created_at, OrganizationMembershipEpisode.id
            )
        ).all()
    )
    session.rollback()
    return result


def change_member(
    session: Session,
    organization_id: UUID,
    target_user_id: UUID,
    principal: AuthenticatedPrincipal,
    action: str,
    role: OrganizationRole | None = None,
) -> OrganizationMembershipEpisode:
    if action == "offboard":
        require_full_deployment()
    org = _lock_org(session, organization_id, update=True)
    owner, _ = _lock_owner_and_accounts(session, org, {principal.user_id, target_user_id})
    actor, _, actor_episode = _authorize(
        session, org, principal, {OrganizationRole.OWNER, OrganizationRole.ADMIN}
    )
    if org.state != OrganizationState.ACTIVE and action != "suspend":
        raise ConflictError("Organization is not active")
    identity, old = _member_for_update(session, organization_id, target_user_id)
    if old.role == OrganizationRole.OWNER:
        raise ConflictError("The accountable owner must be changed by ownership transfer")
    if actor_episode.role == OrganizationRole.ADMIN and old.role != OrganizationRole.MEMBER:
        raise ForbiddenError("Organization action is not permitted")
    if action != "suspend" or old.role != OrganizationRole.MEMBER:
        _require_unheld_owner(owner)
    now = _now(session)
    if action == "suspend":
        if old.state != OrganizationMembershipState.ACTIVE:
            raise ConflictError("Membership is not active")
        old.state = OrganizationMembershipState.SUSPENDED
        old.suspended_at = now
        old.updated_at = now
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.MEMBER_SUSPENDED,
            target=old,
            metadata={"reason_code": "administrator_suspension"},
        )
        result = old
    elif action == "restore":
        if old.state != OrganizationMembershipState.SUSPENDED:
            raise ConflictError("Membership is not suspended")
        old.state = OrganizationMembershipState.ACTIVE
        old.suspended_at = None
        old.updated_at = now
        _audit(
            session, org, actor.id, actor_episode, OrganizationAuditType.MEMBER_RESTORED, target=old
        )
        result = old
    elif action == "offboard":
        if not organization_projects_supported(session):
            raise ConflictError("Permanent offboarding is unavailable on this prepared schema")
        grants_query = (
            select(ProjectMembership.project_id, ProjectMembership.id, ProjectMembership.role)
            .join(Project, Project.id == ProjectMembership.project_id)
            .where(
                Project.organization_id == org.id,
                ProjectMembership.user_id == target_user_id,
                ProjectMembership.left_at.is_(None),
            )
        )
        if organization_projects_supported(session):
            grants_query = grants_query.where(
                ProjectMembership.organization_id == org.id,
                ProjectMembership.organization_membership_id == identity.id,
                ProjectMembership.organization_authorization_generation == old.generation,
            )
        active_grants = session.exec(
            grants_query.order_by(ProjectMembership.project_id, ProjectMembership.id)
        ).all()
        if any(grant.role == ProjectRole.LEADER for grant in active_grants):
            raise ConflictError("Transfer project leadership before offboarding this member")
        assigned = session.exec(
            select(Task.id)
            .join(Project, Project.id == Task.project_id)
            .where(Project.organization_id == org.id, Task.assignee_user_id == target_user_id)
            .limit(1)
        ).first()
        if assigned is not None:
            raise ConflictError("Reassign project tasks before offboarding this member")
        old.state = OrganizationMembershipState.OFFBOARDED
        old.offboarded_at = now
        old.updated_at = now
        for assoc_model in (DepartmentMembershipEpisode, TeamMembershipEpisode):
            associations = session.exec(
                select(assoc_model)
                .where(assoc_model.membership_episode_id == old.id, assoc_model.state == "active")
                .with_for_update()
            ).all()
            for association in associations:
                association.state = "ended"
                association.ended_at = now
        identity.authorization_generation += 1
        identity.updated_at = now
        session.add(
            OrganizationLifecycleOperation(
                organization_id=org.id,
                organization_membership_id=identity.id,
                target_generation=old.generation,
                available_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        invitations = session.exec(
            select(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id == org.id,
                OrganizationInvitation.recipient_user_id == target_user_id,
                OrganizationInvitation.state == OrganizationInvitationState.PENDING,
            )
            .order_by(OrganizationInvitation.id)
            .with_for_update()
        ).all()
        for invitation in invitations:
            invitation.state = OrganizationInvitationState.CANCELLED
            invitation.cancelled_at = now
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.MEMBER_OFFBOARDED,
            target=old,
            metadata={"reason_code": "administrator_offboarding"},
        )
        if invitations:
            _audit(
                session,
                org,
                actor.id,
                actor_episode,
                OrganizationAuditType.INVITATION_CANCELLED,
                target=old,
                metadata={"reason_code": "recipient_offboarded"},
            )
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.PROJECT_CLEANUP,
            target=old,
            metadata={"resource_kind": "project_memberships", "resource_state": "pending"},
        )
        result = old
    elif action == "role":
        if actor_episode.role != OrganizationRole.OWNER:
            raise ForbiddenError("Only the owner may change organization roles")
        if role is None or role == OrganizationRole.OWNER:
            raise OrganizationInputError("Use ownership transfer for the owner role")
        if actor_episode.role != OrganizationRole.OWNER and (
            old.role != OrganizationRole.MEMBER or role != OrganizationRole.MEMBER
        ):
            raise ForbiddenError("Organization action is not permitted")
        if old.role == role:
            raise ConflictError("Membership role is unchanged")
        prior_state = old.state
        old.state = OrganizationMembershipState.OFFBOARDED
        old.offboarded_at = now
        old.updated_at = now
        result = OrganizationMembershipEpisode(
            organization_id=org.id,
            membership_id=identity.id,
            user_id=target_user_id,
            generation=identity.authorization_generation,
            role=role,
            state=prior_state,
            created_at=now,
            updated_at=now,
            suspended_at=now if prior_state == OrganizationMembershipState.SUSPENDED else None,
        )
        session.add(result)
        session.flush()
        for model in (DepartmentMembershipEpisode, TeamMembershipEpisode):
            associations = session.exec(
                select(model)
                .where(model.membership_episode_id == old.id, model.state == "active")
                .with_for_update()
            ).all()
            for association in associations:
                association.state = "ended"
                association.ended_at = now
                values = {
                    column.name: getattr(association, column.name)
                    for column in model.__table__.columns
                    if column.name
                    not in {"id", "membership_episode_id", "state", "ended_at", "joined_at"}
                }
                session.add(
                    model(**values, membership_episode_id=result.id, state="active", joined_at=now)
                )
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.MEMBER_ROLE_CHANGED,
            target=result,
            metadata={"from_role": str(old.role), "to_role": role.value},
        )
    else:
        raise OrganizationInputError("Membership action is invalid")
    notice = (
        (NotificationKind.ORGANIZATION_ROLE_CHANGED, actor.id, result) if action == "role" else None
    )
    _commit(session, notice=notice)
    session.refresh(result)
    return result


def transfer_owner(
    session: Session, organization_id: UUID, target_user_id: UUID, principal: AuthenticatedPrincipal
) -> tuple[OrganizationMembershipEpisode, OrganizationMembershipEpisode]:
    org = _lock_org(session, organization_id, update=True)
    if org.state != OrganizationState.ACTIVE:
        raise ConflictError("Organization is not active")
    lock_accounts(session, {principal.user_id, target_user_id})
    actor, actor_identity, prior_owner = _authorize(
        session, org, principal, {OrganizationRole.OWNER}
    )
    target_identity, target_old = _member_for_update(session, organization_id, target_user_id)
    if (
        target_user_id == actor.id
        or target_old.state != OrganizationMembershipState.ACTIVE
        or target_old.role == OrganizationRole.OWNER
    ):
        raise ConflictError("Ownership transfer target is unavailable")
    try:
        require_account_eligible(session, target_user_id)
    except AccountAuthorizationFailure:
        raise ConflictError("Ownership transfer target is unavailable") from None
    now = _now(session)
    old_owner_identity = actor_identity
    prior_owner.state = OrganizationMembershipState.OFFBOARDED
    prior_owner.offboarded_at = now
    prior_owner.updated_at = now
    owner_next = OrganizationMembershipEpisode(
        organization_id=org.id,
        membership_id=old_owner_identity.id,
        user_id=actor.id,
        generation=old_owner_identity.authorization_generation,
        role=OrganizationRole.ADMIN,
        state=OrganizationMembershipState.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    target_old.state = OrganizationMembershipState.OFFBOARDED
    target_old.offboarded_at = now
    target_old.updated_at = now
    target_next = OrganizationMembershipEpisode(
        organization_id=org.id,
        membership_id=target_identity.id,
        user_id=target_user_id,
        generation=target_identity.authorization_generation,
        role=OrganizationRole.OWNER,
        state=OrganizationMembershipState.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    session.add_all([owner_next, target_next])
    session.flush()
    for model in (DepartmentMembershipEpisode, TeamMembershipEpisode):
        for old_episode, new_episode in ((prior_owner, owner_next), (target_old, target_next)):
            rows = session.exec(
                select(model)
                .where(model.membership_episode_id == old_episode.id, model.state == "active")
                .with_for_update()
            ).all()
            for row in rows:
                row.state = "ended"
                row.ended_at = now
                values = {
                    column.name: getattr(row, column.name)
                    for column in model.__table__.columns
                    if column.name
                    not in {"id", "membership_episode_id", "state", "ended_at", "joined_at"}
                }
                session.add(
                    model(
                        **values,
                        membership_episode_id=new_episode.id,
                        state="active",
                        joined_at=now,
                    )
                )
    _audit(
        session,
        org,
        actor.id,
        owner_next,
        OrganizationAuditType.OWNER_TRANSFERRED,
        target=target_next,
        metadata={
            "old_generation": prior_owner.generation,
            "new_generation": target_next.generation,
        },
    )
    _commit(session, notice=(NotificationKind.ORGANIZATION_ROLE_CHANGED, actor.id, target_next))
    session.refresh(owner_next)
    session.refresh(target_next)
    return owner_next, target_next


def _authorize_admin(
    session: Session, org_id: UUID, principal: AuthenticatedPrincipal, *, cancellation: bool = False
) -> tuple[Organization, User, OrganizationMembershipEpisode]:
    org = _lock_org(session, org_id, update=True)
    owner, _ = _lock_owner_and_accounts(session, org, {principal.user_id})
    if org.state != OrganizationState.ACTIVE and not (
        cancellation and org.state == OrganizationState.SUSPENDED
    ):
        raise ConflictError("Organization is not active")
    actor, _, episode = _authorize(
        session, org, principal, {OrganizationRole.OWNER, OrganizationRole.ADMIN}
    )
    if not cancellation:
        _require_unheld_owner(owner)
    return org, actor, episode


def create_department(
    session: Session, org_id: UUID, principal: AuthenticatedPrincipal, name: str
) -> Department:
    org, actor, episode = _authorize_admin(session, org_id, principal)
    value = name.strip()
    if not value or len(value) > 120:
        raise OrganizationInputError("Department name is invalid")
    now = _now(session)
    row = Department(
        organization_id=org.id,
        name=value,
        name_key=value.casefold(),
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        org,
        actor.id,
        episode,
        OrganizationAuditType.DEPARTMENT_CHANGED,
        metadata={"resource_kind": "department", "resource_state": "created"},
    )
    _commit(session)
    session.refresh(row)
    return row


def create_team(
    session: Session,
    org_id: UUID,
    principal: AuthenticatedPrincipal,
    name: str,
    department_id: UUID | None = None,
) -> Team:
    org, actor, episode = _authorize_admin(session, org_id, principal)
    value = name.strip()
    if not value or len(value) > 120:
        raise OrganizationInputError("Team name is invalid")
    if department_id is not None:
        department = session.exec(
            select(Department)
            .where(
                Department.id == department_id,
                Department.organization_id == org.id,
                Department.state == "active",
            )
            .with_for_update(read=True)
        ).first()
        if department is None:
            raise NotFoundError("Department not found")
    now = _now(session)
    row = Team(
        organization_id=org.id,
        department_id=department_id,
        name=value,
        name_key=value.casefold(),
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    session.flush()
    _audit(
        session,
        org,
        actor.id,
        episode,
        OrganizationAuditType.TEAM_CHANGED,
        metadata={"resource_kind": "team", "resource_state": "created"},
    )
    _commit(session)
    session.refresh(row)
    return row


def list_departments(
    session: Session, org_id: UUID, principal: AuthenticatedPrincipal
) -> list[Department]:
    org = _lock_org(session, org_id)
    _authorize(session, org, principal)
    result = list(
        session.exec(
            select(Department)
            .where(Department.organization_id == org_id)
            .order_by(Department.name_key, Department.id)
        ).all()
    )
    session.rollback()
    return result


def list_teams(session: Session, org_id: UUID, principal: AuthenticatedPrincipal) -> list[Team]:
    org = _lock_org(session, org_id)
    _authorize(session, org, principal)
    result = list(
        session.exec(
            select(Team).where(Team.organization_id == org_id).order_by(Team.name_key, Team.id)
        ).all()
    )
    session.rollback()
    return result


def update_division(
    session: Session,
    org_id: UUID,
    division_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    kind: str,
    name: str | None = None,
    department_id: UUID | None = None,
    department_set: bool = False,
) -> Department | Team:
    org, actor, actor_episode = _authorize_admin(session, org_id, principal)
    model = Department if kind == "department" else Team if kind == "team" else None
    if model is None:
        raise OrganizationInputError("Division type is invalid")
    row = session.exec(
        select(model)
        .where(model.id == division_id, model.organization_id == org.id)
        .with_for_update()
    ).first()
    if row is None:
        raise NotFoundError("Organization division not found")
    if row.state != "active":
        raise ConflictError("Archived organization divisions cannot be changed")
    now = _now(session)
    if name is not None:
        value = name.strip()
        if not value or len(value) > 120:
            raise OrganizationInputError("Division name is invalid")
        row.name = value
        row.name_key = value.casefold()
    if kind == "team" and department_set:
        if department_id is not None:
            department = session.exec(
                select(Department)
                .where(
                    Department.id == department_id,
                    Department.organization_id == org.id,
                    Department.state == "active",
                )
                .with_for_update(read=True)
            ).first()
            if department is None:
                raise NotFoundError("Department not found")
        row.department_id = department_id
    row.updated_at = now
    _audit(
        session,
        org,
        actor.id,
        actor_episode,
        OrganizationAuditType.DEPARTMENT_CHANGED
        if kind == "department"
        else OrganizationAuditType.TEAM_CHANGED,
        metadata={"resource_kind": kind, "resource_state": "updated"},
    )
    _commit(session)
    session.refresh(row)
    return row


def list_division_members(
    session: Session,
    org_id: UUID,
    division_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    kind: str,
) -> list[OrganizationMembershipEpisode]:
    org = _lock_org(session, org_id)
    _authorize(session, org, principal)
    model = (
        DepartmentMembershipEpisode
        if kind == "department"
        else TeamMembershipEpisode
        if kind == "team"
        else None
    )
    if model is None:
        raise OrganizationInputError("Division type is invalid")
    column = model.department_id if kind == "department" else model.team_id
    rows = list(
        session.exec(
            select(OrganizationMembershipEpisode)
            .join(model, model.membership_episode_id == OrganizationMembershipEpisode.id)
            .where(
                column == division_id,
                model.organization_id == org.id,
                model.state == "active",
                OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
            )
            .order_by(OrganizationMembershipEpisode.user_id)
        ).all()
    )
    session.rollback()
    return rows


def change_division_membership(
    session: Session,
    org_id: UUID,
    division_id: UUID,
    target_user_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    kind: str,
    add: bool,
) -> DepartmentMembershipEpisode | TeamMembershipEpisode | None:
    org = _lock_org(session, org_id, update=True)
    owner, _ = _lock_owner_and_accounts(session, org, {principal.user_id, target_user_id})
    if org.state != OrganizationState.ACTIVE:
        raise ConflictError("Organization is not active")
    actor, _, actor_episode = _authorize(
        session, org, principal, {OrganizationRole.OWNER, OrganizationRole.ADMIN}
    )
    _require_unheld_owner(owner)
    model = (
        DepartmentMembershipEpisode
        if kind == "department"
        else TeamMembershipEpisode
        if kind == "team"
        else None
    )
    target_model = Department if kind == "department" else Team if kind == "team" else None
    if model is None or target_model is None:
        raise OrganizationInputError("Division type is invalid")
    division = session.exec(
        select(target_model)
        .where(
            target_model.id == division_id,
            target_model.organization_id == org.id,
            target_model.state == "active",
        )
        .with_for_update()
    ).first()
    if division is None:
        raise NotFoundError("Organization division not found")
    target_identity, target_episode = _member_for_update(session, org_id, target_user_id)
    try:
        require_account_eligible(session, target_user_id)
    except AccountAuthorizationFailure:
        raise ConflictError("Organization member is unavailable") from None
    if target_episode.state != OrganizationMembershipState.ACTIVE:
        raise ConflictError("Organization member is not active")
    if (
        target_episode.role != OrganizationRole.MEMBER
        and actor_episode.role != OrganizationRole.OWNER
    ):
        raise ForbiddenError("Organization action is not permitted")
    current = session.exec(
        select(model)
        .where(
            model.membership_id == target_identity.id,
            model.state == "active",
            model.__table__.c[kind + "_id"] == division_id,
        )
        .with_for_update()
    ).first()
    now = _now(session)
    if add:
        if current is not None:
            raise ConflictError("Organization division membership already exists")
        result = model(
            organization_id=org.id,
            **{kind + "_id": division_id},
            membership_id=target_identity.id,
            membership_episode_id=target_episode.id,
            user_id=target_user_id,
            generation=target_identity.authorization_generation,
            state="active",
            joined_at=now,
        )
        session.add(result)
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.DEPARTMENT_CHANGED
            if kind == "department"
            else OrganizationAuditType.TEAM_CHANGED,
            target=target_episode,
            metadata={"resource_kind": kind, "resource_state": "member_added"},
        )
    else:
        if current is None:
            raise NotFoundError("Organization division membership not found")
        current.state = "ended"
        current.ended_at = now
        result = None
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.DEPARTMENT_CHANGED
            if kind == "department"
            else OrganizationAuditType.TEAM_CHANGED,
            target=target_episode,
            metadata={"resource_kind": kind, "resource_state": "member_removed"},
        )
    _commit(session)
    if result is not None:
        session.refresh(result)
    return result


def archive_division(
    session: Session,
    org_id: UUID,
    division_id: UUID,
    principal: AuthenticatedPrincipal,
    *,
    kind: str,
) -> None:
    org, actor, episode = _authorize_admin(session, org_id, principal)
    model = Department if kind == "department" else Team if kind == "team" else None
    if model is None:
        raise OrganizationInputError("Division type is invalid")
    row = session.exec(
        select(model)
        .where(model.id == division_id, model.organization_id == org.id)
        .with_for_update()
    ).first()
    if row is None:
        raise NotFoundError("Organization division not found")
    if row.state != "active":
        raise ConflictError("Organization division is already archived")
    now = _now(session)
    divisions: list[tuple[str, Department | Team]] = [(kind, row)]
    if kind == "department":
        active_teams = session.exec(
            select(Team)
            .where(
                Team.organization_id == org.id, Team.department_id == row.id, Team.state == "active"
            )
            .order_by(Team.id)
            .with_for_update()
        ).all()
        divisions.extend(("team", team) for team in active_teams)
    for division_kind, division in divisions:
        model_episode = (
            DepartmentMembershipEpisode if division_kind == "department" else TeamMembershipEpisode
        )
        division_column = (
            DepartmentMembershipEpisode.department_id
            if division_kind == "department"
            else TeamMembershipEpisode.team_id
        )
        associations = session.exec(
            select(model_episode)
            .where(division_column == division.id, model_episode.state == "active")
            .order_by(model_episode.id)
            .with_for_update()
        ).all()
        for association in associations:
            association.state = "ended"
            association.ended_at = now
        division.state = "archived"
        division.archived_at = now
        division.updated_at = now
        if division_kind == "team":
            _audit(
                session,
                org,
                actor.id,
                episode,
                OrganizationAuditType.TEAM_CHANGED,
                metadata={"resource_kind": "team", "resource_state": "archived"},
            )
    _audit(
        session,
        org,
        actor.id,
        episode,
        OrganizationAuditType.DEPARTMENT_CHANGED
        if kind == "department"
        else OrganizationAuditType.TEAM_CHANGED,
        metadata={"resource_kind": kind, "resource_state": "archived"},
    )
    _commit(session)


def create_invitation(
    session: Session,
    org_id: UUID,
    principal: AuthenticatedPrincipal,
    email: str,
    source: str,
    adapter: object | None,
    *,
    durable: bool = False,
) -> OrganizationInvitation:
    """Issue a bound invitation and enqueue delivery in its transaction."""
    require_full_deployment()
    from backend.app.account_security import (
        canonical_email,
        email_identity_digest,
        ensure_email_identity_key,
        get_or_create_email_identity,
    )
    from backend.app.email_delivery import DeliveryUnavailable, TestCaptureAdapter
    from backend.app.rate_limits import admit_organization_invitation

    normalized = canonical_email(email)
    if not isinstance(adapter, TestCaptureAdapter):
        from backend.app.config import get_settings
        from backend.app.smtp_delivery import configured_delivery

        settings = get_settings()
        if not (durable and settings.app_environment == "test") and (
            configured_delivery(session, settings) is None
        ):
            raise ServiceError("Organization invitation delivery is unavailable")
        durable = True
    org = _lock_org(session, org_id, update=True)
    if org.state != OrganizationState.ACTIVE:
        raise ConflictError("Organization is not active")
    recipient = session.exec(select(User).where(func.lower(User.email) == normalized)).first()
    ids = {principal.user_id}
    if recipient is not None:
        ids.add(recipient.id)
    owner, _ = _lock_owner_and_accounts(session, org, ids)
    actor, _, actor_episode = _authorize(
        session, org, principal, {OrganizationRole.OWNER, OrganizationRole.ADMIN}
    )
    _require_verified_email(actor)
    _require_unheld_owner(owner)
    if recipient is not None:
        recipient = session.exec(
            select(User).where(User.id == recipient.id).execution_options(populate_existing=True)
        ).first()
        if recipient.email_verification_state == EmailVerificationState.PENDING_CLAIM:
            if not recipient.is_active or recipient.security_held_at or recipient.anonymized_at:
                raise ConflictError("Invitation recipient is unavailable")
        else:
            try:
                require_account_eligible(session, recipient.id)
            except AccountAuthorizationFailure:
                raise ConflictError("Invitation recipient is unavailable") from None
            if recipient.email_verification_state != EmailVerificationState.VERIFIED:
                raise ConflictError("Invitation recipient is unavailable")
    identity = get_or_create_email_identity(session, normalized)
    key_version, key = ensure_email_identity_key(session)
    digest = email_identity_digest(normalized, key)
    if identity.key_version != key_version or identity.identifier_digest != digest:
        raise ServiceError("Organization invitation identity is unavailable")
    if not admit_organization_invitation(session, actor.id, org.id, source):
        raise ConflictError("Organization invitation rate limit exceeded")
    pending = session.exec(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.organization_id == org.id,
            OrganizationInvitation.key_version == key_version,
            OrganizationInvitation.recipient_digest == digest,
            OrganizationInvitation.state == OrganizationInvitationState.PENDING,
        )
        .with_for_update()
    ).first()
    now = _now(session)
    if pending is not None:
        cancelled = session.execute(
            update(OrganizationInvitation)
            .where(
                OrganizationInvitation.id == pending.id,
                OrganizationInvitation.state == OrganizationInvitationState.PENDING,
            )
            .values(state=OrganizationInvitationState.CANCELLED, cancelled_at=now)
        )
        if cancelled.rowcount != 1:
            raise ConflictError("Invitation is no longer pending")
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.INVITATION_CANCELLED,
            metadata={"resource_kind": "invitation", "resource_state": "rotated"},
        )
    raw = secrets.token_urlsafe(32)
    row = OrganizationInvitation(
        organization_id=org.id,
        email_identity_id=identity.id,
        identity_generation=identity.generation,
        recipient_digest=digest,
        key_version=key_version,
        recipient_user_id=recipient.id if recipient else None,
        role=OrganizationRole.MEMBER,
        inviter_user_id=actor.id,
        token_digest=hashlib.sha256(raw.encode()).digest(),
        state=OrganizationInvitationState.PENDING,
        created_at=now,
        expires_at=now + timedelta(hours=72),
    )
    session.add(row)
    session.flush()
    _audit(session, org, actor.id, actor_episode, OrganizationAuditType.INVITATION_CREATED)
    if durable:
        from backend.app.invitation_delivery import enqueue_invitation

        enqueue_invitation(session, row, normalized, raw)
        _commit(session)
        session.refresh(row)
        return row
    try:
        adapter.send(normalized, "organization_invitation", raw)
    except Exception:
        cancelled = session.execute(
            update(OrganizationInvitation)
            .where(
                OrganizationInvitation.id == row.id,
                OrganizationInvitation.state == OrganizationInvitationState.PENDING,
            )
            .values(
                state=OrganizationInvitationState.CANCELLED,
                cancelled_at=_now(session),
            )
        )
        if cancelled.rowcount != 1:
            raise DeliveryUnavailable("Organization invitation delivery is unavailable") from None
        _audit(
            session,
            org,
            actor.id,
            actor_episode,
            OrganizationAuditType.INVITATION_CANCELLED,
            metadata={"resource_kind": "invitation", "resource_state": "delivery_failed"},
        )
        _commit(session)
        raise DeliveryUnavailable("Organization invitation delivery is unavailable") from None
    _commit(session)
    session.refresh(row)
    return row


def cancel_invitation(
    session: Session, org_id: UUID, invitation_id: UUID, principal: AuthenticatedPrincipal
) -> OrganizationInvitation:

    require_full_deployment()
    org, actor, episode = _authorize_admin(session, org_id, principal, cancellation=True)
    _require_verified_email(actor)
    row = session.exec(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.organization_id == org.id,
        )
        .with_for_update()
    ).first()
    if row is None:
        raise NotFoundError("Organization invitation not found")
    if row.state != OrganizationInvitationState.PENDING:
        raise ConflictError("Organization invitation is no longer pending")
    cancelled = session.execute(
        update(OrganizationInvitation)
        .where(
            OrganizationInvitation.id == row.id,
            OrganizationInvitation.state == OrganizationInvitationState.PENDING,
        )
        .values(
            state=OrganizationInvitationState.CANCELLED,
            cancelled_at=_now(session),
        )
    )
    if cancelled.rowcount != 1:
        raise ConflictError("Organization invitation is no longer pending")
    _audit(session, org, actor.id, episode, OrganizationAuditType.INVITATION_CANCELLED)
    _commit(session)
    session.refresh(row)
    return row


def accept_invitation(
    session: Session, raw_token: str, principal: AuthenticatedPrincipal
) -> OrganizationMembershipEpisode:
    require_full_deployment()
    from backend.app.account_security import email_identity_digest, ensure_email_identity_key

    token_digest = hashlib.sha256(raw_token.encode()).digest()
    candidate = session.exec(
        select(OrganizationInvitation.organization_id).where(
            OrganizationInvitation.token_digest == token_digest
        )
    ).first()
    if candidate is None:
        raise NotFoundError("Invitation not found")
    org = _lock_org(session, candidate)
    owner, _ = _lock_owner_and_accounts(session, org, {principal.user_id})
    try:
        actor = require_account_eligible(session, principal.user_id, principal=principal)
    except AccountAuthorizationFailure:
        raise UnauthorizedError("Invalid or expired access token") from None
    _require_verified_email(actor)
    if owner is None or owner.security_held_at is not None:
        raise NotFoundError("Invitation not found")
    row = session.exec(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.token_digest == token_digest,
            OrganizationInvitation.organization_id == org.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if (
        row is None
        or row.state != OrganizationInvitationState.PENDING
        or row.expires_at <= _now(session)
        or org.state != OrganizationState.ACTIVE
    ):
        raise NotFoundError("Invitation not found")
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(EmailIdentityGeneration.id == row.email_identity_id)
        .with_for_update()
    ).first()
    if (
        identity is None
        or identity.generation != row.identity_generation
        or identity.key_version != row.key_version
    ):
        raise NotFoundError("Invitation not found")
    key_version, key = ensure_email_identity_key(session)
    if key_version != row.key_version:
        raise NotFoundError("Invitation not found")
    if email_identity_digest(actor.email, key) != row.recipient_digest or (
        row.recipient_user_id is not None and row.recipient_user_id != actor.id
    ):
        raise NotFoundError("Invitation not found")
    current = session.exec(
        select(OrganizationMembership)
        .where(
            OrganizationMembership.organization_id == org.id,
            OrganizationMembership.user_id == actor.id,
        )
        .with_for_update()
    ).first()
    if current is None:
        current = OrganizationMembership(
            organization_id=org.id,
            user_id=actor.id,
            authorization_generation=1,
            created_at=_now(session),
            updated_at=_now(session),
        )
        session.add(current)
        session.flush()
    else:
        old = session.exec(
            select(OrganizationMembershipEpisode)
            .where(
                OrganizationMembershipEpisode.membership_id == current.id,
                OrganizationMembershipEpisode.generation == current.authorization_generation,
            )
            # Role changes leave terminal episodes at the same generation.
            # Prefer a live episode so a duplicate invitation cannot fall
            # through to generation advancement based on ended history.
            .order_by(
                (OrganizationMembershipEpisode.offboarded_at.is_not(None)).asc(),
                OrganizationMembershipEpisode.offboarded_at.desc().nulls_last(),
                OrganizationMembershipEpisode.created_at.desc(),
                OrganizationMembershipEpisode.id.desc(),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if old is not None and old.state in {
            OrganizationMembershipState.ACTIVE,
            OrganizationMembershipState.SUSPENDED,
        }:
            raise ConflictError("Active organization membership already exists")
        if old is not None and old.state == OrganizationMembershipState.OFFBOARDED:
            current.authorization_generation += 1
            current.updated_at = _now(session)
    now = _now(session)
    episode = OrganizationMembershipEpisode(
        organization_id=org.id,
        membership_id=current.id,
        user_id=actor.id,
        generation=current.authorization_generation,
        role=OrganizationRole.MEMBER,
        state=OrganizationMembershipState.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    session.add(episode)
    row.state = OrganizationInvitationState.ACCEPTED
    row.accepted_at = now
    session.flush()
    _audit(
        session, org, actor.id, episode, OrganizationAuditType.INVITATION_ACCEPTED, target=episode
    )
    _commit(
        session, notice=(NotificationKind.ORGANIZATION_MEMBER_ADDED, row.inviter_user_id, episode)
    )
    session.refresh(episode)
    return episode


def claim_invitation(
    session: Session, raw_token: str, email: str, new_password: str
) -> OrganizationMembershipEpisode:
    """Mailbox-claim path for a pre-registration member invitation."""
    require_full_deployment()
    from backend.app.account_security import (
        canonical_email,
        email_identity_digest,
        ensure_email_identity_key,
    )

    normalized = canonical_email(email)
    password_hash = hash_password(new_password)
    token_digest = hashlib.sha256(raw_token.encode()).digest()
    organization_id = session.exec(
        select(OrganizationInvitation.organization_id).where(
            OrganizationInvitation.token_digest == token_digest
        )
    ).first()
    if organization_id is None:
        raise NotFoundError("Invitation not found")
    account_id = session.exec(select(User.id).where(func.lower(User.email) == normalized)).first()
    org = _lock_org(session, organization_id, update=True)
    if org.state != OrganizationState.ACTIVE:
        raise NotFoundError("Invitation not found")
    owner, accounts = _lock_owner_and_accounts(
        session, org, {account_id} if account_id is not None else set()
    )
    if owner is None or owner.security_held_at is not None:
        raise NotFoundError("Invitation not found")
    account = None
    if account_id is not None:
        account = accounts.get(account_id)
        if account is not None and canonical_email(account.email) != normalized:
            account = None
    key_version, key = ensure_email_identity_key(session)
    address_digest = email_identity_digest(normalized, key)
    identity = session.exec(
        select(EmailIdentityGeneration)
        .where(
            EmailIdentityGeneration.key_version == key_version,
            EmailIdentityGeneration.identifier_digest == address_digest,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if identity is None:
        raise NotFoundError("Invitation not found")
    row = session.exec(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.token_digest == token_digest,
            OrganizationInvitation.organization_id == org.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    now = _now(session)
    if (
        row is None
        or row.state != OrganizationInvitationState.PENDING
        or row.expires_at <= now
        or (
            row.recipient_user_id is not None
            and (account is None or row.recipient_user_id != account.id)
        )
        or row.email_identity_id != identity.id
        or row.identity_generation != identity.generation
        or row.key_version != key_version
        or row.recipient_digest != address_digest
    ):
        raise NotFoundError("Invitation not found")
    # Account creation and ordinary registration serialize on the keyed email
    # identity row. Only a pending-claim account may be completed here; legacy,
    # verified, held, inactive, or historical accounts require their own path.
    if account is None:
        appeared = session.exec(select(User.id).where(func.lower(User.email) == normalized)).first()
        if appeared is not None:
            raise ConflictError("Invitation recipient changed; retry claim")
        user = User(
            email=normalized,
            password_hash=password_hash,
            is_active=True,
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=now,
        )
        session.add(user)
        session.flush()
    else:
        from backend.app.account_security import has_protected_history

        has_organization_history = (
            session.exec(
                select(OrganizationMembershipEpisode.id)
                .where(OrganizationMembershipEpisode.user_id == account.id)
                .limit(1)
            ).first()
            is not None
        )
        if (
            account.email_verification_state != EmailVerificationState.PENDING_CLAIM
            or not account.is_active
            or account.security_held_at is not None
            or account.anonymized_at is not None
            or has_protected_history(session, account.id)
            or has_organization_history
        ):
            raise ConflictError("Invitation recipient requires authenticated account resolution")
        user = account
        user.password_hash = password_hash
        user.email_verification_state = EmailVerificationState.VERIFIED
        user.email_verified_at = now
        user.auth_version += 1
        session.add(user)
        session.flush()
    membership = OrganizationMembership(
        organization_id=org.id,
        user_id=user.id,
        authorization_generation=1,
        created_at=now,
        updated_at=now,
    )
    session.add(membership)
    session.flush()
    episode = OrganizationMembershipEpisode(
        organization_id=org.id,
        membership_id=membership.id,
        user_id=user.id,
        generation=1,
        role=OrganizationRole.MEMBER,
        state=OrganizationMembershipState.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    session.add(episode)
    row.state = OrganizationInvitationState.ACCEPTED
    row.accepted_at = now
    session.flush()
    _audit(
        session,
        org,
        user.id,
        episode,
        OrganizationAuditType.INVITATION_ACCEPTED,
        target=episode,
    )
    _commit(
        session, notice=(NotificationKind.ORGANIZATION_MEMBER_ADDED, row.inviter_user_id, episode)
    )
    session.refresh(episode)
    return episode


def claim_organization_lifecycle_operation(
    session: Session, *, lease_seconds: int = 30
) -> tuple[UUID, UUID] | None:
    """Claim one due cleanup operation with a finite PostgreSQL-time lease."""
    if not 1 <= lease_seconds <= 120:
        raise OrganizationInputError("Cleanup lease duration is invalid")
    if not organization_projects_supported(session):
        session.rollback()
        return None
    _deadlines(session)
    operation = session.exec(
        select(OrganizationLifecycleOperation)
        .where(
            or_(
                (
                    OrganizationLifecycleOperation.state.in_(["pending", "retry"])
                    & (OrganizationLifecycleOperation.available_at <= func.clock_timestamp())
                ),
                (
                    (OrganizationLifecycleOperation.state == "leased")
                    & (OrganizationLifecycleOperation.lease_expires_at <= func.clock_timestamp())
                ),
            )
        )
        .order_by(
            OrganizationLifecycleOperation.available_at,
            OrganizationLifecycleOperation.created_at,
            OrganizationLifecycleOperation.id,
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).first()
    if operation is None:
        session.rollback()
        return None
    now = _now(session)
    if operation.attempt_count >= 32:
        operation.state = "terminal"
        operation.safe_failure_code = "attempts_exhausted"
        operation.lease_token = None
        operation.lease_expires_at = None
        operation.updated_at = now
        _commit(session)
        return None
    token = uuid4()
    operation.state = "leased"
    operation.lease_token = token
    operation.lease_expires_at = now + timedelta(seconds=lease_seconds)
    operation.attempt_count += 1
    operation.safe_failure_code = None
    operation.updated_at = now
    operation.available_at = now
    operation.completed_at = None
    operation_id = operation.id
    _commit(session)
    return operation_id, token


def process_organization_lifecycle_operation(
    session: Session, operation_id: UUID, lease_token: UUID
) -> bool:
    """Close obsolete project grants for at most one project per transaction.

    A crashed worker leaves a finite lease that can be reclaimed. The lease token
    and target generation are revalidated after the project and tenant locks.
    """
    if not organization_projects_supported(session):
        session.rollback()
        raise OrganizationInputError("Organization project cleanup is unavailable")
    _deadlines(session)
    snapshot = session.exec(
        select(OrganizationLifecycleOperation).where(
            OrganizationLifecycleOperation.id == operation_id
        )
    ).first()
    if snapshot is None:
        raise NotFoundError("Cleanup operation not found")
    if snapshot.state != "leased" or snapshot.lease_token != lease_token:
        session.rollback()
        raise ConflictError("Cleanup lease is stale")

    candidates = (
        select(Project.id)
        .join(ProjectMembership, ProjectMembership.project_id == Project.id)
        .where(
            Project.organization_id == snapshot.organization_id,
            ProjectMembership.organization_id == snapshot.organization_id,
            ProjectMembership.organization_membership_id == snapshot.organization_membership_id,
            ProjectMembership.organization_authorization_generation == snapshot.target_generation,
            ProjectMembership.left_at.is_(None),
        )
    )
    if snapshot.cursor_project_id is not None:
        candidates = candidates.where(Project.id > snapshot.cursor_project_id)
    candidate = session.exec(candidates.order_by(Project.id).limit(1)).first()
    if candidate is not None:
        project = session.exec(
            select(Project)
            .where(Project.id == candidate)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if project is None or project.organization_id != snapshot.organization_id:
            session.rollback()
            raise ConflictError("Cleanup project tenant changed")
        org = _lock_org(session, snapshot.organization_id)
        account_ids = session.exec(
            select(OrganizationMembership.user_id).where(
                OrganizationMembership.id == snapshot.organization_membership_id,
                OrganizationMembership.organization_id == snapshot.organization_id,
            )
        ).first()
        if account_ids is None:
            session.rollback()
            raise ConflictError("Cleanup membership identity is missing")
        lock_accounts(session, {account_ids})
        identity = session.exec(
            select(OrganizationMembership)
            .where(
                OrganizationMembership.id == snapshot.organization_membership_id,
                OrganizationMembership.organization_id == snapshot.organization_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        historical_episode = session.exec(
            select(OrganizationMembershipEpisode)
            .where(
                OrganizationMembershipEpisode.membership_id == snapshot.organization_membership_id,
                OrganizationMembershipEpisode.generation == snapshot.target_generation,
                OrganizationMembershipEpisode.state == OrganizationMembershipState.OFFBOARDED,
            )
            .order_by(
                OrganizationMembershipEpisode.offboarded_at.desc(),
                OrganizationMembershipEpisode.created_at.desc(),
                OrganizationMembershipEpisode.id.desc(),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        rows = session.exec(
            select(ProjectMembership)
            .where(
                ProjectMembership.project_id == project.id,
                ProjectMembership.organization_id == snapshot.organization_id,
                ProjectMembership.organization_membership_id == snapshot.organization_membership_id,
                ProjectMembership.organization_authorization_generation
                == snapshot.target_generation,
                ProjectMembership.left_at.is_(None),
            )
            .order_by(ProjectMembership.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        operation = session.exec(
            select(OrganizationLifecycleOperation)
            .where(OrganizationLifecycleOperation.id == operation_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        now = _now(session)
        if (
            identity is None
            or identity.authorization_generation <= snapshot.target_generation
            or historical_episode is None
            or operation is None
            or operation.state != "leased"
            or operation.lease_token != lease_token
            or operation.lease_expires_at is None
            or operation.lease_expires_at <= now
        ):
            session.rollback()
            raise ConflictError("Cleanup fencing validation failed")
        for row in rows:
            row.left_at = now
        if rows:
            session.add(
                OrganizationAuditEvent(
                    organization_id=org.id,
                    actor_kind="system",
                    actor_user_id=None,
                    actor_membership_episode_id=None,
                    actor_generation=None,
                    event_type=OrganizationAuditType.PROJECT_CLEANUP,
                    target_user_id=historical_episode.user_id,
                    target_membership_episode_id=historical_episode.id,
                    target_generation=historical_episode.generation,
                    correlation_id=uuid4(),
                    occurred_at=now,
                    event_metadata={
                        "project_id": str(project.id),
                        "resource_kind": "project_memberships",
                        "resource_state": "closed",
                    },
                )
            )
        operation.cursor_project_id = project.id
        operation.updated_at = now
        operation.lease_expires_at = now + timedelta(seconds=30)
        _commit(session)
        return False

    org = _lock_org(session, snapshot.organization_id)
    operation = session.exec(
        select(OrganizationLifecycleOperation)
        .where(OrganizationLifecycleOperation.id == operation_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    now = _now(session)
    if (
        operation is None
        or operation.state != "leased"
        or operation.lease_token != lease_token
        or operation.lease_expires_at is None
        or operation.lease_expires_at <= now
    ):
        session.rollback()
        raise ConflictError("Cleanup lease is stale")
    operation.state = "completed"
    operation.completed_at = now
    operation.updated_at = now
    operation.lease_token = None
    operation.lease_expires_at = None
    operation.safe_failure_code = None
    session.add(
        OrganizationAuditEvent(
            organization_id=org.id,
            actor_kind="system",
            actor_user_id=None,
            actor_membership_episode_id=None,
            actor_generation=None,
            event_type=OrganizationAuditType.PROJECT_CLEANUP,
            target_user_id=None,
            target_membership_episode_id=None,
            target_generation=None,
            correlation_id=uuid4(),
            occurred_at=now,
            event_metadata={"resource_kind": "cleanup_operation", "resource_state": "completed"},
        )
    )
    _commit(session)
    return True


def release_organization_lifecycle_operation_for_retry(
    session: Session, operation_id: UUID, lease_token: UUID
) -> None:
    """Record a sanitized retry state after a worker rolls back project work."""
    if not organization_projects_supported(session):
        session.rollback()
        raise OrganizationInputError("Organization project cleanup is unavailable")
    _deadlines(session)
    operation = session.exec(
        select(OrganizationLifecycleOperation)
        .where(OrganizationLifecycleOperation.id == operation_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if operation is None or operation.state != "leased" or operation.lease_token != lease_token:
        session.rollback()
        raise ConflictError("Cleanup lease is stale")
    now = _now(session)
    if operation.lease_expires_at is None or operation.lease_expires_at <= now:
        session.rollback()
        raise ConflictError("Cleanup lease is stale")
    if operation.attempt_count >= 32:
        operation.state = "terminal"
        operation.safe_failure_code = "attempts_exhausted"
    else:
        operation.state = "retry"
        operation.safe_failure_code = "retryable_failure"
        delay = min(300, 2 ** min(operation.attempt_count, 8))
        operation.available_at = now + timedelta(seconds=delay)
    operation.lease_token = None
    operation.lease_expires_at = None
    operation.updated_at = now
    session.add(
        OrganizationAuditEvent(
            organization_id=operation.organization_id,
            actor_kind="system",
            actor_user_id=None,
            actor_membership_episode_id=None,
            actor_generation=None,
            event_type=OrganizationAuditType.PROJECT_CLEANUP,
            target_user_id=None,
            target_membership_episode_id=None,
            target_generation=None,
            correlation_id=uuid4(),
            occurred_at=now,
            event_metadata={
                "resource_kind": "cleanup_operation",
                "resource_state": operation.state,
                "reason_code": operation.safe_failure_code,
            },
        )
    )
    _commit(session)
