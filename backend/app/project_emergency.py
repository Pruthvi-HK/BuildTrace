"""Episode-bound project successor consent and governed emergency transfer."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, text
from sqlmodel import Session, select

from backend.app.admin_auth import authenticate_emergency_custodian
from backend.app.authorization import apply_request_deadlines, current_principal
from backend.app.config import get_settings
from backend.app.emergency_security import (
    EmergencySecurityError,
    _case_requester_authority,
    _eligible,
    _identity_authority,
    _locked_accounts,
    _v4_prepared,
)
from backend.app.models import (
    AccountSecurityHold,
    EmergencyCustodian,
    EmergencyOperationSnapshot,
    Membership,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    PlatformSecurityApproval,
    PlatformSecurityCase,
    PlatformSecurityGovernance,
    Project,
    ProjectEmergencySuccessorDesignation,
    ProjectRole,
    ProjectSecurityEvent,
    User,
)
from backend.app.project_access import (
    current_project_membership_provenance,
    is_organization_project,
    lock_current_organization_membership,
    lock_project_organization,
    project_membership_tenant_current,
    structural_organization_owner_id,
)
from backend.app.security_audit import PlatformAuditType, append_platform_security_event
from backend.app.services import ConflictError, ForbiddenError, NotFoundError, _atomic
from backend.app.transaction_preflight import preflight_session

_SUCCESSOR_PERIOD = timedelta(days=7)
_TRANSFER_PERIOD = timedelta(minutes=15)


def _now(session: Session) -> datetime:
    return session.execute(text("SELECT clock_timestamp()")).scalar_one()


def _audit_project(
    session: Session,
    *,
    project_id: UUID,
    actor_user_id: UUID,
    event_type: str,
    designation_id: UUID | None,
    metadata: dict[str, object],
    case_id: UUID | None = None,
    correlation_id: UUID | None = None,
) -> None:
    def json_safe(value: object) -> object:
        if isinstance(value, UUID):
            return str(value)
        if isinstance(value, dict):
            return {key: json_safe(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [json_safe(item) for item in value]
        return value

    session.add(
        ProjectSecurityEvent(
            project_id=project_id,
            actor_user_id=actor_user_id,
            event_type=event_type,
            designation_id=designation_id,
            case_id=case_id,
            occurred_at=_now(session),
            correlation_id=correlation_id or uuid4(),
            event_metadata=json_safe(metadata),
        )
    )
    session.flush()


def _audit_organization_emergency_transfer(
    session: Session, project: Project, successor: Membership, now: datetime
) -> None:
    if not is_organization_project(session, project):
        return
    episode = session.exec(
        select(OrganizationMembershipEpisode)
        .join(
            OrganizationMembership,
            OrganizationMembership.id == OrganizationMembershipEpisode.membership_id,
        )
        .where(
            OrganizationMembership.organization_id == project.organization_id,
            OrganizationMembership.user_id == successor.user_id,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).first()
    if episode is None:
        raise EmergencySecurityError("transfer_successor_tenant_authority_unavailable")
    session.add(
        OrganizationAuditEvent(
            organization_id=project.organization_id,
            actor_kind="system",
            actor_user_id=None,
            actor_membership_episode_id=None,
            actor_generation=None,
            event_type=OrganizationAuditType.PROJECT_LEADERSHIP_TRANSFERRED,
            target_user_id=successor.user_id,
            target_membership_episode_id=episode.id,
            target_generation=episode.generation,
            correlation_id=uuid4(),
            occurred_at=now,
            event_metadata={
                "project_id": str(project.id),
                "resource_kind": "leadership",
                "resource_state": "emergency_transfer",
            },
        )
    )
    session.flush()


def invalidate_designation_for_membership_change(
    session: Session,
    *,
    project_id: UUID,
    membership_id: UUID,
    actor_user_id: UUID,
    reason: str,
) -> None:
    """Terminalize consent when a project-locked service ends its bound episode."""
    row = session.exec(
        select(ProjectEmergencySuccessorDesignation)
        .where(
            ProjectEmergencySuccessorDesignation.project_id == project_id,
            ProjectEmergencySuccessorDesignation.state.in_(("pending", "accepted")),
            (ProjectEmergencySuccessorDesignation.nominee_membership_id == membership_id)
            | (
                ProjectEmergencySuccessorDesignation.designating_leader_membership_id
                == membership_id
            ),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if row is None:
        return
    resolved_at = _now(session)
    row.state = "invalidated"
    row.resolved_at = resolved_at
    _audit_project(
        session,
        project_id=project_id,
        actor_user_id=actor_user_id,
        event_type="successor_invalidated",
        designation_id=row.id,
        metadata={"reason": reason},
    )


def _account_epoch_hold_generation(session: Session, user_id: UUID) -> tuple[int, int]:
    user = session.exec(
        select(User).where(User.id == user_id).execution_options(populate_existing=True)
    ).first()
    if user is None:
        raise NotFoundError("Project not found")
    hold_generation = session.exec(
        select(func.coalesce(func.max(AccountSecurityHold.hold_generation), 0)).where(
            AccountSecurityHold.user_id == user_id
        )
    ).one()
    return user.membership_epoch, int(hold_generation)


def _designation_is_current(
    session: Session,
    designation: ProjectEmergencySuccessorDesignation,
    *,
    leader: Membership | None,
    nominee: Membership | None,
    nominee_user: User | None,
    project: Project,
) -> bool:
    if (
        designation.state != "accepted"
        or project.archived_at is not None
        or leader is None
        or leader.id != designation.designating_leader_membership_id
        or leader.user_id != designation.designating_leader_user_id
        or leader.role != ProjectRole.LEADER
        or leader.left_at is not None
        or nominee is None
        or nominee.id != designation.nominee_membership_id
        or nominee.user_id != designation.nominee_user_id
        or nominee.role != ProjectRole.STUDENT
        or nominee.left_at is not None
        or nominee_user is None
        or not _eligible(nominee_user)
        or nominee.user_membership_epoch != nominee_user.membership_epoch
        or nominee.user_membership_epoch != designation.nominee_membership_epoch
    ):
        return False
    _, latest_hold_generation = _account_epoch_hold_generation(session, designation.nominee_user_id)
    return (
        designation.designated_hold_generation == latest_hold_generation
        and designation.accepted_hold_generation is not None
        and designation.accepted_hold_generation == latest_hold_generation
    )


def _lock_project(
    session: Session,
    project_id: UUID,
    *,
    allow_archived_organization: bool = False,
    allow_suspended_organization: bool = False,
) -> Project:
    settings = get_settings()
    apply_request_deadlines(
        session,
        lock_ms=settings.evidence_db_lock_timeout_ms,
        statement_ms=settings.evidence_db_statement_timeout_ms,
    )
    project = session.exec(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    if (
        is_organization_project(session, project)
        and lock_project_organization(
            session,
            project,
            allow_archived=allow_archived_organization,
            allow_suspended=allow_suspended_organization,
        )
        is None
    ):
        raise NotFoundError("Project not found")
    return project


def _lock_accounts(session: Session, user_ids: set[UUID]) -> dict[UUID, User]:
    rows = session.exec(
        select(User)
        .where(User.id.in_(sorted(user_ids, key=str)))
        .order_by(User.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    result = {row.id: row for row in rows}
    if result.keys() != user_ids:
        raise NotFoundError("Project not found")
    return result


def _eligible_project_account(account: User, membership: Membership) -> bool:
    return bool(
        account.is_active
        and account.security_held_at is None
        and account.anonymized_at is None
        and account.email_verification_state not in {"pending_claim", "manual_review_required"}
        and membership.left_at is None
        and membership.user_membership_epoch == account.membership_epoch
    )


def _require_successor_expansion_authority(
    session: Session, project: Project, actor_id: UUID, owner: User | None
) -> None:
    if project.organization_id is None:
        return
    current = lock_current_organization_membership(session, project, actor_id)
    if current is not None and current[1].role == OrganizationRole.ADMIN and (
        owner is None or owner.security_held_at is not None
    ):
        raise ForbiddenError("Organization is limited to containment operations")


def _require_successor_actor(
    session: Session, account: User, membership: Membership | None
) -> Membership:
    principal = current_principal(session)
    if (
        membership is None
        or not _eligible_project_account(account, membership)
        or (
            principal is not None
            and (principal.user_id != account.id or principal.auth_version != account.auth_version)
        )
    ):
        raise NotFoundError("Project not found")
    return membership


def _lock_project_memberships(
    session: Session, project_id: UUID, user_ids: set[UUID]
) -> dict[UUID, Membership]:
    project = session.exec(
        select(Project).where(Project.id == project_id).execution_options(populate_existing=True)
    ).first()
    if project is None:
        raise NotFoundError("Project not found")
    tenant = {}
    if is_organization_project(session, project):
        for user_id in sorted(user_ids, key=str):
            tenant[user_id] = lock_current_organization_membership(session, project, user_id)
        if any(current is None for current in tenant.values()):
            raise NotFoundError("Project not found")
    rows = session.exec(
        select(Membership)
        .where(
            Membership.project_id == project_id,
            Membership.user_id.in_(sorted(user_ids, key=str)),
            Membership.left_at.is_(None),
        )
        .order_by(Membership.user_id, Membership.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    if any(
        project.organization_id is not None
        and not project_membership_tenant_current(
            session, project, row.user_id, row, tenant[row.user_id]
        )
        for row in rows
    ):
        raise NotFoundError("Project not found")
    return {row.user_id: row for row in rows}


def _lock_open_designation(
    session: Session, project_id: UUID
) -> ProjectEmergencySuccessorDesignation | None:
    return session.exec(
        select(ProjectEmergencySuccessorDesignation)
        .where(
            ProjectEmergencySuccessorDesignation.project_id == project_id,
            ProjectEmergencySuccessorDesignation.state.in_(("pending", "accepted")),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()


def _resolve_designation(
    session: Session,
    row: ProjectEmergencySuccessorDesignation,
    *,
    actor_user_id: UUID,
    state: str,
    event_type: str,
) -> None:
    resolved_at = _now(session)
    row.state = state
    row.resolved_at = resolved_at
    _audit_project(
        session,
        project_id=row.project_id,
        actor_user_id=actor_user_id,
        event_type=event_type,
        designation_id=row.id,
        metadata={"state": state},
    )


def get_project_successor_designation(
    session: Session, *, project_id: UUID, actor_user_id: UUID
) -> ProjectEmergencySuccessorDesignation | None:
    with _atomic(session):
        project = _lock_project(session, project_id, allow_archived_organization=True)
        accounts = _lock_accounts(session, {actor_user_id})
        memberships = _lock_project_memberships(session, project_id, {actor_user_id})
        _require_successor_actor(session, accounts[actor_user_id], memberships.get(actor_user_id))
        return _lock_open_designation(session, project.id)


def designate_project_successor(
    session: Session,
    *,
    project_id: UUID,
    actor_user_id: UUID,
    nominee_user_id: UUID,
) -> ProjectEmergencySuccessorDesignation:
    if actor_user_id == nominee_user_id:
        raise ConflictError("A Leader cannot nominate themselves")
    with _atomic(session):
        project = _lock_project(session, project_id)
        linked = is_organization_project(session, project)
        if not linked and project.archived_at is not None:
            raise ConflictError("Archived projects cannot be modified")
        owner_id = (
            structural_organization_owner_id(session, project.organization_id)
            if project.organization_id is not None else None
        )
        accounts = _lock_accounts(
            session, {actor_user_id, nominee_user_id, *({owner_id} if owner_id else set())}
        )
        principal = current_principal(session)
        if principal is not None and (
            principal.user_id != actor_user_id
            or principal.auth_version != accounts[actor_user_id].auth_version
        ):
            raise NotFoundError("Project not found")
        memberships = _lock_project_memberships(
            session, project_id, {actor_user_id, nominee_user_id}
        )
        leader = memberships.get(actor_user_id)
        nominee = memberships.get(nominee_user_id)
        if linked:
            _require_successor_actor(session, accounts[actor_user_id], leader)
            _require_successor_expansion_authority(
                session, project, actor_user_id, accounts.get(owner_id) if owner_id else None
            )
            if project.archived_at is not None:
                raise ConflictError("Archived projects cannot be modified")
        if (
            leader is None
            or leader.role != ProjectRole.LEADER
            or not _eligible_project_account(accounts[actor_user_id], leader)
        ):
            raise ForbiddenError(
                "Only the current eligible project Leader may designate a successor"
            )
        if (
            nominee is None
            or nominee.role != ProjectRole.STUDENT
            or not _eligible_project_account(accounts[nominee_user_id], nominee)
        ):
            raise NotFoundError("Eligible current Student nominee not found")
        previous = _lock_open_designation(session, project.id)
        if previous is not None:
            _resolve_designation(
                session,
                previous,
                actor_user_id=actor_user_id,
                state="replaced",
                event_type="successor_replaced",
            )
        now = _now(session)
        _, nominee_hold_generation = _account_epoch_hold_generation(session, nominee_user_id)
        row = ProjectEmergencySuccessorDesignation(
            id=uuid4(),
            project_id=project.id,
            designating_leader_user_id=actor_user_id,
            designating_leader_membership_id=leader.id,
            nominee_user_id=nominee_user_id,
            nominee_membership_id=nominee.id,
            nominee_membership_epoch=nominee.user_membership_epoch,
            designated_hold_generation=nominee_hold_generation,
            state="pending",
            created_at=now,
            expires_at=now + _SUCCESSOR_PERIOD,
        )
        session.add(row)
        session.flush()
        _audit_project(
            session,
            project_id=project.id,
            actor_user_id=actor_user_id,
            event_type="successor_designated",
            designation_id=row.id,
            metadata={"nominee_user_id": nominee_user_id},
        )
        return row


def _change_consent(
    session: Session,
    *,
    project_id: UUID,
    actor_user_id: UUID,
    designation_id: UUID,
    action: str,
) -> ProjectEmergencySuccessorDesignation:
    with _atomic(session):
        project = _lock_project(session, project_id)
        # Project-first, then account and membership; no account-only operation
        # ever reaches back for a Project lock.
        leader_preview = session.exec(
            select(Membership.user_id).where(
                Membership.project_id == project_id,
                Membership.role == ProjectRole.LEADER,
                Membership.left_at.is_(None),
            )
        ).first()
        owner_id = (
            structural_organization_owner_id(session, project.organization_id)
            if action == "accept" and project.organization_id is not None else None
        )
        account_ids = {actor_user_id, *({leader_preview} if leader_preview else set())}
        accounts = _lock_accounts(session, account_ids | ({owner_id} if owner_id else set()))
        user = accounts[actor_user_id]
        memberships = _lock_project_memberships(
            session, project_id, {actor_user_id, *({leader_preview} if leader_preview else set())}
        )
        membership = _require_successor_actor(session, user, memberships.get(actor_user_id))
        if action == "accept":
            _require_successor_expansion_authority(
                session, project, actor_user_id, accounts.get(owner_id) if owner_id else None
            )
        structural_leader = memberships.get(leader_preview) if leader_preview else None
        frozen = bool(
            structural_leader is None
            or not _eligible_project_account(accounts[structural_leader.user_id], structural_leader)
        )
        row = session.exec(
            select(ProjectEmergencySuccessorDesignation)
            .where(
                ProjectEmergencySuccessorDesignation.id == designation_id,
                ProjectEmergencySuccessorDesignation.project_id == project_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if row is None:
            raise NotFoundError("Successor designation not found")
        if project.archived_at is not None:
            raise ConflictError("Archived projects cannot be modified")
        if action in {"accept", "decline", "withdraw"}:
            if (
                actor_user_id != row.nominee_user_id
                or membership.id != row.nominee_membership_id
                or membership.user_membership_epoch != row.nominee_membership_epoch
                or membership.role != ProjectRole.STUDENT
            ):
                raise ForbiddenError("Only the exact nominated Student may change consent")
            if frozen and action != "withdraw":
                raise ConflictError("Project governance is temporarily frozen")
            if action == "accept":
                if row.state != "pending":
                    raise ConflictError("Successor designation is no longer pending")
                now = _now(session)
                if now >= row.expires_at:
                    _resolve_designation(
                        session,
                        row,
                        actor_user_id=actor_user_id,
                        state="expired",
                        event_type="successor_invalidated",
                    )
                    return row
                _, hold_generation = _account_epoch_hold_generation(session, actor_user_id)
                if row.designated_hold_generation != hold_generation:
                    _resolve_designation(
                        session,
                        row,
                        actor_user_id=actor_user_id,
                        state="invalidated",
                        event_type="successor_invalidated",
                    )
                    return row
                row.state = "accepted"
                row.accepted_at = now
                row.accepted_hold_generation = hold_generation
                _audit_project(
                    session,
                    project_id=project_id,
                    actor_user_id=actor_user_id,
                    event_type="successor_accepted",
                    designation_id=row.id,
                    metadata={"membership_id": membership.id},
                )
                return row
            if action == "decline":
                if row.state != "pending":
                    raise ConflictError("Only a pending designation can be declined")
                _resolve_designation(
                    session,
                    row,
                    actor_user_id=actor_user_id,
                    state="declined",
                    event_type="successor_declined",
                )
                return row
            if row.state != "accepted":
                raise ConflictError("Only accepted consent can be withdrawn")
            _, latest_hold_generation = _account_epoch_hold_generation(session, actor_user_id)
            if row.accepted_hold_generation != latest_hold_generation:
                raise ConflictError("Successor consent was permanently invalidated")
            # This is the sole frozen-project write exception in this service.
            _resolve_designation(
                session,
                row,
                actor_user_id=actor_user_id,
                state="withdrawn",
                event_type="successor_withdrawn",
            )
            return row
        if action == "remove":
            if (
                membership.role != ProjectRole.LEADER
                or membership.user_id != row.designating_leader_user_id
                or membership.id != row.designating_leader_membership_id
                or not _eligible_project_account(user, membership)
            ):
                raise ForbiddenError("Only the designating Leader may remove a successor")
            if row.state not in {"pending", "accepted"}:
                raise ConflictError("Successor designation is already resolved")
            _resolve_designation(
                session,
                row,
                actor_user_id=actor_user_id,
                state="removed",
                event_type="successor_removed",
            )
            return row
        raise ValueError("Unsupported designation action")


def accept_project_successor(session: Session, **kwargs):
    return _change_consent(session, action="accept", **kwargs)


def decline_project_successor(session: Session, **kwargs):
    return _change_consent(session, action="decline", **kwargs)


def withdraw_project_successor_consent(session: Session, **kwargs):
    return _change_consent(session, action="withdraw", **kwargs)


def remove_project_successor(session: Session, **kwargs):
    return _change_consent(session, action="remove", **kwargs)


def _transfer_payload(
    *,
    case_id: UUID,
    project_id: UUID,
    designation_id: UUID,
    outgoing_user_id: UUID,
    outgoing_membership_id: UUID,
    nominee_user_id: UUID,
    nominee_membership_id: UUID,
    outgoing_auth_version: int,
    nominee_epoch: int,
) -> bytes:
    value = {
        "operation": "emergency_transfer",
        "case_id": str(case_id),
        "project_id": str(project_id),
        "designation_id": str(designation_id),
        "outgoing_user_id": str(outgoing_user_id),
        "outgoing_membership_id": str(outgoing_membership_id),
        "nominee_user_id": str(nominee_user_id),
        "nominee_membership_id": str(nominee_membership_id),
        "outgoing_auth_version": outgoing_auth_version,
        "nominee_epoch": nominee_epoch,
    }
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def request_emergency_leadership_transfer(
    session: Session,
    *,
    project_id: UUID,
    designation_id: UUID,
    requester_custodian_id: UUID,
    requester_custodian_generation: int,
    idempotency_key: UUID,
) -> PlatformSecurityCase:
    """Open a case for the exact held Leader and accepted nominee; no public route."""
    case_id = uuid4()
    with preflight_session(session) as preflight:
        preview = preflight.exec(
            select(
                ProjectEmergencySuccessorDesignation.designating_leader_user_id,
                ProjectEmergencySuccessorDesignation.designating_leader_membership_id,
                ProjectEmergencySuccessorDesignation.nominee_user_id,
                ProjectEmergencySuccessorDesignation.nominee_membership_id,
            ).where(
                ProjectEmergencySuccessorDesignation.id == designation_id,
                ProjectEmergencySuccessorDesignation.project_id == project_id,
            )
        ).first()
    if preview is None:
        raise EmergencySecurityError("designation_unavailable")
    leader_user_id, leader_membership_id, nominee_user_id, nominee_membership_id = preview
    with preflight_session(session) as preflight:
        outgoing_snapshot = preflight.exec(
            select(Membership.user_id, Membership.id, Membership.user_membership_epoch).where(
                Membership.id == leader_membership_id,
                Membership.project_id == project_id,
                Membership.user_id == leader_user_id,
            )
        ).first()
        nominee_snapshot = preflight.exec(
            select(Membership.user_id, Membership.id, Membership.user_membership_epoch).where(
                Membership.id == nominee_membership_id,
                Membership.project_id == project_id,
                Membership.user_id == nominee_user_id,
            )
        ).first()
    # Older supported downgrades lock users before memberships. End the
    # membership preview before reading the outgoing account.
    with preflight_session(session) as preflight:
        outgoing_auth_version = preflight.exec(
            select(User.auth_version).where(User.id == leader_user_id)
        ).one_or_none()
    if outgoing_snapshot is None or nominee_snapshot is None or outgoing_auth_version is None:
        raise EmergencySecurityError("designation_unavailable")
    digest = _transfer_payload(
        case_id=case_id,
        project_id=project_id,
        designation_id=designation_id,
        outgoing_user_id=outgoing_snapshot[0],
        outgoing_membership_id=outgoing_snapshot[1],
        nominee_user_id=nominee_snapshot[0],
        nominee_membership_id=nominee_snapshot[1],
        outgoing_auth_version=outgoing_auth_version,
        nominee_epoch=nominee_snapshot[2],
    )
    identity = authenticate_emergency_custodian(
        custodian_id=requester_custodian_id,
        generation=requester_custodian_generation,
        challenge_case_id=case_id,
        payload_digest=digest,
    )
    if identity.user_id in {outgoing_snapshot[0], nominee_snapshot[0]}:
        raise EmergencySecurityError("independent_transfer_authority_required")

    with _atomic(session):
        session.execute(text("SET LOCAL lock_timeout = '3s'"))
        session.execute(text("SET LOCAL statement_timeout = '15s'"))
        governance = session.exec(
            select(PlatformSecurityGovernance)
            .where(PlatformSecurityGovernance.singleton_id == 1)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if governance is None:
            raise EmergencySecurityError("governance_unavailable")
        _v4_prepared(session)
        custodians = session.exec(
            select(EmergencyCustodian)
            .where(EmergencyCustodian.state == "active")
            .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        project = _lock_project(session, project_id)
        user_ids = {identity.user_id, outgoing_snapshot[0], nominee_snapshot[0]}
        user_ids.update(row.user_id for row in custodians)
        accounts = _locked_accounts(session, user_ids)
        eligible_humans = {
            row.human_subject_id for row in custodians if _eligible(accounts[row.user_id])
        }
        if len(eligible_humans) < 3:
            raise EmergencySecurityError("custodian_quorum_unavailable")
        actor_kind, authority_id, authority_generation = _identity_authority(session, identity)
        if actor_kind != "custodian" or authority_id != requester_custodian_id:
            raise EmergencySecurityError("initiator_not_authorized")
        if not _eligible(accounts[identity.user_id]):
            raise EmergencySecurityError("initiator_not_authorized")
        memberships = _lock_project_memberships(
            session, project_id, {leader_user_id, nominee_user_id}
        )
        outgoing = memberships.get(leader_user_id)
        nominee = memberships.get(nominee_user_id)
        designation = session.exec(
            select(ProjectEmergencySuccessorDesignation)
            .where(ProjectEmergencySuccessorDesignation.id == designation_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        outgoing_account = accounts[leader_user_id]
        nominee_account = accounts[nominee_user_id]
        hold = session.exec(
            select(AccountSecurityHold)
            .where(
                AccountSecurityHold.user_id == leader_user_id,
                AccountSecurityHold.released_at.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        now = _now(session)
        if (
            project.archived_at is not None
            or outgoing is None
            or nominee is None
            or designation is None
            or hold is None
            or outgoing.role != ProjectRole.LEADER
            or outgoing.user_id != leader_user_id
            or outgoing_account.security_held_at is None
            or outgoing_account.auth_version != outgoing_auth_version
            or nominee.role != ProjectRole.STUDENT
            or not _eligible(nominee_account)
            or nominee.user_membership_epoch != nominee_account.membership_epoch
            or not _designation_is_current(
                session,
                designation,
                leader=outgoing,
                nominee=nominee,
                nominee_user=nominee_account,
                project=project,
            )
            or designation.designating_leader_user_id != leader_user_id
            or designation.designating_leader_membership_id != leader_membership_id
            or designation.nominee_membership_id != nominee_membership_id
            or designation.state != "accepted"
        ):
            raise EmergencySecurityError("transfer_state_changed")
        locked_digest = _transfer_payload(
            case_id=case_id,
            project_id=project_id,
            designation_id=designation_id,
            outgoing_user_id=outgoing.user_id,
            outgoing_membership_id=outgoing.id,
            nominee_user_id=nominee.user_id,
            nominee_membership_id=nominee.id,
            outgoing_auth_version=outgoing_account.auth_version,
            nominee_epoch=nominee.user_membership_epoch,
        )
        if identity.payload_digest != locked_digest:
            raise EmergencySecurityError("transfer_state_changed")
        digest = locked_digest
        case = PlatformSecurityCase(
            id=case_id,
            operation_type="emergency_transfer",
            state="pending",
            requester_user_id=identity.user_id,
            requester_human_subject_id=identity.human_subject_id,
            requester_provider_id=identity.provider_id,
            requester_verification_event_id=identity.verification_event_id,
            requester_assurance=identity.assurance,
            requester_payload_digest=digest,
            requester_custodian_id=authority_id,
            requester_custodian_generation=authority_generation,
            idempotency_key=idempotency_key,
            created_at=now,
            expires_at=now + _TRANSFER_PERIOD,
            safe_metadata={"target_count": 1},
        )
        session.add(case)
        session.flush()
        session.add(
            EmergencyOperationSnapshot(
                case_id=case_id,
                operation_type="emergency_transfer",
                target_user_id=outgoing.user_id,
                expected_auth_version=outgoing_account.auth_version,
                expected_membership_epoch=outgoing.user_membership_epoch,
                project_id=project_id,
                outgoing_membership_id=outgoing.id,
                nominee_membership_id=nominee.id,
                designation_id=designation.id,
                payload_digest=digest,
                created_at=now,
            )
        )
        session.flush()
        _append_transfer_audit(
            session,
            event_type=PlatformAuditType.EMERGENCY_TRANSFER_REQUESTED,
            identity=identity,
            authority_id=authority_id,
            authority_generation=authority_generation,
            subject_user_id=outgoing.user_id,
            project_id=project_id,
            case_id=case_id,
            metadata={
                "operation_type": "emergency_transfer",
                "project_id": project_id,
                "target_user_id": outgoing.user_id,
                "designation_id": designation.id,
            },
        )
        return case


def _append_transfer_audit(
    session: Session,
    *,
    event_type: PlatformAuditType,
    identity,
    authority_id: UUID,
    authority_generation: int,
    subject_user_id: UUID,
    project_id: UUID,
    case_id: UUID,
    metadata: dict[str, object],
    approver=None,
    approver_authority_id: UUID | None = None,
    approver_authority_generation: int | None = None,
) -> None:
    actor_user_id = getattr(identity, "user_id", None) or identity.requester_user_id
    actor_human_subject_id = (
        getattr(identity, "human_subject_id", None) or identity.requester_human_subject_id
    )
    actor_provider_id = getattr(identity, "provider_id", None) or identity.requester_provider_id
    actor_verification_event_id = (
        getattr(identity, "verification_event_id", None) or identity.requester_verification_event_id
    )
    append_platform_security_event(
        session,
        event_type=event_type,
        actor_kind="custodian",
        actor_user_id=actor_user_id,
        actor_operator_episode_id=None,
        actor_operator_generation=None,
        actor_custodian_id=authority_id,
        actor_custodian_generation=authority_generation,
        actor_human_subject_id=actor_human_subject_id,
        actor_provider_id=actor_provider_id,
        actor_verification_event_id=actor_verification_event_id,
        subject_user_id=subject_user_id,
        project_id=project_id,
        correlation_id=case_id,
        case_id=case_id,
        approver_user_id=approver.user_id if approver is not None else None,
        approver_operator_episode_id=None,
        approver_operator_generation=None,
        approver_custodian_id=approver_authority_id,
        approver_custodian_generation=approver_authority_generation,
        approver_human_subject_id=approver.human_subject_id if approver is not None else None,
        approver_provider_id=approver.provider_id if approver is not None else None,
        approver_verification_event_id=(
            approver.verification_event_id if approver is not None else None
        ),
        metadata=metadata,
    )


def execute_emergency_leadership_transfer(
    session: Session,
    *,
    case_id: UUID,
    approver_custodian_id: UUID,
    approver_custodian_generation: int,
    decision: str = "approve",
) -> PlatformSecurityCase:
    """Independently authorize and atomically execute or reject a transfer case."""
    if decision not in {"approve", "reject"}:
        raise EmergencySecurityError("invalid_transfer_decision")
    with preflight_session(session) as preflight:
        preview_case = preflight.exec(
            select(
                PlatformSecurityCase.requester_payload_digest,
                PlatformSecurityCase.requester_user_id,
            ).where(
                PlatformSecurityCase.id == case_id,
                PlatformSecurityCase.operation_type == "emergency_transfer",
            )
        ).first()
        snapshot_preview = preflight.exec(
            select(
                EmergencyOperationSnapshot.project_id,
                EmergencyOperationSnapshot.target_user_id,
                EmergencyOperationSnapshot.nominee_membership_id,
                EmergencyOperationSnapshot.outgoing_membership_id,
            ).where(
                EmergencyOperationSnapshot.case_id == case_id,
                EmergencyOperationSnapshot.operation_type == "emergency_transfer",
            )
        ).first()
    if preview_case is None or snapshot_preview is None:
        raise EmergencySecurityError("transfer_case_unavailable")
    # Downgrade takes the memberships table lock before the case and snapshot
    # table locks. Release the first preview's locks before reading memberships.
    with preflight_session(session) as preflight:
        nominee_user_id = preflight.exec(
            select(Membership.user_id).where(Membership.id == snapshot_preview[2])
        ).one_or_none()
    if nominee_user_id is None:
        raise EmergencySecurityError("transfer_case_unavailable")
    approver = authenticate_emergency_custodian(
        custodian_id=approver_custodian_id,
        generation=approver_custodian_generation,
        challenge_case_id=case_id,
        payload_digest=preview_case[0],
    )
    with _atomic(session):
        session.execute(text("SET LOCAL lock_timeout = '3s'"))
        session.execute(text("SET LOCAL statement_timeout = '15s'"))
        governance = session.exec(
            select(PlatformSecurityGovernance)
            .where(PlatformSecurityGovernance.singleton_id == 1)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if governance is None:
            raise EmergencySecurityError("governance_unavailable")
        _v4_prepared(session)
        custodians = session.exec(
            select(EmergencyCustodian)
            .where(EmergencyCustodian.state == "active")
            .order_by(EmergencyCustodian.user_id, EmergencyCustodian.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        project = _lock_project(
            session, snapshot_preview[0], allow_suspended_organization=True
        )
        user_ids = {row.user_id for row in custodians} | {
            preview_case[1],
            approver.user_id,
            snapshot_preview[1],
            nominee_user_id,
        }
        accounts = _locked_accounts(session, user_ids)
        eligible_humans = {
            row.human_subject_id for row in custodians if _eligible(accounts[row.user_id])
        }
        if len(eligible_humans) < 3:
            raise EmergencySecurityError("custodian_quorum_unavailable")
        memberships = _lock_project_memberships(
            session,
            project.id,
            {snapshot_preview[1], nominee_user_id},
        )
        case = session.exec(
            select(PlatformSecurityCase)
            .where(PlatformSecurityCase.id == case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        snapshot = session.exec(
            select(EmergencyOperationSnapshot)
            .where(EmergencyOperationSnapshot.case_id == case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if case is None or snapshot is None:
            raise EmergencySecurityError("transfer_case_unavailable")
        requester = _case_requester_authority(session, case)
        approving = _identity_authority(session, approver)
        if (
            requester is None
            or requester[0] != "custodian"
            or requester[1] != case.requester_custodian_id
            or requester[2] != case.requester_custodian_generation
            or approving is None
            or approving[0] != "custodian"
            or approving[1] != approver_custodian_id
            or approving[2] != approver_custodian_generation
            or case.requester_user_id == approver.user_id
            or case.requester_human_subject_id == approver.human_subject_id
            or approver.user_id in {snapshot.target_user_id, nominee_user_id}
            or any(
                custodian.user_id in {snapshot.target_user_id, nominee_user_id}
                and custodian.human_subject_id == approver.human_subject_id
                for custodian in custodians
            )
            or not _eligible(accounts[case.requester_user_id])
            or not _eligible(accounts[approver.user_id])
        ):
            raise EmergencySecurityError("independent_transfer_authority_required")
        now = _now(session)
        if case.state != "pending" or now >= case.expires_at:
            raise EmergencySecurityError("transfer_case_expired_or_resolved")
        if (
            snapshot.operation_type != "emergency_transfer"
            or snapshot.project_id != project.id
            or snapshot.designation_id is None
            or case.requester_payload_digest != preview_case[0]
            or snapshot.target_user_id != snapshot_preview[1]
            or snapshot.nominee_membership_id != snapshot_preview[2]
            or snapshot.outgoing_membership_id != snapshot_preview[3]
        ):
            raise EmergencySecurityError("transfer_snapshot_mismatch")
        outgoing = memberships.get(snapshot.target_user_id)
        nominee = memberships.get(nominee_user_id)
        designation = session.exec(
            select(ProjectEmergencySuccessorDesignation)
            .where(ProjectEmergencySuccessorDesignation.id == snapshot.designation_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        outgoing_account = accounts[snapshot.target_user_id]
        nominee_account = accounts[nominee_user_id]
        hold = session.exec(
            select(AccountSecurityHold)
            .where(
                AccountSecurityHold.user_id == snapshot.target_user_id,
                AccountSecurityHold.released_at.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).first()
        if (
            project.archived_at is not None
            or outgoing is None
            or nominee is None
            or designation is None
            or hold is None
            or outgoing.id != snapshot.outgoing_membership_id
            or outgoing.role != ProjectRole.LEADER
            or outgoing.user_membership_epoch != snapshot.expected_membership_epoch
            or outgoing_account.auth_version != snapshot.expected_auth_version
            or outgoing_account.security_held_at is None
            or nominee.id != snapshot.nominee_membership_id
            or nominee.role != ProjectRole.STUDENT
            or not _eligible_project_account(nominee_account, nominee)
            or not _designation_is_current(
                session,
                designation,
                leader=outgoing,
                nominee=nominee,
                nominee_user=nominee_account,
                project=project,
            )
        ):
            raise EmergencySecurityError("transfer_state_changed")
        approval = PlatformSecurityApproval(
            id=uuid4(),
            case_id=case.id,
            approver_user_id=approver.user_id,
            approver_human_subject_id=approver.human_subject_id,
            provider_id=approver.provider_id,
            custodian_id=approving[1],
            custodian_generation=approving[2],
            verification_event_id=approver.verification_event_id,
            assurance=approver.assurance,
            decision=decision,
            payload_digest=case.requester_payload_digest,
            authenticated_at=approver.authenticated_at,
            created_at=now,
        )
        session.add(approval)
        if decision == "reject":
            case.state = "rejected"
            case.resolved_at = now
            _append_transfer_audit(
                session,
                event_type=PlatformAuditType.EMERGENCY_TRANSFER_APPROVED,
                identity=case,
                authority_id=case.requester_custodian_id,
                authority_generation=case.requester_custodian_generation,
                subject_user_id=outgoing.user_id,
                project_id=project.id,
                case_id=case.id,
                approver=approver,
                approver_authority_id=approving[1],
                approver_authority_generation=approving[2],
                metadata={
                    "operation_type": "emergency_transfer",
                    "project_id": project.id,
                    "target_user_id": outgoing.user_id,
                    "designation_id": designation.id,
                    "decision": "reject",
                },
            )
            return case
        outgoing.left_at = now
        nominee.left_at = now
        session.flush()
        nominee_leader = Membership(
            project_id=project.id,
            user_id=nominee.user_id,
            role=ProjectRole.LEADER,
            user_membership_epoch=nominee.user_membership_epoch,
            joined_at=now,
            **current_project_membership_provenance(session, project, nominee.user_id),
        )
        session.add(nominee_leader)
        _audit_organization_emergency_transfer(session, project, nominee_leader, now)
        designation.state = "consumed"
        designation.resolved_at = now
        case.state = "completed"
        case.resolved_at = now
        session.flush()
        metadata = {
            "operation_type": "emergency_transfer",
            "project_id": project.id,
            "target_user_id": outgoing.user_id,
            "designation_id": designation.id,
            "outgoing_membership_id": outgoing.id,
            "nominee_membership_id": nominee.id,
        }
        _append_transfer_audit(
            session,
            event_type=PlatformAuditType.EMERGENCY_TRANSFER_APPROVED,
            identity=case,
            authority_id=case.requester_custodian_id,
            authority_generation=case.requester_custodian_generation,
            subject_user_id=outgoing.user_id,
            project_id=project.id,
            case_id=case.id,
            approver=approver,
            approver_authority_id=approving[1],
            approver_authority_generation=approving[2],
            metadata={
                "operation_type": "emergency_transfer",
                "project_id": project.id,
                "target_user_id": outgoing.user_id,
                "designation_id": designation.id,
                "decision": "approve",
            },
        )
        _append_transfer_audit(
            session,
            event_type=PlatformAuditType.EMERGENCY_TRANSFER_COMPLETED,
            identity=case,
            authority_id=case.requester_custodian_id,
            authority_generation=case.requester_custodian_generation,
            subject_user_id=outgoing.user_id,
            project_id=project.id,
            case_id=case.id,
            approver=approver,
            approver_authority_id=approving[1],
            approver_authority_generation=approving[2],
            metadata=metadata,
        )
        _audit_project(
            session,
            project_id=project.id,
            actor_user_id=approver.user_id,
            event_type="emergency_leadership_transferred",
            designation_id=designation.id,
            case_id=case.id,
            correlation_id=case.id,
            metadata={
                "outgoing_user_id": outgoing.user_id,
                "nominee_user_id": nominee.user_id,
                "outgoing_membership_id": outgoing.id,
                "nominee_membership_id": nominee.id,
            },
        )
        return case
