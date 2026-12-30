"""Capability-aware project access boundary for the pre-Phase-6 tenant gap."""

from uuid import UUID

from sqlalchemy import text
from sqlmodel import Session, select

from backend.app.account_security import schema_capability
from backend.app.models import (
    Organization,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationState,
    Project,
)


def structural_organization_owner_id(session: Session, organization_id: UUID) -> UUID | None:
    """Resolve the accountable owner under the caller's organization lock."""
    return session.exec(
        select(OrganizationMembership.user_id)
        .join(
            OrganizationMembershipEpisode,
            OrganizationMembershipEpisode.membership_id == OrganizationMembership.id,
        )
        .where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembershipEpisode.role == OrganizationRole.OWNER,
            OrganizationMembershipEpisode.generation
            == OrganizationMembership.authorization_generation,
            OrganizationMembershipEpisode.state.in_(
                [OrganizationMembershipState.ACTIVE, OrganizationMembershipState.SUSPENDED]
            ),
        )
    ).one_or_none()


def organization_projects_supported(session: Session) -> bool:
    """Return whether the active capability and schema both support Phase 6."""
    if schema_capability(session) != "account_security_v4":
        return False
    revision = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    return revision in {
        "0019_project_tenant_integrity",
        "0020_task_collaboration",
        "0021_reporting_notifications",
        "0022_notification_jobs",
        "0023_milestone_status_history",
        "0024_notification_catalogue",
        "0025_notification_fanout_retry",
        "0026_deadline_reminders",
        "0027_github_connections",
        "0028_github_authorization",
        "0029_github_webhooks",
        "0030_github_development",
        "0031_invitation_outbox",
    }


def is_organization_project(session: Session, project: Project) -> bool:
    """Detect linked projects from the available 0015 column, regardless of capability."""
    return project.organization_id is not None


def lock_project_organization(
    session: Session,
    project: Project,
    *,
    allow_archived: bool = False,
    allow_suspended: bool = False,
) -> Organization | None:
    """Serialize linked-project authorization with organization state changes."""
    if not is_organization_project(session, project):
        return None
    organization = session.exec(
        select(Organization)
        .where(Organization.id == project.organization_id)
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    permitted = {OrganizationState.ACTIVE}
    if allow_archived:
        permitted.add(OrganizationState.ARCHIVED)
    if allow_suspended:
        permitted.add(OrganizationState.SUSPENDED)
    if organization is None or organization.state not in permitted:
        return None
    return organization


def lock_current_organization_membership(
    session: Session, project: Project, user_id
) -> tuple[OrganizationMembership, OrganizationMembershipEpisode] | None:
    """Lock and return the active current tenant membership episode, if any."""
    if not is_organization_project(session, project) or project.organization_id is None:
        return None
    return lock_current_organization_membership_for_org(session, project.organization_id, user_id)


def lock_current_organization_membership_for_org(
    session: Session, organization_id, user_id
) -> tuple[OrganizationMembership, OrganizationMembershipEpisode] | None:
    """Lock the active current membership episode for a known organization."""
    identity = session.exec(
        select(OrganizationMembership)
        .where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.user_id == user_id,
        )
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    if identity is None:
        return None
    episode = session.exec(
        select(OrganizationMembershipEpisode)
        .where(
            OrganizationMembershipEpisode.organization_id == organization_id,
            OrganizationMembershipEpisode.membership_id == identity.id,
            OrganizationMembershipEpisode.user_id == user_id,
            OrganizationMembershipEpisode.generation == identity.authorization_generation,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
        .execution_options(populate_existing=True)
        .with_for_update(read=True)
    ).first()
    if episode is None:
        return None
    return identity, episode


def project_membership_tenant_current(
    session: Session,
    project: Project,
    user_id,
    project_membership,
    current=None,
) -> bool:
    """Require explicit project membership bound to the current tenant episode."""
    supported = organization_projects_supported(session)
    if supported and project.organization_id is not None and current is None:
        current = lock_current_organization_membership(session, project, user_id)
    return project_membership_matches_tenant(project, project_membership, supported, current)


def project_membership_matches_tenant(project, project_membership, supported, current) -> bool:
    # Match provenance against the caller's locked current tenant episode.
    if project.organization_id is None:
        return not supported or (
            project_membership.organization_id is None
            and project_membership.organization_membership_id is None
            and project_membership.organization_authorization_generation is None
        )
    if not supported or current is None:
        return False
    identity, episode = current
    return bool(
        project_membership.organization_id == project.organization_id
        and project_membership.organization_membership_id == identity.id
        and project_membership.organization_authorization_generation
        == identity.authorization_generation
        == episode.generation
    )


def current_project_membership_provenance(
    session: Session, project: Project, user_id
) -> dict[str, object | None]:
    """Return database-validated tenant identity fields for a new project episode."""
    if not is_organization_project(session, project):
        if not organization_projects_supported(session):
            return {}
        return {
            "organization_id": None,
            "organization_membership_id": None,
            "organization_authorization_generation": None,
        }
    current = lock_current_organization_membership(session, project, user_id)
    if current is None:
        return {}
    identity, episode = current
    if identity.authorization_generation != episode.generation:
        return {}
    return {
        "organization_id": project.organization_id,
        "organization_membership_id": identity.id,
        "organization_authorization_generation": identity.authorization_generation,
    }
