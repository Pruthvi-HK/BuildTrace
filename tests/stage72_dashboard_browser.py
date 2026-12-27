import secrets
from datetime import UTC, datetime

from test_stage6_project_tenant import _organization_member

from backend.app.models import (
    EmailVerificationState,
    OrganizationRole,
    OrganizationType,
    ProjectRole,
    ProjectType,
    User,
)
from backend.app.organization_services import create_organization
from backend.app.schemas import ProjectCreate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, hash_password
from backend.app.services import (
    add_project_member,
    archive_project,
    create_project_with_leader,
    create_task,
)
from frontend.tests.live_account_smoke import run_live_smoke


def test_live_dashboards(session, tmp_path):
    password = secrets.token_urlsafe(24)

    def account():
        user = User(
            email=f"dashboard-{secrets.token_hex(8)}@example.com",
            password_hash=hash_password(password),
            email_verification_state=EmailVerificationState.VERIFIED,
            email_verified_at=datetime.now(UTC),
        )
        session.add(user)
        session.commit()
        return user

    owner, employee, administrator = account(), account(), account()
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session, principal, OrganizationType.CORPORATE, "Harbor Operations"
    )
    org_id = organization.id
    _organization_member(session, org_id, employee, OrganizationRole.MEMBER)
    _organization_member(session, org_id, administrator, OrganizationRole.ADMIN)
    corporate, _ = create_project_with_leader(
        session,
        principal,
        ProjectCreate(
            name="Private field review", project_type=ProjectType.CORPORATE, organization_id=org_id
        ),
    )
    corporate_id = corporate.id
    add_project_member(session, owner.id, corporate_id, employee.id, ProjectRole.STUDENT)
    create_task(
        session,
        owner.id,
        corporate_id,
        TaskCreate(title="Check field observations", assignee_user_id=employee.id),
    )
    create_task(
        session,
        owner.id,
        corporate_id,
        TaskCreate(title="Management preparation", assignee_user_id=owner.id),
    )
    academic, _ = create_project_with_leader(
        session,
        AuthenticatedPrincipal(employee.id, employee.auth_version),
        ProjectCreate(name="Independent research"),
    )
    academic_id = academic.id
    create_task(
        session,
        employee.id,
        academic_id,
        TaskCreate(title="Record final observations", assignee_user_id=employee.id),
    )
    archive_project(session, employee.id, academic_id)
    fixture = {
        "email": employee.email,
        "password": password,
        "admin_email": administrator.email,
        "organization": str(org_id),
        "corporate_project": str(corporate_id),
        "academic_project": str(academic_id),
    }
    run_live_smoke(session, tmp_path, {}, dashboard_fixture=fixture)
