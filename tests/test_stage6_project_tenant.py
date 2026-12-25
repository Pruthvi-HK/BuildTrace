from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from time import monotonic
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app import organization_services, project_access, services
from backend.app.account_lifecycle import process_cleanup_operation
from backend.app.authorization import bind_principal
from backend.app.dependencies import get_session
from backend.app.email_delivery import TestCaptureAdapter
from backend.app.main import app
from backend.app.models import (
    AccountLifecycleOperation,
    EmailVerificationState,
    EvidenceSubmission,
    Membership,
    Milestone,
    Organization,
    OrganizationAuditEvent,
    OrganizationAuditType,
    OrganizationLifecycleOperation,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationRole,
    OrganizationType,
    Project,
    ProjectRole,
    ProjectSecurityEvent,
    Task,
    User,
)
from backend.app.organization_services import (
    accept_invitation,
    change_member,
    claim_organization_lifecycle_operation,
    create_invitation,
    create_organization,
    process_organization_lifecycle_operation,
    update_organization,
)
from backend.app.project_emergency import (
    get_project_successor_designation,
)
from backend.app.schemas import ProjectCreate, ProjectUpdate, TaskCreate
from backend.app.security import AuthenticatedPrincipal, create_access_token
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    add_project_member,
    archive_project,
    create_project_with_leader,
    create_task,
    get_evidence_download,
    get_evidence_review_history,
    get_project_for_member,
    get_project_milestone,
    get_project_task,
    list_evidence_submissions,
    list_membership_history,
    list_pending_evidence_reviews,
    list_project_milestones,
    list_projects_for_user,
    list_task_activity,
    remove_project_member,
    transfer_project_leadership,
    update_project,
)


def _wait_for_blocker(engine, blocker_pid: int, waiter_pid: int) -> None:
    deadline = monotonic() + 2
    poll = Event()
    while monotonic() < deadline:
        with engine.connect() as observer:
            blockers = observer.execute(
                text("SELECT pg_blocking_pids(:pid)"), {"pid": waiter_pid}
            ).scalar_one()
        if blocker_pid in blockers:
            return
        poll.wait(0.01)
    raise AssertionError("expected PostgreSQL transaction blocker was not observed")


def _user(session: Session, label: str) -> User:
    user = User(
        email=f"phase6-{label}-{uuid4()}@example.test",
        password_hash="phase6-test-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def _organization_member(
    session: Session, organization_id, user: User, role: OrganizationRole
) -> OrganizationMembershipEpisode:
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    identity = OrganizationMembership(
        organization_id=organization_id,
        user_id=user.id,
        authorization_generation=1,
        created_at=now,
        updated_at=now,
    )
    session.add(identity)
    session.flush()
    episode = OrganizationMembershipEpisode(
        organization_id=organization_id,
        membership_id=identity.id,
        user_id=user.id,
        generation=1,
        role=role,
        state="active",
        created_at=now,
        updated_at=now,
    )
    session.add(episode)
    session.commit()
    session.refresh(episode)
    return episode


def test_phase6_orm_selects_keep_pre_0019_project_and_membership_columns_optional():
    project_sql = str(select(Project))
    membership_sql = str(select(Membership))

    assert "projects.department_id" not in project_sql
    assert "projects.team_id" not in project_sql
    assert "memberships.organization_membership_id" not in membership_sql
    assert "memberships.organization_authorization_generation" not in membership_sql


def test_older_prepared_capability_keeps_independent_access_and_denies_linked_projects(
    monkeypatch,
):
    monkeypatch.setattr(project_access, "schema_capability", lambda _session: "account_security_v3")
    session = object()
    independent = SimpleNamespace(organization_id=None)
    linked = SimpleNamespace(organization_id=uuid4())
    membership_without_phase6_fields = SimpleNamespace()

    assert project_access.project_membership_tenant_current(
        session, independent, uuid4(), membership_without_phase6_fields
    )
    assert not project_access.project_membership_tenant_current(
        session, linked, uuid4(), membership_without_phase6_fields
    )


def test_organization_role_does_not_grant_project_access_and_explicit_member_does(
    session: Session,
):
    owner = _user(session, "owner")
    administrator = _user(session, "admin")
    org = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Phase 6 organization {uuid4()}",
    )
    _organization_member(session, org.id, administrator, OrganizationRole.ADMIN)
    project, _leader = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Explicit membership", organization_id=org.id),
    )

    assert project.organization_id == org.id
    assert project in list_projects_for_user(session, owner.id)
    assert project not in list_projects_for_user(session, administrator.id)
    with pytest.raises(NotFoundError):
        get_project_for_member(session, project.id, administrator.id)

    add_project_member(session, owner.id, project.id, administrator.id, ProjectRole.STUDENT)
    assert get_project_for_member(session, project.id, administrator.id)[0].id == project.id
    assert project in list_projects_for_user(session, administrator.id)

    project_id, owner_id = project.id, owner.id
    bind_principal(session, AuthenticatedPrincipal(administrator.id, administrator.auth_version))
    with pytest.raises(NotFoundError, match="Project not found"):
        get_project_for_member(session, project_id, owner_id)
    with pytest.raises(NotFoundError, match="Project not found"):
        services.list_active_project_members(session, project_id, owner_id)
    with pytest.raises(NotFoundError, match="Project not found"):
        list_projects_for_user(session, owner_id)
    with pytest.raises(NotFoundError, match="Project not found"):
        get_project_successor_designation(session, project_id=project_id, actor_user_id=owner_id)
    with pytest.raises(NotFoundError, match="Project not found"):
        update_project(session, owner_id, project_id, ProjectUpdate(name="Unauthorized update"))
    assert session.get(Project, project_id).name == "Explicit membership"


@pytest.mark.parametrize("linked", [False, True], ids=["independent", "organization"])
@pytest.mark.parametrize(
    ("reason", "explicit"),
    [
        pytest.param("stale", False, id="stale-orm"),
        pytest.param("stale", True, id="stale-principal"),
        pytest.param("mismatch", False, id="mismatch-orm"),
        pytest.param("mismatch", True, id="mismatch-principal"),
        pytest.param("stale-session", True, id="stale-session"),
    ],
)
def test_project_creation_rejects_invalid_actor(
    session: Session, linked: bool, explicit: bool, reason: str
):
    owner = _user(session, "creator")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    org_id = None
    if linked:
        org_id = create_organization(
            session, principal, OrganizationType.ACADEMIC, f"Creator tenant {uuid4()}"
        ).id
    if reason == "mismatch":
        other = _user(session, "other")
        bind_principal(session, AuthenticatedPrincipal(other.id, other.auth_version))
    else:
        owner.auth_version += 1
        session.add(owner)
        session.commit()
        if reason == "stale-session":
            bind_principal(session, principal)
            principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
        elif not explicit:
            bind_principal(session, principal)

    before = set(session.exec(select(OrganizationAuditEvent.id)).all())
    with pytest.raises(NotFoundError if linked else services.UnauthorizedError):
        create_project_with_leader(
            session,
            principal if explicit else owner,
            ProjectCreate(name=f"Denied creation {uuid4()}", organization_id=org_id),
        )
    assert session.exec(select(Project.id)).all() == []
    assert session.exec(select(Membership.id)).all() == []
    assert set(session.exec(select(OrganizationAuditEvent.id)).all()) == before


def test_indirect_project_resource_identifiers_fail_closed_for_org_admin(session: Session):
    owner = _user(session, "indirect-owner")
    administrator = _user(session, "indirect-admin")
    org = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Indirect access tenant {uuid4()}",
    )
    _organization_member(session, org.id, administrator, OrganizationRole.ADMIN)
    project, _leader = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Indirect resource denial", organization_id=org.id),
    )
    milestone = Milestone(
        project_id=project.id,
        created_by_user_id=owner.id,
        name="Private milestone",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add(milestone)
    session.flush()
    task = Task(
        project_id=project.id,
        milestone_id=milestone.id,
        title="Private task",
        assignee_user_id=owner.id,
        created_by_user_id=owner.id,
    )
    session.add(task)
    session.flush()
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=owner.id,
        explanation="Private submission",
    )
    session.add(submission)
    session.commit()

    assert list_projects_for_user(session, administrator.id) == []
    for operation in (
        lambda: get_project_for_member(session, project.id, administrator.id),
        lambda: list_membership_history(session, project.id, administrator.id),
        lambda: list_project_milestones(session, project.id, administrator.id),
        lambda: get_project_milestone(session, project.id, administrator.id, milestone.id),
        lambda: get_project_task(session, project.id, administrator.id, task.id),
        lambda: list_task_activity(session, project.id, administrator.id, task.id),
        lambda: list_evidence_submissions(
            session, project.id, task.id, administrator.id, limit=10, offset=0
        ),
        lambda: get_evidence_review_history(session, project.id, administrator.id, submission.id),
        lambda: list_pending_evidence_reviews(session, project.id, administrator.id),
        lambda: get_evidence_download(
            session, project.id, administrator.id, submission.id, uuid4()
        ),
        lambda: get_project_successor_designation(
            session, project_id=project.id, actor_user_id=administrator.id
        ),
        lambda: update_project(
            session, administrator.id, project.id, ProjectUpdate(name="Unauthorized update")
        ),
        lambda: archive_project(session, administrator.id, project.id),
        lambda: add_project_member(
            session, administrator.id, project.id, owner.id, ProjectRole.STUDENT
        ),
        lambda: remove_project_member(session, administrator.id, project.id, owner.id),
        lambda: transfer_project_leadership(session, administrator.id, project.id, uuid4()),
    ):
        with pytest.raises(NotFoundError):
            operation()

    session.expire_all()
    unchanged = session.get(Project, project.id)
    assert unchanged.name == "Indirect resource denial"
    assert unchanged.archived_at is None
    assert len(
        session.exec(select(Membership).where(Membership.project_id == project.id)).all()
    ) == 1
    assert not session.exec(
        select(OrganizationAuditEvent).where(
            OrganizationAuditEvent.organization_id == org.id,
            OrganizationAuditEvent.event_type.in_(
                [
                    OrganizationAuditType.PROJECT_CHANGED,
                    OrganizationAuditType.PROJECT_MEMBER_CHANGED,
                    OrganizationAuditType.PROJECT_LEADERSHIP_TRANSFERRED,
                ]
            ),
        )
    ).all()


def test_linked_project_http_access_tracks_organization_lifecycle(session, monkeypatch):
    owner = _user(session, "lifecycle-owner")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    org = create_organization(
        session, principal, OrganizationType.ACADEMIC, f"Lifecycle tenant {uuid4()}"
    )
    project, _ = create_project_with_leader(
        session, owner, ProjectCreate(name="Lifecycle project", organization_id=org.id)
    )
    task = create_task(
        session, owner.id, project.id,
        TaskCreate(title="Historical task", assignee_user_id=owner.id),
    )
    submission = EvidenceSubmission(
        project_id=project.id, task_id=task.id, submitted_by_user_id=owner.id,
        explanation="Historical evidence",
    )
    session.add(submission)
    session.commit()
    org_id, project_id = org.id, project.id
    base = f"/api/v1/projects/{project_id}"
    reads = (
        base,
        f"{base}/tasks/{task.id}/submissions",
        f"{base}/submissions/{submission.id}/reviews",
        f"{base}/review-queue",
    )
    headers = {"Authorization": f"Bearer {create_access_token(owner.id, owner.auth_version)}"}
    engine = session.get_bind()
    session.rollback()

    def request_session():
        with Session(bind=engine) as request:
            yield request

    monkeypatch.setitem(app.dependency_overrides, get_session, request_session)
    client = TestClient(app)
    org_url = f"/api/v1/organizations/{org_id}"
    renamed = client.patch(org_url, headers=headers, json={"name": "Renamed lifecycle tenant"})
    assert renamed.status_code == 200
    assert renamed.json()["name"] == "Renamed lifecycle tenant"
    event_ids = {}
    assert client.post(
        f"{org_url}/restore", headers=headers, json={"reason_code": "bad"}
    ).status_code == 422
    assert client.post(
        f"{org_url}/restore", headers=headers, json={"reason_code": "policy"}
    ).status_code == 409
    for state, expected_read in (
        (None, 200), ("suspended", 404), ("active", 200), ("archived", 200),
    ):
        if state == "archived":
            for route, body in (
                ("lifecycle", {"state": "archived"}),
                ("archive", {"reason_code": "organization_closure"}),
            ):
                rejected = client.post(f"{org_url}/{route}", headers=headers, json=body)
                assert rejected.status_code == 409
            assert client.get(org_url, headers=headers).json()["state"] == "active"
            assert client.get(base, headers=headers).json()["archived_at"] is None
            archived_project = client.post(f"{base}/archive", headers=headers)
            assert archived_project.status_code == 200
            assert archived_project.json()["archived_at"] is not None
        if state == "suspended":
            transitioned = client.post(
                f"{org_url}/lifecycle", headers=headers, json={"state": state}
            )
            assert transitioned.status_code == 200
            assert transitioned.json()["state"] == state
        elif state in {"active", "archived"}:
            route, reason = (
                ("restore", "policy") if state == "active"
                else ("archive", "organization_closure")
            )
            transitioned = client.post(
                f"{org_url}/{route}", headers=headers, json={"reason_code": reason}
            )
            assert transitioned.status_code == 200
            assert transitioned.json()["state"] == state
            event_ids[state] = transitioned.json()["event_id"]
        for path in reads:
            assert client.get(path, headers=headers).status_code == expected_read, (state, path)
        listed = client.get("/api/v1/projects", headers=headers)
        assert listed.status_code == 200
        assert (str(project_id) in {row["id"] for row in listed.json()}) == (expected_read == 200)
        if state in {"suspended", "archived"}:
            blocked = client.patch(base, headers=headers, json={"name": "Forbidden change"})
            assert blocked.status_code == 404
    assert client.get(base, headers=headers).json()["name"] == "Lifecycle project"
    transitions = session.exec(
        select(OrganizationAuditEvent)
        .where(
            OrganizationAuditEvent.organization_id == org_id,
            OrganizationAuditEvent.event_type == OrganizationAuditType.LIFECYCLE_CHANGED,
        )
        .order_by(OrganizationAuditEvent.occurred_at, OrganizationAuditEvent.id)
    ).all()
    assert [event.event_metadata for event in transitions] == [
        {"from_state": "active", "to_state": "active"},
        {"from_state": "active", "to_state": "suspended"},
        {"from_state": "suspended", "to_state": "active", "reason_code": "policy"},
        {"from_state": "active", "to_state": "archived", "reason_code": "organization_closure"},
    ]
    assert str(transitions[2].id) == event_ids["active"]
    assert str(transitions[3].id) == event_ids["archived"]


@pytest.mark.usefixtures("session")
@pytest.mark.parametrize("creation_first", [True, False], ids=["create-first", "archive-first"])
def test_organization_archival_serializes_with_linked_creation(
    test_engine, monkeypatch, creation_first
):
    with Session(test_engine) as setup:
        owner = _user(setup, "archive-race-owner")
        principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
        org_id = create_organization(
            setup, principal, OrganizationType.ACADEMIC, f"Archive race {uuid4()}"
        ).id

    reached, release = Event(), Event()
    create_pid, archive_pid = Future(), Future()
    original_membership = services.lock_current_organization_membership_for_org
    original_org_lock = organization_services._lock_org

    def wait_at_first_lock():
        reached.set()
        assert release.wait(8), "archive/creation lock boundary was not released"

    def observe_creation(session, organization_id, actor_id):
        current = original_membership(session, organization_id, actor_id)
        if creation_first and organization_id == org_id:
            wait_at_first_lock()
        return current

    def observe_archival(session, organization_id, *, update=False):
        org = original_org_lock(session, organization_id, update=update)
        if not creation_first and update and organization_id == org_id:
            wait_at_first_lock()
        return org

    monkeypatch.setattr(services, "lock_current_organization_membership_for_org", observe_creation)
    monkeypatch.setattr(organization_services, "_lock_org", observe_archival)

    def create():
        with Session(test_engine) as worker:
            create_pid.set_result(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            data = ProjectCreate(name="Concurrent linked project", organization_id=org_id)
            if creation_first:
                create_project_with_leader(worker, principal, data)
            else:
                with pytest.raises(NotFoundError, match="Organization not found"):
                    create_project_with_leader(worker, principal, data)

    def archive():
        with Session(test_engine) as worker:
            archive_pid.set_result(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            if creation_first:
                with pytest.raises(ConflictError, match="Archive active organization projects"):
                    update_organization(worker, org_id, principal, lifecycle="archived")
            else:
                update_organization(worker, org_id, principal, lifecycle="archived")

    first, second = ((create, create_pid), (archive, archive_pid))
    if not creation_first:
        first, second = second, first
    failures = []
    workers = []
    with ThreadPoolExecutor(max_workers=2) as executor:
        try:
            workers.append(executor.submit(first[0]))
            assert reached.wait(5), "first operation did not reach its locked boundary"
            workers.append(executor.submit(second[0]))
            blocker, waiter = first[1].result(timeout=2), second[1].result(timeout=2)
            assert blocker != waiter
            _wait_for_blocker(test_engine, blocker, waiter)
        except BaseException as exc:
            failures.append(exc)
        finally:
            release.set()
        for worker in workers:
            try:
                worker.result(timeout=8)
            except BaseException as exc:
                failures.append(exc)
    if failures:
        raise BaseExceptionGroup("Linked creation and organization archival race failed", failures)

    with Session(test_engine) as verify:
        expected_state = "active" if creation_first else "archived"
        assert verify.get(Organization, org_id).state == expected_state
        projects = verify.exec(select(Project).where(Project.organization_id == org_id)).all()
        assert len(projects) == int(creation_first)
        events = verify.exec(
            select(OrganizationAuditEvent).where(
                OrganizationAuditEvent.organization_id == org_id,
                OrganizationAuditEvent.event_type == OrganizationAuditType.LIFECYCLE_CHANGED,
            )
        ).all()
        assert len(events) == int(not creation_first)


def test_offboarding_revokes_immediately_and_cleanup_cannot_close_rejoined_grant(
    session: Session,
):
    owner = _user(session, "offboard-owner")
    member = _user(session, "offboard-member")
    owner_principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    member_principal = AuthenticatedPrincipal(member.id, member.auth_version)
    org = create_organization(
        session,
        owner_principal,
        OrganizationType.CORPORATE,
        f"Cleanup tenant {uuid4()}",
    )
    _organization_member(session, org.id, member, OrganizationRole.MEMBER)
    project, _ = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Lifecycle grant", organization_id=org.id),
    )
    old_grant = add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)
    old_generation = old_grant.organization_authorization_generation

    change_member(session, org.id, member.id, owner_principal, "offboard")
    with pytest.raises(NotFoundError):
        get_project_for_member(session, project.id, member.id)
    assert project not in list_projects_for_user(session, member.id)

    adapter = TestCaptureAdapter()
    invitation = create_invitation(
        session, org.id, owner_principal, member.email, "test-source", adapter
    )
    restored_episode = accept_invitation(session, adapter.messages[0].token, member_principal)
    assert restored_episode.generation == old_generation + 1
    new_grant = add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)
    assert new_grant.organization_authorization_generation == restored_episode.generation
    assert new_grant.id != old_grant.id

    operation = session.exec(
        select(OrganizationLifecycleOperation).where(
            OrganizationLifecycleOperation.organization_id == org.id,
            OrganizationLifecycleOperation.target_generation == old_generation,
        )
    ).one()
    claimed = claim_organization_lifecycle_operation(session)
    assert claimed is not None
    operation_id, token = claimed
    assert operation_id == operation.id
    assert process_organization_lifecycle_operation(session, operation_id, token) is True

    session.refresh(new_grant)
    session.refresh(invitation)
    assert new_grant.left_at is None
    assert invitation.state == "accepted"
    assert get_project_for_member(session, project.id, member.id)[1].id == new_grant.id


def test_account_lifecycle_cleanup_audits_organization_project_membership_closure(session: Session):
    owner = _user(session, "account-cleanup-owner")
    member = _user(session, "account-cleanup-member")
    organization = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.CORPORATE,
        f"Account cleanup tenant {uuid4()}",
    )
    member_episode = _organization_member(session, organization.id, member, OrganizationRole.MEMBER)
    project, _leader = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Account cleanup project", organization_id=organization.id),
    )
    grant = add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    fence = uuid4()
    member.membership_epoch = 2
    member.auth_version += 1
    operation = AccountLifecycleOperation(
        user_id=member.id,
        operation_type="deactivation",
        state="leased",
        source_auth_version=member.auth_version - 1,
        target_auth_version=member.auth_version,
        source_membership_epoch=1,
        target_membership_epoch=2,
        created_at=now,
        updated_at=now,
        available_at=now,
        attempt_count=1,
        lease_token=fence,
        lease_expires_at=now + timedelta(days=1),
    )
    session.add(operation)
    session.commit()

    assert process_cleanup_operation(session, operation.id, fence) is True
    session.refresh(grant)
    assert grant.left_at is not None
    event_row = session.exec(
        select(OrganizationAuditEvent).where(
            OrganizationAuditEvent.organization_id == organization.id,
            OrganizationAuditEvent.event_type == OrganizationAuditType.PROJECT_CLEANUP,
            OrganizationAuditEvent.target_membership_episode_id == member_episode.id,
        )
    ).one()
    assert event_row.target_generation == member_episode.generation
    assert event_row.event_metadata["project_id"] == str(project.id)


def test_project_membership_database_guard_rejects_stale_generation(session: Session):
    owner = _user(session, "stale-owner")
    member = _user(session, "stale-member")
    org = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Generation tenant {uuid4()}",
    )
    project, _leader = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Generation bound", organization_id=org.id),
    )
    member_episode = _organization_member(session, org.id, member, OrganizationRole.MEMBER)
    with pytest.raises(IntegrityError):
        session.add(
            Membership(
                project_id=project.id,
                user_id=member.id,
                role=ProjectRole.STUDENT,
                user_membership_epoch=member.membership_epoch,
                organization_id=org.id,
                organization_membership_id=member_episode.membership_id,
                organization_authorization_generation=member_episode.generation + 1,
            )
        )
        session.flush()
    session.rollback()


def test_stale_tenant_generation_cannot_be_used_for_task_assignment_or_filtering(
    session: Session,
):
    owner = _user(session, "stale-assignee-owner")
    member = _user(session, "stale-assignee-member")
    principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
    organization = create_organization(
        session,
        principal,
        OrganizationType.CORPORATE,
        f"Stale assignee tenant {uuid4()}",
    )
    project, _ = create_project_with_leader(
        session,
        owner,
        ProjectCreate(name="Stale assignee", organization_id=organization.id),
    )
    _organization_member(session, organization.id, member, OrganizationRole.MEMBER)
    old_grant = add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)

    old_generation = old_grant.organization_authorization_generation
    change_member(session, organization.id, member.id, principal, "offboard")
    adapter = TestCaptureAdapter()
    create_invitation(
        session, organization.id, principal, member.email, "test-source", adapter
    )
    rejoined = accept_invitation(
        session, adapter.messages[0].token, AuthenticatedPrincipal(member.id, member.auth_version)
    )
    assert rejoined.generation == old_generation + 1

    with pytest.raises(NotFoundError):
        create_task(
            session,
            owner.id,
            project.id,
            TaskCreate(title="Must not use stale grant", assignee_user_id=member.id),
        )
    with pytest.raises(NotFoundError):
        services.list_project_tasks(
            session, project.id, owner.id, assignee_user_id=member.id
        )

    session.refresh(old_grant)
    assert old_grant.left_at is None
    assert (
        session.exec(select(Task).where(Task.title == "Must not use stale grant")).first() is None
    )


def test_audit_failure_rolls_back_organization_project_creation(session: Session):
    owner = _user(session, "audit-owner")
    org = create_organization(
        session,
        AuthenticatedPrincipal(owner.id, owner.auth_version),
        OrganizationType.ACADEMIC,
        f"Audit tenant {uuid4()}",
    )
    connection = session.connection()

    def reject_audit(_conn, _cursor, statement, _parameters, _context, _many):
        if "INSERT INTO organization_audit_events" in statement:
            raise RuntimeError("injected organization audit failure")

    event.listen(connection, "before_cursor_execute", reject_audit)
    try:
        with pytest.raises(RuntimeError, match="injected organization audit failure"):
            create_project_with_leader(
                session,
                owner,
                ProjectCreate(
                    name="Must roll back", organization_id=org.id
                ),
            )
    finally:
        event.remove(connection, "before_cursor_execute", reject_audit)
    assert session.exec(select(Project).where(Project.name == "Must roll back")).first() is None


@pytest.mark.usefixtures("session")
@pytest.mark.parametrize("ordering", ["project_creation_first", "offboarding_first"])
def test_project_creation_serializes_with_offboarding_in_both_lock_orders(
    test_engine, monkeypatch, ordering
):
    _run_creation_race(test_engine, monkeypatch, ordering, same_account=False)


@pytest.mark.usefixtures("session")
@pytest.mark.parametrize("ordering", ["project_creation_first", "offboarding_first"])
def test_creator_offboarding_serializes_with_project_creation(test_engine, monkeypatch, ordering):
    _run_creation_race(test_engine, monkeypatch, ordering, same_account=True)


@pytest.mark.usefixtures("session")
def test_creation_race_releases_workers_on_observer_failure(test_engine, monkeypatch):
    class ObservationFailure(Exception):
        pass

    def fail_after_blocking(engine, blocker, waiter):
        _wait_for_blocker(engine, blocker, waiter)
        raise ObservationFailure

    with pytest.raises(ExceptionGroup) as caught:
        _run_creation_race(
            test_engine,
            monkeypatch,
            "project_creation_first",
            same_account=False,
            observe=fail_after_blocking,
        )
    # A worker failure must never be mistaken for the injected observer error.
    (failure,) = caught.value.exceptions
    assert isinstance(failure, ObservationFailure)


def _run_creation_race(
    test_engine, monkeypatch, ordering, *, same_account, observe=_wait_for_blocker
):
    creation_first = ordering == "project_creation_first"
    with Session(test_engine) as setup:
        owner = _user(setup, f"race-owner-{ordering}")
        member = _user(setup, f"race-member-{ordering}")
        principal = AuthenticatedPrincipal(owner.id, owner.auth_version)
        organization = create_organization(
            setup,
            principal,
            OrganizationType.ACADEMIC,
            f"Creation/offboarding race {uuid4()}",
        )
        role = OrganizationRole.ADMIN if same_account else OrganizationRole.MEMBER
        episode = _organization_member(setup, organization.id, member, role)
        identity_id = episode.membership_id
        creator = member if same_account else owner
        creator_principal = AuthenticatedPrincipal(creator.id, creator.auth_version)
        creator_epoch = creator.membership_epoch
        organization_id = organization.id
        owner_id = owner.id
        owner_version = owner.auth_version
        member_id = member.id

    reached_boundary = Event()
    release_first = Event()
    creation_pid = Future()
    offboarding_pid = Future()
    original_membership_lock = services.lock_current_organization_membership_for_org
    original_member_lookup = organization_services._member_for_update

    def hold_creation_boundary(request, locked_org_id, actor_id):
        result = original_membership_lock(request, locked_org_id, actor_id)
        if (
            ordering == "project_creation_first"
            and actor_id == creator_principal.user_id
            and not reached_boundary.is_set()
        ):
            reached_boundary.set()
            assert release_first.wait(8), "project creation did not release organization lock"
        return result

    def hold_offboarding_boundary(request, locked_org_id, target_id):
        if (
            ordering == "offboarding_first"
            and target_id == member_id
            and not reached_boundary.is_set()
        ):
            reached_boundary.set()
            assert release_first.wait(8), "offboarding did not release organization lock"
        return original_member_lookup(request, locked_org_id, target_id)

    monkeypatch.setattr(
        services, "lock_current_organization_membership_for_org", hold_creation_boundary
    )
    monkeypatch.setattr(organization_services, "_member_for_update", hold_offboarding_boundary)

    def create_project():
        with Session(test_engine) as worker:
            creation_pid.set_result(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            data = ProjectCreate(
                name=f"Serialized project {uuid4()}", organization_id=organization_id
            )
            if same_account and not creation_first:
                with pytest.raises(NotFoundError, match="^Organization not found$"):
                    create_project_with_leader(worker, creator_principal, data)
                return
            create_project_with_leader(worker, creator_principal, data)

    def offboard_member():
        with Session(test_engine) as worker:
            offboarding_pid.set_result(worker.execute(text("SELECT pg_backend_pid()")).scalar_one())
            actor = AuthenticatedPrincipal(owner_id, owner_version)
            if same_account and creation_first:
                with pytest.raises(
                    ConflictError,
                    match="^Transfer project leadership before offboarding this member$",
                ):
                    change_member(worker, organization_id, member_id, actor, "offboard")
                return
            change_member(worker, organization_id, member_id, actor, "offboard")

    operations = [(create_project, creation_pid), (offboard_member, offboarding_pid)]
    if not creation_first:
        operations.reverse()
    (first, blocker), (second, waiter) = operations
    failures = []
    workers = []
    with ThreadPoolExecutor(max_workers=2) as executor:
        try:
            workers.append(executor.submit(first))
            assert reached_boundary.wait(5), "first operation did not reach the locked boundary"
            blocker_pid = blocker.result(timeout=1)
            workers.append(executor.submit(second))
            waiter_pid = waiter.result(timeout=2)
            assert waiter_pid != blocker_pid, "workers must hold distinct PostgreSQL connections"
            observe(test_engine, blocker_pid, waiter_pid)
        except BaseException as exc:
            failures.append(exc)
        finally:
            release_first.set()
        for worker in workers:
            try:
                worker.result(timeout=8)
            except BaseException as exc:
                failures.append(exc)
    if failures:
        raise BaseExceptionGroup("Project creation/offboarding race failed", failures)

    with Session(test_engine) as verify:
        current = verify.exec(
            select(OrganizationMembershipEpisode).where(
                OrganizationMembershipEpisode.organization_id == organization_id,
                OrganizationMembershipEpisode.user_id == member_id,
                OrganizationMembershipEpisode.generation == 1,
            )
        ).one()
        if not same_account:
            assert current.state == "offboarded"
            assert (
                verify.exec(
                    select(Project).where(Project.organization_id == organization_id)
                ).first()
                is not None
            )
            return

        identity = verify.get(OrganizationMembership, identity_id)
        assert identity is not None and current.membership_id == identity.id
        assert current.role == OrganizationRole.ADMIN
        operations = verify.exec(
            select(OrganizationLifecycleOperation).where(
                OrganizationLifecycleOperation.organization_id == organization_id
            )
        ).all()
        projects = verify.exec(
            select(Project).where(Project.organization_id == organization_id)
        ).all()
        grants = verify.exec(
            select(Membership).where(Membership.organization_id == organization_id)
        ).all()
        events = verify.exec(
            select(OrganizationAuditEvent).where(
                OrganizationAuditEvent.organization_id == organization_id
            )
        ).all()
        by_type = {event.event_type: event for event in events}
        assert len(events) == len(by_type)
        assert by_type[OrganizationAuditType.CREATED].actor_user_id == owner_id
        if creation_first:
            assert current.state == "active" and current.offboarded_at is None
            assert identity.authorization_generation == 1
            assert not operations
            (project,) = projects
            (leader,) = grants
            assert project.created_by_user_id == member_id
            assert leader.project_id == project.id and leader.user_id == member_id
            assert leader.role == ProjectRole.LEADER and leader.left_at is None
            assert leader.organization_membership_id == identity_id
            assert leader.organization_authorization_generation == 1
            assert leader.user_membership_epoch == creator_epoch
            assert set(by_type) == {
                OrganizationAuditType.CREATED,
                OrganizationAuditType.PROJECT_CREATED,
            }
            created = by_type[OrganizationAuditType.PROJECT_CREATED]
            assert created.actor_membership_episode_id == current.id
            assert created.actor_user_id == member_id and created.actor_generation == 1
            assert created.event_metadata["project_id"] == str(project.id)
        else:
            assert current.state == "offboarded" and current.offboarded_at is not None
            assert identity.authorization_generation == 2
            assert not projects and not grants
            (operation,) = operations
            assert operation.organization_membership_id == identity_id
            assert operation.target_generation == 1 and operation.state == "pending"
            assert set(by_type) == {
                OrganizationAuditType.CREATED,
                OrganizationAuditType.MEMBER_OFFBOARDED,
                OrganizationAuditType.PROJECT_CLEANUP,
            }
            for kind in (
                OrganizationAuditType.MEMBER_OFFBOARDED,
                OrganizationAuditType.PROJECT_CLEANUP,
            ):
                audit = by_type[kind]
                assert audit.actor_user_id == owner_id and audit.actor_generation == 1
                assert audit.target_user_id == member_id and audit.target_generation == 1
                assert audit.target_membership_episode_id == current.id


def _replacement_fixture(session, *, projects=1, designate=False):
    owner = _user(session, "replacement-owner")
    member = _user(session, "replacement-member")
    actor = AuthenticatedPrincipal(owner.id, owner.auth_version)
    org = create_organization(session, actor, OrganizationType.ACADEMIC, f"Grant {uuid4()}")
    episode = _organization_member(session, org.id, member, OrganizationRole.MEMBER)
    grants = {}
    for _ in range(projects):
        project, _ = create_project_with_leader(
            session, actor, ProjectCreate(name=f"Grant {uuid4()}", organization_id=org.id)
        )
        grant = add_project_member(session, owner.id, project.id, member.id, ProjectRole.STUDENT)
        grants[project.id] = grant.id
    first = min(grants)
    designation = None
    if designate:
        from backend.app.project_emergency import designate_project_successor

        designation = designate_project_successor(
            session, project_id=first, actor_user_id=owner.id, nominee_user_id=member.id
        )
    return SimpleNamespace(
        owner=actor,
        member=AuthenticatedPrincipal(member.id, member.auth_version),
        email=member.email,
        org=org.id,
        identity=episode.membership_id,
        grants=grants,
        first=first,
        designation=designation,
    )


def _offboard_and_invite(session, case):
    change_member(session, case.org, case.member.user_id, case.owner, "offboard")
    adapter = TestCaptureAdapter()
    create_invitation(session, case.org, case.owner, case.email, "test-source", adapter)
    return adapter.messages[0].token


def _rejoin(session, case):
    token = _offboard_and_invite(session, case)
    episode = accept_invitation(session, token, case.member)
    assert episode.membership_id == case.identity and episode.generation == 2
    return episode


def _add_again(session, case):
    return add_project_member(
        session, case.owner.user_id, case.first, case.member.user_id, ProjectRole.STUDENT
    )


def test_replacement_requires_explicit_leader_and_preserves_history(session):
    case = _replacement_fixture(session, designate=True)
    episode = _rejoin(session, case)
    owner, member, project = case.owner.user_id, case.member.user_id, case.first
    with pytest.raises(NotFoundError):
        get_project_for_member(session, project, member)
    assert project not in {p.id for p in list_projects_for_user(session, member)}
    for operation in (remove_project_member, transfer_project_leadership):
        with pytest.raises(NotFoundError):
            operation(session, owner, project, member)
    with pytest.raises(NotFoundError):
        add_project_member(session, member, project, member, ProjectRole.STUDENT)
    other = _user(session, "replacement-nonleader")
    _organization_member(session, case.org, other, OrganizationRole.ADMIN)
    add_project_member(session, owner, project, other.id, ProjectRole.STUDENT)
    with pytest.raises(ForbiddenError):
        add_project_member(session, other.id, project, member, ProjectRole.STUDENT)
    with pytest.raises(ConflictError, match="structurally current Leader"):
        add_project_member(session, owner, project, owner, ProjectRole.STUDENT)
    assert session.get(Membership, case.grants[project]).left_at is None
    fresh = _add_again(session, case)
    with pytest.raises(ConflictError, match="already an active project member"):
        _add_again(session, case)
    old = session.get(Membership, case.grants[project])
    assert old.left_at is not None and old.organization_authorization_generation == 1
    assert fresh.id != old.id and fresh.left_at is None
    assert fresh.organization_membership_id == case.identity
    assert fresh.organization_authorization_generation == 2
    assert fresh.user_membership_epoch == session.get(User, member).membership_epoch
    session.refresh(case.designation)
    assert case.designation.state == "invalidated"
    audit = session.exec(
        select(OrganizationAuditEvent).where(
            OrganizationAuditEvent.organization_id == case.org,
            OrganizationAuditEvent.event_type == OrganizationAuditType.PROJECT_MEMBER_CHANGED,
            OrganizationAuditEvent.target_membership_episode_id == episode.id,
        )
    ).one()
    assert audit.actor_user_id == owner and audit.target_generation == 2


@pytest.mark.parametrize("state", ["suspended", "offboarded", "inactive", "mismatched_actor"])
def test_replacement_denies_ineligible_parties(session, state):
    case = _replacement_fixture(session)
    if state == "offboarded":
        change_member(session, case.org, case.member.user_id, case.owner, "offboard")
    else:
        _rejoin(session, case)
        if state == "suspended":
            change_member(session, case.org, case.member.user_id, case.owner, "suspend")
        elif state == "inactive":
            session.get(User, case.member.user_id).is_active = False
            session.commit()
        else:
            bind_principal(session, case.member)
    before = set(session.exec(select(OrganizationAuditEvent.id)).all())
    with pytest.raises(NotFoundError):
        _add_again(session, case)
    assert session.get(Membership, case.grants[case.first]).left_at is None
    assert set(session.exec(select(OrganizationAuditEvent.id)).all()) == before


@pytest.mark.parametrize(
    "mismatch",
    ["project", "tenant", "user", "identity", "missing", "zero", "equal", "future", "leader"],
)
def test_replacement_rejects_invalid_provenance(mismatch):
    # Exercise malformed combinations without disabling tenant FKs or generation triggers.
    org, user, project, identity, actor = (uuid4() for _ in range(5))
    grant = Membership(
        project_id=project,
        user_id=user,
        role=ProjectRole.STUDENT,
        organization_id=org,
        organization_membership_id=identity,
        organization_authorization_generation=1,
    )
    args = (
        Project(id=project, organization_id=org, name="Grant", created_by_user_id=actor),
        actor,
        user,
        OrganizationMembership(
            id=identity, organization_id=org, user_id=user, authorization_generation=2
        ),
        OrganizationMembershipEpisode(
            organization_id=org,
            user_id=user,
            membership_id=identity,
            generation=2,
            state="active",
            role=OrganizationRole.MEMBER,
        ),
    )
    assert services._obsolete_recipient_grant(grant, *args)
    if mismatch == "leader":
        grant.role = ProjectRole.LEADER
    elif mismatch in {"missing", "zero", "equal", "future"}:
        grant.organization_authorization_generation = {
            "missing": None,
            "zero": 0,
            "equal": 2,
            "future": 3,
        }[mismatch]
    else:
        field = {
            "project": "project_id",
            "tenant": "organization_id",
            "user": "user_id",
            "identity": "organization_membership_id",
        }[mismatch]
        setattr(grant, field, uuid4())
    assert not services._obsolete_recipient_grant(grant, *args)


def test_replacement_audit_failure_restores_grant_and_designation(session):
    case = _replacement_fixture(session, designate=True)
    _rejoin(session, case)
    before = set(session.exec(select(OrganizationAuditEvent.id)).all())
    security = set(session.exec(select(ProjectSecurityEvent.id)).all())
    connection = session.connection()

    def reject_audit(_conn, _cursor, statement, _parameters, _context, _many):
        if "INSERT INTO organization_audit_events" in statement:
            raise RuntimeError("injected replacement audit failure")

    event.listen(connection, "before_cursor_execute", reject_audit)
    try:
        with pytest.raises(RuntimeError, match="injected replacement audit failure"):
            _add_again(session, case)
    finally:
        event.remove(connection, "before_cursor_execute", reject_audit)
    grant = session.exec(
        select(Membership).where(
            Membership.project_id == case.first, Membership.user_id == case.member.user_id
        )
    ).one()
    assert grant.id == case.grants[case.first] and grant.left_at is None
    session.refresh(case.designation)
    assert case.designation.state == "pending" and case.designation.resolved_at is None
    assert set(session.exec(select(OrganizationAuditEvent.id)).all()) == before
    assert set(session.exec(select(ProjectSecurityEvent.id)).all()) == security


def test_cleanup_advances_one_project_at_a_time_and_fences_stale_lease(session):
    case = _replacement_fixture(session, projects=3)
    last_episode = change_member(
        session, case.org, case.member.user_id, case.owner, "role", OrganizationRole.ADMIN
    )
    last_episode_id = last_episode.id
    assert last_episode.generation == 1
    _rejoin(session, case)
    replacement = _add_again(session, case)
    operation_id, stale = claim_organization_lifecycle_operation(session)
    operation = session.get(OrganizationLifecycleOperation, operation_id)
    assert operation.cursor_project_id is None
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    operation.lease_expires_at = now - timedelta(seconds=1)
    session.commit()
    reclaimed, token = claim_organization_lifecycle_operation(session)
    assert reclaimed == operation_id and token != stale
    projects = sorted(case.grants)[1:]
    for index, project in enumerate(projects):
        before = set(session.exec(select(OrganizationAuditEvent.id)).all())
        with pytest.raises(ConflictError, match="lease is stale"):
            process_organization_lifecycle_operation(session, operation_id, stale)
        session.refresh(operation)
        assert operation.lease_token == token and operation.state == "leased"
        assert operation.cursor_project_id == (projects[index - 1] if index else None)
        assert set(session.exec(select(OrganizationAuditEvent.id)).all()) == before
        assert session.get(Membership, case.grants[project]).left_at is None
        session.refresh(replacement)
        assert replacement.left_at is None
        assert process_organization_lifecycle_operation(session, operation_id, token) is False
        session.refresh(operation)
        assert operation.cursor_project_id == project
        assert session.get(Membership, case.grants[project]).left_at is not None
        for pending in projects[index + 1 :]:
            assert session.get(Membership, case.grants[pending]).left_at is None
    assert process_organization_lifecycle_operation(session, operation_id, token) is True
    session.refresh(operation)
    assert operation.state == "completed" and operation.lease_token is None
    session.refresh(replacement)
    assert replacement.left_at is None and replacement.organization_authorization_generation == 2
    events = session.exec(
        select(OrganizationAuditEvent).where(
            OrganizationAuditEvent.organization_id == case.org,
            OrganizationAuditEvent.event_type == OrganizationAuditType.PROJECT_CLEANUP,
            OrganizationAuditEvent.actor_kind == "system",
        )
    ).all()
    assert len(events) == 3
    assert {a.event_metadata["project_id"] for a in events if a.target_generation == 1} == {
        str(p) for p in projects
    }
    assert {
        a.target_membership_episode_id for a in events if a.target_generation == 1
    } == {last_episode_id}
    assert sum(a.event_metadata["resource_state"] == "completed" for a in events) == 1


@pytest.mark.parametrize("ordering", ["cleanup_first", "rejoin_first"])
def test_cleanup_and_rejoin_serialize_on_membership_identity(session, test_engine, ordering):
    case = _replacement_fixture(session)
    invitation_token = _offboard_and_invite(session, case)
    operation_id, fence = claim_organization_lifecycle_operation(session)

    reached = Event()
    release = Event()
    blocker = Future()
    waiter = Future()

    def run(operation, pid, hold):
        with Session(test_engine) as worker:
            connection = worker.connection()
            pid.set_result(connection.execute(text("SELECT pg_backend_pid()")).scalar_one())

            def pause_after_identity_lock(_conn, _cursor, statement, _params, _context, _many):
                sql = " ".join(statement.lower().split())
                if "from organization_memberships" in sql and "for update" in sql:
                    reached.set()
                    assert release.wait(7), "identity lock was not released"

            if hold:
                event.listen(connection, "after_cursor_execute", pause_after_identity_lock)
            try:
                if operation == "cleanup":
                    return process_organization_lifecycle_operation(worker, operation_id, fence)
                return accept_invitation(worker, invitation_token, case.member).generation
            finally:
                if hold:
                    event.remove(connection, "after_cursor_execute", pause_after_identity_lock)

    first, second = ("cleanup", "rejoin") if ordering == "cleanup_first" else ("rejoin", "cleanup")
    failures = []
    futures = {}
    results = {}
    with ThreadPoolExecutor(max_workers=2) as executor:
        try:
            futures[first] = executor.submit(run, first, blocker, True)
            assert reached.wait(5), "first worker did not lock the organization membership identity"
            blocker_pid = blocker.result(timeout=1)
            futures[second] = executor.submit(run, second, waiter, False)
            waiter_pid = waiter.result(timeout=2)
            assert blocker_pid != waiter_pid
            _wait_for_blocker(test_engine, blocker_pid, waiter_pid)
        except BaseException as exc:
            failures.append(exc)
        finally:
            release.set()
        for operation, future in futures.items():
            try:
                results[operation] = future.result(timeout=8)
            except BaseException as exc:
                failures.append(exc)
    if failures:
        raise BaseExceptionGroup("Cleanup/rejoin race failed", failures)
    assert results["cleanup"] is False and results["rejoin"] == 2
    old = session.get(Membership, case.grants[case.first])
    assert old.left_at is not None and old.organization_authorization_generation == 1
    with pytest.raises(NotFoundError):
        get_project_for_member(session, case.first, case.member.user_id)
    replacement = _add_again(session, case)
    assert process_organization_lifecycle_operation(session, operation_id, fence) is True
    session.refresh(replacement)
    assert replacement.left_at is None and replacement.organization_authorization_generation == 2
    assert get_project_for_member(session, case.first, case.member.user_id)[1].id == replacement.id
