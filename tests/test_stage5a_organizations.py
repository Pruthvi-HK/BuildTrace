from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from backend.app.models import (
    EmailVerificationState,
    EvidenceReview,
    EvidenceReviewDecision,
    Membership,
    Milestone,
    Organization,
    OrganizationAuditEvent,
    OrganizationMembership,
    OrganizationMembershipEpisode,
    OrganizationMembershipState,
    OrganizationRole,
    OrganizationType,
    Project,
    ProjectType,
    Task,
    User,
)
from backend.app.project_emergency import (
    _lock_project as lock_emergency_project,
)
from backend.app.project_emergency import (
    designate_project_successor,
    get_project_successor_designation,
)
from backend.app.schemas import EvidenceReviewCreate
from backend.app.services import (
    MilestoneCreate,
    NotFoundError,
    ProjectUpdate,
    TaskCreate,
    add_project_member,
    archive_project,
    authorize_evidence_submission,
    create_evidence_review,
    create_milestone,
    create_task,
    get_evidence_download,
    get_evidence_review_history,
    get_project_for_member,
    get_project_milestone,
    get_project_task,
    list_active_project_members,
    list_evidence_submissions,
    list_pending_evidence_reviews,
    list_project_milestones,
    list_project_tasks,
    list_projects_for_user,
    list_task_activity,
    update_project,
)


def _user(session, prefix: str = "organization") -> User:
    user_id = uuid4()
    user = User(
        id=user_id,
        email=f"{prefix}-{user_id}@example.test",
        password_hash="test-only-hash",
        is_active=True,
        email_verification_state=EmailVerificationState.VERIFIED,
        email_verified_at=datetime.now(UTC),
    )
    session.add(user)
    session.flush()
    return user


def _organization_with_owner(session, org_type=OrganizationType.ACADEMIC):
    owner = _user(session, "org-owner")
    organization = Organization(
        organization_type=org_type,
        name=f"Organization {uuid4()}",
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    session.add(organization)
    session.flush()
    identity = OrganizationMembership(organization_id=organization.id, user_id=owner.id)
    session.add(identity)
    session.flush()
    episode = OrganizationMembershipEpisode(
        organization_id=organization.id,
        membership_id=identity.id,
        user_id=owner.id,
        generation=identity.authorization_generation,
        role=OrganizationRole.OWNER,
        state=OrganizationMembershipState.ACTIVE,
    )
    session.add(episode)
    session.flush()
    return organization, owner, identity, episode


def _add_member(session, organization_id, role=OrganizationRole.MEMBER):
    user = _user(session, "org-member")
    identity = OrganizationMembership(organization_id=organization_id, user_id=user.id)
    session.add(identity)
    session.flush()
    episode = OrganizationMembershipEpisode(
        organization_id=organization_id,
        membership_id=identity.id,
        user_id=user.id,
        generation=identity.authorization_generation,
        role=role,
        state=OrganizationMembershipState.ACTIVE,
    )
    session.add(episode)
    session.flush()
    return user, identity, episode


def test_organizations_support_both_types_multiple_memberships_and_independent_projects(session):
    academic, owner, _, _ = _organization_with_owner(session)
    corporate, _, _, _ = _organization_with_owner(session, OrganizationType.CORPORATE)
    external = _user(session, "multi-org")
    project_leader = _user(session, "project-leader")
    identities = [
        OrganizationMembership(organization_id=academic.id, user_id=external.id),
        OrganizationMembership(organization_id=corporate.id, user_id=external.id),
    ]
    session.add_all(identities)
    session.flush()
    episodes = [
        OrganizationMembershipEpisode(
            organization_id=identity.organization_id,
            membership_id=identity.id,
            user_id=external.id,
            generation=identity.authorization_generation,
            role=OrganizationRole.MEMBER,
        )
        for identity in identities
    ]
    session.add_all(episodes)

    linked = Project(
        name="Corporate workspace project",
        description="",
        created_by_user_id=owner.id,
        organization_id=corporate.id,
        project_type=ProjectType.CORPORATE,
    )
    independent = Project(
        name="Independent academic project",
        description="",
        created_by_user_id=project_leader.id,
        organization_id=None,
        project_type=ProjectType.ACADEMIC,
    )
    independent_corporate = Project(
        name="Independent corporate project",
        description="",
        created_by_user_id=project_leader.id,
        organization_id=None,
        project_type=ProjectType.CORPORATE,
    )
    session.add_all([linked, independent, independent_corporate])
    session.flush()
    session.add_all(
        [
            Membership(project_id=linked.id, user_id=owner.id, role="leader"),
            Membership(project_id=independent.id, user_id=project_leader.id, role="leader"),
            Membership(
                project_id=independent_corporate.id, user_id=project_leader.id, role="leader"
            ),
        ]
    )
    session.commit()

    assert session.get(Project, linked.id).organization_id == corporate.id
    assert session.get(Project, independent.id).organization_id is None
    assert session.get(Project, independent.id).project_type == ProjectType.ACADEMIC
    assert session.get(Project, independent_corporate.id).organization_id is None
    assert session.get(Project, independent_corporate.id).project_type == ProjectType.CORPORATE
    actual_identities = session.exec(
        select(OrganizationMembership)
        .where(OrganizationMembership.user_id == external.id)
        .order_by(OrganizationMembership.id)
    ).all()
    assert actual_identities == sorted(identities, key=lambda identity: identity.id)
    # Organization membership alone never manufactures project membership.
    assert session.exec(select(Membership).where(Membership.user_id == external.id)).all() == []


def _linked_and_independent_projects(session):
    organization, owner, _, _ = _organization_with_owner(session)
    org_member, _, _ = _add_member(session, organization.id)
    project_only = _user(session, "project-only")
    independent_only = _user(session, "independent-only")
    linked = Project(
        name="Linked project",
        description="private linked project",
        created_by_user_id=owner.id,
        organization_id=organization.id,
        project_type=ProjectType.ACADEMIC,
    )
    independent = Project(
        name="Independent project",
        description="independent control",
        created_by_user_id=owner.id,
        organization_id=None,
        project_type=ProjectType.ACADEMIC,
    )
    session.add_all([linked, independent])
    session.flush()
    session.add_all(
        [
            Membership(project_id=linked.id, user_id=owner.id, role="leader"),
            Membership(project_id=linked.id, user_id=project_only.id, role="student"),
            Membership(project_id=linked.id, user_id=org_member.id, role="student"),
            Membership(project_id=independent.id, user_id=owner.id, role="leader"),
            Membership(project_id=independent.id, user_id=independent_only.id, role="student"),
        ]
    )
    session.commit()
    return organization, owner, org_member, project_only, independent_only, linked, independent


def test_organization_projects_fail_closed_for_all_members_and_independent_control(session):
    (
        _organization,
        owner,
        org_member,
        project_only,
        independent_only,
        linked,
        independent,
    ) = _linked_and_independent_projects(session)

    # Organization owner, organization member with project membership, and project-only member
    # all receive the same non-disclosing denial. Organization membership alone is irrelevant.
    for actor in (owner, org_member, project_only):
        with pytest.raises(NotFoundError, match="Project not found"):
            get_project_for_member(session, linked.id, actor.id)
        with pytest.raises(NotFoundError, match="Project not found"):
            list_active_project_members(session, linked.id, actor.id)
        session.rollback()

    # SQL-level list filtering applies to every membership variant.
    assert [project.id for project in list_projects_for_user(session, owner.id)] == [independent.id]
    assert [project.id for project in list_projects_for_user(session, org_member.id)] == []
    assert [project.id for project in list_projects_for_user(session, project_only.id)] == []
    assert {project.id for project in list_projects_for_user(session, independent_only.id)} == {
        independent.id
    }

    # Existing independent-project reads remain available.
    assert get_project_for_member(session, independent.id, owner.id)[0].id == independent.id
    assert len(list_active_project_members(session, independent.id, owner.id)) == 2
    updated, _ = update_project(
        session, owner.id, independent.id, ProjectUpdate(name="Independent remains writable")
    )
    assert updated.name == "Independent remains writable"


def test_linked_project_indirect_reads_and_mutations_are_denied_without_state_change(session):
    _organization, owner, _org_member, project_only, _independent_only, linked, _independent = (
        _linked_and_independent_projects(session)
    )
    actor_id = owner.id
    milestone_id, task_id, submission_id, file_id = uuid4(), uuid4(), uuid4(), uuid4()
    denied_calls = [
        lambda: list_project_milestones(session, linked.id, actor_id),
        lambda: get_project_milestone(session, linked.id, actor_id, milestone_id),
        lambda: list_project_tasks(session, linked.id, actor_id),
        lambda: get_project_task(session, linked.id, actor_id, task_id),
        lambda: list_task_activity(session, linked.id, actor_id, task_id),
        lambda: list_evidence_submissions(
            session, linked.id, task_id, actor_id, limit=10, offset=0
        ),
        lambda: authorize_evidence_submission(session, actor_id, linked.id, task_id),
        lambda: get_evidence_download(session, linked.id, actor_id, submission_id, file_id),
        lambda: get_evidence_review_history(session, linked.id, actor_id, submission_id),
        lambda: list_pending_evidence_reviews(session, linked.id, actor_id),
        lambda: create_evidence_review(
            session,
            actor_id,
            linked.id,
            submission_id,
            EvidenceReviewCreate(decision=EvidenceReviewDecision.APPROVED),
        ),
        lambda: update_project(session, actor_id, linked.id, ProjectUpdate(name="changed")),
        lambda: archive_project(session, actor_id, linked.id),
        lambda: create_milestone(session, actor_id, linked.id, MilestoneCreate(name="blocked")),
        lambda: create_task(
            session,
            actor_id,
            linked.id,
            TaskCreate(title="blocked", assignee_user_id=project_only.id),
        ),
        lambda: add_project_member(session, actor_id, linked.id, project_only.id, "student"),
        lambda: get_project_successor_designation(
            session, project_id=linked.id, actor_user_id=actor_id
        ),
        lambda: designate_project_successor(
            session,
            project_id=linked.id,
            actor_user_id=actor_id,
            nominee_user_id=project_only.id,
        ),
    ]
    for call in denied_calls:
        with pytest.raises(NotFoundError, match="Project not found"):
            call()
        session.rollback()

    # The internal lock helper acquires the structural row before membership
    # checks. The authorized successor operations above must still deny access.
    assert lock_emergency_project(session, linked.id).id == linked.id
    session.rollback()

    persisted = session.exec(select(Project).where(Project.id == linked.id)).one()
    assert persisted.name == "Linked project"
    assert persisted.archived_at is None
    assert session.exec(select(Milestone).where(Milestone.project_id == linked.id)).all() == []
    assert session.exec(select(Task).where(Task.project_id == linked.id)).all() == []
    reviews = session.exec(
        select(EvidenceReview).where(EvidenceReview.project_id == linked.id)
    ).all()
    assert reviews == []
    linked_memberships = session.exec(
        select(Membership).where(Membership.project_id == linked.id)
    ).all()
    assert len(linked_memberships) == 3


def test_nonarchived_organization_requires_exactly_one_current_owner(session):
    owner = _user(session, "missing-owner")
    organization = Organization(
        organization_type=OrganizationType.ACADEMIC,
        name="Owner required",
    )
    session.add(organization)
    session.flush()
    identity = OrganizationMembership(organization_id=organization.id, user_id=owner.id)
    session.add(identity)
    session.flush()
    session.add(
        OrganizationMembershipEpisode(
            organization_id=organization.id,
            membership_id=identity.id,
            user_id=owner.id,
            generation=1,
            role=OrganizationRole.MEMBER,
        )
    )
    with pytest.raises(IntegrityError, match="exactly one current owner"):
        session.commit()
    session.rollback()


def test_duplicate_current_membership_and_owner_are_rejected(session):
    organization, _, owner_identity, owner_episode = _organization_with_owner(session)
    with pytest.raises(IntegrityError):
        session.add(
            OrganizationMembership(organization_id=organization.id, user_id=owner_identity.user_id)
        )
        session.flush()
    session.rollback()

    organization, _, _, owner_episode = _organization_with_owner(session)
    second_owner, identity, _ = _add_member(session, organization.id)
    with pytest.raises(IntegrityError):
        session.add(
            OrganizationMembershipEpisode(
                organization_id=organization.id,
                membership_id=identity.id,
                user_id=second_owner.id,
                generation=identity.authorization_generation,
                role=OrganizationRole.OWNER,
            )
        )
        session.flush()
    session.rollback()
    assert owner_episode.role == OrganizationRole.OWNER


def test_role_change_preserves_generation_and_owner_transfer_is_atomic(session):
    organization, _, owner_identity, owner_episode = _organization_with_owner(session)
    next_owner, next_identity, next_episode = _add_member(session, organization.id)
    original_generation = next_identity.authorization_generation

    owner_episode.role = OrganizationRole.ADMIN
    session.add(owner_episode)
    session.flush()
    next_episode.role = OrganizationRole.OWNER
    session.add(next_episode)
    session.commit()

    assert next_identity.authorization_generation == original_generation
    current_owner = session.exec(
        select(OrganizationMembershipEpisode).where(
            OrganizationMembershipEpisode.organization_id == organization.id,
            OrganizationMembershipEpisode.role == OrganizationRole.OWNER,
            OrganizationMembershipEpisode.state == OrganizationMembershipState.ACTIVE,
        )
    ).one()
    assert current_owner.user_id == next_owner.id
    assert session.get(OrganizationMembership, owner_identity.id).authorization_generation == 1


def test_membership_suspension_restoration_and_rejoin_preserve_episode_history(session):
    organization, _, _, _ = _organization_with_owner(session)
    member, identity, first_episode = _add_member(session, organization.id)
    first_episode.state = OrganizationMembershipState.SUSPENDED
    first_episode.suspended_at = datetime.now(UTC)
    session.add(first_episode)
    session.commit()
    first_episode.state = OrganizationMembershipState.ACTIVE
    first_episode.suspended_at = None
    session.add(first_episode)
    session.commit()
    assert first_episode.generation == identity.authorization_generation == 1

    first_episode.state = OrganizationMembershipState.OFFBOARDED
    first_episode.offboarded_at = datetime.now(UTC)
    session.add(first_episode)
    session.flush()
    identity.authorization_generation = 2
    identity.updated_at = datetime.now(UTC)
    session.add(identity)
    session.flush()
    rejoined = OrganizationMembershipEpisode(
        organization_id=organization.id,
        membership_id=identity.id,
        user_id=member.id,
        generation=2,
        role=OrganizationRole.MEMBER,
    )
    session.add(rejoined)
    session.commit()

    assert session.get(OrganizationMembershipEpisode, first_episode.id).state == (
        OrganizationMembershipState.OFFBOARDED
    )
    assert session.get(OrganizationMembershipEpisode, rejoined.id).generation == 2
    assert session.get(OrganizationMembership, identity.id).authorization_generation == 2


def test_cross_organization_membership_binding_is_rejected(session):
    first, _, _, _ = _organization_with_owner(session)
    second, _, _, _ = _organization_with_owner(session, OrganizationType.CORPORATE)
    user = _user(session, "cross-org")
    identity = OrganizationMembership(organization_id=first.id, user_id=user.id)
    session.add(identity)
    session.flush()
    with pytest.raises(IntegrityError):
        session.add(
            OrganizationMembershipEpisode(
                organization_id=second.id,
                membership_id=identity.id,
                user_id=user.id,
                generation=1,
                role=OrganizationRole.MEMBER,
            )
        )
        session.flush()
    session.rollback()


def test_invalid_role_generation_and_stale_episode_generation_are_rejected(session):
    organization, _, _, _ = _organization_with_owner(session)
    member = _user(session, "invalid-generation")
    identity = OrganizationMembership(
        organization_id=organization.id,
        user_id=member.id,
        authorization_generation=1,
    )
    session.add(identity)
    session.flush()
    for generation, role in ((0, OrganizationRole.MEMBER), (2, "not-a-role")):
        with pytest.raises(IntegrityError):
            session.add(
                OrganizationMembershipEpisode(
                    organization_id=organization.id,
                    membership_id=identity.id,
                    user_id=member.id,
                    generation=generation,
                    role=role,
                )
            )
            session.flush()
        session.rollback()
        # Recreate the parent after the expected transaction rollback.
        organization, _, _, _ = _organization_with_owner(session)
        member = _user(session, "invalid-generation")
        identity = OrganizationMembership(
            organization_id=organization.id,
            user_id=member.id,
            authorization_generation=1,
        )
        session.add(identity)
        session.flush()
    with pytest.raises(IntegrityError):
        session.add(
            OrganizationMembershipEpisode(
                organization_id=organization.id,
                membership_id=identity.id,
                user_id=member.id,
                generation=2,
                role=OrganizationRole.MEMBER,
            )
        )
        session.flush()
    session.rollback()


def test_duplicate_membership_identity_race_is_serialized_by_postgres(test_engine, session):

    organization, owner, _, _ = _organization_with_owner(session)
    user = _user(session, "membership-race")
    organization_id, user_id = organization.id, user.id
    session.commit()
    start = Barrier(2)

    def insert_identity():
        with Session(test_engine) as worker:
            worker.add(OrganizationMembership(organization_id=organization_id, user_id=user_id))
            start.wait(timeout=5)
            try:
                worker.commit()
            except IntegrityError:
                worker.rollback()
                return "duplicate"
            return "created"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [
            future.result(timeout=10)
            for future in (pool.submit(insert_identity), pool.submit(insert_identity))
        ]
    assert sorted(results) == ["created", "duplicate"]
    assert (
        session.execute(
            text(
                "SELECT count(*) FROM organization_memberships "
                "WHERE organization_id=:org AND user_id=:user"
            ),
            {"org": organization_id, "user": user_id},
        ).scalar_one()
        == 1
    )
    assert session.get(Organization, organization_id) is not None
    assert session.get(User, owner.id) is not None


def test_organization_audit_is_typed_bounded_and_append_only(session):
    organization, owner, _, episode = _organization_with_owner(session)
    event = OrganizationAuditEvent(
        organization_id=organization.id,
        actor_kind="member",
        actor_user_id=owner.id,
        actor_membership_episode_id=episode.id,
        actor_generation=episode.generation,
        event_type="organization.lifecycle_changed",
        correlation_id=uuid4(),
        event_metadata={"from_state": "active", "to_state": "suspended"},
    )
    session.add(event)
    session.commit()

    for statement in (
        text("UPDATE organization_audit_events SET event_type='organization.created' WHERE id=:id"),
        text("DELETE FROM organization_audit_events WHERE id=:id"),
        text("TRUNCATE organization_audit_events"),
    ):
        with pytest.raises(Exception, match="immutable|cannot be truncated"):
            session.execute(statement, {"id": event.id})
        session.rollback()
    assert session.get(OrganizationAuditEvent, event.id) is not None


def test_project_type_and_foreign_key_are_database_enforced(session):
    organization, owner, _, _ = _organization_with_owner(session)
    project = Project(
        name="Bound to organization",
        description="",
        created_by_user_id=owner.id,
        organization_id=organization.id,
        project_type=ProjectType.ACADEMIC,
    )
    session.add(project)
    session.flush()
    session.add(Membership(project_id=project.id, user_id=owner.id, role="leader"))
    session.commit()
    with pytest.raises(IntegrityError):
        session.execute(
            text(
                "INSERT INTO projects (id,name,description,created_by_user_id,organization_id,"
                "project_type,created_at) VALUES (:id,'invalid','',:user,:org,'independent',"
                "clock_timestamp())"
            ),
            {"id": uuid4(), "user": owner.id, "org": organization.id},
        )
        session.flush()
    session.rollback()
