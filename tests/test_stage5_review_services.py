from datetime import UTC, datetime
from uuid import uuid4

import pytest
from psycopg.errors import LockNotAvailable
from pydantic import ValidationError
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

import backend.app.services as services
from backend.app.models import (
    EvidenceFile,
    EvidenceReview,
    EvidenceReviewDecision,
    EvidenceScanStatus,
    EvidenceSubmission,
    EvidenceSubmissionStatus,
    Membership,
    Milestone,
    MilestoneStatus,
    Project,
    ProjectRole,
    Task,
    TaskStatus,
    User,
)
from backend.app.schemas import EvidenceReviewCreate, EvidenceReviewStatus
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    create_evidence_review,
    get_evidence_review_history,
    get_evidence_submission,
    list_evidence_submissions,
    list_pending_evidence_reviews,
    remove_project_member,
)


def _review_fixture(session: Session, label: str):
    users = {
        role: User(
            email=f"phase2-{label}-{role.value}-{uuid4()}@example.edu",
            password_hash="not-a-real-password-hash",
        )
        for role in (ProjectRole.LEADER, ProjectRole.FACULTY_MENTOR, ProjectRole.STUDENT)
    }
    session.add_all(users.values())
    session.flush()
    project = Project(
        name=f"Phase 2 {label}", created_by_user_id=users[ProjectRole.LEADER].id
    )
    session.add(project)
    session.flush()
    memberships = [
        Membership(project_id=project.id, user_id=user.id, role=role)
        for role, user in users.items()
    ]
    session.add_all(memberships)
    task = Task(
        project_id=project.id,
        title="Reviewable task",
        status=TaskStatus.TODO,
        assignee_user_id=users[ProjectRole.STUDENT].id,
        created_by_user_id=users[ProjectRole.LEADER].id,
    )
    session.add(task)
    session.flush()
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=users[ProjectRole.STUDENT].id,
        explanation="A valid evidence explanation",
        status=EvidenceSubmissionStatus.SUBMITTED,
    )
    session.add(submission)
    milestone = Milestone(
        project_id=project.id,
        name=f"Milestone {label}",
        status=MilestoneStatus.IN_PROGRESS,
        created_by_user_id=users[ProjectRole.LEADER].id,
    )
    session.add(milestone)
    session.commit()
    return users, project, task, submission, milestone


def _create_submission(session: Session, project, task, submitter: User):
    submission = EvidenceSubmission(
        project_id=project.id,
        task_id=task.id,
        submitted_by_user_id=submitter.id,
        explanation="Another evidence attempt",
    )
    session.add(submission)
    session.commit()
    return submission


@pytest.mark.parametrize(
    ("decision", "feedback", "expected"),
    [
        ("approved", None, None),
        ("approved", "  looks good\n", "looks good"),
        ("changes_requested", "  add detail  ", "add detail"),
        ("rejected", "not sufficient", "not sufficient"),
    ],
)
def test_review_create_schema_normalizes_allowed_feedback(decision, feedback, expected):
    data = EvidenceReviewCreate(decision=decision, feedback=feedback)
    assert data.feedback == expected


@pytest.mark.parametrize(
    "payload",
    [
        {"decision": "approved", "feedback": " \u00a0\t"},
        {"decision": "changes_requested", "feedback": None},
        {"decision": "rejected", "feedback": "x" * 5001},
        {"decision": "invalid"},
        {"decision": "approved", "reviewer_user_id": str(uuid4())},
        {"decision": "approved", "submission_id": str(uuid4())},
        {"decision": "approved", "project_id": str(uuid4())},
        {"decision": "approved", "created_at": datetime.now(UTC).isoformat()},
    ],
)
def test_review_create_schema_rejects_invalid_or_server_controlled_fields(payload):
    with pytest.raises(ValidationError):
        EvidenceReviewCreate.model_validate(payload)


def test_feedback_limit_is_measured_after_trimming():
    exact = "x" * 5000
    assert EvidenceReviewCreate(decision="rejected", feedback=exact).feedback == exact
    assert EvidenceReviewCreate(
        decision="rejected", feedback=f"  {exact}\n"
    ).feedback == exact


def test_review_schema_trimming_matches_phase1_database_whitespace():
    from tests.test_stage5_review_models import PYTHON_STRIP_WHITESPACE_CODEPOINTS

    for codepoint in PYTHON_STRIP_WHITESPACE_CODEPOINTS:
        whitespace = chr(codepoint)
        with pytest.raises(ValidationError):
            EvidenceReviewCreate(decision="approved", feedback=whitespace)
        assert EvidenceReviewCreate(
            decision="approved", feedback=f"left{whitespace}right"
        ).feedback == f"left{whitespace}right"


@pytest.mark.parametrize(
    ("role", "decision", "feedback"),
    [
        (ProjectRole.LEADER, EvidenceReviewDecision.APPROVED, None),
        (ProjectRole.FACULTY_MENTOR, EvidenceReviewDecision.CHANGES_REQUESTED, "clarify"),
        (ProjectRole.LEADER, EvidenceReviewDecision.REJECTED, "not accepted"),
    ],
)
def test_leader_and_mentor_can_create_final_review(session, role, decision, feedback):
    users, project, task, submission, milestone = _review_fixture(session, "create")
    response = create_evidence_review(
        session,
        users[role].id,
        project.id,
        submission.id,
        EvidenceReviewCreate(decision=decision, feedback=feedback),
    )
    assert response.reviewer_user_id == users[role].id
    assert response.decision == decision
    assert response.feedback == feedback
    assert response.created_at.tzinfo is not None
    session.refresh(submission)
    session.refresh(task)
    session.refresh(milestone)
    assert submission.status == EvidenceSubmissionStatus.SUBMITTED
    assert task.status == TaskStatus.TODO
    assert milestone.status == MilestoneStatus.IN_PROGRESS


def test_duplicate_review_returns_conflict_and_history_is_immutable(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "duplicate")
    data = EvidenceReviewCreate(decision="approved")
    first = create_evidence_review(
        session, users[ProjectRole.LEADER].id, project.id, submission.id, data
    )
    with pytest.raises(ConflictError):
        create_evidence_review(
            session,
            users[ProjectRole.FACULTY_MENTOR].id,
            project.id,
            submission.id,
            data,
        )
    history = get_evidence_review_history(
        session, project.id, users[ProjectRole.LEADER].id, submission.id
    )
    assert [review.id for review in history.items] == [first.id]


def test_self_review_is_forbidden_for_leader_or_mentor_submitter(session):
    users, project, task, _submission, _milestone = _review_fixture(session, "self")
    self_submission = _create_submission(
        session, project, task, users[ProjectRole.FACULTY_MENTOR]
    )
    with pytest.raises(ForbiddenError):
        create_evidence_review(
            session,
            users[ProjectRole.FACULTY_MENTOR].id,
            project.id,
            self_submission.id,
            EvidenceReviewCreate(decision="approved"),
        )


def test_student_cannot_review_even_another_members_submission(session):
    users, project, task, _submission, _milestone = _review_fixture(session, "student-denied")
    second = _create_submission(session, project, task, users[ProjectRole.LEADER])
    with pytest.raises(ForbiddenError):
        create_evidence_review(
            session,
            users[ProjectRole.STUDENT].id,
            project.id,
            second.id,
            EvidenceReviewCreate(decision="approved"),
        )


@pytest.mark.parametrize("target", ["missing", "cross_project"])
def test_review_creation_hides_missing_and_cross_project_submissions(session, target):
    users, project, _task, _submission, _milestone = _review_fixture(session, f"hidden-{target}")
    if target == "missing":
        submission_id = uuid4()
    else:
        _other_users, other_project, _other_task, other_submission, _other_milestone = (
            _review_fixture(session, "foreign-review")
        )
        submission_id = other_submission.id
    with pytest.raises(NotFoundError):
        create_evidence_review(
            session,
            users[ProjectRole.LEADER].id,
            project.id,
            submission_id,
            EvidenceReviewCreate(decision="approved"),
        )


def test_inactive_and_former_members_are_denied_with_expected_errors(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "state")
    leader = users[ProjectRole.LEADER]
    leader.is_active = False
    session.add(leader)
    session.commit()
    with pytest.raises(UnauthorizedError):
        get_evidence_review_history(session, project.id, leader.id, submission.id)
    with pytest.raises(UnauthorizedError):
        create_evidence_review(
            session,
            leader.id,
            project.id,
            submission.id,
            EvidenceReviewCreate(decision="approved"),
        )
    leader.is_active = True
    membership = session.exec(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.user_id == users[ProjectRole.FACULTY_MENTOR].id,
        )
    ).one()
    membership.left_at = datetime.now(UTC)
    session.add(membership)
    session.commit()
    with pytest.raises(NotFoundError):
        list_pending_evidence_reviews(
            session, project.id, users[ProjectRole.FACULTY_MENTOR].id
        )
    outsider = User(
        email=f"phase2-outsider-{uuid4()}@example.edu",
        password_hash="not-a-real-password-hash",
    )
    session.add(outsider)
    session.commit()
    with pytest.raises(NotFoundError):
        get_evidence_review_history(session, project.id, outsider.id, submission.id)


def test_archived_project_allows_queue_and_history_reads_but_rejects_review(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "archive")
    project.archived_at = datetime.now(UTC)
    session.add(project)
    session.commit()
    page = list_pending_evidence_reviews(session, project.id, users[ProjectRole.LEADER].id)
    assert page.total == 1 and page.items[0].submission_id == submission.id
    assert get_evidence_review_history(
        session, project.id, users[ProjectRole.LEADER].id, submission.id
    ).items == []
    with pytest.raises(ConflictError):
        create_evidence_review(
            session,
            users[ProjectRole.LEADER].id,
            project.id,
            submission.id,
            EvidenceReviewCreate(decision="approved"),
        )


def test_student_reads_only_own_review_history_after_task_reassignment(session):
    users, project, task, submission, _milestone = _review_fixture(session, "student-history")
    create_evidence_review(
        session,
        users[ProjectRole.FACULTY_MENTOR].id,
        project.id,
        submission.id,
        EvidenceReviewCreate(decision="approved"),
    )
    former_reviewer_membership = session.exec(
        select(Membership).where(
            Membership.project_id == project.id,
            Membership.user_id == users[ProjectRole.FACULTY_MENTOR].id,
        )
    ).one()
    former_reviewer_membership.left_at = datetime.now(UTC)
    session.add(former_reviewer_membership)
    session.commit()
    successor = User(
        email=f"phase2-successor-{uuid4()}@example.edu", password_hash="not-a-real-password-hash"
    )
    session.add(successor)
    session.flush()
    session.add(Membership(project_id=project.id, user_id=successor.id, role=ProjectRole.STUDENT))
    task.assignee_user_id = successor.id
    session.add(task)
    session.commit()
    history = get_evidence_review_history(
        session, project.id, users[ProjectRole.STUDENT].id, submission.id
    )
    assert len(history.items) == 1
    assert history.items[0].reviewer_user_id == users[ProjectRole.FACULTY_MENTOR].id
    with pytest.raises(NotFoundError):
        get_evidence_review_history(
            session, project.id, successor.id, submission.id
        )


def test_pending_queue_filter_pagination_and_independent_attempts(session):
    users, project, task, first, _milestone = _review_fixture(session, "queue")
    second = _create_submission(session, project, task, users[ProjectRole.STUDENT])
    first_page = list_pending_evidence_reviews(
        session, project.id, users[ProjectRole.FACULTY_MENTOR].id, limit=1, offset=0
    )
    second_page = list_pending_evidence_reviews(
        session, project.id, users[ProjectRole.LEADER].id, limit=1, offset=1
    )
    assert first_page.total == 2 and len(first_page.items) == 1
    assert second_page.total == 2 and len(second_page.items) == 1
    assert first_page.items[0].submission_id != second_page.items[0].submission_id
    task_page = list_pending_evidence_reviews(
        session,
        project.id,
        users[ProjectRole.LEADER].id,
        task_id=task.id,
        offset=100,
    )
    assert task_page.total == 2 and task_page.items == []
    empty_task = Task(
        project_id=project.id,
        title="Task with no evidence",
        assignee_user_id=users[ProjectRole.STUDENT].id,
        created_by_user_id=users[ProjectRole.LEADER].id,
    )
    session.add(empty_task)
    session.commit()
    empty_page = list_pending_evidence_reviews(
        session,
        project.id,
        users[ProjectRole.LEADER].id,
        task_id=empty_task.id,
    )
    assert empty_page.total == 0 and empty_page.items == []
    _foreign_users, _foreign_project, foreign_task, _foreign_submission, _foreign_milestone = (
        _review_fixture(session, "foreign-filter")
    )
    with pytest.raises(NotFoundError):
        list_pending_evidence_reviews(
            session,
            project.id,
            users[ProjectRole.LEADER].id,
            task_id=foreign_task.id,
        )
    assert {first.id, second.id} == {
        first_page.items[0].submission_id,
        second_page.items[0].submission_id,
    }


def test_queue_denies_student_and_removes_reviewed_submission(session):
    users, project, _task, submission, _milestone = _review_fixture(session, "queue-auth")
    with pytest.raises(ForbiddenError):
        list_pending_evidence_reviews(session, project.id, users[ProjectRole.STUDENT].id)
    create_evidence_review(
        session,
        users[ProjectRole.FACULTY_MENTOR].id,
        project.id,
        submission.id,
        EvidenceReviewCreate(decision="changes_requested", feedback="Please revise"),
    )
    page = list_pending_evidence_reviews(session, project.id, users[ProjectRole.LEADER].id)
    assert page.total == 0 and page.items == []


def test_pending_queue_does_not_hide_reviewer_owned_submission(session):
    users, project, task, _submission, _milestone = _review_fixture(session, "queue-own")
    own_submission = _create_submission(
        session, project, task, users[ProjectRole.FACULTY_MENTOR]
    )
    page = list_pending_evidence_reviews(
        session, project.id, users[ProjectRole.FACULTY_MENTOR].id
    )
    assert page.total == 2
    assert own_submission.id in {item.submission_id for item in page.items}


def test_review_write_timeout_is_sanitized_and_retryable(session, monkeypatch):
    users, project, _task, submission, _milestone = _review_fixture(session, "timeout")

    def timeout(_session):
        raise LockNotAvailable("private PostgreSQL detail")

    monkeypatch.setattr(services, "configure_evidence_transaction", timeout)
    with pytest.raises(services.EvidenceUnavailableError) as error:
        create_evidence_review(
            session,
            users[ProjectRole.LEADER].id,
            project.id,
            submission.id,
            EvidenceReviewCreate(decision="approved"),
        )
    assert error.value.status_code == 503
    assert "private PostgreSQL detail" not in error.value.detail


def _integrity_error(*, sqlstate=None, constraint_name=None):
    class Diagnostic:
        pass

    class DriverError(Exception):
        pass

    original = DriverError("private database diagnostic")
    original.sqlstate = sqlstate
    original.diag = Diagnostic()
    original.diag.constraint_name = constraint_name
    return IntegrityError("private SQL", {}, original)


def test_review_service_maps_only_actual_duplicate_constraint_to_conflict(session, monkeypatch):
    users, project, _task, submission, _milestone = _review_fixture(session, "unique-classify")
    monkeypatch.setattr(services, "_evidence_review_exists", lambda *_args: False)
    data = EvidenceReviewCreate(decision="approved")

    create_evidence_review(
        session, users[ProjectRole.LEADER].id, project.id, submission.id, data
    )
    with pytest.raises(ConflictError) as error:
        create_evidence_review(
            session, users[ProjectRole.FACULTY_MENTOR].id, project.id, submission.id, data
        )
    assert error.value.status_code == 409
    assert "private" not in error.value.detail.lower()
    assert len(
        session.exec(
            select(EvidenceReview).where(EvidenceReview.submission_id == submission.id)
        ).all()
    ) == 1


@pytest.mark.parametrize(
    "diagnostics",
    [
        {"sqlstate": "23503", "constraint_name": "some_foreign_key"},
        {"sqlstate": "23505", "constraint_name": "another_unique_constraint"},
        {"sqlstate": None, "constraint_name": None},
    ],
)
def test_unexpected_review_integrity_errors_are_sanitized_and_rolled_back(
    session, monkeypatch, diagnostics
):
    users, project, _task, submission, _milestone = _review_fixture(
        session, f"unexpected-integrity-{uuid4()}"
    )
    actor_id = users[ProjectRole.LEADER].id
    project_id = project.id
    submission_id = submission.id

    def fail_flush():
        raise _integrity_error(**diagnostics)

    monkeypatch.setattr(session, "flush", fail_flush)
    with pytest.raises(services.EvidencePersistenceError) as error:
        create_evidence_review(
            session,
            actor_id,
            project_id,
            submission_id,
            EvidenceReviewCreate(decision="approved"),
        )
    assert error.value.status_code == 500
    assert "private" not in error.value.detail.lower()
    monkeypatch.undo()
    assert session.exec(
        select(EvidenceReview).where(EvidenceReview.submission_id == submission_id)
    ).first() is None
    assert session.exec(
        select(EvidenceSubmission.status).where(EvidenceSubmission.id == submission_id)
    ).one() == EvidenceSubmissionStatus.SUBMITTED
    # The session remains usable after service rollback.
    assert session.exec(select(Project.id).where(Project.id == project_id)).one() == project_id


def test_review_unexpected_database_constraint_failure_rolls_back_and_can_retry(session):
    users, project, task, submission, milestone = _review_fixture(session, "rollback-review")
    invalid = EvidenceReviewCreate.model_construct(
        decision=EvidenceReviewDecision.APPROVED, feedback=" \t\n "
    )
    with pytest.raises(services.EvidencePersistenceError) as error:
        create_evidence_review(
            session, users[ProjectRole.LEADER].id, project.id, submission.id, invalid
        )
    assert error.value.status_code == 500
    assert session.exec(
        select(EvidenceReview.id).where(EvidenceReview.submission_id == submission.id)
    ).first() is None
    current_submission = session.get(EvidenceSubmission, submission.id)
    assert current_submission.status == EvidenceSubmissionStatus.SUBMITTED
    assert get_evidence_submission(
        session, project.id, users[ProjectRole.LEADER].id, submission.id
    ).review_status == EvidenceReviewStatus.SUBMITTED
    assert session.get(Task, task.id).status == TaskStatus.TODO
    assert session.get(Milestone, milestone.id).status == MilestoneStatus.IN_PROGRESS

    created = create_evidence_review(
        session,
        users[ProjectRole.LEADER].id,
        project.id,
        submission.id,
        EvidenceReviewCreate(decision="approved"),
    )
    assert created.decision == EvidenceReviewDecision.APPROVED
    assert current_submission.status == EvidenceSubmissionStatus.SUBMITTED


def test_review_response_is_detached_from_later_membership_change(test_engine, session):
    users, project, _task, submission, _milestone = _review_fixture(
        session, "snapshot-membership"
    )
    with Session(test_engine) as reviewer_session:
        response = create_evidence_review(
            reviewer_session,
            users[ProjectRole.FACULTY_MENTOR].id,
            project.id,
            submission.id,
            EvidenceReviewCreate(decision="approved", feedback="Looks complete"),
        )
        original_json = response.model_dump_json()

    # Removing the now-former reviewer is a permitted membership change. The
    # already returned value must remain the committed response snapshot.
    remove_project_member(
        session,
        users[ProjectRole.LEADER].id,
        project.id,
        users[ProjectRole.FACULTY_MENTOR].id,
    )

    statements = []

    def count_sql(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    event.listen(test_engine, "before_cursor_execute", count_sql)
    try:
        serialized_after_session_close = response.model_dump_json()
    finally:
        event.remove(test_engine, "before_cursor_execute", count_sql)
    assert serialized_after_session_close == original_json
    assert statements == []


def _measure_sql(test_engine, operation):
    statements = []

    def count_sql(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    event.listen(test_engine, "before_cursor_execute", count_sql)
    try:
        result = operation()
    finally:
        event.remove(test_engine, "before_cursor_execute", count_sql)
    return result, statements


def test_review_queue_and_evidence_list_batch_attachment_and_review_queries(
    test_engine, session
):
    users, project, task, first, _milestone = _review_fixture(session, "query-count")
    submissions = [first]
    submissions.extend(
        _create_submission(session, project, task, users[ProjectRole.STUDENT])
        for _ in range(3)
    )
    for submission in submissions:
        session.add_all(
            [
                EvidenceFile(
                    submission_id=submission.id,
                    storage_key=uuid4(),
                    original_filename=f"{index}.pdf",
                    media_type="application/pdf",
                    byte_size=12,
                    sha256="a" * 64,
                    scan_status=EvidenceScanStatus.NOT_SCANNED,
                )
                for index in range(2)
            ]
        )
    session.commit()
    project_id = project.id
    task_id = task.id
    leader_id = users[ProjectRole.LEADER].id

    def queue_page(limit):
        with Session(test_engine) as read_session:
            return list_pending_evidence_reviews(
                read_session,
                project_id,
                leader_id,
                limit=limit,
            )

    small_queue, small_queue_sql = _measure_sql(test_engine, lambda: queue_page(1))
    large_queue, large_queue_sql = _measure_sql(test_engine, lambda: queue_page(10))
    assert small_queue.total == large_queue.total == 4
    assert len(small_queue.items[0].files) == 2
    assert all(len(item.files) == 2 for item in large_queue.items)
    assert len(small_queue_sql) == len(large_queue_sql)
    assert sum("EVIDENCE_REVIEWS" in sql.upper() for sql in small_queue_sql) == 1
    assert sum("EVIDENCE_REVIEWS" in sql.upper() for sql in large_queue_sql) == 1
    assert sum("EVIDENCE_FILES" in sql.upper() for sql in small_queue_sql) == 1
    assert sum("EVIDENCE_FILES" in sql.upper() for sql in large_queue_sql) == 1

    def evidence_page(limit):
        with Session(test_engine) as read_session:
            return list_evidence_submissions(
                read_session,
                project_id,
                task_id,
                leader_id,
                limit=limit,
                offset=0,
            )

    small_evidence, small_evidence_sql = _measure_sql(
        test_engine, lambda: evidence_page(1)
    )
    large_evidence, large_evidence_sql = _measure_sql(
        test_engine, lambda: evidence_page(10)
    )
    assert len(small_evidence.items[0].files) == 2
    assert all(len(item.files) == 2 for item in large_evidence.items)
    assert small_evidence.total == large_evidence.total == 4
    assert len(small_evidence_sql) == len(large_evidence_sql)
    assert sum("EVIDENCE_FILES" in sql.upper() for sql in small_evidence_sql) == 1
    assert sum("EVIDENCE_FILES" in sql.upper() for sql in large_evidence_sql) == 1
    # Review decisions are joined into the submission projection, so neither a
    # per-submission lookup nor a per-attachment lookup appears as pages grow.
    assert sum("EVIDENCE_REVIEWS" in sql.upper() for sql in small_evidence_sql) == 1
    assert sum("EVIDENCE_REVIEWS" in sql.upper() for sql in large_evidence_sql) == 1


@pytest.mark.parametrize(
    ("limit", "offset"), [(0, 0), (101, 0), (50, -1)]
)
def test_queue_service_rejects_unbounded_pagination(limit, offset):
    with pytest.raises(ValueError, match="pagination"):
        list_pending_evidence_reviews(
            None, uuid4(), uuid4(), limit=limit, offset=offset
        )


@pytest.mark.parametrize(
    ("decision", "expected"),
    [
        (EvidenceReviewDecision.APPROVED, EvidenceReviewStatus.APPROVED),
        (EvidenceReviewDecision.CHANGES_REQUESTED, EvidenceReviewStatus.CHANGES_REQUESTED),
        (EvidenceReviewDecision.REJECTED, EvidenceReviewStatus.REJECTED),
    ],
)
def test_review_status_is_derived_for_detail_and_list(session, decision, expected):
    users, project, task, submission, _milestone = _review_fixture(session, "projection")
    assert get_evidence_submission(
        session, project.id, users[ProjectRole.LEADER].id, submission.id
    ).review_status == EvidenceReviewStatus.SUBMITTED
    create_evidence_review(
        session,
        users[ProjectRole.LEADER].id,
        project.id,
        submission.id,
        EvidenceReviewCreate(
            decision=decision,
            feedback=None if decision == EvidenceReviewDecision.APPROVED else "Decision feedback",
        ),
    )
    detail = get_evidence_submission(
        session, project.id, users[ProjectRole.LEADER].id, submission.id
    )
    page = list_evidence_submissions(
        session, project.id, task.id, users[ProjectRole.LEADER].id, limit=50, offset=0
    )
    assert detail.status == EvidenceSubmissionStatus.SUBMITTED
    assert detail.review_status == expected
    assert page.total == 1 and page.items[0].review_status == expected
