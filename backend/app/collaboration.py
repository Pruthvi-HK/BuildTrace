"""Transactional collaboration on the existing project authorization boundary."""

from datetime import timedelta
from uuid import UUID

from sqlalchemy import text
from sqlmodel import Session, select

from backend.app.authorization import AccountAuthorizationFailure, require_account_eligible
from backend.app.collaboration_models import (
    TaskChecklistItem,
    TaskComment,
    TaskMention,
    TaskParticipant,
    TaskRelationship,
    TaskSchedule,
    TaskTemplate,
)
from backend.app.collaboration_schemas import (
    ChecklistItemRead,
    ChecklistUpdate,
    CommentCreate,
    CommentRead,
    ParticipationKind,
    RelatedTask,
    Schedule,
    TaskCollaborationRead,
    TemplateApply,
    TemplateCreate,
    TemplateRead,
)
from backend.app.evidence_db import configure_evidence_transaction
from backend.app.models import (
    Membership,
    OrganizationAuditType,
    OrganizationMembership,
    Project,
    ProjectRole,
    Task,
    TaskActivityType,
    TaskStatus,
    User,
)
from backend.app.project_access import project_membership_tenant_current
from backend.app.schemas import TaskCreate, TaskRead
from backend.app.services import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    _account_authz,
    _add_task_activity,
    _atomic,
    _create_task_locked,
    _database_now,
    _lock_active_member,
    _lock_project,
    _lock_task,
    _organization_project_audit,
    _project_for_active_member,
    _require_eligible_assignee,
    _require_writable,
    _task_response,
)

MAX_ITEMS = 100
MAX_PROJECT_DEPENDENCIES = 5000


def _require_schema(session: Session) -> None:
    configure_evidence_transaction(session)
    revision = session.exec(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    if revision not in {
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
    }:
        raise NotFoundError("Task collaboration is unavailable")


def _find_task(session: Session, project_id: UUID, task_id: UUID) -> Task:
    task = session.exec(
        select(Task).where(Task.project_id == project_id, Task.id == task_id)
    ).first()
    if task is None:
        raise NotFoundError("Task not found")
    return task


def _participation(session: Session, task: Task, expert: Membership, kind: ParticipationKind):
    return session.exec(
        select(TaskParticipant).where(
            TaskParticipant.project_id == task.project_id,
            TaskParticipant.task_id == task.id,
            TaskParticipant.kind == kind,
            TaskParticipant.membership_id == expert.id,
            TaskParticipant.ended_at.is_(None),
        )
    ).first()


def _can_read(session: Session, task: Task, member: Membership) -> bool:
    return (
        member.role != ProjectRole.STUDENT
        or task.assignee_user_id == member.user_id
        or _participation(session, task, member, "collaborator") is not None
    )


def _read_scope(session: Session, project_id: UUID, task_id: UUID, actor: UUID):
    _require_schema(session)
    project, member = _project_for_active_member(session, project_id, actor)
    task = _find_task(session, project_id, task_id)
    if not _can_read(session, task, member):
        raise NotFoundError("Task not found")
    return project, member, task


def _write_scope(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor: UUID,
    *,
    extra: set[UUID] | None = None,
    leader: bool = False,
    checklist: bool = False,
):
    _require_schema(session)
    project = _lock_project(
        session,
        project_id,
        extra,
        task_id=task_id,
        actor_id=actor,
        require_actor_membership=True,
    )
    _account_authz(session, actor)
    member = _lock_active_member(session, project_id, actor)
    task = _lock_task(session, project_id, task_id)
    if not _can_read(session, task, member):
        raise NotFoundError("Task not found")
    _require_writable(project)
    if leader and member.role != ProjectRole.LEADER:
        raise ForbiddenError("Only the project leader may perform this action")
    if checklist and member.role == ProjectRole.FACULTY_MENTOR:
        raise ForbiddenError(
            "Only the leader, assignee or collaborators may change checklist items"
        )
    return project, member, task


def _eligible_member(session: Session, project_id: UUID, user_id: UUID):
    try:
        require_account_eligible(session, user_id)
    except AccountAuthorizationFailure:
        raise NotFoundError("Eligible project member not found") from None
    return _lock_active_member(session, project_id, user_id)


def _event(session: Session, task: Task, actor: UUID, action: str, **details: object) -> None:
    _add_task_activity(
        session,
        task,
        actor,
        TaskActivityType.UPDATED,
        {},
        {"collaboration_action": action, **details},
    )
    project = session.get(Project, task.project_id)
    _organization_project_audit(
        session,
        project,
        actor,
        OrganizationAuditType.PROJECT_CHANGED,
        metadata={"resource_kind": "task", "resource_state": "updated"},
    )


def _items(session: Session, task: Task) -> list[TaskChecklistItem]:
    return list(
        session.exec(
            select(TaskChecklistItem)
            .where(
                TaskChecklistItem.project_id == task.project_id,
                TaskChecklistItem.task_id == task.id,
                TaskChecklistItem.removed_at.is_(None),
            )
            .order_by(TaskChecklistItem.position, TaskChecklistItem.id)
            .limit(MAX_ITEMS + 1)
        ).all()
    )


def _item(session: Session, task: Task, item_id: UUID) -> TaskChecklistItem:
    for item in _items(session, task):
        if item.id == item_id:
            return item
    raise NotFoundError("Checklist item not found")


def _new_item(session: Session, task: Task, actor: UUID, label: str, position: int):
    row = TaskChecklistItem(
        project_id=task.project_id,
        task_id=task.id,
        label=label,
        position=position,
        created_by_user_id=actor,
        created_at=_database_now(session),
    )
    session.add(row)
    return row


def add_checklist_item(session: Session, project: UUID, task_id: UUID, actor: UUID, label: str):
    with _atomic(session):
        _, _, task = _write_scope(session, project, task_id, actor, checklist=True)
        rows = _items(session, task)
        if len(rows) >= MAX_ITEMS:
            raise ConflictError("Checklist item limit reached")
        row = _new_item(session, task, actor, label, rows[-1].position + 1 if rows else 0)
        _event(session, task, actor, "checklist_created", item_id=str(row.id))
        return ChecklistItemRead.model_validate(row, from_attributes=True)


def update_checklist_item(
    session: Session,
    project: UUID,
    task_id: UUID,
    actor: UUID,
    item_id: UUID,
    data: ChecklistUpdate | None,
):
    with _atomic(session):
        _, _, task = _write_scope(session, project, task_id, actor, checklist=True)
        row = _item(session, task, item_id)
        if data is None:
            row.removed_at = _database_now(session)
            _event(session, task, actor, "checklist_removed", item_id=str(row.id))
            return None
        if data.label is None and data.completed is None:
            raise ConflictError("A checklist change is required")
        if data.label is not None and row.label != data.label:
            row.label = data.label
            _event(session, task, actor, "checklist_edited", item_id=str(row.id))
        if data.completed is not None and data.completed != (row.completed_at is not None):
            row.completed_at = _database_now(session) if data.completed else None
            row.completed_by_user_id = actor if data.completed else None
            _event(
                session,
                task,
                actor,
                "checklist_completed" if data.completed else "checklist_reopened",
                item_id=str(row.id),
            )
        return ChecklistItemRead.model_validate(row, from_attributes=True)


def reorder_checklist(session: Session, project: UUID, task_id: UUID, actor: UUID, ids: list[UUID]):
    with _atomic(session):
        _, _, task = _write_scope(session, project, task_id, actor, checklist=True)
        rows = {row.id: row for row in _items(session, task)}
        if set(ids) != rows.keys() or len(ids) != len(rows):
            raise ConflictError("Provide each current checklist item exactly once")
        for position, item_id in enumerate(ids):
            rows[item_id].position = position
        _event(session, task, actor, "checklist_reordered", item_ids=[str(value) for value in ids])
        return [ChecklistItemRead.model_validate(rows[key], from_attributes=True) for key in ids]


def _schedule(session: Session, task: Task) -> TaskSchedule | None:
    return session.exec(
        select(TaskSchedule).where(
            TaskSchedule.project_id == task.project_id, TaskSchedule.task_id == task.id
        )
    ).first()


def update_schedule(session: Session, project: UUID, task_id: UUID, actor: UUID, data: Schedule):
    with _atomic(session):
        _, _, task = _write_scope(session, project, task_id, actor, leader=True)
        row = _schedule(session, task)
        due = data.due_date if "due_date" in data.model_fields_set else task.due_date
        if data.start_date is not None and due is not None and data.start_date > due:
            raise ConflictError("Task start date cannot follow due date")
        # Remove the old start date before changing the due date so the database
        # validates both intermediate statements and the final date pair.
        if row is not None:
            session.delete(row)
            session.flush()
        if task.due_date != due:
            task.due_date = due
            task.updated_at = _database_now(session)
            session.flush()
        if data.start_date is not None:
            session.add(
                TaskSchedule(project_id=project, task_id=task.id, start_date=data.start_date)
            )
        _event(
            session,
            task,
            actor,
            "schedule_changed",
            start_date=data.start_date.isoformat() if data.start_date else None,
            due_date=due.isoformat() if due else None,
        )
        return Schedule(start_date=data.start_date, due_date=due)


def dependency_would_cycle(edges: list[tuple[UUID, UUID]], dependent: UUID, prerequisite: UUID):
    graph: dict[UUID, list[UUID]] = {}
    for source, target in edges:
        graph.setdefault(source, []).append(target)
    pending = [prerequisite]
    seen = set()
    while pending:
        node = pending.pop()
        if node == dependent:
            return True
        if node not in seen:
            seen.add(node)
            pending.extend(graph.get(node, ()))
    return False


def _relationships(session: Session, task: Task, kind: str):
    return list(
        session.exec(
            select(TaskRelationship)
            .where(
                TaskRelationship.project_id == task.project_id,
                TaskRelationship.task_id == task.id,
                TaskRelationship.kind == kind,
                TaskRelationship.ended_at.is_(None),
            )
            .order_by(TaskRelationship.position, TaskRelationship.id)
            .limit(MAX_ITEMS + 1)
        ).all()
    )


def _new_relationship(
    session: Session,
    task: Task,
    other: Task,
    actor: UUID,
    kind: str,
    position: int = 0,
) -> TaskRelationship:
    row = TaskRelationship(
        project_id=task.project_id,
        task_id=task.id,
        related_task_id=other.id,
        kind=kind,
        position=position,
        created_by_user_id=actor,
        created_at=_database_now(session),
    )
    session.add(row)
    _event(session, task, actor, f"{kind}_added", relationship_id=str(row.id))
    return row


def create_subtask(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor: UUID,
    data: TaskCreate,
) -> TaskRead:
    with _atomic(session):
        project, _, parent = _write_scope(
            session, project_id, task_id, actor, extra={data.assignee_user_id}, leader=True
        )
        children = _relationships(session, parent, "subtask")
        if len(children) >= MAX_ITEMS:
            raise ConflictError("Subtask limit reached")
        if (
            session.exec(
                select(TaskRelationship.id).where(
                    TaskRelationship.project_id == project_id,
                    TaskRelationship.related_task_id == parent.id,
                    TaskRelationship.kind == "subtask",
                    TaskRelationship.ended_at.is_(None),
                )
            ).first()
            is not None
        ):
            raise ConflictError("Subtasks cannot have subtasks")
        _require_eligible_assignee(session, project_id, data.assignee_user_id)
        child = _create_task_locked(session, project, actor, data, notify=True)
        _new_relationship(
            session, parent, child, actor, "subtask", children[-1].position + 1 if children else 0
        )
        return _task_response(child)


def add_dependency(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor: UUID,
    prerequisite: UUID,
) -> RelatedTask:
    with _atomic(session):
        _, _, task = _write_scope(session, project_id, task_id, actor, leader=True)
        other = _find_task(session, project_id, prerequisite)
        edges = list(
            session.exec(
                select(TaskRelationship.task_id, TaskRelationship.related_task_id)
                .where(
                    TaskRelationship.project_id == project_id,
                    TaskRelationship.kind == "dependency",
                    TaskRelationship.ended_at.is_(None),
                )
                .limit(MAX_PROJECT_DEPENDENCIES + 1)
            ).all()
        )
        if (task.id, other.id) in edges:
            raise ConflictError("Dependency already exists")
        if (
            len(edges) >= MAX_PROJECT_DEPENDENCIES
            or sum(a == task.id for a, _ in edges) >= MAX_ITEMS
        ):
            raise ConflictError("Dependency limit reached")
        if dependency_would_cycle(edges, task.id, other.id):
            raise ConflictError("Dependency would create a cycle")
        row = _new_relationship(session, task, other, actor, "dependency")
        return _related(row, other)


def remove_relationship(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor: UUID,
    related: UUID,
    kind: str,
) -> None:
    with _atomic(session):
        _, _, task = _write_scope(session, project_id, task_id, actor, leader=True)
        for row in _relationships(session, task, kind):
            if row.related_task_id == related:
                row.ended_at = _database_now(session)
                _event(session, task, actor, f"{kind}_removed", relationship_id=str(row.id))
                return
        raise NotFoundError("Task relationship not found")


def change_participation(
    session: Session,
    project_id: UUID,
    task_id: UUID,
    actor: UUID,
    target: UUID,
    kind: ParticipationKind,
    enabled: bool,
) -> None:
    if kind == "watcher" and target != actor:
        raise ForbiddenError("Watchers manage their own subscriptions")
    with _atomic(session):
        _, member, task = _write_scope(
            session,
            project_id,
            task_id,
            actor,
            extra={target} if enabled else None,
            leader=kind == "collaborator",
        )
        if enabled or target == actor:
            target_member = (
                member if target == actor else _eligible_member(session, project_id, target)
            )
            row = _participation(session, task, target_member, kind)
        else:
            # The leader can end a relationship after the recipient loses membership.
            rows = session.exec(
                select(TaskParticipant).where(
                    TaskParticipant.project_id == project_id,
                    TaskParticipant.task_id == task.id,
                    TaskParticipant.user_id == target,
                    TaskParticipant.kind == kind,
                    TaskParticipant.ended_at.is_(None),
                )
            ).all()
            for stale in rows:
                stale.ended_at = _database_now(session)
                _event(session, task, actor, "collaborator_removed", participation_id=str(stale.id))
            return
        if enabled and row is None:
            self_stale = session.exec(
                select(TaskParticipant)
                .join(Membership, Membership.id == TaskParticipant.membership_id)
                .join(User, User.id == Membership.user_id)
                .outerjoin(
                    OrganizationMembership,
                    OrganizationMembership.id == Membership.organization_membership_id,
                )
                .where(
                    TaskParticipant.project_id == project_id,
                    TaskParticipant.task_id == task.id,
                    TaskParticipant.kind == kind,
                    TaskParticipant.ended_at.is_(None),
                    (Membership.left_at.is_not(None))
                    | (Membership.user_membership_epoch != User.membership_epoch)
                    | (
                        Membership.organization_authorization_generation
                        != OrganizationMembership.authorization_generation
                    ),
                )
                .limit(MAX_ITEMS)
            ).all()
            if self_stale:
                now = _database_now(session)
                for stale in self_stale:
                    stale.ended_at = now
                _event(
                    session,
                    task,
                    actor,
                    "obsolete_participation_ended",
                    participation_ids=[str(stale.id) for stale in self_stale],
                )
            count = session.exec(
                select(TaskParticipant.id)
                .where(
                    TaskParticipant.project_id == project_id,
                    TaskParticipant.task_id == task.id,
                    TaskParticipant.kind == kind,
                    TaskParticipant.ended_at.is_(None),
                )
                .limit(MAX_ITEMS)
            ).all()
            if len(count) >= MAX_ITEMS:
                raise ConflictError("Task participation limit reached")
            row = TaskParticipant(
                project_id=project_id,
                task_id=task.id,
                membership_id=target_member.id,
                user_id=target,
                kind=kind,
                created_by_user_id=actor,
                created_at=_database_now(session),
            )
            session.add(row)
            _event(session, task, actor, f"{kind}_added", participation_id=str(row.id))
        elif not enabled and row is not None:
            row.ended_at = _database_now(session)
            _event(session, task, actor, f"{kind}_removed", participation_id=str(row.id))


def _related(row: TaskRelationship, task: Task) -> RelatedTask:
    return RelatedTask(
        id=row.id, task_id=task.id, title=task.title, status=task.status, position=row.position
    )


def _visible_relationships(session: Session, task: Task, member: Membership, kind: str):
    results = []
    for row in _relationships(session, task, kind):
        related = _find_task(session, task.project_id, row.related_task_id)
        if _can_read(session, related, member):
            results.append(_related(row, related))
    return results


def _current_collaborators(session: Session, project: Project, task: Task) -> list[UUID]:
    rows = session.exec(
        select(Membership)
        .join(TaskParticipant, TaskParticipant.membership_id == Membership.id)
        .join(User, User.id == Membership.user_id)
        .where(
            TaskParticipant.project_id == project.id,
            TaskParticipant.task_id == task.id,
            TaskParticipant.kind == "collaborator",
            TaskParticipant.ended_at.is_(None),
            Membership.left_at.is_(None),
            Membership.user_membership_epoch == User.membership_epoch,
            User.is_active.is_(True),
            User.security_held_at.is_(None),
            User.anonymized_at.is_(None),
            User.email_verification_state.not_in(["pending_claim", "manual_review_required"]),
        )
        .order_by(Membership.user_id)
        .limit(MAX_ITEMS)
    ).all()
    return [
        row.user_id
        for row in rows
        if project_membership_tenant_current(session, project, row.user_id, row)
    ]


def collaboration_detail(session: Session, project_id: UUID, task_id: UUID, actor: UUID):
    project, member, task = _read_scope(session, project_id, task_id, actor)
    items = _items(session, task)
    prerequisites = _visible_relationships(session, task, member, "dependency")
    schedule = _schedule(session, task)
    return TaskCollaborationRead(
        task_id=task.id,
        checklist=[ChecklistItemRead.model_validate(item, from_attributes=True) for item in items],
        checklist_completed=sum(item.completed_at is not None for item in items),
        subtasks=_visible_relationships(session, task, member, "subtask"),
        prerequisites=prerequisites,
        blocked=any(prerequisite.status != TaskStatus.COMPLETED for prerequisite in prerequisites),
        watching=_participation(session, task, member, "watcher") is not None,
        collaborator_user_ids=_current_collaborators(session, project, task),
        schedule=Schedule(
            start_date=schedule.start_date if schedule else None, due_date=task.due_date
        ),
    )


def _comment_response(row: TaskComment, mentions: list[UUID]) -> CommentRead:
    return CommentRead(
        id=row.id,
        author_user_id=row.author_user_id,
        body=row.body if row.removed_at is None else None,
        created_at=row.created_at,
        edited_at=row.edited_at,
        removed_at=row.removed_at,
        mentioned_user_ids=mentions if row.removed_at is None else [],
    )


def list_comments(
    session: Session, project: UUID, task_id: UUID, actor: UUID, limit: int, offset: int
):
    _, _, task = _read_scope(session, project, task_id, actor)
    rows = session.exec(
        select(TaskComment)
        .where(
            TaskComment.project_id == project,
            TaskComment.task_id == task.id,
        )
        .order_by(TaskComment.created_at, TaskComment.id)
        .offset(offset)
        .limit(limit)
    ).all()
    mentions: dict[UUID, list[UUID]] = {}
    if rows:
        for mention in session.exec(
            select(TaskMention)
            .where(
                TaskMention.project_id == project,
                TaskMention.task_id == task.id,
                TaskMention.comment_id.in_([row.id for row in rows]),
            )
            .order_by(TaskMention.user_id)
        ).all():
            mentions.setdefault(mention.comment_id, []).append(mention.user_id)
    return [_comment_response(row, mentions.get(row.id, [])) for row in rows]


def create_comment(
    session: Session, project: UUID, task_id: UUID, actor: UUID, data: CommentCreate
):
    targets = set(data.mention_user_ids)
    with _atomic(session):
        _, member, task = _write_scope(session, project, task_id, actor, extra=targets)
        recipients = []
        for user_id in sorted(targets):
            target = member if actor == user_id else _eligible_member(session, project, user_id)
            if not _can_read(session, task, target):
                raise NotFoundError("Eligible task mention recipient not found")
            recipients.append(target)
        now = _database_now(session)
        row = TaskComment(
            project_id=project,
            task_id=task.id,
            author_user_id=actor,
            author_membership_id=member.id,
            body=data.body,
            created_at=now,
        )
        session.add(row)
        session.flush()
        for target in recipients:
            session.add(
                TaskMention(
                    project_id=project,
                    task_id=task.id,
                    comment_id=row.id,
                    user_id=target.user_id,
                    membership_id=target.id,
                    created_at=now,
                )
            )
        if targets - {actor}:
            from backend.app.notification_catalogue import record_event
            from backend.app.notification_models import NotificationKind

            record_event(
                session,
                NotificationKind.COMMENT_MENTIONED,
                actor,
                project_id=project,
                task_id=task_id,
                comment_id=row.id,
                fanout_pending=True,
            )
        _event(session, task, actor, "comment_created", comment_id=str(row.id))
        return _comment_response(row, [target.user_id for target in recipients])


def change_comment(
    session: Session,
    project: UUID,
    task_id: UUID,
    actor: UUID,
    comment_id: UUID,
    body: str | None,
):
    with _atomic(session):
        _, member, task = _write_scope(session, project, task_id, actor)
        row = session.exec(
            select(TaskComment).where(
                TaskComment.project_id == project,
                TaskComment.task_id == task.id,
                TaskComment.id == comment_id,
                TaskComment.removed_at.is_(None),
            )
        ).first()
        if row is None:
            raise NotFoundError("Comment not found")
        if row.author_membership_id != member.id and not (
            body is None and member.role == ProjectRole.LEADER
        ):
            raise ForbiddenError("Only the author may edit this comment")
        if body is None:
            row.removed_at = _database_now(session)
            _event(session, task, actor, "comment_removed", comment_id=str(row.id))
        else:
            row.body = body
            row.edited_at = _database_now(session)
            _event(session, task, actor, "comment_edited", comment_id=str(row.id))
        mentions = session.exec(
            select(TaskMention.user_id)
            .where(
                TaskMention.project_id == project,
                TaskMention.task_id == task.id,
                TaskMention.comment_id == comment_id,
            )
            .order_by(TaskMention.user_id)
        ).all()
        return _comment_response(row, list(mentions))


def _template_scope(
    session: Session, project_id: UUID, actor: UUID, extra: set[UUID] | None = None
):
    _require_schema(session)
    project = _lock_project(
        session, project_id, extra, actor_id=actor, require_actor_membership=True
    )
    _account_authz(session, actor)
    _require_writable(project)
    if _lock_active_member(session, project_id, actor).role != ProjectRole.LEADER:
        raise ForbiddenError("Only the project leader may manage templates")
    return project


def _template(session: Session, project_id: UUID, template_id: UUID) -> TaskTemplate:
    row = session.exec(
        select(TaskTemplate).where(
            TaskTemplate.project_id == project_id,
            TaskTemplate.id == template_id,
            TaskTemplate.archived_at.is_(None),
        )
    ).first()
    if row is None:
        raise NotFoundError("Task template not found")
    return row


def _template_response(row: TaskTemplate) -> TemplateRead:
    return TemplateRead(id=row.id, name=row.name, **row.blueprint)


def list_templates(session: Session, project: UUID, actor: UUID, limit: int, offset: int):
    _require_schema(session)
    _, membership = _project_for_active_member(session, project, actor)
    if membership.role != ProjectRole.LEADER:
        raise ForbiddenError("Only the project leader may manage templates")
    rows = session.exec(
        select(TaskTemplate)
        .where(
            TaskTemplate.project_id == project,
            TaskTemplate.archived_at.is_(None),
        )
        .order_by(TaskTemplate.name, TaskTemplate.id)
        .offset(offset)
        .limit(limit)
    ).all()
    return [_template_response(row) for row in rows]


def create_template(session: Session, project: UUID, actor: UUID, data: TemplateCreate):
    with _atomic(session):
        tenant_project = _template_scope(session, project, actor)
        row = TaskTemplate(
            project_id=project,
            name=data.name,
            blueprint=data.model_dump(mode="json", exclude={"name"}),
            created_by_user_id=actor,
            created_at=_database_now(session),
        )
        session.add(row)
        _organization_project_audit(
            session,
            tenant_project,
            actor,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "task_template", "resource_state": "created"},
        )
        return _template_response(row)


def archive_template(session: Session, project: UUID, actor: UUID, template_id: UUID):
    with _atomic(session):
        tenant_project = _template_scope(session, project, actor)
        row = _template(session, project, template_id)
        row.archived_at = _database_now(session)
        _organization_project_audit(
            session,
            tenant_project,
            actor,
            OrganizationAuditType.PROJECT_CHANGED,
            metadata={"resource_kind": "task_template", "resource_state": "archived"},
        )


def apply_template(
    session: Session,
    project_id: UUID,
    actor: UUID,
    template_id: UUID,
    data: TemplateApply,
):
    with _atomic(session):
        project = _template_scope(session, project_id, actor, {data.assignee_user_id})
        template = _template_response(_template(session, project_id, template_id))
        _require_eligible_assignee(session, project_id, data.assignee_user_id)
        try:
            due = (
                data.start_date + timedelta(days=template.duration_days)
                if data.start_date is not None and template.duration_days is not None
                else None
            )
        except OverflowError:
            raise ConflictError("Template due date exceeds the supported date range") from None
        parent = None
        for position, entry in enumerate([template, *template.subtasks]):
            task = _create_task_locked(
                session,
                project,
                actor,
                TaskCreate(
                    title=entry.title,
                    description=entry.description,
                    priority=entry.priority,
                    assignee_user_id=data.assignee_user_id,
                    due_date=due,
                ),
                notify=True,
            )
            for item_index, label in enumerate(entry.checklist):
                _new_item(session, task, actor, label, item_index)
            if data.start_date is not None:
                session.add(
                    TaskSchedule(task_id=task.id, project_id=project_id, start_date=data.start_date)
                )
            _event(session, task, actor, "template_applied", template_id=str(template_id))
            if parent is None:
                parent = task
            else:
                _new_relationship(session, parent, task, actor, "subtask", position - 1)
        return _task_response(parent)
