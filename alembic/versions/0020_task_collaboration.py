"""Add project-bound task collaboration without rewriting existing records."""

from sqlalchemy import text

from alembic import op

revision = "0020_task_collaboration"
down_revision = "0019_project_tenant_integrity"
branch_labels = None
depends_on = None

OLD_GUARD = "'0018_invitation_integrity', '0019_project_tenant_integrity')"
NEW_GUARD = (
    "'0018_invitation_integrity', '0019_project_tenant_integrity', '0020_task_collaboration')"
)


def _replace_protocol_guard(bind, old, new):
    definition = bind.execute(text("""
        SELECT pg_get_functiondef(p.oid)
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname=current_schema()
          AND p.proname='guard_security_protocol_activation' AND p.pronargs=0
    """)).scalar_one()
    if definition.count(old) != 1:
        raise RuntimeError("Unexpected security protocol revision guard")
    bind.exec_driver_sql(definition.replace(old, new, 1))


def _lock(bind):
    bind.exec_driver_sql("SET LOCAL lock_timeout='5s'")
    bind.exec_driver_sql("SET LOCAL statement_timeout='60s'")
    bind.exec_driver_sql(
        "LOCK TABLE platform_security_governance, security_protocol_state, "
        "projects, tasks, task_activities IN ACCESS EXCLUSIVE MODE"
    )


def upgrade():
    bind = op.get_bind()
    _lock(bind)
    _replace_protocol_guard(bind, OLD_GUARD, NEW_GUARD)
    for sql in DDL:
        bind.exec_driver_sql(sql)
    bind.exec_driver_sql("""
        CREATE FUNCTION guard_task_schedule_dates() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            start_day date;
            due_day date;
        BEGIN
            IF TG_TABLE_NAME = 'tasks' THEN
                SELECT start_date INTO start_day FROM task_schedules WHERE task_id = NEW.id;
                due_day := NEW.due_date;
            ELSE
                SELECT due_date INTO due_day FROM tasks
                    WHERE id = NEW.task_id AND project_id = NEW.project_id FOR UPDATE;
                start_day := NEW.start_date;
            END IF;
            IF due_day IS NOT NULL AND start_day IS NOT NULL AND start_day > due_day THEN
                RAISE EXCEPTION 'task start date cannot follow due date' USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER trg_task_schedule_dates BEFORE INSERT OR UPDATE ON task_schedules
            FOR EACH ROW EXECUTE FUNCTION guard_task_schedule_dates();
        CREATE TRIGGER trg_task_due_date_schedule BEFORE UPDATE OF due_date ON tasks
            FOR EACH ROW EXECUTE FUNCTION guard_task_schedule_dates();
    """)


def downgrade():
    bind = op.get_bind()
    _lock(bind)
    bind.exec_driver_sql("LOCK TABLE " + ", ".join(TABLES) + " IN ACCESS EXCLUSIVE MODE")
    for table in TABLES:
        if bind.exec_driver_sql(f"SELECT EXISTS (SELECT 1 FROM {table})").scalar_one():
            raise RuntimeError("Refusing downgrade with task collaboration history")
    if bind.exec_driver_sql(
        "SELECT EXISTS (SELECT 1 FROM task_activities "
        "WHERE new_values ? 'collaboration_action')"
    ).scalar_one():
        raise RuntimeError("Refusing downgrade with task collaboration activity")
    _replace_protocol_guard(bind, NEW_GUARD, OLD_GUARD)
    bind.exec_driver_sql("DROP TRIGGER trg_task_due_date_schedule ON tasks")
    for table in reversed(TABLES):
        op.drop_table(table)
    bind.exec_driver_sql("DROP FUNCTION guard_task_schedule_dates()")

TABLES = (
    "task_schedules", "task_relationships", "task_checklist_items", "task_participants",
    "task_comments", "task_mentions", "task_templates",
)

DDL = (
    """CREATE TABLE task_schedules (
    task_id UUID NOT NULL,
    project_id UUID NOT NULL,
    start_date DATE NOT NULL,
    PRIMARY KEY (task_id),
    CONSTRAINT fk_task_schedules_task_id_project FOREIGN KEY(task_id, project_id) REFERENCES
        tasks (id, project_id) ON DELETE RESTRICT
)""",
    """CREATE TABLE task_relationships (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    related_task_id UUID NOT NULL,
    kind VARCHAR(16) NOT NULL,
    position INTEGER NOT NULL,
    created_by_user_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ended_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT fk_task_relationships_task_id_project FOREIGN KEY(task_id, project_id) REFERENCES
        tasks (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT fk_task_relationships_related_task_id_project FOREIGN KEY(related_task_id,
        project_id) REFERENCES tasks (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT ck_task_relationship_not_self CHECK (task_id <> related_task_id),
    CONSTRAINT ck_task_relationship_kind CHECK (kind IN ('subtask', 'dependency')),
    CONSTRAINT ck_task_relationship_position CHECK (position >= 0 AND (kind = 'subtask' OR
        position = 0)),
    FOREIGN KEY(created_by_user_id) REFERENCES users (id) ON DELETE RESTRICT
)""",
    """CREATE UNIQUE INDEX uq_task_relationship_open ON task_relationships (project_id, kind,
        task_id, related_task_id) WHERE ended_at IS NULL""",
    """CREATE UNIQUE INDEX uq_task_subtask_open_parent ON task_relationships (project_id,
        related_task_id) WHERE ended_at IS NULL AND kind = 'subtask'""",
    """CREATE TABLE task_checklist_items (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    label VARCHAR(240) NOT NULL,
    position INTEGER NOT NULL,
    created_by_user_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    completed_by_user_id UUID,
    completed_at TIMESTAMP WITH TIME ZONE,
    removed_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT fk_task_checklist_items_task_id_project FOREIGN KEY(task_id, project_id)
        REFERENCES tasks (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT ck_task_checklist_position CHECK (position >= 0),
    CONSTRAINT ck_task_checklist_label CHECK (length(btrim(label)) > 0),
    CONSTRAINT ck_task_checklist_completion CHECK ((completed_at IS NULL) =
        (completed_by_user_id IS NULL)),
    FOREIGN KEY(created_by_user_id) REFERENCES users (id) ON DELETE RESTRICT,
    FOREIGN KEY(completed_by_user_id) REFERENCES users (id) ON DELETE RESTRICT
)""",
    """CREATE INDEX ix_task_checklist_order ON task_checklist_items (project_id, task_id,
        position, id)""",
    """CREATE TABLE task_participants (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    membership_id UUID NOT NULL,
    user_id UUID NOT NULL,
    kind VARCHAR(16) NOT NULL,
    created_by_user_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ended_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT fk_task_participants_task_id_project FOREIGN KEY(task_id, project_id) REFERENCES
        tasks (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT fk_task_participants_membership FOREIGN KEY(project_id, membership_id, user_id)
        REFERENCES memberships (project_id, id, user_id) ON DELETE RESTRICT,
    CONSTRAINT ck_task_participant_kind CHECK (kind IN ('collaborator', 'watcher')),
    FOREIGN KEY(created_by_user_id) REFERENCES users (id) ON DELETE RESTRICT
)""",
    """CREATE UNIQUE INDEX uq_task_participant_open ON task_participants (project_id, task_id,
        kind, membership_id) WHERE ended_at IS NULL""",
    """CREATE TABLE task_comments (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    author_user_id UUID NOT NULL,
    author_membership_id UUID NOT NULL,
    body VARCHAR(4000) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    edited_at TIMESTAMP WITH TIME ZONE,
    removed_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT fk_task_comments_task_id_project FOREIGN KEY(task_id, project_id) REFERENCES
        tasks (id, project_id) ON DELETE RESTRICT,
    CONSTRAINT uq_task_comment_scope UNIQUE (id, task_id, project_id),
    CONSTRAINT ck_task_comment_body CHECK (length(btrim(body)) > 0),
    CONSTRAINT fk_task_comment_author_episode FOREIGN KEY
        (project_id, author_membership_id, author_user_id)
        REFERENCES memberships (project_id, id, user_id) ON DELETE RESTRICT
)""",
    """CREATE INDEX ix_task_comment_order ON task_comments (project_id, task_id, created_at, id)""",
    """CREATE TABLE task_mentions (
    comment_id UUID NOT NULL,
    user_id UUID NOT NULL,
    project_id UUID NOT NULL,
    task_id UUID NOT NULL,
    membership_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (comment_id, user_id),
    CONSTRAINT fk_task_mention_comment FOREIGN KEY(comment_id, task_id, project_id) REFERENCES
        task_comments (id, task_id, project_id) ON DELETE RESTRICT,
    CONSTRAINT fk_task_mentions_membership FOREIGN KEY(project_id, membership_id, user_id)
        REFERENCES memberships (project_id, id, user_id) ON DELETE RESTRICT
)""",
    """CREATE TABLE task_templates (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    name VARCHAR(160) NOT NULL,
    blueprint JSONB NOT NULL,
    created_by_user_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    archived_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT ck_task_template_name CHECK (length(btrim(name)) > 0),
    CONSTRAINT ck_task_template_blueprint CHECK (jsonb_typeof(blueprint) = 'object' AND
        octet_length(blueprint::text) <= 65536),
    FOREIGN KEY(project_id) REFERENCES projects (id) ON DELETE RESTRICT,
    FOREIGN KEY(created_by_user_id) REFERENCES users (id) ON DELETE RESTRICT
)""",
    """CREATE INDEX ix_task_template_order ON task_templates (project_id, name, id)""",
)
