"""Create initial users, projects, and project memberships.

Revision ID: 0001_foundation
Revises:
"""
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_foundation"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_table(
        "projects",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.String(length=5000), nullable=False),
        sa.Column("created_by_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="RESTRICT"),
    )
    op.create_table(
        "memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("left_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "role IN ('leader', 'faculty_mentor', 'student')", name="ck_memberships_valid_role"
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
    )
    op.create_index("ix_memberships_project_id", "memberships", ["project_id"])
    op.create_index("ix_memberships_user_id", "memberships", ["user_id"])
    op.create_index(
        "uq_memberships_active_project_user",
        "memberships",
        ["project_id", "user_id"],
        unique=True,
        postgresql_where=sa.text("left_at IS NULL"),
    )
    op.create_index(
        "uq_memberships_active_project_leader",
        "memberships",
        ["project_id"],
        unique=True,
        postgresql_where=sa.text("left_at IS NULL AND role = 'leader'"),
    )
    op.execute(
        """
        CREATE FUNCTION enforce_active_project_leader() RETURNS trigger AS $$
        DECLARE
            target_project_ids uuid[];
            target_project_id uuid;
            active_leaders integer;
            project_archived boolean;
        BEGIN
            IF TG_TABLE_NAME = 'projects' THEN
                target_project_ids := ARRAY[COALESCE(NEW.id, OLD.id)];
            ELSIF TG_OP = 'UPDATE' AND OLD.project_id IS DISTINCT FROM NEW.project_id THEN
                target_project_ids := ARRAY[OLD.project_id, NEW.project_id];
            ELSE
                target_project_ids := ARRAY[COALESCE(NEW.project_id, OLD.project_id)];
            END IF;
            FOREACH target_project_id IN ARRAY target_project_ids LOOP
                SELECT archived_at IS NOT NULL INTO project_archived
                  FROM projects WHERE id = target_project_id;
                IF FOUND AND NOT project_archived THEN
                    SELECT count(*) INTO active_leaders
                      FROM memberships
                     WHERE project_id = target_project_id
                       AND left_at IS NULL
                       AND role = 'leader';
                    IF active_leaders <> 1 THEN
                        RAISE EXCEPTION
                            'non-archived project % must have exactly one active leader',
                            target_project_id
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
            END LOOP;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;
        CREATE CONSTRAINT TRIGGER ck_project_has_one_active_leader
          AFTER INSERT OR UPDATE OF archived_at ON projects
          DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW EXECUTE FUNCTION enforce_active_project_leader();
        CREATE CONSTRAINT TRIGGER ck_membership_preserves_project_leader
          AFTER INSERT OR UPDATE OR DELETE ON memberships
          DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW EXECUTE FUNCTION enforce_active_project_leader();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER ck_membership_preserves_project_leader ON memberships")
    op.execute("DROP TRIGGER ck_project_has_one_active_leader ON projects")
    op.execute("DROP FUNCTION enforce_active_project_leader()")
    op.drop_index("uq_memberships_active_project_leader", table_name="memberships")
    op.drop_index("uq_memberships_active_project_user", table_name="memberships")
    op.drop_index("ix_memberships_user_id", table_name="memberships")
    op.drop_index("ix_memberships_project_id", table_name="memberships")
    op.drop_table("memberships")
    op.drop_table("projects")
    op.drop_index("ix_users_email", table_name="users")
    op.drop_table("users")
