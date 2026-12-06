"""Add trimmed milestone/task names and milestone archive ordering index.

Revision ID: 0003_stage3_integrity
Revises: 0002_milestones_tasks
"""
from collections.abc import Sequence

from alembic import op

revision: str = "0003_stage3_integrity"
down_revision: str | None = "0002_milestones_tasks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ix_milestones_project_position", table_name="milestones")
    op.create_index(
        "ix_milestones_project_archive_position",
        "milestones",
        ["project_id", "archived_at", "position"],
    )
    op.create_check_constraint(
        "ck_milestones_trimmed_nonempty_name",
        "milestones",
        "length(name) > 0 AND name = btrim(name)",
    )
    op.create_check_constraint(
        "ck_tasks_trimmed_nonempty_title",
        "tasks",
        "length(title) > 0 AND title = btrim(title)",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_tasks_trimmed_nonempty_title", "tasks", type_="check"
    )
    op.drop_constraint(
        "ck_milestones_trimmed_nonempty_name", "milestones", type_="check"
    )
    op.drop_index("ix_milestones_project_archive_position", table_name="milestones")
    op.create_index(
        "ix_milestones_project_position", "milestones", ["project_id", "position"]
    )
