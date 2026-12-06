# BuildTrace

BuildTrace is a project workspace for student teams, project leaders, and faculty mentors. This repository is being built in the stages defined in [`spec.md`](spec.md).

## Stage 1 foundation

- FastAPI backend, PostgreSQL persistence, UUID models, and Alembic migrations.
- Email and password registration, signed bearer tokens, and an authenticated current-user endpoint.
- Project creation that commits the project and its first Leader membership in the same transaction.
- Project list limited to active memberships; former membership rows remain in history.
- React and Vite frontend scaffold.

## Stage 2 project and membership management

- Active project members can view project detail and membership history, including archived project history.
- Only the active project Leader can update or archive projects, add existing active users, change non-Leader roles, remove non-Leader members, and transfer leadership.
- Membership role changes, removals, and leadership transfers close the current membership episode with `left_at`; a new role episode gets a new `joined_at` and membership row.
- Faculty Mentors cannot become Leaders. Leadership moves only to an active Student, in one database transaction.
- Mutations lock the project row and recheck the actor's active Leader membership in the transaction. PostgreSQL constraints remain the final safeguard against duplicate active memberships and multiple Leaders.
- Archived projects remain readable to active members, but normal project and membership mutations are rejected.
- Membership history is visible only to current project members. Former members lose current project access.

Membership episodes do not currently store a separate departure reason. A history reader can see the role and episode timestamps, but cannot distinguish removal, role change, or leadership transfer solely from a reason field.

## Stage 3 milestone and task API

Milestones and tasks are scoped to a project. Dates use ISO `YYYY-MM-DD` values. Milestone lists include archived milestones so they remain available as history. Archiving a milestone preserves its tasks and activity. Archived projects and milestones remain readable to active project members, but cannot be modified.

Only the active project Leader can create or change milestones, create tasks, or update any task field. Faculty Mentors can read every project task and its activity but cannot change tasks. Students can read only their currently assigned tasks and activity, and can update only the status of their own tasks. Former members cannot read current project tasks or task history. Cross-project task and milestone IDs return not found.

Task assignment requires an active Leader or Student membership in the same project. Leaders must reassign every task, including completed tasks, before removing its assignee or changing an assigned Student to Faculty Mentor. New tasks cannot be linked to archived or completed milestones. Existing tasks may be detached from archived milestones. A completed milestone can contain only completed tasks; reopening one of its completed tasks returns the milestone to `in_progress`. Completing tasks does not automatically complete the milestone. Tasks cannot be deleted through the API.

Task listing supports `status`, `assignee_user_id`, `milestone_id`, `priority`, `due_before`, and `due_after` filters. Use `sort_by` (`status`, `assignee`, `milestone`, `priority`, `due_date`, or `created_at`) with `sort_order` (`asc` or `desc`). Task and activity responses use `limit` (default 50, maximum 100) and `offset` (default 0) pagination.

Milestone endpoints:

- `POST /api/v1/projects/{project_id}/milestones`
- `GET /api/v1/projects/{project_id}/milestones`
- `GET /api/v1/projects/{project_id}/milestones/{milestone_id}`
- `PATCH /api/v1/projects/{project_id}/milestones/{milestone_id}`
- `POST /api/v1/projects/{project_id}/milestones/{milestone_id}/archive`

Task endpoints:

- `POST /api/v1/projects/{project_id}/tasks`
- `GET /api/v1/projects/{project_id}/tasks`
- `GET /api/v1/projects/{project_id}/tasks/{task_id}`
- `PATCH /api/v1/projects/{project_id}/tasks/{task_id}`
- `GET /api/v1/projects/{project_id}/tasks/{task_id}/activity`

## Local setup

Requirements: Python 3.12+, `uv`, Node.js 20+, and PostgreSQL.

1. Copy `.env.example` to `.env` and replace the `POSTGRES_PASSWORD` and `JWT_SECRET` placeholders with local values.
2. Start local PostgreSQL with `docker compose up -d postgres`. The init script also creates `buildtrace_test` for tests.
3. Install backend dependencies with `uv sync`.
4. Apply migrations with `uv run alembic upgrade head`.
5. Start the API with `uv run uvicorn backend.app.main:app --reload`.
6. In `frontend`, run `npm install` and `npm run dev`.

Tests require `BUILDTRACE_TEST_DATABASE_URL` to point to `buildtrace@localhost:5433/buildtrace_test`. The test fixture reads the process environment first and falls back to the ignored local `.env` file. It refuses other hosts, ports, roles, or database names and verifies the connected database before applying migrations or truncating test records.

## API routes

- `GET /health`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login` (OAuth2 password form)
- `GET /api/v1/auth/me`
- `POST /api/v1/projects`
- `GET /api/v1/projects`
- `GET /api/v1/projects/{project_id}`
- `PATCH /api/v1/projects/{project_id}`
- `POST /api/v1/projects/{project_id}/archive`
- `GET /api/v1/projects/{project_id}/members`
- `GET /api/v1/projects/{project_id}/memberships/history`
- `POST /api/v1/projects/{project_id}/memberships`
- `PATCH /api/v1/projects/{project_id}/members/{user_id}/role`
- `DELETE /api/v1/projects/{project_id}/members/{user_id}`
- `POST /api/v1/projects/{project_id}/leadership-transfer`

Frontend workflows, evidence, and review workflows arrive in later stages. Stage 3 milestone and task operations are currently exposed through the backend API.
