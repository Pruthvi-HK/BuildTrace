# BuildTrace development progress

## Stage 1 — Project foundation and memberships

**Status:** Implemented, verified, committed, and pushed.

**Scope:** FastAPI, PostgreSQL, SQLModel/SQLAlchemy, Alembic, React/Vite, local PostgreSQL Compose setup, CI checks, account registration/login, signed bearer-token authentication, project creation with initial Leader membership, and active-member project listing.

**Architecture:** UUID identifiers; Argon2 password hashes; signed short-lived JWTs; project-scoped role enum; PostgreSQL partial unique indexes prevent duplicate active memberships and multiple active Leaders; a deferred PostgreSQL trigger requires exactly one active Leader on every non-archived project. The test fixture fails closed unless `BUILDTRACE_TEST_DATABASE_URL` points to the dedicated `buildtrace_test` database.

**Migration:** `0001_foundation` — users, projects, memberships, role constraint, membership indexes, and deferred Leader invariant triggers. Stage 2 does not require a schema migration; existing `joined_at` and `left_at` columns represent membership role episodes.

**Stage 1 verification:** PostgreSQL-backed tests, full backend tests, Ruff, Python compilation, Alembic checks, frontend lint, and frontend build passed during Stage 1 verification.

**Git:** Commit `4891340` (`feat(stage-1): add project membership foundation`) on `main`, pushed to `origin/main` at `https://github.com/Pruthvi-HK/BuildTrace.git`.

## Stage 2 — Membership management and authorization

**Status:** Implemented, verified, committed, and pushed.

**Scope implemented:** Project detail/update/archive; active member listing and history; adding existing active users; role changes; soft removal; atomic leadership transfer. Active members, including Faculty Mentors and Students, can read project detail and membership history. The active Leader alone can mutate. Former members lose current project access. Archived project detail/history remain readable to active members, while normal mutations are rejected.

**Integrity and transactions:** Every project mutation locks the project row, rechecks active Leader authorization in that transaction, and commits atomically. Existing PostgreSQL partial unique indexes and deferred Leader trigger remain the final integrity safeguards. Leadership transfer closes both current role episodes and creates the successor Leader and outgoing Student episodes in one transaction; a failure rolls the full change back. Faculty Mentors cannot hold project leadership.

**History limitation:** Membership changes are retained as role episodes using `joined_at` and `left_at`. Explicit reasons (removal, role change, or leadership transfer) are not separately recorded in this stage.

**Migration:** None; the current schema already supports Stage 2 records and invariants. SQLModel foreign-key metadata now explicitly matches the existing migration's `ON DELETE RESTRICT` constraints; no database migration was needed.

**API routes added:** `GET`/`PATCH /api/v1/projects/{project_id}`, `POST /api/v1/projects/{project_id}/archive`, `GET /api/v1/projects/{project_id}/members`, `GET /api/v1/projects/{project_id}/memberships/history`, `POST /api/v1/projects/{project_id}/memberships`, `PATCH /api/v1/projects/{project_id}/members/{user_id}/role`, `DELETE /api/v1/projects/{project_id}/members/{user_id}`, and `POST /api/v1/projects/{project_id}/leadership-transfer`.

**Verification:** Authenticated query confirmed `buildtrace@localhost:5433/buildtrace_test`; the connected Alembic revision is `0001_foundation`, and `alembic check` passed with no schema differences. Full PostgreSQL-backed suite: 16 passed, 0 failed, 0 skipped. Ruff, Python compilation, frontend lint, frontend production build, and `git diff --check` passed. Pytest emitted two non-failing dependency/configuration deprecation warnings. Test configuration loads the test URL from the process environment or ignored `.env` and enforces `buildtrace@localhost:5433/buildtrace_test`. No Stage 2 migration is required.

**Git:** Commit `6393fb1` (`Build Stage 2 project and membership management`) on `main`, pushed to `origin/main`.

## Stage 3 — Milestones and task management

**Status:** Phase 1 database foundation committed and pushed. Phase 2 API implementation completed and verified locally; awaiting review. Phase 2 is not committed or pushed.

**Phase 1 models:** Added Milestone, Task, and append-only TaskActivity records, status/priority/event constraints, date and timezone-aware timestamp fields, same-project composite milestone foreign key, restrictive foreign keys, and query indexes. TaskActivity snapshots use PostgreSQL JSONB and a database trigger prevents update/delete.

**Migrations:** `0002_milestones_tasks` adds the three tables, base constraints, indexes, and append-only trigger. `0003_stage3_integrity` sets milestone ordering index to `(project_id, archived_at, position)` and adds trimmed non-empty name/title constraints. Task activity events preserve old/new field snapshots; the generic `updated` event can represent changes to title, description, priority, due date, status, assignee, and milestone without adding event types. Active membership and role eligibility remain Phase 2 service checks.

**Phase 2 API:** Added milestone create/list/read/update/archive and task create/list/read/update/activity endpoints. Leaders manage milestones and all task fields; Faculty Mentors read all project tasks/activity; Students read assigned tasks and update only their own task status. Task lists and activity use bounded pagination. Task assignments require active same-project Leaders or Students. Membership removal and Student-to-Faculty-Mentor role changes are rejected until all assigned tasks, including completed tasks, are reassigned. No task deletion endpoint is provided.

**Consistency and history:** All writes lock the project row first and recheck membership/role in the transaction. Incomplete tasks cannot enter completed milestones. Reopening a completed task in a completed milestone returns that milestone to `in_progress`; task completion does not automatically complete milestones. Task/activity/milestone changes commit atomically, and TaskActivity remains protected by the append-only trigger. Existing schema is sufficient; Phase 2 adds no migration.

**Review fixes:** Phase 2 review found that task and milestone mutation responses refreshed ORM rows after the project lock had been released. Mutation services now flush and capture plain response-schema snapshots while the lock is held, and return them only after commit succeeds. Task-list assignee filters for Leaders and Faculty Mentors now require an active project membership and return 404 for unknown, foreign, or former members. Added regression coverage for post-commit reassignment response ordering, combined task updates and rollback, both reader roles' filters, and concurrent assignment versus Student-to-Faculty-Mentor role changes.

**Verification after review fixes:** On authenticated `buildtrace@localhost:5433/buildtrace_test`, focused regressions: 5 passed, 0 failed, 16 deselected. Full PostgreSQL-backed suite: 60 passed, 0 failed, 0 skipped. Four concurrency tests passed, including response ordering, assignment versus member removal, assignment versus Student-to-Faculty-Mentor role change, and task reopening versus milestone completion. Ruff, Python compilation, connected Alembic `current` (`0003_stage3_integrity`) and `check` (no pending operations), frontend lint/build, and `git diff --check` passed. Frontend source files and migrations were unchanged. Pytest reported seven non-failing dependency/configuration warnings.

**Git:** Phase 1 commit `a9ff826` (Stage 3 milestone and task models) and CI database configuration commit `8fb89e4` are committed and pushed. Phase 2 remains local pending manual review.

**Next phase:** Stage 3 Phase 3 requires separate approval.
