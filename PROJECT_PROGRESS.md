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

**Status:** Phase 1 database foundation implemented and verified; awaiting review. Not committed or pushed.

**Phase 1 models:** Added Milestone, Task, and append-only TaskActivity records, status/priority/event constraints, date and timezone-aware timestamp fields, same-project composite milestone foreign key, restrictive foreign keys, and query indexes. TaskActivity snapshots use PostgreSQL JSONB and a database trigger prevents update/delete.

**Migrations:** `0002_milestones_tasks` adds the three tables, base constraints, indexes, and append-only trigger. `0003_stage3_integrity` sets milestone ordering index to `(project_id, archived_at, position)` and adds trimmed non-empty name/title constraints. Task activity events preserve old/new field snapshots; the generic `updated` event can represent changes to title, description, priority, due date, status, assignee, and milestone without adding event types. Active membership and role eligibility remain Phase 2 service checks.

**Phase 1 scope exclusions:** Stage 3 routes and business services are not implemented. Frontend work remains scheduled for Stage 6.

**Verification:** Connected PostgreSQL-backed suite: 31 passed, 0 failed, 0 skipped. Includes Stage 1/2 tests, Stage 3 model/integrity tests, connected Alembic metadata check, and isolated-schema migration upgrade/downgrade plus fresh-trigger coverage. Ruff, Python compilation, Alembic check, and `git diff --check` passed. Frontend files were unchanged; frontend checks were not rerun in this phase.

**Commit/push:** Not done; awaiting user review and approval.

**Next phase:** Stage 3 Phase 2 requires separate approval.
