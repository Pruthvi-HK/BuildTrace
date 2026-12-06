# BuildTrace development progress

## Stage 1 — Project foundation and memberships

**Status:** Implemented; PostgreSQL-backed tests pending local database access.

**Scope implemented:** Empty-repository foundation with FastAPI, SQLModel/SQLAlchemy, Alembic, PostgreSQL, React/Vite, local PostgreSQL Compose setup, and GitHub Actions checks. Added account registration/login and signed bearer-token authentication as the foundation for authorized project actions. Project creation creates the project and its first Leader membership in one transaction. Project listing is limited to active memberships; membership history is retained.

**Architecture decisions:** UUID keys; email/password authentication with Argon2 password hashes and signed short-lived JWTs; project-scoped role enum; PostgreSQL partial unique indexes for one active membership per user and at most one active Leader; deferred PostgreSQL constraint triggers enforce exactly one active Leader for every non-archived project at transaction commit. Test setup requires `BUILDTRACE_TEST_DATABASE_URL` to point to PostgreSQL and checks that the connected database name includes `test` before applying migrations or truncating records.

**Migration:** `0001_foundation` — users, projects, memberships, role constraint, membership indexes, and deferred Leader invariant triggers.

**API routes:** `GET /health`; `POST /api/v1/auth/register`; `POST /api/v1/auth/login`; `GET /api/v1/auth/me`; `POST /api/v1/projects`; `GET /api/v1/projects`.

**Verification:** `python -m compileall -q backend tests alembic` and `uv run ruff check .` passed. Offline Alembic upgrade and downgrade SQL generation passed. Frontend `npm run lint` and `npm run build` passed; `npm install` reported zero vulnerabilities. Pytest correctly failed closed because `BUILDTRACE_TEST_DATABASE_URL` is unset. Docker reports that the host cannot bind a local port in this environment, so live PostgreSQL migration and service tests could not be run here.

**Commit/push:** Not available; the supplied directory is not a Git repository and has no remotes configured.

**Known limitations:** Account recovery, account deactivation/deletion, full frontend authentication/project workflows, membership administration, milestones, tasks, submissions, reviews, notifications, GitHub integration, and deployment hardening are not part of this stage. The static React screen is only the initial shell; its project actions remain disabled until the frontend workflow stage.

**Next stage:** Stage 2 — membership management and authorization. Before implementation, prepare a stage-specific plan covering member add/list/history, role changes, soft removal, atomic leadership transfer, archived project restrictions, active-role authorization dependencies, and corresponding tests.
