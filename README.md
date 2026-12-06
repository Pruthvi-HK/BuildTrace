# BuildTrace

BuildTrace is a project workspace for student teams, project leaders, and faculty mentors. This repository is being built in the stages defined in [`spec.md`](spec.md).

## Stage 1 foundation

- FastAPI backend, PostgreSQL persistence, UUID models, and Alembic migrations.
- Email and password registration, signed bearer tokens, and an authenticated current-user endpoint.
- Project creation that commits the project and its initial Leader membership in the same transaction.
- Project list limited to active memberships; former membership rows remain in history.
- React and Vite frontend scaffold.

## Local setup

Requirements: Python 3.12+, `uv`, Node.js 20+, and PostgreSQL.

1. Copy `.env.example` to `.env` and replace the `POSTGRES_PASSWORD` and `JWT_SECRET` placeholders with local values.
2. Start local PostgreSQL with `docker compose up -d postgres`. The init script also creates `buildtrace_test` for tests.
3. Install backend dependencies with `uv sync`.
4. Apply migrations with `uv run alembic upgrade head`.
5. Start the API with `uv run uvicorn backend.app.main:app --reload`.
6. In `frontend`, run `npm install` and `npm run dev`.

Tests require `BUILDTRACE_TEST_DATABASE_URL` to point to a dedicated PostgreSQL database whose name includes `test`. The test fixture refuses to run without this setting and a matching server-side database check. The initial migration is applied by the fixture; each test truncates only its verified test database.

## API routes in Stage 1

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login` (OAuth2 password form)
- `GET /api/v1/auth/me`
- `POST /api/v1/projects`
- `GET /api/v1/projects`
- `GET /health`

Frontend workflows, membership administration, milestones, task management, evidence, and review workflows arrive in their later approved stages.
