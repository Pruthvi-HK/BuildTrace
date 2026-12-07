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

## Stage 4 evidence submissions and private files

Evidence submissions are immutable records. Every resubmission creates a new record with a trimmed explanation (1–5,000 characters), status `submitted`, and zero or more attachments. Evidence does not change task or milestone status. Assigned Leaders and Students may submit for their tasks, including completed tasks. Faculty Mentors cannot submit. Archived projects are readable but reject new submissions.

Leaders and Faculty Mentors can read all project submissions and download their files. Students can read only their own submissions; after a task is reassigned, they retain access to their own submission history and attachments while they remain active project members. Former members and non-members lose all evidence access. Reads remain available for archived projects. Submission creation stages and scans files before database locking; the database transaction locks the project first and rechecks the active account, membership, role, task assignment, and archive state. Account deactivation and deletion are master-specification requirements that must be checked during later account-lifecycle planning; this phase adds no account-management endpoint.

Uploads accept PDF, PNG, JPG/JPEG, and TXT extensions (case-insensitive). Defaults are 10 MiB per file, 5 files per submission, and 30 MiB combined. Empty files are rejected; text-only submissions are allowed. The multipart parser enforces each file limit and aggregate attachment bytes as chunks arrive, and also bounds file count, explanation size, and total request stream size even when `Content-Length` is missing or inaccurate. Configure the reverse proxy or ingress with a compatible request-body limit as well. File extensions, declared media types, signatures, UTF-8 text, byte counts, and SHA-256 digests are checked server-side. A signature check is not a malware scan.

Private files default to `~/.local/share/buildtrace/evidence`, outside the repository, and can be configured with `EVIDENCE_STORAGE_ROOT`. Storage must be a dedicated private directory outside repository/application paths. Initialization verifies the directory owner before creating its marker/layout or changing modes/ACLs; unrelated nonempty directories are rejected and permissions are never recursively rewritten. The database stores a unique installation identity and the root stores a protected matching marker. After applying migrations, initialize the pair explicitly with `uv run python -m backend.app.evidence_storage_admin`; uploads and recovery fail closed until the database identity and marker match. If initialization persists the database identity but fails before writing the marker, rerun the initializer only against the same new, empty private root. It will complete that pairing; it will not adopt unrelated files or an existing mismatched marker. Recovery holds a shared lock on the immutable identity row throughout cleanup, then takes each per-object lease before its fresh reference check. Ordinary updates, deletes, and truncation of the identity are rejected by migrations `0006_immutable_storage_identity` and `0007_identity_truncate_guard`. Do not copy an evidence directory to another database or point a database at another installation's directory. Back up and restore the database, storage directory, and identity marker as one paired set. A restore must preserve the matching marker; use the explicit initializer only for a new, empty private root. A privileged database administrator or filesystem administrator can bypass these controls and is trusted by this local-storage threat model.

The adapter rejects repository/application/public roots, links and Windows reparse points, avoids overwrites, and applies owner-only permissions to verified BuildTrace storage directories and files (POSIX mode 0700/0600; Windows ACLs for the running account). Its local filesystem threat model trusts the operating-system owner and administrators; a privileged local administrator can change files, permissions, the database, or triggers. Original filenames are sanitized for display. Downloads authorize once at request start, open the verified file, then release database locks before streaming. Every later download request authorizes again. Responses use attachment disposition, `nosniff`, and private/no-store cache headers. Storage keys, filesystem paths, and local storage errors are not returned by the API.

Configuration is in `.env.example`: upload-limit variables, `EVIDENCE_SCANNER_TIMEOUT_SECONDS` (30), `EVIDENCE_DB_LOCK_TIMEOUT_MS` (3,000), `EVIDENCE_DB_STATEMENT_TIMEOUT_MS` (15,000), and `EVIDENCE_SCANNER_MODE`. Evidence transactions set PostgreSQL-local lock and statement deadlines before account, project, membership, identity, or task locks. A lock/statement deadline returns a generic retryable 503 after rollback. The statement deadline must be at least the lock deadline. These settings bound PostgreSQL work only; connection establishment, network stalls, and storage I/O need separate deployment timeout controls. The application default scanner mode is `disabled`; development must explicitly set `APP_ENVIRONMENT=development` and `EVIDENCE_SCANNER_MODE=development_unscanned` to accept attachments without scanning. Such records say `not_scanned`, never malware-free. Production must use `APP_ENVIRONMENT=production`, `EVIDENCE_SCANNER_MODE=configured`, and an operational scanner attached to the application. Each application worker permits at most two scanner child processes, so total capacity is two times the number of workers; production operators must size worker counts accordingly. This is not a deployment-wide limit, and deployment-wide scanner coordination is a Stage 9 architecture item. Each scan has a finite deadline, bounded graceful termination and hard-kill waits, and fail-closed behavior on timeout, failure, or capacity exhaustion. A `.scan.lease` file is created with each staged upload. The scanner process acquires that OS lease before opening the staged file; on Windows it also holds a handle that denies deletion while scanning. Recovery locks the upload lease and then the scan lease before deleting a stale stage. This handoff protects staged bytes if the API worker exits while its scanner child remains alive. Once the scanner exits, recovery can acquire the lease and remove an abandoned stage after the grace period. If the OS cannot confirm scanner termination during a live request, that worker retains its upload lease and capacity slot; inspect the private storage before manual cleanup. Text-only submissions do not need a scanner. No external scanner is included; an operational malware scanner remains mandatory for production attachments.

The database and filesystem cannot commit as one transaction. Upload reception and scanning hold no project row lock. A filesystem upload lease is acquired while staging; scanner startup acquires its own lease before reading, while the upload lease is still held. Recovery uses the order database identity lock, upload lease, then scanner lease. It does not remove a `.part` file unless both OS leases are acquired. In PostgreSQL, the project remains the first row lock for submission writes. Files are promoted before database commit and cleaned up when a known pre-commit operation fails. If the commit result is ambiguous, the API returns an unavailable response and retains promoted bytes rather than guessing; clients should check the submission list before retrying. Process-crash leftovers are recovered after the grace period by running `uv run python -m backend.app.evidence_recovery` with the same `DATABASE_URL` and storage root used for initialization. Recovery holds a shared lock on the database installation-identity row and verifies the matching filesystem marker. For each candidate object it acquires the submission lease, opens a fresh database transaction, checks the key, and deletes only while still holding the lease. The identity lock prevents the database/storage pairing from changing during the sweep; the per-object lease prevents a writer from committing between reference check and deletion. Database verification errors abort recovery without deleting objects. Multiple recovery processes coordinate on the same identity row and file leases. The database identity, root marker, and evidence files must be backed up/restored together. Privileged database/filesystem administrators can bypass these controls; separate production application and migration roles are deferred to Stage 9. A committed operation may have succeeded even when the client received an unavailable response.

Stage 4 endpoints:

- `POST /api/v1/projects/{project_id}/tasks/{task_id}/submissions` (multipart `explanation` and repeated optional `files` fields)
- `GET /api/v1/projects/{project_id}/tasks/{task_id}/submissions` (`limit` default 50/max 100; `offset` default 0)
- `GET /api/v1/projects/{project_id}/submissions/{submission_id}`
- `GET /api/v1/projects/{project_id}/submissions/{submission_id}/files/{file_id}/download`

There are no evidence update, delete, or review endpoints in Stage 4. PostgreSQL rejects evidence row updates, deletes, and direct or cascading truncation. Migration downgrades lock both evidence tables before checking history and refuse to remove existing evidence or an initialized storage identity. These controls protect against application-level operations, not a privileged database administrator. Production attachment uploads remain unavailable until a real scanner is configured. The frontend remains unchanged; evidence screens and review workflows belong to later stages.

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

The backend now exposes Stage 1–4 APIs. Frontend workflows remain outside this phase.
