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

Leaders and Faculty Mentors can read all project submissions and download their files. Students can read only their own submissions; after a task is reassigned, they retain access to their own submission history and attachments while they remain active project members. Former members and non-members lose all evidence access. Reads remain available for archived projects. Submission creation stages and scans files before database locking; the database transaction locks the project first and rechecks the active account, membership, role, task assignment, and archive state. Phase 2.5 implements authenticated account lifecycle endpoints; organization-dependent offboarding and emergency lifecycle operations remain deferred.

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

Stage 4 added no evidence update, delete, or review endpoints. PostgreSQL rejects evidence row updates, deletes, and direct or cascading truncation. Migration downgrades lock both evidence tables before checking history and refuse to remove existing evidence or an initialized storage identity. These controls protect against application-level operations, not a privileged database administrator. Production attachment uploads remain unavailable until a real scanner is configured. The frontend remains unchanged; evidence screens and review workflows are backend capabilities only.

## Stage 5 evidence review and approval

Each evidence submission may receive at most one immutable final review: `approved`, `changes_requested`, or `rejected`. Active project Leaders and Faculty Mentors may review another user's submission; Students cannot create reviews, and self-review is prohibited for every role. Reviewers must be active project members. Inactive accounts and former members cannot use review functionality. Archived projects are read-only: authorized members can view review history and the pending queue, but cannot add reviews or evidence.

Feedback is optional for `approved` and required for `changes_requested` and `rejected`. Supplied feedback is trimmed with Python `str.strip()` semantics and is limited to 5,000 characters after trimming. Review records and historical reviewer UUIDs are immutable. There are no review update or delete operations.

Reviewing a submission never changes its persisted evidence status, task status, or milestone status. Evidence status remains `submitted`; API evidence responses derive `review_status` as `submitted` when no review exists, or the stored decision after review. A resubmission is a new independent evidence record and must pass the normal current assignment, membership, and role checks. A previous decision does not grant permission to submit again. Students may continue reading their own evidence history while active project members; Leaders and Mentors may read project evidence history. Cross-project resources remain hidden.

Stage 5 review endpoints:

- `POST /api/v1/projects/{project_id}/submissions/{submission_id}/reviews` — create the final review; returns HTTP 201.
- `GET /api/v1/projects/{project_id}/submissions/{submission_id}/reviews` — read the submission's zero-or-one review history.
- `GET /api/v1/projects/{project_id}/review-queue` — list pending submissions for active Leaders and Mentors. Optional `task_id` filters by a task in that project; `limit` defaults to 50 and is bounded from 1 to 100; `offset` defaults to 0 and must be nonnegative. Results are ordered oldest first with submission UUID as the tie-breaker.

Review endpoints reuse backend authorization and transaction services. Request bodies cannot set reviewer identity or review status. Review responses contain review metadata and derived status, not storage keys or filesystem paths. Attachments remain private and downloads continue to authorize each request. No frontend review workflow or notifications are included. Account lifecycle endpoints are implemented locally in Phase 2.5; organization lifecycle functionality remains deferred. The development database remains recorded at `0008_evidence_reviews`; the dedicated test database was verified at `0010_security_operators` for Phase 2.3. Phase 2.1, 2.2 and 2.3 are accepted; Phase 2.3 security audit and operator foundations passed independent review and targeted correction confirmation. The accepted Phase 2.3 verification baseline is 388 collected, 383 passed, zero failed and five existing platform-specific skips. The persistent security protocol remains prepared, and production operator commands remain disabled because no approved trusted host authenticator is configured. Do not run destructive test fixtures against the development database. Back up the database, private evidence directory, and matching storage identity marker as one paired set. Production scanner integration and deployment-wide scanner coordination remain outstanding. See the [Stage 5A architecture](docs/architecture/STAGE_5A_ARCHITECTURE.md) for the accepted design and remaining activation gates. No Phase 2.3 CI result is claimed here.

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

Run backend tests and lint with `uv run pytest tests -q` and `uv run ruff check .`. Run only one test process at a time against the shared dedicated test database.

## API routes

- `GET /health`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login` (OAuth2 password form)
- `GET /api/v1/auth/me`
- `POST /api/v1/auth/recovery-requests`
- `POST /api/v1/auth/recovery-redemptions`
- `POST /api/v1/auth/email-claim-requests`
- `POST /api/v1/auth/email-claims`
- `POST /api/v1/auth/email-change-requests`
- `POST /api/v1/auth/email-change-confirmations`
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
- `GET /api/v1/projects/{project_id}/emergency-successor`
- `PUT /api/v1/projects/{project_id}/emergency-successor`
- `DELETE /api/v1/projects/{project_id}/emergency-successor`
- `POST /api/v1/projects/{project_id}/emergency-successor/{designation_id}/accept`
- `POST /api/v1/projects/{project_id}/emergency-successor/{designation_id}/decline`
- `POST /api/v1/projects/{project_id}/emergency-successor/{designation_id}/withdraw`
- `POST /api/v1/auth/emergency-restoration-redemptions`

The backend exposes Stage 1–5 APIs, including evidence review, history, and pending-queue endpoints. Frontend workflows remain unimplemented.

## Stage 5A Phase 2.5 status

Phase 2.5 implementation and mandatory verification are complete locally; targeted independent security re-review passed and administrative closure is authorized. Current backend verification collected 540 tests: 535 passed, 0 failed, and 5 existing platform-specific skips. Lifecycle workflow/schema passed 25; lifecycle concurrency passed 39; lifecycle migrations passed 5; two independent high-risk concurrency/migration repeats passed 44 each. Ruff, Python compilation, guarded Alembic check and `git diff --check` passed. Corrections cover bounded multi-batch cleanup with lease-fenced completion, reactivation audit rollback, anonymization-first address reuse, same-project cleanup/grant and reactivation/membership-cleanup races, and lifecycle route reauthentication abuse-control coverage. An intermediate full run exposed a stale backend-PID capture in the membership-cleanup-first test harness; capture was moved to the authoritative lock boundary, after which the module, both repeats and final full suite passed. This does not explain historical unrelated intermittent failures. Migration `0012_account_lifecycle` adds capability `account_security_v3` and durable cleanup-operation history. Local functionality includes authenticated password change, responsibility-checked deactivation, verified reactivation with a fresh password, irreversible anonymization with stable account UUID, and bounded fenced cleanup. Authentication versions advance on credential/lifecycle changes; lifecycle transitions advance the membership epoch as specified, and ended memberships are not revived. Production email delivery, operator commands and cleanup scheduling remain disabled; the protocol remains prepared. Old-worker draining and fencing remain prerequisites. Organization-dependent controls and emergency holds/restoration are excluded. Earlier scanner, review-snapshot, migration-harness and Stage 4 intermittent observations remain unexplained; the malformed temporary-directory run was invalid and excluded. See `PROJECT_PROGRESS.md` for details and limitations.

## Stage 5A status

Subphases 2.1-2.4 are accepted; Phase 2.4 targeted independent security re-review passed and administrative closure is authorized. Its final backend run collected 471 tests: 466 passed, 0 failed, and the same 5 existing platform-specific skips. Recovery, concurrency and migration modules passed 79 tests; two independent recovery concurrency/migration repeats passed 39 tests each. Ruff, Python compilation, `git diff --check` and guarded Alembic check passed; no new skips, test-only failpoint triggers or isolated recovery schemas remained. The dedicated test database is at `0011_account_recovery`, capability `account_security_v2`, protocol `prepared`. Phase 2.4 adds prepared-compatible registration, fresh-password pending and eligible legacy claims, password recovery, authenticated email change with current-password reauthentication, three purpose-bound tokens with at least 256-bit entropy and 15-minute expiry, digest-only token-table storage, auth-version and identity-generation binding, PostgreSQL rate limiting, key-separated AES-256-GCM encrypted delivery outbox, fenced bounded delivery attempts, mandatory transactional audit, secret-safe validation errors and bounded public-request timing mitigation. Production email delivery and production operator commands remain disabled; no approved production host authenticator, production email keys or provider configuration exists. Delivery is at-least-once, not exactly-once. Under schema 0010, transitional registration/login remain supported and new 2.4 routes fail closed; under 0011, v2 registration fails closed when secure delivery is unavailable. Existing duplicate-registration HTTP 409 behavior remains and can reveal address registration. Generic recovery and claim responses plus bounded timing reduce enumeration signals but do not prove complete timing non-enumeration; database contention and infrastructure latency remain residual signals. Migration upgrade-versus-registration contention was tested in both orders. Existing downgrade tests cover token-writer-first and downgrade-lock-first; they do not directly establish downgrade-versus-v2-registration safety. Old-worker draining and fencing remain mandatory, and no safety claim is made for live unfenced workers. The earlier migration harness hang, review-snapshot failure and two intermittent Stage 4 failures remain unexplained; subsequent tests passed but do not establish their original causes. The development database remains recorded at `0008_evidence_reviews`, without fresh verification; the earlier unguarded database-read target remains unknown. GitHub CI for the Phase 2.4 commit was owner-confirmed green. Phase 2.5 implementation and mandatory verification are complete locally; targeted independent security re-review passed and administrative closure is authorized. Accepted baseline: 540 collected, 535 passed, 0 failed, and 5 existing platform-specific skips. Lifecycle workflow/schema 25, concurrency 39, migrations 5; two independent high-risk concurrency/migration repeats 44 each. The independent review found no unresolved critical, high or medium findings. This does not claim production activation. The commit and push are being performed under this authorization; GitHub CI for the resulting commit remains unverified until its run is inspected.


## Stage 5A Phase 2.6 status

Phase 2.6 implementation is complete locally and remains pending final owner acceptance. The earlier Batch 5 regression was 682 collected, 677 passed, 0 failed, and 5 existing platform-specific skips. A later CR-2 implementation regression was 703 collected, 698 passed, 0 failed, and 5 existing platform-specific skips (exit code 0; 14 minutes 29 seconds). Its preserved output is `C:/Users/user/AppData/Local/Temp/buildtrace-cr2-final-1fd881e245044052bbbc7d91e9f8e226/pytest-backend.log`. CR-3 accepted the source-level review of SEC-REV-01 through SEC-REV-04 and the scanner test-integrity assessment, and fully accepted SEC-REV-05. The first CR-3 attempt had 3 scanner tests pass and 114 database fixture setup errors while PostgreSQL was unavailable; these were not assertion failures or successful verification. After owner-confirmed infrastructure recovery, guarded checks verified the dedicated database at revision `0013_emergency_security`, capability `account_security_v4`, protocol `prepared`, the designation generation column/constraint/history trigger, clean Alembic check, and no leftover migration schemas, failpoint triggers, or other idle transactions. Focused CR-3 selections passed 37 and 54 tests; a scanner/evidence selection had 11 passes, 1 failure, and 2 existing platform-specific skips. `test_scanner_process_deadline_terminates_worker_and_releases_capacity` failed because its follow-up clean scanner did not enter scanner code within the 15-second bound. The failure log and other CR-3 logs are recorded in `PROJECT_PROGRESS.md`. The independent full backend regression was withheld after this focused failure. Migration `0013_emergency_security` provides capability `account_security_v4`; the persistent protocol remains `prepared`.

CR-1 corrected governed operator-case expiry to use fresh database time after locking and introduced governance-first transaction preflight using a rolled-back savepoint, preserving caller-owned root transactions. The reported actual-service migration race matrix covers operator request/approval, custodian bootstrap/change request/change approval, emergency transfer request/execution, and emergency hold, with the 30-test emergency migration suite. CR-2 corrected the demonstrated R-06 audit-construction deepcopy mechanism by moving mapped column definitions to module scope; available evidence supports this mechanism but does not establish the cause of every historical occurrence. Bootstrap expiry test search-path cleanup and scanner test-only timing/synchronization corrections are recorded; production scanner deadlines were not changed. R-01, R-03, R-04, R-05, and R-06 remain historical uncertainties, and passing later runs do not establish every original cause. Earlier guarded Alembic target-resolution and installed-schema mismatch incidents remain recorded alongside their corrections.

Phase 2.6 adds immediate emergency account holds with auth-version fencing and preserved memberships; independent hold review with a fixed 24-hour deadline and no automatic release; one-time dual-authority bootstrap and governed emergency custodians; provider-independent identity and incident-clearance contracts; governed restoration with a 256-bit, digest-only, 15-minute challenge and fresh user-selected password; bounded hold/restoration cleanup; and immutable successor designation, seven-day pending consent, permanent hold-generation invalidation, and governed emergency leadership transfer. Restoration does not automatically issue a JWT or revive suspended operator/custodian authority. Emergency transfer preserves task assignments, closes the held former Leader and nominee episodes, and preserves exactly one structural Leader.

Public Phase 2.6 routes are limited to user redemption of an approved restoration challenge and ordinary project-member successor designation/consent. Hold, review, custodian, restoration administration, and emergency transfer are restricted internal governed operations. Governance operations lock governance first; project operations lock Project before sorted Accounts and memberships. Emergency hold does not enumerate projects or acquire Project locks. Mandatory audit insertion is typed and transactional.

Production delivery, trusted host authentication, operator/custodian commands, production identity-verification and incident-clearance providers, offline authority recovery, cleanup scheduling, and protocol activation remain disabled or unavailable. Old-worker draining and fencing are required before activation. Phase 2.7 has not started. See `PROJECT_PROGRESS.md` for test counts, limitations, and the R-01/R-03/R-04/R-05/R-06 historical uncertainty register.

### Latest Phase 2.6 verification — SCAN-01

The owner-approved SCAN-01 correction waits for the scanner process sentinel against a monotonic deadline and rejects readiness observed at or after that deadline. `Process.start()` remains outside the configured timeout. The post-join liveness check no longer decides whether completion was timely. Bounded termination, quarantine, capacity fencing, result validation, and staged-file lease recovery remain covered. Deterministic deadline regressions and real Windows spawned-process coverage passed.

Final backend regression: 708 collected, 703 passed, 0 failed, and 5 existing platform-specific skips; exit code 0. Ruff, compilation of 72 repository-owned Python files, guarded Alembic current/check, installed-schema inspection, database cleanup, and whitespace checks passed. See `PROJECT_PROGRESS.md` for exact focused counts, skip reasons, preserved logs, and historical scanner evidence. The exact cause of the historical 33.5-second scheduling observation and earlier scanner child-initialization delays remains unknown. CR-3 is pending consolidated independent verification/review and final owner acceptance. Phase 2.6 is not represented as independently accepted, deployed, activated, or production-ready. Production infrastructure remains disabled; the protocol remains prepared, and old-worker draining/fencing are prerequisites. Stage 9 may consider lightweight scanner import reduction and startup-budget semantics; neither is claimed as the SCAN-01 fix.

**LIFE-01 and final implementation verification:** Lifecycle operation timestamps and default cleanup lease scheduling now use PostgreSQL `clock_timestamp()` consistently. A deterministic 25-second application-clock skew test failed before and passed after correction; lifecycle/concurrency/recovery passed 106, emergency cleanup/restoration passed 20, and the final full run passed 704 of 709 with 5 existing skips and exit code 0. This is not yet final targeted independent CR-3 acceptance. The initial independent 708-test failure remains preserved as historical evidence; its full details, correct physical timestamp mapping, logs, guarded database results, and remaining uncertainty are in `PROJECT_PROGRESS.md`. Phase 2.6 remains pending final independent acceptance and owner approval.

**Final targeted independent CR-3 acceptance:** LIFE-01 was independently reviewed; lifecycle/concurrency/recovery passed 106 tests, emergency cleanup/restoration passed 20, and the full backend run passed 704 of 709 with 5 existing platform-specific skips (zero failures, exit code 0; 692.03 seconds pytest, 697.47 seconds wall). Ruff, 72-file in-memory compilation, whitespace checks and guarded Alembic/schema checks passed. The corrected historical row mapping and exact logs are recorded in `PROJECT_PROGRESS.md`. CR-3 is ready for final owner acceptance; Phase 2.6 remains pending that approval. Production delivery, trusted authentication, production scanner configuration and activation remain disabled/unavailable; old-worker drainage and fencing remain prerequisites.

### Final owner acceptance — Stage 5A Phase 2.6

Owner acceptance is granted for all five implementation batches and independent CR-3. Final independent regression: 709 collected, 704 passed, zero failed, and five existing platform-specific skips (692.03 seconds; exit code 0). Phase 2.6 is accepted for prepared-mode development; it is not production activated or deployed. Commit/push execution and GitHub CI verification are pending. Phase 2.7 is next after push and confirmed-green CI. Production delivery, trusted administrative authentication, scanner configuration, activation readiness, and old-worker drainage/fencing remain outstanding or disabled. The persistent protocol remains prepared.

### SCAN-02 bounded collection follow-up

Under explicit owner authorization, exit-status collection now polls at a positive 1 ms interval capped to remaining time on the existing monotonic deadline. It rejects missing or late status and checks the deadline after every wait. No scanner timeout changed. Deterministic SCAN-02 tests and the full storage plus evidence API modules passed: 93 passed, 5 existing platform skips, exit 0. Ruff, Python compilation and diff checks passed. The earlier full Windows regression (711 collected, 706 passed, 5 skips) predates this narrow polling change. Linux runtime is unavailable locally; GitHub Linux CI remains pending. The historical CI child's exact exit state is unknown.

### Backend CI execution budget

The latest Linux backend CI run exceeded 90% progress and ended with exit code 124 at the 240-second wrapper limit. No assertion failure was reported, and the earlier SCAN-02 scanner capacity failure did not recur, but the incomplete run cannot distinguish a slow suite tail from a stall. The 240-second limit originated as a bounded safeguard after an earlier Linux crash-handoff hang; that defect was corrected, while the limit remained. CI now uses a 600-second GNU timeout, TERM then 10-second KILL escalation, a 12-minute backend step and 20-minute job limit. Verbose test progress, top-20 durations and a 60-second faulthandler threshold improve diagnosis. Linux full regression remains pending.
