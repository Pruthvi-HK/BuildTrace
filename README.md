# BuildTrace

## Live portfolio demonstration

[BuildTrace](https://buildtrace-e0w.pages.dev) is deployed as a read-only portfolio demonstration with synthetic academic and corporate projects. Select **Explore the demo** to start a guest session.

Cloudflare Pages serves the React/Vite build via Direct Upload. Its production origin is the sole browser origin allowed by the [Render API](https://buildtrace-api.onrender.com). The FastAPI service runs on Render Free in Virginia from the verified private GHCR image for commit `9d5c039`, pinned to `sha256:248da4c7e2fd0a8c16f02db26598ba3b797d7978ef13fac968ee6e4ff8433841`. Render supplies credentials as native service environment variables. The API uses the dedicated Neon demonstration database through a restricted role and verified TLS.

Hosted acceptance verified guest entry, the academic task register on desktop, the corporate milestone register at mobile width, HTTPS readiness and exact-origin CORS. The API rejects unauthenticated access and guest writes. The deployed HTML and all 14 assets matched the verified build and served the expected MIME types.

Render Free can sleep between visits, so the first guest request may take longer. Provider free-tier quotas apply. Guest session issuance shares a rate limit. Password login, writes, evidence uploads, account delivery, notifications and GitHub integrations are unavailable in the demonstration. The full production profile has separate release gates.

For Pages releases, upload the extracted build folder with `index.html`, `_headers` and `assets/` at its root. Verify the deployed JavaScript and CSS responses before accepting the release.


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

## Stage 5A acceptance

Stage 5B task collaboration passed guarded acceptance at revision `0020_task_collaboration`. The backend ledger recorded 846 passes and five verified platform skips across 851 tests. See the [Stage 5B architecture](docs/architecture/STAGE_5B_ARCHITECTURE.md) for the API, membership rules, and additive migration. The Stage 6 frontend remains separate.

All eight Stage 5A phases have completed local acceptance and independent review. The final guarded backend ledger recorded 836 passes and five verified platform skips across 841 tests. Phase 8 added responsibility-safe organization archival, held-owner containment, and audited organization restore and archive endpoints. The legacy lifecycle endpoint remains available. See [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md) for verification evidence and production prerequisites.

Phase 6 implementation is in progress on additive migration `0019_project_tenant_integrity`. The current work adds explicit tenant-bound project membership provenance, organization/division project associations, and generation-scoped bounded offboarding cleanup. Organization, department, and team roles do not grant project access; linked projects require a current eligible account, both authorization generations, a current organization episode, and explicit project membership. Independent-project behavior remains supported. The temporary blanket denial is being replaced only on schema `0019` with capability `account_security_v4`; linked projects remain denied on older compatibility schemas.

Local Phase 6 acceptance passed on the guarded PostgreSQL database. Transfer-Race passed 5/5, C4 passed 483/483, and the full backend regression passed 833 of 838 collected tests with five verified Windows platform skips. Alembic current and check passed at revision 0019. Production onboarding still requires separate operational approval. See [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md) for evidence and delivery status.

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

### Local account verification

Set LOCAL_ACCOUNT_CLAIM_DELIVERY=true with APP_ENVIRONMENT=development. Use the loopback buildtrace database and localhost Vite origin. Keep any registered keys. For a fresh database, generate independent 32-byte hex values for ACCOUNT_IDENTITY_HMAC_KEY, ACCOUNT_RATE_LIMIT_HMAC_KEY and ACCOUNT_OUTBOX_AEAD_KEY before first use.

From the repository root, start PostgreSQL and use separate PowerShell terminals for the API and frontend:

```powershell
docker compose up -d postgres
uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers --reload
```

```powershell
Set-Location frontend
npm run dev -- --host 127.0.0.1
```

Open [BuildTrace on localhost](http://127.0.0.1:5173) and register. From the repository root in a separate private interactive PowerShell terminal, run:

```powershell
uv run python -m backend.app.local_claim_delivery
```

Enter the displayed code and a password in the account verification form, then sign in. The command delivers one pending claim from the encrypted outbox per invocation. It requires an interactive terminal. Keep the code out of transcripts, application logs and Git.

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

The backend exposes Stage 1–5 APIs, including evidence review, history, and pending-queue endpoints. Phase 6.2 adds real account API integration for sign-in and supported account actions. Start the approved local API on loopback port 8000 and run `npm run dev` from `frontend`. The Vite server proxies `/api/v1/` to that API. Open `/?preview=workspace` for the separate development fixture preview. Session credentials remain in memory, so reloading requires sign-in. See the [frontend architecture](docs/architecture/STAGE_6_FRONTEND.md) for availability, the endpoint map, and guarded verification.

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

### Phase 2.6 closure and Phase 2.7 status

The owner confirms Phase 2.6 accepted and GitHub CI green for `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`; all prior verification history remains recorded. Phase 2.7 is authorized. Implementation has not started: canonical architecture does not specify the activation authority/quorum or classify each unavailable production service as a global activation blocker versus a separately disabled capability. These security-policy decisions must be resolved before defining activation behavior.
### Phase 2.7 — Protocol activation implementation (2026-12-20)

Phase 2.6 is owner-accepted and closed for prepared-mode development. Its accepted independent result remains 709 collected, 704 passed, zero failed, five existing platform-specific skips (692.03 seconds; exit code 0); the owner-confirmed green CI commit remains `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`. Phase 2.7 implementation is underway under the approved Decisions A–G and is not yet independently accepted. The current dedicated test database is the guarded `buildtrace_test` target; development data has not been accessed. The persistent protocol remains prepared outside isolated tests.

The additive migration `0014_protocol_activation` follows 0013 without rewriting migrations 0001–0013. It binds active protocol state to a completed activation case and adds database triggers preventing active-state reversal/deletion and truncation, monotonic protocol/key/capability changes, and downgrade where activation history exists. Empty pre-activation downgrade remains permitted. Activation requires exact revision 0014, capability `account_security_v4`, protocol version 1, prepared state, and the governed case path.

Activation is an internal operation using the existing serialized security-case service; no route, ordinary JWT, environment switch, startup action or CLI override activates it. A current eligible operator requests a case and a second distinct eligible operator approves it. Trusted host authentication is case/payload-bound; authority, account versions, generations, authentication expiry and case expiry are revalidated after governance and relation locks. At execution the service also requires two distinct eligible operator humans, at least three distinct eligible emergency custodian humans with no cross-authority overlap, and a scoped, short-lived trusted readiness attestation. Custodians cannot substitute for operators. One pending activation is serialized; successful replay is rejected and already-active requests return an explicit already-active result. Mandatory request/completion audit and the prepared-to-active update share the caller-owned transaction, so audit failure rolls back approval, case completion and state transition.

The trusted readiness provider is deliberately unavailable by default. Production activation requires trusted evidence for administrative authentication, worker drainage/traffic fencing/reconnection prevention, bounded cleanup scheduling, offline authority recovery, independent identity verification, incident clearance, secure email/key configuration, and account recovery/restoration. The database and service independently verify revision/capability/protocol, current operator/custodian quorum, and the activation audit path. No caller-supplied booleans, configuration-presence checks or fictional providers satisfy readiness. Isolated tests replace only the private adapter. Production activation remains blocked until real trusted adapters and deployment controls exist.

Evidence scanning is a separately disabled capability: production uploads requiring scanning fail closed when a configured scanner is unavailable. `development_unscanned` remains development-only. Optional GitHub, AI and unrelated future capabilities are not global activation requirements.

After activation, loss of a prerequisite does not revert protocol state or alter auth versions, membership epochs, holds, generations or immutable history. Readiness reports `degraded`; affected provider-dependent operations remain fail closed, unaffected emergency protections remain available where safe, and operators must restore the provider or deploy a compatible forward correction. Activation history prevents protocol reset and migration downgrade. Before activation, deployment must stop incompatible workers, drain in-flight operations, fence reconnection and restrict traffic; trusted deployment evidence is required before reopening traffic. Startup validates the database protocol and active schema revision, but cannot control already-running old binaries.

Rollback is forward-only after activation. A rollback to a previously verified application is permissible only when that binary is explicitly compatible with active protocol v1, capability v4, revision 0014 and every persisted security invariant. If no such binary is available, keep traffic fenced and restore a compatible build or apply a forward fix; never reset security state or downgrade 0014 to accommodate an old worker. The migration permits downgrade only while prepared with no activation case/event history. Production activation is not authorized by isolated activation tests.

Focused implementation verification currently covers real PostgreSQL governed activation, negative missing-prerequisite cases, concurrent approval blocking and replay, audit rollback, trusted-adapter outage behavior, fail-closed scanner configuration, startup compatibility, and isolated migration downgrade protections. The complete guarded backend regression and final counts are recorded after execution below. Remaining production prerequisites include trusted deployment/provider integrations, old-worker controls, secure delivery and key configuration, bounded cleanup scheduling, offline authority recovery and independent production acceptance. Phase 3 remains future work after Phase 2.7 independent acceptance.

### Phase 2.7 verification status — 2026-12-20


### Phase 2.7 final guarded verification — 2026-12-20

Static inspection found the Alembic resolver working as designed: the manual `current` command omitted `BUILDTRACE_TEST_DATABASE_URL`, so ordinary application migration settings applied. The output `0008_evidence_reviews` resembles the previously recorded development revision, but the actual connection target is unknown. It was reported read-only, with no migration or mutation reported; neither access nor absence of mutation is asserted beyond available evidence. No development database was contacted during follow-up.

The explicit guarded target `127.0.0.1:5433/buildtrace_test` / `buildtrace` was validated and its connected identity confirmed. Alembic current/check passed at `0014_protocol_activation`; capability is `account_security_v4`, persistent protocol is `prepared`, activation provenance constraints and history/monotonicity triggers are installed, and no activation record exists. Final cleanup found no isolated migration schemas, test failpoint triggers, or other idle transactions.

Final full backend regression: 738 collected, 733 passed, zero failed, five existing platform-specific skips; pytest 917.70 seconds, wrapper 923.15 seconds, exit code 0. Log: `C:\Users\user\AppData\Local\Temp\buildtrace-phase27-final-verified-53477938848b47988ad53d7b0178bb6d\\pytest-backend.log`. Earlier failed full runs remain in `PROJECT_PROGRESS.md` as historical evidence. Phase 2.7 is implemented and awaits consolidated independent acceptance. Production activation is not authorized or claimed: real trusted administrative/provider adapters and deployment controls, including old-worker drainage/fencing, remain prerequisites. Phase 3 remains future work after independent acceptance.

### Phase 2.7 CR-1 corrective checkpoint

Final governed activation now runs through a dedicated fail-closed execution boundary whose restricted database role owns the complete atomic transaction. Actual isolated non-superuser tests verify that ordinary application roles cannot change protocol state or fabricate readiness/activation provenance. Trusted readiness remains deployment- and case-bound with a PostgreSQL-clock 300-second maximum age and validity window. Production executor and readiness infrastructure are not deployed and remain activation blockers.

TEST-01 was traced to temporary-schema observer connections that returned to the pool with session-level `search_path` still set after their schema was dropped. The observers now use scoped reset-before-pool-return cleanup, with a same-backend pool-reuse regression. The final grouped selection passed 224 tests. The final backend run collected 743 tests: 738 passed, zero failed, five existing skips; pytest 1,830.60 seconds, wrapper 1,835.09 seconds, exit 0. The persistent guarded database remains prepared at revision `0014_protocol_activation`, capability `account_security_v4`, with no activation or readiness attestations. Phase 2.7 CR-1 awaits consolidated independent acceptance; no production readiness is claimed. Full evidence is in `PROJECT_PROGRESS.md`.

The earlier independent focused run recorded 313 passed, three failures and four teardown errors; its log shows missing `users`/`evidence_files` relations, but its exact initiating connection was not captured. The corrected grouped run and full regression passed; this does not retroactively establish the cause of every earlier failure.

### Phase 2.7 CR-1 final independent acceptance

ACT-01, ACT-02 and TEST-01 passed consolidated independent review. The exact eight-module selection supplied for reproducing the earlier focused result passed 321 tests, with zero failures or errors, in 485.11 seconds (wrapper 490.92 seconds, exit 0). The verified implementation full regression remains 743 collected, 738 passed, zero failed and five existing platform-specific skips (pytest 1,830.60 seconds, wrapper 1,835.09 seconds, exit 0). Guarded role/schema/cleanup checks and Alembic current/check passed. Phase 2.7 is accepted for prepared-mode development pending green Linux CI; production activation and deployment readiness are not claimed.

### Stage 5A Phase 3 — organization data foundation (2026-12-20)

Stage 5A Phase 2, including Phase 2.7, is officially accepted and closed; the owner confirmed GitHub CI green for commit 207fd4c811264b7ab09402183a6c22302e90cc78. Phase 3 implements the organization and membership schema foundation through additive migration 0015_organization_foundation. The persistent guarded test protocol remains prepared; no production activation or deployment readiness is claimed.

The schema adds academic/corporate organizations, persistent organization membership identities and historical episodes, tenant authorization generations, tenant-bound organization projects, and typed append-only organization audit history. Legacy independent projects remain unassociated and default to academic project type. Roles remain distinct from project roles, and organization administration does not confer private project access. Database uniqueness, ownership, generation, lifecycle, restrictive/composite foreign-key, and audit immutability protections enforce the foundation. No RLS, service/API, department/team/invitation, or cleanup integration is added here.

Detailed implementation, verification, installed migration state, historical incidents and limitations are recorded in PROJECT_PROGRESS.md. Departments, teams and invitations remain Phase 5; organization services are Phase 4; lifecycle/offboarding cleanup integration is Phase 6. Production organization onboarding remains disabled until later tenant authorization and lifecycle work is accepted.

Final Phase 3 guarded verification passed on 2026-12-21: 760 collected, 755 passed, zero failed, and the same five existing Windows-specific skips. Pytest duration was 981.84 seconds; wrapper duration 987.87 seconds; exit code 0. Migration 0015 is installed at head, Alembic current/check passed, and the guarded database remains prepared with no organization or activation history. Ruff, compilation of 80 repository-owned Python files, and whitespace checks passed. Full evidence and the migration-first compatibility limitation are recorded in PROJECT_PROGRESS.md. Phase 3 is implemented and awaits consolidated independent acceptance.

#### Phase 3 CR-1 — temporary organization-project access boundary

An independent review found that existing independent-project membership authorization could expose a database-created organization-associated project. Until Phase 6 supplies complete tenant-aware project authorization, all ordinary project-scoped access to a project with non-null `organization_id` fails closed, regardless of project or organization role. The shared service boundary covers project reads and mutations, milestones, tasks/activity, evidence and review operations, membership management, and emergency successor/transfer operations; project listings filter linked projects in SQL. Account-level lifecycle revocation and mandatory security cleanup remain available. The boundary checks the organization column only for `account_security_v4`, preserving earlier supported schema capability behavior. Phase 6 must replace this temporary denial with complete tenant-aware authorization before organization project access is enabled. Focused verification passed 176 tests. Final full guarded regression passed with 762 collected, 757 passed, zero failed and five existing platform-specific skips (pytest 1024.46 seconds, wrapper 1030.94 seconds, exit 0); the final external log is `C:/Users/user/AppData/Local/Temp/buildtrace-phase3-cr1-final2-jtvlfkvi/pytest-backend.log`; cleanup evidence is in PROJECT_PROGRESS.md.

#### Phase 3 CR-2 governance case timestamp correction

The CR-1 focused run recorded 229 passed and one failed in lifecycle/operator provisioning. A deterministic reproduction moved only the application clock 25 seconds ahead; the database guard rejected a pending-to-completed case update because `resolved_at < created_at`. Default bootstrap, operator provisioning and operator revocation case timestamps now use PostgreSQL `clock_timestamp()` after governance and relevant account/operator locks. Explicit timestamp overrides remain intact. The original run did not preserve the stored `created_at`, so the exact historical clock event remains unknown. Targeted verification passed five tests, including all four lifecycle/operator lock orderings; the reconstructed broader affected selection passed 356 tests. The final guarded backend run passed 763 collected, 758 passed, zero failed and five existing platform-specific skips (pytest 1,108.52 seconds, wrapper 1,112.68 seconds, exit 0). Full evidence and the unavailable exact historical focused command are recorded in `PROJECT_PROGRESS.md`. Phase 3 still awaits final consolidated independent acceptance; no Phase 4 work or Git closure is claimed.

#### Phase 3 CR-2 independent acceptance attempt

The independent consolidated focused selection was interrupted after six visible failure markers at 40% progress. The external log contains no failure identifiers, traceback summary or pytest exit code, so this run is incomplete and is not an acceptance pass. No rerun was performed. Post-interruption guarded cleanup verified revision `0015_organization_foundation`, capability `account_security_v4`, protocol `prepared`, zero isolated schemas, idle transactions, organization/test rows, linked projects or failpoint triggers. Phase 3 remains pending independent acceptance and Git closure.

#### Phase 3 independent verification recovery status

The verbose fail-fast recovery run did not reach a test failure report. It stopped during `test_cleanup_completes_with_small_and_exact_batch_backlogs[17]` after the intended diagnostic budget was exceeded; no assertion result or traceback was captured. The wrapper's blocking output read delayed its timeout check, so the reported elapsed time exceeded its intended bound. No retry was made. Guarded database and process cleanup passed; final independent acceptance remains blocked. Full evidence is in `PROJECT_PROGRESS.md`.

#### Phase 3 bounded verification recovery — targeted fixture failure

The corrected diagnostic runner passed five synthetic exit, timeout, silent-output and owned-process-tree checks. The exact cleanup test then failed during fixture seeding, before cleanup assertions: its deterministic recovery-token UUID `01000000-0000-0000-0000-000000000000` already existed in the guarded PostgreSQL test database. Pytest exited 1 after 6.61 seconds; this was not a timeout. The row was absent after fixture teardown. This establishes a persistent test-data collision but not who created the earlier row. No source changes or further retries were made. Phase 3 acceptance remains blocked; the earlier six failure markers and apparent stall are still unexplained. Full command, logs and guarded cleanup evidence are in `PROJECT_PROGRESS.md`.

#### Phase 3 CR-3 — recovery backlog fixture isolation

The two test-only recovery backlog fixture generators now allocate collision-resistant ordered UUID blocks per invocation instead of reusing one fixed primary-key range. A deterministic regression retains an independently owned record at the legacy first ID, invokes the shared helper twice, and checks ordered, disjoint backlogs plus preserved token/outbox relationships. The regression and both cleanup parameterizations passed, as did the 27-test lifecycle module and a 114-test recovery/lifecycle-concurrency group. The security-operator module hit its bounded 600-second runner cap without a verified pytest summary, and the complete backend regression has not run. Ruff, Python compilation, guarded Alembic current/check and database cleanup passed. Phase 3 acceptance remains pending; the original six failure markers and the prior interrupted run remain unexplained. Detailed logs and runner timing evidence are in `PROJECT_PROGRESS.md`.

#### CR-3 monitor recovery and final verification status

The corrected external monitor uses heartbeat/timing sidecars, Windows Job Object process-tree containment, and separately bounded post-termination guarded diagnostics. Synthetic checks and an independent guarded snapshot passed. The previously last-observed operator concurrency case and both parameters passed; the complete operator module passed 125 tests. The single full backend regression collected 764 tests but had a 6,388-second heartbeat gap after 1,627 seconds. After resumption, the runner enforced its expired 1,800-second deadline and terminated the owned process tree. No pytest failure or final result was captured, and the suite was not repeated. Phase 3 remains pending completed full-regression verification. Historical six markers and the old interrupted selection remain unexplained. Exact evidence is in `PROJECT_PROGRESS.md`.

#### Final Gate E recovery

The authorized controlled detached Windows run completed the full guarded backend regression: 764 collected, 759 passed, zero failed and five existing platform-specific skips; pytest 1,361.83 seconds, wrapper 1,369.569 seconds, exit 0. It used the validated heartbeat runner, direct external log capture, 1,800-second cap and Windows Job Object containment. The prior monitoring gap's cause remains unknown. Guarded migration/state checks, cleanup, Ruff, compilation and whitespace checks passed. Phase 3 is ready for final independent acceptance; this does not attribute the earlier six failure markers or claim production readiness. Full evidence is recorded in `PROJECT_PROGRESS.md`.

#### Final independent acceptance verification status

The consolidated focused selection passed (357 passed, zero failed or skipped; 188 warnings; pytest 953.10 seconds, runner 968.04 seconds, exit 0). However, final guarded cleanup found one leftover `stage5a_lifecycle_<uuid>` schema containing lifecycle/security records. Its exact provenance is unknown and it was preserved without deletion. The persistent database remains prepared at revision 0015 with null activation provenance. Phase 3 acceptance and commit are blocked until this schema is accounted for. See `PROJECT_PROGRESS.md` for full evidence.

#### Final isolated-schema resolution

Read-only investigation tied the remaining schema to the UUID-named lifecycle migration-test schema helper and synthetic test data; its exact originating test is unknown. No cross-schema foreign keys, non-internal external dependencies, or active sessions existed. The exact schema was removed using the helper�s established drop behavior. Post-cleanup guarded checks show no isolated schemas or test artifacts; persistent revision 0015 and prepared protocol state with null activation provenance remain intact. Alembic current/check passed. The full backend and independent focused regressions remain accepted; Phase 3 local acceptance is complete pending green Linux CI. Historical six failure markers and monitor gaps remain unexplained. See `PROJECT_PROGRESS.md` for evidence.

# Phase 4–5 implementation status

The combined Phase 4/5 implementation adds tenant-authorized organization and membership operations, atomic owner transfer, historical department/team membership, and secure invitation creation, cancellation, acceptance and pre-registration claim. Organization authorization checks the current eligible account and membership episode/generation inside the mutation transaction. Organization roles remain separate from project roles; ordinary access to organization-linked projects remains blocked until Phase 6 implements complete tenant-aware project authorization.

Additive migrations 0016–0018 add department/team and invitation foundations, rate-limit scopes, and invitation terminal-state integrity. Downgrades refuse to remove meaningful records. The persistent guarded test database is at `0018_invitation_integrity`, capability `account_security_v4`, protocol `prepared`. Production invitation delivery is unavailable and fails closed pending trusted encrypted delivery infrastructure. The combined batch is awaiting final complete regression and consolidated independent acceptance; it does not claim production readiness.

The first full 772-test integration run exposed migration-head expectation drift and a downgrade lock-order conflict, plus a deterministic invitation cancellation timestamp defect. These were corrected without changing migrations 0001–0015: migrations 0016–0018 now coordinate their downgrade lock set; affected legacy tests assert the new head while preserving explicit historical-revision checks; invitation terminal updates set state and timestamp atomically. The focused migration/concurrency group passed 114 tests and the expanded organization operation module passed 10 tests. One final full regression remains pending.

Final combined regression is blocked by one test failure: `test_custodian_grant_revocation_and_hold_races_fail_closed` (769 passed, 1 failed, 5 existing skips, 271 warnings; exit 1). PostgreSQL rejected a custodian case completion at the existing terminal-transition guard. The request path uses an application-clock default before locks; approval uses PostgreSQL clock time after locks. The test did not preserve the stored creation timestamp, so the exact timestamp mismatch is not directly recorded. This is newly surfaced evidence in previously accepted emergency-security code; owner authorization is required before correcting it. Do not treat the Phase 4/5 batch as complete yet.

Pre-run guarded Alembic current/check passed at 0018 with the protocol prepared. The post-regression guarded database connection timed out, so post-run database cleanup could not be certified. No process remained from the completed pytest invocation; the database service was not restarted.


### Phase 4/5 CR-1 emergency-security timestamp correction (2026-12-23)

The owner-authorized correction addresses the default timestamp in `request_emergency_custodian_change`. Before correction, the function captured `datetime.now(UTC)` before governance and account locks, while approval resolved the case with PostgreSQL `clock_timestamp()` after its locks. The existing `guard_platform_security_case_update()` predicate requires a pending case to become terminal with non-null `resolved_at >= created_at`. The previous failing full run did not preserve the historical row timestamp; no exact historical clock offset is claimed.

The narrow change captures the default request timestamp with PostgreSQL `clock_timestamp()` after governance and account locks. Explicit `now` overrides are preserved. Existing case expiry duration, recipient identity/expiry checks, approval quorum, lock order, audit transaction, hold/revocation behavior and database trigger are unchanged. No migration changed.

A deterministic PostgreSQL regression sets the application clock 25 seconds ahead. It proves the real trigger rejects a case created 25 seconds in the future and leaves it pending after rollback; the default service path then creates a case at database time and completes approval with `resolved_at >= created_at`. Gate A passed (1 test, 2 warnings; pytest 5.28s, wrapper 7.859s). Gate B, the exact previously failing `test_custodian_grant_revocation_and_hold_races_fail_closed`, passed (1 test, 2 warnings; pytest 2.92s, wrapper 4.577s). Gate C passed 297 tests with zero failures/skips (159 warnings; pytest 1,410.74s, wrapper 1,413.291s) across security operators, lifecycle, lifecycle concurrency, emergency migrations, recovery and recovery concurrency. Gate D passed 35 tests with zero failures/skips (22 warnings; pytest 15.07s, wrapper 17.019s) across organization models/migrations/operations and project authorization. Each wrapper exited 0. Logs are external under `%TEMP%` as `buildtrace-phase45-cr1-gateA.log`, `buildtrace-phase45-cr1-gateB-corrected.log`, `buildtrace-phase45-cr1-gateC.log` and `buildtrace-phase45-cr1-gateD.log`.

The one final full backend run collected 776 tests and stopped at the first failure: 714 passed, one failed, five existing platform-specific skips, 228 warnings; pytest duration 17,534.70s (4:52:14), wrapper duration 17,537.753s, wrapper exit 1. The failure was `test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[stale_approval]`: request-time restoration evidence was rejected as `restoration_evidence_stale` before the test reached its intended stale-approval assertion. The configured runner cap was 1,800s, but it reported `timeout=False` after more than 17,500s. The cause of this execution-budget discrepancy is unknown. This execution used an external Python subprocess wrapper with direct log redirection, but did not use the previously validated detached PowerShell/Windows Job Object runner; the configured cap therefore was not demonstrated to be enforced. An initial Gate B wrapper argument bug also launched the broader suite instead of the requested node; that execution ended without a verified pytest result and is excluded from test evidence. The corrected Gate B command then passed. No second full regression was launched, and this result does not establish a separate production defect or establish why the test evidence expired. Complete log: `%TEMP%\buildtrace-phase45-cr1-final-backend.log`.

After the failed run, guarded read-only verification confirmed the actual identity `buildtrace_test` / `buildtrace`, revision `0018_invitation_integrity`, capability `account_security_v4`, protocol `prepared`, and null activation provenance. Platform security cases, organizations, projects and consumed activation attestations were absent. No isolated migration schemas, temporary roles, failpoint/reject triggers, other database sessions or idle transactions were found. Guarded Alembic current/check passed. No repository Python test process remained in the available process listing. Final Ruff passed, in-memory compilation passed for 86 repository-owned Python files, `git diff --check` passed, and separate trailing-whitespace checks passed for all five intended untracked files. The final one-line unused-import removal and two test-line wraps were formatting-only and occurred after the full regression. This correction does not change organization/department/team/invitation functionality, migrations 0016-0018 or the Phase 6 boundary. Production invitation delivery remains fail-closed pending trusted encrypted delivery infrastructure. Phase 6 project authorization and organization-dependent lifecycle integration remain deferred. Independent acceptance is pending a successful final full regression; no production readiness is claimed.


### CR-1 final verification recovery with the validated runner (2026-12-23)

The previously validated runner was recovered from `%TEMP%\buildtrace-diag-runner-v3-20261222\runner.py`; its prior detached PowerShell invocation is preserved in `%TEMP%\buildtrace-phase3-final-independent-20261223\run-focused.ps1`. The runner source enables Windows Job Object kill-on-close containment, independent monotonic monitoring, direct persistent child stdout/stderr logs, heartbeat metadata, bounded process-tree termination and independently bounded guarded database diagnostics. The successful earlier sidecars record Job Object containment and verified exits.

Read-only inspection of the restoration test showed the test-only identity and incident-clearance evidence is generated using the application wall clock and given a 30-minute validity window. The service validates evidence against PostgreSQL `clock_timestamp()` after governance/account/hold/identity lock work. The `stale_approval` setup uses another custodian as the eventual approver, but the prior full run failed before that check at request-time evidence freshness. Its exact evidence timestamps were not preserved; the reason it expired during that run is unknown. No source or test change was made during this recovery.

Under the recovered runner, Gate A collected and passed exactly the requested `test_emergency_restoration_uses_bound_challenge_and_preserves_new_delivery[stale_approval]` (pytest 5.54s; runner 7.794s; 14 heartbeats; maximum monitor gap 0.124s; two warnings; pytest/wrapper exit 0; Job Object enabled). Gate B collected and passed 20 related restoration/freshness/provider-binding tests (pytest 106.44s; runner 113.738s; 207 heartbeats; maximum monitor gap 0.365s; two warnings; zero failures/skips; pytest/wrapper exit 0; Job Object enabled). Logs and metadata are external under `%TEMP%\buildtrace-phase45-cr1-verified-recovery\`. These focused passes do not establish why the earlier full run reached stale evidence.

One final full regression was then started with the recovered runner, the requested pytest command and a 1,800-second cap. It collected 776 tests. The runner metadata records status `timed_out`, wrapper exit 124, no verified pytest exit code, and a 1,524.224-second monitoring gap. It detected the deadline at 1,912.775 monotonic seconds, closed its owned Windows Job Object, confirmed root-process exit, and collected a bounded read-only database snapshot. The last observed node was `test_organization_projects_fail_closed_for_all_members_and_independent_control`; no result or traceback for it was confirmed. This is an execution-monitor interruption, not an assertion failure. Read-only Windows System events establish entry to Modern Standby at 2026-12-23 19:24:04 local time (Kernel-Power event 506, Idle Timeout) and exit at 19:49:55 (event 507, Input Keyboard). The runner last heartbeated at 19:24:31 and resumed deadline handling at 19:49:55, matching the observed gap. This establishes that the system entered and exited standby during the gap; no separate application cause is inferred. No further full regression was launched.

The guarded snapshot and subsequent direct checks reported identity `buildtrace_test` / `buildtrace`, revision `0018_invitation_integrity`, capability `account_security_v4`, prepared protocol and null activation provenance. No platform security cases, organizations, projects or consumed activation attestations remained; no isolated migration schemas, temporary roles, failpoint/reject triggers, other sessions or idle-in-transaction sessions were found. No Python test process remained. Guarded Alembic current/check passed. The persistent test database was not reset or activated.

Final verification remains blocked solely on a complete backend regression with a reliable continuous monitor and verified pytest summary/exit code. The current recovery did not establish a new application defect. The existing Phase 4/5 implementation, CR-1 timestamp correction and earlier successful focused results remain unchanged. No independent acceptance or production readiness is claimed.


### Local regression recovery preparation

The validated runner and its detached PowerShell invocation were recovered. A one-use owner-run script is prepared at `%TEMP%\buildtrace-phase45-cr1-local-full-20261223\run-final-backend.ps1`, with fresh external logs in that directory, guarded database identity/revision/protocol and no-other-session preflight, Docker container health/port checks, a 1,800-second runner budget, Job Object containment, heartbeat sidecar and fail-closed no-overwrite guard. The script was syntax-checked but has not been run; the owner must first prepare the computer for uninterrupted execution. The exact invocation is `powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%TEMP%\buildtrace-phase45-cr1-local-full-20261223\run-final-backend.ps1\"`.

The current guarded database preflight passes at `0018_invitation_integrity`, `account_security_v4`, prepared protocol and null activation provenance, with zero other sessions and no test residue. Docker API inspection from this environment is denied by Docker named-pipe permissions; the owner previously confirmed container health. The prepared script rechecks container health and `127.0.0.1:5433` in the owner's normal PowerShell environment before pytest starts. No new full regression was launched during preparation.


### CR-1 temporary-directory execution recovery (2026-12-23)

The owner-run full-regression attempt used the validated detached runner and ended normally with 64 passed, one setup error, 12 warnings, pytest duration 27.60 seconds, wrapper duration 30.123 seconds, and pytest/runner exit 1. Job Object containment was enabled; 55 heartbeats were recorded with a maximum monitor gap of 0.16 seconds. The setup error was `tests/test_stage4_api.py::test_submission_download_and_task_status_are_unchanged`: Windows denied access to `C:\Users\user\AppData\Local\Temp\pytest-of-user`. No application assertion failed. The complete external evidence remains under `%TEMP%\buildtrace-phase45-cr1-local-full-20261223\`.

The recovered runner was not defective in this attempt. A target-only owner-run PowerShell script is prepared at `%TEMP%\buildtrace-phase45-cr1-target-20261223-r1\run-target.ps1`. It preserves the validated runner and 180-second target cap, checks Docker health and port mapping plus guarded database identity/state, creates a fresh writable empty pytest `--basetemp` outside the repository, and protects all evidence paths from overwrite. Its PowerShell syntax parser check passed. It has not run pytest: Docker health inspection is denied through this Codex session's Docker named-pipe access, so the script must be run in the owner's normal PowerShell environment. It targets exactly `tests/test_stage4_api.py::test_submission_download_and_task_status_are_unchanged`. If it passes, a separate fresh `--basetemp` is required for the one final 776-test regression. No files under `pytest-of-user` were deleted or changed, no ACLs were modified, and no source or migrations were changed.

The earlier long monitoring interruption is attributed to Windows Modern Standby based on matching Kernel-Power sleep/resume events; the restoration test's historical stale-evidence cause remains unknown. The current full regression is blocked by the pytest temporary-directory permission error, not by a demonstrated application failure. Full verification and independent acceptance remain pending.


### Final regression preparation after isolated temp-directory pass (2026-12-23)

Independent inspection of `%TEMP%\buildtrace-phase45-cr1-target-evidence-20261223-r3\target.log` and its `.runner.json` and `wrapper-status.json` confirms exactly one collected node, `tests/test_stage4_api.py::test_submission_download_and_task_status_are_unchanged`; one passed, zero errors; pytest exit 0; runner exit 0; runner status `exited`; and Windows Job Object containment enabled. Pytest took 8.38 seconds; runner elapsed 10.681 seconds with 19 heartbeats and a 0.161-second maximum monitor gap. The logged invocation used a distinct `--basetemp` under `%TEMP%` and the test passed after the owner corrected the evidence-directory conflict and restored the missing base-path declaration.

The python-dotenv warnings identify the repository-root `.env` as malformed: it contains uncommented lines that are not dotenv `KEY=value` assignments, at lines 93, 95, 97, 99, 101, 103, 107, 109, 111, 113, 115, 117, 119, 121, 125, 127, 129, 131, 135, 137, 139, 141, 143, 145 and 147. Values and raw line contents were not printed. The guarded URL still resolves to host `127.0.0.1`, port `5433`, database `buildtrace_test`, role `buildtrace`; `migration_database_url()` resolves to the same URL. The actual connected database identity is `buildtrace_test` / `buildtrace` (server port 5432 inside the container), revision `0018_invitation_integrity`, capability `account_security_v4`, protocol `prepared`, and null activation provenance. Read-only cleanup checks after the target pass found zero other sessions, idle transactions, platform security cases, organizations, organization-linked projects, activation attestations or `stage5a_%` schemas. No Python test process was present. No `.env`, credential, application, test or migration file was modified. The malformed lines explain the warnings but did not alter the guarded target; they remain untouched.

The final owner-run full regression script is prepared at `%TEMP%\buildtrace-phase45-cr1-final-script-20261223-r1\run-final-backend.ps1`. The script, evidence directory and `--basetemp` resolve to three distinct external paths; evidence and base directories are currently absent and will be freshly created and write-tested by the script. PowerShell parsing reports zero syntax errors, and path/compound-condition checks passed. It uses the recovered runner, checks Docker health and port `127.0.0.1:5433`, revalidates the guarded database and absence of other sessions, enables Job Object monitoring, applies the 1,800-second deadline, and protects log, heartbeat, runner output, diagnostic log, metadata and wrapper status from overwrite. It requires 776 collected tests and the expected 771 passed / 5 skipped summary with both exit codes zero. Docker named-pipe inspection remains unavailable in this Codex tool session; the owner-run script performs that check in normal PowerShell before launching pytest. The full regression has not yet been run. The historical stale-evidence failure remains unexplained; earlier Modern Standby evidence remains the established cause of the prior monitoring gap. Independent acceptance remains pending the owner-run final regression.


### Final-run preparation correction

Static execution preparation found that sending a multiline Python preflight through PowerShell `python -c` lost embedded quotes. Before any full test was launched, the owner-run script was changed to call the separate `guarded-preflight.py` helper in the same external script directory. The helper was executed read-only and confirmed matching guarded resolver/database identity, revision `0018_invitation_integrity`, capability `account_security_v4`, prepared state with null activation provenance, and zero other or idle-in-transaction sessions. The final PowerShell script was reparsed with zero syntax errors after this correction. Script and helper remain outside the repository; this correction does not alter application/test behavior or the successful target evidence.


### Scanner failure and configuration integrity investigation (2026-12-23)

The final 776-test run collected all 776 tests and then stopped at `tests/test_stage4_storage.py::test_scanner_rejects_invalid_result_and_unsuccessful_child_exit`: 175 passed, one failed, five existing platform-specific skips, 19 warnings; pytest 235.27 seconds and runner 240.351 seconds; both exits 1; Job Object containment enabled; 437 heartbeats; maximum monitor gap 0.252 seconds. The complete log and sidecars are under `%TEMP%\buildtrace-phase45-cr1-final-evidence-20261223-r1\`. Its traceback shows the intended invalid-result case and forced nonzero-child case completed as expected. The failure was the test's subsequent ordinary `CleanScanner` control call at line 1454, which raised `ScannerUnavailable: Evidence scan timed out` from the process-sentinel wait path at `backend/app/storage.py:355`. Thus the observed timeout was not the post-sentinel exit-status collection path. The child's exact state before timeout was not captured, so child startup/scheduling versus execution delay remains undetermined. This same test passed in preserved CR-3 Gate E logs from 2026-12-22. No production or test source changed.

The wrapper did see the actual `collected 776 items` header. Its collection regex failed because it used `$` against a CRLF log without allowing the carriage return. Its summary regex also expected a passed-first summary, while the actual failure summary begins `1 failed, 175 passed, 5 skipped, 19 warnings`. These are wrapper reporting defects, not collection loss or pytest summary ambiguity. The corrected regexes were exercised against the preserved CRLF header and summary; no acceptance criteria were changed.

Read-only `.env` inspection confirms the ignored repository-root file is 4,627 bytes, last written 2026-12-23 20:07:04, created 2026-12-06 19:03:11, with no Git history because `.env` is ignored. No trustworthy local prior copy or backup was found; `.env.example` is only a template. No source/process attribution is available. The file has no duplicate assignment keys; `BUILDTRACE_TEST_DATABASE_URL` and `JWT_SECRET` each occur once. The guarded URL resolves to `127.0.0.1:5433/buildtrace_test` as `buildtrace`, and `migration_database_url()` matches it. Many uncommented lines are not dotenv assignments (lines 13, 15, 1928, 30, 32, 34, 36, 38, 40, 44, 46, 48, 50, 5256, 58, 60, 62, 64, 66, 68, 70, 74, 76, 7885, 87, 89, 93, 95, 97, 99, 101, 103, 107, 109, 111, 113, 115, 117, 119, 121, 125, 127, 129, 131, 135, 137, 139, 141, 143, 145, 147); raw contents and values were not printed. The required guarded variables remain parseable. Scanner mode and timeout keys are absent, so settings resolve to defaults `disabled` and 30 seconds; no scanner-related process environment overrides were present. The test itself calls `scan_with_deadline(..., timeout_seconds=5)` directly, and the test fixture only establishes guarded database, app and test crypto environment values. The malformed lines explain the dotenv warnings but do not establish a scanner configuration change. `.env` was not modified.

Post-run guarded verification confirmed `buildtrace_test` / role `buildtrace`, revision `0018_invitation_integrity`, capability `account_security_v4`, prepared protocol and null activation provenance. There were zero other database sessions, idle transactions, platform security cases, organizations, organization-linked projects, protocol activation attestations or `stage5a_%` schemas. `Get-Process` found no Python process; CIM command-line enumeration was denied by the environment. Docker health inspection is also unavailable through this session's Docker pipe.

Exactly one scanner-test owner-run script is prepared at `%TEMP%\buildtrace-phase45-cr1-scanner-target-script-20261223-r1\run-scanner-target.ps1`, with the read-only guarded preflight helper in that directory. It uses a fresh external evidence directory and separate fresh writable `--basetemp`, the validated Job Object runner with a 180-second cap, complete traceback/heartbeat capture and overwrite checks. All 14 `Test-Path` expressions are parenthesized; resolved paths are distinct and outside the repository; PowerShell parsing passed. The script checks Docker health and guarded state before the single authorized test. It has not run because Docker pipe access is unavailable in this execution environment. No broader scanner selection or full regression was launched. A practical Linux alternative is a fresh disposable CI job using an exact source commit/archive, a newly created `buildtrace_test` PostgreSQL service migrated to `0018_invitation_integrity`, sanitized test-only configuration, full Linux regression with archived logs, while retaining the Windows scanner test separately; no such environment was provisioned or run and no push was made. Earlier stale-evidence failure and its cause remain unresolved.


### Scanner-target evidence accepted; wrapper matcher defect isolated (2026-12-23)

The owner-run scanner-target evidence under `%TEMP%\buildtrace-phase45-cr1-scanner-target-evidence-20261223-r1\` contains `collecting ... collected 1 item`, the exact `tests/test_stage4_storage.py::test_scanner_rejects_invalid_result_and_unsuccessful_child_exit` identifier, and its `PASSED [100%]` result. The final pytest summary is one passed, zero failures/errors, one warning, duration 9.22 seconds. Runner metadata records pytest and wrapper exit 0, status `exited`, Windows Job Object enabled, 12.479 seconds elapsed, 22 heartbeats, and a 0.161-second maximum monitor-loop gap. The heartbeat sidecar spans monotonic elapsed 0.54412.198 seconds with 22 sequential records and no long interruption. The owner wrapper's `onePassed=True` was correct; `oneCollected=False` came from a regex that anchored directly on `collected`, while this pytest emitted the prefix `collecting ... `. The earlier full-log matcher additionally failed to account for CRLF. Corrected matchers were verified against the actual saved target and full-run logs and synthetic singular/plural, prefixed/unprefixed, LF/CRLF, success/failure/error cases; malformed plurals and wrong expected counts are rejected. No pytest was rerun to fix reporting.

Post-target read-only guarded checks again confirmed `buildtrace_test` / `buildtrace`, revision `0018_invitation_integrity`, capability `account_security_v4`, prepared protocol and null activation provenance; there were zero other sessions or idle transactions. `Get-Process` found no Python processes. The exact targeted test is accepted as passed despite the wrapper reporting defect.

The latest failed full regression's scanner timeout remains a separate observation: the intended invalid-result and unsuccessful-child cases passed, but the test's third ordinary clean-control call timed out waiting for its process sentinel. No child milestone/state was captured, and no startup-versus-execution cause is established. The same test passed in preserved earlier Windows Gate E logs. A narrowly related next gate proposed for owner approval is the Windows scanner-focused subset from `tests/test_stage4_storage.py` (scanner configuration, invalid result/unsuccessful exit, capacity, deadline, timeout termination and recovery tests) using the validated runner and fresh `--basetemp`; no such selection has yet been run. No full regression was repeated.

Configuration integrity findings remain: the ignored repository `.env` has 75 uncommented, malformed non-assignment lines; no duplicate keys; the guarded URL and JWT key each occur once; scanner settings are absent and resolve to defaults. No trustworthy prior copy or local history was found, so the origin of the file's 20:07 modification is unknown. Values/raw contents were not printed and `.env` remains unchanged. A separate repair should first preserve a protected owner-controlled copy, then review only malformed bare lines, retain all valid assignments, validate key counts/guarded target and compare parsed non-secret settings before atomic replacement; it requires separate authorization and must not be done as part of test recovery.

A practical isolated Linux acceptance proposal is to use an owner-approved disposable branch/source archive whose manifest hashes the exact current worktree files (tracked changes plus all intended untracked files, excluding `.env`, `.vscode` and external artifacts); start a fresh PostgreSQL test service with disposable storage and test-only credentials; validate identity `buildtrace_test` on the CI-local port; migrate to `0018_invitation_integrity`; run the full backend suite with preserved logs and exact summary/exit code; destroy only that disposable service/volume after evidence is retained. Keep Windows-specific scanner/process tests as a separate Windows job. No Linux environment, database, branch or push was provisioned or created. Independent acceptance and the proposed next gate remain pending owner approval.


### Approved Windows scanner-focused verification gate (2026-12-23)

The owner accepted the exact scanner-target result: one collected, one passed, zero failures/errors, pytest and runner exit 0, pytest 9.22 seconds, runner 12.479 seconds, Job Object enabled. No rerun was performed to correct the prior wrapper. The wrapper issue was its collector pattern: pytest 8.4.2 emitted `collecting ... collected 1 item`; the previous pattern was anchored to `collected`. The full-run pattern also needed CRLF handling and support for pytest's `failed, passed, skipped, warnings` summary order. Corrected matchers were validated against saved output and synthetic LF/CRLF, prefix/no-prefix, singular/plural, pass/failure/error cases; wrong count and noun agreement are rejected.

The approved next Windows gate selects all 17 test functions in `tests/test_stage4_storage.py` whose node names contain `scanner` (no parameterizations): `test_reaped_scanner_does_not_signal_stale_process_group`, `test_scanner_lease_survives_abrupt_api_worker_exit`, `test_scanner_lease_survives_abrupt_api_worker_exit_windows`, `test_scanner_hard_kills_sigterm_ignoring_child_with_bounded_cleanup`, `test_scanner_configuration_fails_closed_and_development_is_explicit`, `test_scanner_settings_require_explicit_valid_environment_and_opt_in`, `test_scanner_wait_rejects_sentinel_observed_at_or_after_deadline`, `test_scanner_wait_accepts_only_a_timely_sentinel`, `test_scanner_wait_rejects_empty_wait_result`, `test_scanner_collects_posix_exit_status_within_original_deadline`, `test_scanner_collects_immediate_exit_status_without_waiting`, `test_scanner_rejects_exit_status_collected_at_deadline`, `test_scanner_exit_status_polling_is_bounded_and_rejects_late_status`, `test_scanner_rejects_invalid_result_and_unsuccessful_child_exit`, `test_scanner_quarantines_unconfirmed_child_and_retains_capacity`, `test_scanner_process_deadline_terminates_worker_and_releases_capacity`, and `test_scanner_process_capacity_is_bounded`. On Windows, the Linux subreaper and POSIX SIGTERM-ignore cases are expected platform skips; the gate requires 17 collected, 15 passed, two skips, zero failures/errors.

A single owner-run script is prepared at `%TEMP%\buildtrace-phase45-cr1-scanner-focused-script-20261223-r1\run-scanner-focused.ps1`, with its read-only preflight helper beside it. It uses the validated runner with a 600-second bound, verbose/fail-fast output, full tracebacks, heartbeats, `-p no:cacheprovider`, a fresh writable `--basetemp`, and separate external evidence. PowerShell parsing reports zero errors; all 13 `Test-Path` occurrences are parenthesized; script/evidence/temp paths resolve distinctly outside the repository; evidence and temp paths are absent; collection and result matchers passed synthetic checks. Docker health could not be inspected through this Codex session's Docker pipe, so the script repeats the required container health/port and guarded database preflight in owner PowerShell. This approved focused selection has not yet run. No source, migration or `.env` file changed.

Recommended isolated Linux full-regression plan remains a separate later approval gate: create an exact hashed source archive from current intended tracked and untracked worktree content, exclude `.env`, `.vscode` and external diagnostics, use a disposable GitHub Actions/CI job with a fresh PostgreSQL service and test-only credentials, validate `buildtrace_test`, migrate it to `0018_invitation_integrity`, run the full Linux backend suite with complete logs and exit evidence, then destroy only that disposable service/volume. Retain Windows-specific scanner coverage as a separate Windows gate. This environment and database have not been provisioned, and no branch or push was created.


### Scanner-focused Windows gate accepted; reusable evidence validation (2026-12-23)

Owner-run scanner-focused logs under `%TEMP%\buildtrace-phase45-cr1-scanner-focused-evidence-20261223-r1\` show pytest 8.4.2 collected 49 total, deselected 32 and selected 17 scanner-named nodes. All 17 selected nodes are individually present: 15 passed; the Linux subreaper and POSIX SIGTERM-ignore tests were skipped as expected on Windows; zero failures/errors. Pytest duration was 41.72 seconds. Runner elapsed 47.38 seconds, exit 0; pytest exit 0; Job Object containment enabled; 84 heartbeats; metadata maximum monitor-loop gap 0.264 seconds. The owner wrapper's flags were false because its collector expected exactly 17 total, but pytest reported 49 total with 32 deselected and 17 selected; its summary pattern did not allow the `32 deselected` field. The suite itself passed. No tests were rerun to correct reporting.

A reusable external validator is at `%TEMP%\buildtrace-pytest-evidence-validator-20261223.py`. It parses total/selected/deselected headers, CRLF/LF, summary result counts, runner exit/status, Job Object containment and heartbeat integrity. Self-tests cover singular/plural and success/failure/error summaries. It accepted the saved scanner target, scanner-focused gate, API target and prior 764-test successful full regression. It rejected the latest 776-test failure, the interrupted full run, an incorrect expected count, an unexpected skip count, and a synthetic error/nonzero-exit result. The earlier wrapper's two defects are therefore isolated without changing acceptance criteria.

Post-gate guarded read-only checks confirmed `buildtrace_test` / `buildtrace`, revision `0018_invitation_integrity`, `account_security_v4`, prepared protocol, null activation provenance, zero activation attestations, no isolated `stage5a_%` schemas, zero other sessions and idle transactions, and no Python processes. All other public tables were empty except three intended persistent setup rows: one each in `evidence_storage_identities`, `protocol_activation_deployment` and `platform_security_governance`. Those rows were not changed.

For Linux consolidation, the current worktree is based on `408259eb8f7e48cdb71c38d547faf521951544ea` with 20 modified tracked files and five intended untracked files. The intended snapshot manifest excludes `.env`, `.vscode`, secrets and external artifacts; its final hash is to be generated after this documentation update. Expected Linux collection is 776; the platform conditions in the source imply 775 passes and one Windows process-handle test skip if all tests pass and Linux symlink/subreaper operations are supported. Use Python 3.12, a fresh disposable PostgreSQL 18 database/volume and test-only environment, migrate explicitly to `0018_invitation_integrity`, verify prepared/null activation state, then run the full backend suite with a 1,800-second external timeout, TERM plus 10-second kill escalation, complete logs and `pipefail`-verified exit. Preserve the manifest and test logs; destroy only that disposable database after verification. Retain the Windows scanner gate separately. No Linux run was started.

Linux is not currently available through this execution environment: Docker named-pipe inspection returns access denied; `wsl.exe --list --verbose` returns `E_ACCESSDENIED`; and GitHub CLI is absent. The repository CI workflow is configured for Ubuntu/PostgreSQL 18, but triggering it against this uncommitted snapshot would require an authorized branch/PR push; none was made. The next actionable gate requires an owner-accessible WSL/Linux runner or separate authorization for a temporary branch/PR. No Phase 6 work or full regression was started.


### Consolidated Linux regression authorization: execution infrastructure status (2026-12-23)

The accepted Windows scanner-focused gate remains 49 collected, 32 deselected, 17 selected, 15 passed, two expected platform skips, zero failures/errors, pytest and runner exit 0, Job Object enabled. The reusable validator accepted the successful target/scanner evidence and rejected preserved failed/incomplete evidence. No tests were repeated in this step.

WSL is not accessible in this execution context: `wsl.exe --list --verbose` returned `E_ACCESSDENIED`. Docker named-pipe inspection is also denied and GitHub CLI is unavailable. The existing CI workflow is configured for Ubuntu/PostgreSQL 18, but `git ls-remote` cannot connect to `github.com:443`; therefore remote `main` alignment and the temporary verification branch's nonexistence could not be confirmed. Local `main` and local `origin/main` both remain `408259eb8f7e48cdb71c38d547faf521951544ea`. No temporary branch, verification commit, push, PR or Linux run was created. This is an unavailable-execution-infrastructure blocker, not a test result.

The intended local worktree inventory remains 20 modified tracked files plus five intended untracked files (25 total), zero staged files, with pre-existing `.vscode` excluded. The current per-file SHA-256 manifest was revalidated against all 25 files, baseline `408259eb8f7e48cdb71c38d547faf521951544ea`; `.env`, `.vscode`, diagnostics, logs, backups and credentials are excluded. Because these docs record the infrastructure status, the manifest must be regenerated once after documentation is final before any future source snapshot handoff or verification branch preparation.

The proposed Linux gate remains: use an exact hashed source archive; a fresh disposable PostgreSQL 18 database and test-only credentials; verify `buildtrace_test`, test role, revision `0018_invitation_integrity`, `account_security_v4`, prepared protocol and null activation provenance; run on Linux with an 1,800-second bounded timeout, TERM plus ten-second escalation, verbose fail-fast output, complete traceback/faulthandler logs and independently checked exits. Expected platform result is 776 collected, 775 passed, one Windows process-handle skip, zero failures/errors, provided Linux symlink/subreaper capabilities work. Preserve the Windows scanner gate separately. The current CI workflow's 600-second test timeout would require a temporary verification-branch-only adjustment to 1,800 seconds, with sufficient step/job budgets and failure-log retention; it must not be included on main without separate approval.

The next action is to restore access to an owner-controlled Linux runner or GitHub remote, then repeat the baseline/branch-existence checks before creating the authorized verification branch. If remote access remains unavailable, stop without creating or pushing a branch. Consolidated independent source acceptance remains pending a successful Linux regression.

### Owner-assisted Linux verification preparation (2026-12-23)

The authorized next gate is a temporary verification-only branch, never a push to or merge into `main`. The owner must first run the provided read-only checks to confirm remote `main` equals `408259eb8f7e48cdb71c38d547faf521951544ea` and the verification branch does not already exist. This session has not created a branch or pushed anything.

The branch-only CI workflow uses fresh PostgreSQL 18 test service state and test-only credentials, migrates to `0018_invitation_integrity`, checks `account_security_v4`, prepared protocol and null activation provenance, then runs pytest with a 1,800-second timeout and retains logs/status artifacts on failure. Its Linux validator requires 776 collected, 775 passed, one expected Windows-specific skip, and no failures or errors. YAML, embedded Python, Bash syntax and success/failure validator behavior were checked locally; no Linux regression has yet run. Phase 4/5 acceptance remains pending that result.


### Phase 4/5 CR2 verified-account and invitation correction ? 2026-12-24

Organization creation and invitation issue/rotation/cancellation now require the authoritative locked actor account to be verified. This remains local to organization operations; the global account eligibility helper and legacy-unverified independent-project workflows are unchanged. Invitation acceptance still requires an authenticated verified account. A mailbox-bound pre-registration claim may complete only an active, unheld, non-anonymized `pending_claim` account, and only when the invitation email generation and any bound account UUID match. Claiming replaces the pending password, verifies the account, advances `auth_version`, and commits membership, invitation acceptance, and organization audit together. Legacy historical accounts, manual-review accounts, and accounts with protected history remain ineligible for mailbox claim.

The independent source reviewer confirmed the invitation correction and found no other material source issue in the inspected Phase 4/5 areas. Guarded PostgreSQL focused verification passed: the organization operations module passed 26 tests; the consolidated organization/authentication/lifecycle/recovery/project-authorization selection passed 199 tests with eight warnings (93.98 seconds, exit 0). Full collection is 792. The temporary Linux CI validator now requires 792 collected, 791 passed, one established Windows-only scanner skip, zero failures/errors, and successful command/tee exits; offline checks accepted valid synthetic evidence and rejected wrong counts, skip identity/reason, extra skips, failures, timeouts, nonzero exits, and incomplete logs. Guarded Alembic current/check reports `0018_invitation_integrity` with no drift; protocol remains `prepared`, activation provenance is null, and post-test organization/invitation/audit/attestation counts are zero.

The earlier Linux run #29 (776 collected) is historical evidence for its earlier source snapshot; it is superseded for CR2 verification by GitHub Actions run #30 on commit `6c5d6bbd7fda2f747f4a8b9c7d711d3e6193f204` (`verification/stage5a-phase45-cr1`). The supplied backend artifact confirms 792 collected, 791 passed, one expected Windows-only skip (`test_scanner_lease_survives_abrupt_api_worker_exit_windows`), zero failures/errors, 272 warnings, pytest duration 268.46 seconds, pytest exit 0, tee exit 0, and no timeout. The status file records both zero exits and `timed_out=false`; the workflow validator was replayed offline against the saved log/status and accepted the evidence. The database preflight records `buildtrace_test` / `buildtrace_test`, revision `0018_invitation_integrity`, `account_security_v4`, prepared protocol, and null activation provenance; guarded Alembic current/check passed. The supplied Actions screenshot shows backend and frontend success (backend 5m 5s, frontend 14s, total 5m 11s). The screenshot and artifact do not expose the complete validator console line, so validator acceptance is supported by the green backend job and the exact offline replay.

At the approved `main` baseline, the backend test step limit is 600 seconds and the job limit is 20 minutes. The final pytest run took 268.46 seconds and the complete Actions workflow took 5m 11s, so these observed timings do not justify a permanent timeout increase. The temporary workflow's 1,800-second test budget remains verification-only and is excluded from the 25-file product integration. CI warnings include Starlette/httpx and Alembic configuration deprecations, a Pydantic serializer warning, and SQLAlchemy transaction deassociation warnings emitted by passing injected-audit rollback cases; they did not fail the run. There is no dedicated pending-claim audit-failure regression, although password replacement, verification, membership, invitation state, and audit are performed before the same commit boundary and the generic mandatory-audit rollback regression passes.

The reviewed CR2 commit is the current source snapshot; no tracked worktree changes remain. Local `origin/main` is still `408259eb8f7e48cdb71c38d547faf521951544ea`, but live `git ls-remote` access was unavailable during this verification, so the remote main ref still needs owner-provided confirmation before integration. Final integration remains pending owner approval. No production readiness or Phase 6 work is claimed.

### Organization workspaces

Open Workspaces after signing in to browse authorized organizations or switch to independent ownership. Organization administration uses the existing backend and may require a verified account. The [frontend architecture](docs/architecture/STAGE_6_FRONTEND.md#organization-workflow-contracts) documents available actions, unavailable invitation and association history reads, and guarded verification.

### Project register

Open Projects after signing in to browse projects available through explicit membership. Independent and organization-owned projects share one register. Leaders can manage eligible members, transfer leadership and archive projects when backend rules allow. See the [project workflow contracts](docs/architecture/STAGE_6_FRONTEND.md#project-workflow-contracts) for authorization and guarded verification.

### Milestones and tasks

Open Milestones or Tasks within an authorized project. The task register and board share server filters and pagination. Open a task for its accountable assignee, due date, available status controls and recorded history. See the [workflow contracts](docs/architecture/STAGE_6_FRONTEND.md#phase-65-contract-and-interaction-mapping) for permissions and guarded verification.

### Advanced task collaboration

Open Task collaboration inside a task for schedules, checklists, subtasks, prerequisites, collaborators, watching and discussion. Project leaders can open Task templates to preview and apply project blueprints. See the [collaboration contracts](docs/architecture/STAGE_6_FRONTEND.md#phase-66-collaboration-contracts) for scope, permissions and guarded verification.

### Evidence and reviews

Open Evidence inside a task to see authorized submissions or submit work as its current eligible assignee. Project leaders and mentors can open the Review queue to inspect pending submissions and record decisions for work submitted by another account. See the [evidence contracts](docs/architecture/STAGE_6_FRONTEND.md#phase-67-evidence-contracts) for upload limits, authorization and guarded verification.

### Project briefing and activity

Open a project's Overview for a role-aware work briefing and authorized milestone and review context. Activity opens the recorded history of one authorized task at a time. Project membership and evidence histories stay with their original records. See the [briefing and activity contracts](docs/architecture/STAGE_6_FRONTEND.md#phase-68-project-briefing-and-activity-contracts).

### Accessibility and performance refinement

Phase 6.9 refines keyboard navigation and responsive behavior in the existing BuildTrace interface. Authenticated organization and project screens load on demand. See the [frontend architecture](docs/architecture/STAGE_6_FRONTEND.md#phase-69-accessibility-and-performance-refinement) for measurements and verification scope.

Final frontend acceptance is tracked in the [Stage 6 acceptance matrix](docs/architecture/STAGE_6_ACCEPTANCE.md). It records supported roles, guarded verification and outstanding release checks.

### Stage 6 acceptance

All ten frontend phases are accepted. The React and TypeScript application includes account lifecycle, organization and project administration, milestones, tasks, collaboration, Academic and Corporate evidence workflows, and attributed archived history. Authenticated feature chunks load on demand, and failed route loads leave a recovery action in the shell. Project permissions remain explicit and backend-authoritative. The [acceptance record](docs/architecture/STAGE_6_ACCEPTANCE.md) documents verification, accessibility limitations, bundle measurements and Stage 9 performance deferrals.

### Stage 7.1 reporting and notification foundation

Project task summaries use existing project authorization and the task register's role boundaries. Revision `0021_reporting_notifications` adds internal assignment events and recipient records. See the [Stage 7 architecture](docs/architecture/STAGE_7_ARCHITECTURE.md) for metric definitions, planned dashboards and delivery, and the guarded verification procedure.

### Stage 7.2 dashboards

Open **My work** for personal reporting across authorized workspaces. Project and organization overviews link to their respective dashboards. Project statistics use current project roles and organization reporting lists organization membership and divisions. See the [dashboard design and API contract](docs/architecture/STAGE_7_DASHBOARDS.md) for the definitions and bounds.

Personal reporting covers up to 100 candidate projects. If that scope is too large, open the project register and choose a project dashboard.

### Phase 7.3 notifications

Use the authenticated notification centre to see current task assignments and manage read state. The local notification worker runs one bounded batch per explicit invocation. See the [notification contract](docs/architecture/STAGE_7_NOTIFICATIONS.md) for migration, retry behavior and approved database verification.

The notification register also covers membership and role changes, evidence and review decisions, mentions, watched task status and milestone completion. Use revision `0025_notification_fanout_retry` for the expanded explicit worker.

Phase 7.4 extends the notification catalogue with in-app task and milestone deadline reminders and overdue escalations. [Timing, authorization and scheduler operation](docs/architecture/STAGE_7_REMINDERS.md)

### Phase 7.5 reports and exports

Open **Project reports** from a project or its dashboard. Personal and organization dashboards link to their scoped summary reports. Preview filters apply to CSV, XLSX and PDF downloads, with a clear error when more than 500 rows match. [Catalogue, permissions and export limits](docs/architecture/STAGE_7_REPORTING.md)

### Stage 7 integrated acceptance

The acceptance record links the academic and corporate scenarios, verified authorization boundaries, preserved performance and download evidence, and scheduler and worker operating limits. [Stage 7 acceptance](docs/architecture/STAGE_7_ACCEPTANCE.md)

### Stage 8.1 GitHub integration foundation

GitHub integration defaults to disabled. Authorized project leaders can inspect project-scoped connection diagnostics through the read-only API. Revision `0027_github_connections` preserves attribution and connection history. Live installation and repository discovery start in Phase 8.2. [Stage 8 architecture and trust boundaries](docs/architecture/STAGE_8_ARCHITECTURE.md)

### Stage 8.2 GitHub authorization and historical import

The backend provides PKCE authorization, scoped repository discovery and consent, connection controls and a bounded GitHub synchronization worker. Integration remains disabled by default. [Configuration, endpoints and operational limits](docs/architecture/STAGE_8_SYNCHRONIZATION.md)

### Stage 8.3 GitHub webhooks

The API authenticates signed GitHub App deliveries, durably captures connection-scoped work and processes it through an explicitly invoked worker. Webhook receipt defaults to disabled. [Webhook catalogue, limits and setup](docs/architecture/STAGE_8_WEBHOOKS.md)

### Stage 8.4 Development activity

The backend supports explicit task links to imported resources, retained link attribution, account-owned contributor verification, and an authorized development register. [Permissions and API contracts](docs/architecture/STAGE_8_DEVELOPMENT_ACTIVITY.md)

### Stage 8.5 GitHub workspace

Open **Development** in a project to view eligible GitHub connections and imported activity. Task detail provides an on-demand **GitHub links** section. Personal GitHub ownership verification is available in Account settings. [Setup, permissions and limits](docs/architecture/STAGE_8_FRONTEND.md)

### Stage 8.6 integrated GitHub acceptance

Integrated academic and corporate verification covers GitHub consent, synchronized resources, signed observations, contributor ownership and redacted task link history. [Coverage, evidence and operational limits](docs/architecture/STAGE_8_ACCEPTANCE.md)

### Stage 9.1 production architecture and readiness audit

The audit documents an initial deployment topology, provisional performance targets, production blockers and operational acceptance gates. See the [Stage 9 architecture](docs/architecture/STAGE_9_ARCHITECTURE.md) and [readiness audit](docs/architecture/STAGE_9_READINESS_AUDIT.md).

### Stage 9.2 authorization-preserving optimization

The bounded personal dashboard batches project locks and tenant provenance reads. GitHub routes reuse current locked consent context within each authorization transaction. [Verification and performance results](docs/architecture/STAGE_9_OPTIMIZATION.md)

### Stage 9.3 security preparation

The working security changes add production HTTP and database startup gates, a local scanner adapter and an account SMTP transport. Production onboarding and deployment remain gated. [Security preparation and remaining release gates](docs/architecture/STAGE_9_SECURITY.md)

The Phase 9.3 continuation adds ordinary request limits and verifies text-only PDF output with Pillow ImageMath unavailable. [Remaining security gates](docs/architecture/STAGE_9_SECURITY.md#continuation-checkpoint)

Phase 9.3 adds the guarded invitation outbox and explicit database grants for the API and worker families. The restoration isolation follow-up adds purpose-scoped outbox row security and a dedicated redemption executor. Production restoration requires trusted infrastructure. [Delivery and grant verification](docs/architecture/STAGE_9_SECURITY.md#durable-delivery-and-grant-profiles)

### Stage 9.4 worker operations

Use the explicit worker supervisor with a restricted workload identity. The operations guide lists entry points, readiness signals, queue metrics and recovery procedures. [Worker operations](docs/architecture/STAGE_9_OPERATIONS.md)

### Stage 9.5 capacity and recovery

The synthetic Docker lab uses a disposable, resource-limited PostgreSQL instance and separately restores the paired evidence copy. See the measured results and staging requirements before interpreting the fixture as a sizing signal. [Capacity testing](docs/architecture/STAGE_9_CAPACITY.md) · [Recovery procedures](docs/architecture/STAGE_9_RECOVERY.md)

### Stage 9.6 deployment reference

See the [deployment runbook](docs/architecture/STAGE_9_DEPLOYMENT.md) for image builds, runtime secrets, database provisioning, controlled migrations and recovery. The [staging acceptance record](docs/architecture/STAGE_9_STAGING_ACCEPTANCE.md) distinguishes isolated verification from release prerequisites.

### Stage 9.7A release gates

Use the [final security record](docs/architecture/STAGE_9_FINAL_SECURITY.md), [technical acceptance](docs/architecture/STAGE_9_TECHNICAL_ACCEPTANCE.md), and [production requirements](docs/architecture/STAGE_9_PRODUCTION_REQUIREMENTS.md) to review remediation, acceptance, and owner-dependent release gates.

The executable production promotion authorization check and its evidence requirements are documented in the [final security record](docs/architecture/STAGE_9_FINAL_SECURITY.md#production-promotion-policy). The [closure register](docs/architecture/STAGE_9_TECHNICAL_ACCEPTANCE.md#final-closure-register) records outstanding production prerequisites.

### Restricted full-stack demonstration

The optional demonstration profile uses the existing React app, FastAPI and full PostgreSQL schema with synthetic data and restricted capabilities. See the [demonstration profile](docs/architecture/STAGE_9_DEMONSTRATION_PROFILE.md) for the disposable local fixture, provider setup proposal and outstanding deployment gates.
