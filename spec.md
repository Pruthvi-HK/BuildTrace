# BUILDTRACE — MASTER CODEX DEVELOPMENT SPECIFICATION

## 1. PROJECT IDENTITY

**Project Name:** BuildTrace

**Product Type:** Full-stack web application

**Purpose:** A secure, full-stack project management, collaboration, and work-verification platform for academic institutions, corporate organizations, and independent project teams.

BuildTrace must manage the complete lifecycle of engineering and software projects, including team formation, task allocation, milestones, evidence submission, reviews, approvals, progress tracking and repository activity.

This is a real application with persistent database records, backend authorization and reliable historical tracking. It must not be implemented as a static dashboard or frontend-only prototype.

## 2. PRIMARY OBJECTIVE

BuildTrace extends the existing application with the following implemented and approved capabilities; see Sections 21 to 31 for status and roadmap:

- User registration, authentication and account management.
- Project creation and management.
- Project-specific membership and roles.
- Milestone and task management.
- Single-person task assignments.
- Evidence submission with private file storage.
- Faculty and Leader review workflows.
- Project progress dashboards.
- Activity timelines.
- In-app notifications.
- GitHub repository integration.
- Production-ready security and deployment architecture.

Implement these features incrementally according to the development stages below.

## 3. USER ROLES

BuildTrace retains three project-level permission roles. Display terminology depends on persisted project type; terminology does not create a second authorization system:

### Leader
- Coordinates the project.
- Manages permitted project operations.
- Manages team membership.
- Creates and manages milestones and tasks.
- Assigns eligible team members.
- Reviews and approves submissions.
- Monitors project progress.

### Faculty Mentor
- Supervises projects.
- Views project progress.
- Reviews evidence submissions.
- Provides feedback and approval decisions.
- Cannot be assigned tasks.
- Cannot submit evidence.

### Student
- Views assigned work.
- Works on assigned tasks.
- Updates permitted task statuses.
- Submits evidence for eligible assignments.
- Views submission and review history.

For corporate projects, display Leader as Project Manager, Faculty Mentor as Supervisor, and Student as Employee. Their permissions initially remain equivalent to the existing backend roles. Independent projects select either academic or corporate project type.

IMPORTANT:
Roles are scoped to individual projects. Never use a global account role as a substitute for project membership authorization.

A user can have different roles in different projects.

Global platform administrators must remain separate from project-level roles.

## 4. CRITICAL BUSINESS RULES

These rules must be enforced by the backend and database wherever possible.

1. Every non-archived project must retain exactly one structurally current Leader membership episode. A security hold may make that Leader operationally ineligible without ending the episode; ordinary mutations are then denied by a derived governance freeze until verified restoration or an explicitly authorized, audited transfer. This accepted Stage 5A refinement preserves structural accountability and does not permit automatic successor selection.
2. A project and its initial Leader membership must be created in one database transaction.
3. A project cannot have duplicate active memberships for the same user.
4. More than one structurally current Leader membership episode must never exist. An operationally ineligible Leader caused by a security hold remains the single accountable episode and governance-freezes the project; it is not a second or missing Leader.
5. Leadership transfers must be atomic.
6. Membership removal must use a departure timestamp, not destructive deletion.
7. Former members must lose current project access.
8. Historical project records must remain associated with their original users.
9. Each task can have only one assignee at a time.
10. Task assignees must be eligible active project members.
11. Faculty Mentors cannot be task assignees.
12. Faculty Mentors cannot submit evidence.
13. Active assigned Students and Leaders may submit evidence.
14. Only authorized Leaders and Faculty Mentors may review submissions.
15. Students cannot approve their own work.
16. Evidence files must remain private.
17. File downloads must require backend authorization.
18. GitHub credentials must remain server-side.
19. GitHub activity must distinguish webhooks, historical API records and state snapshots.
20. AI predictions must never silently modify project records or approve work.

## 5. TECHNICAL ARCHITECTURE

Use:

Backend:
- Python
- FastAPI
- SQLModel / SQLAlchemy
- Pydantic
- Alembic

Database:
- PostgreSQL

Frontend:
- React
- Existing repository frontend tooling

Development:
- Windows
- PowerShell
- VS Code
- Docker Desktop

Python dependency management:
- uv

Testing:
- Pytest
- Ruff
- Existing frontend lint and build tools

CI:
- GitHub Actions

Preserve the existing FastAPI full-stack template's working authentication, configuration, database conventions, migrations and package tooling.

If starting from an empty repository, establish the same architecture and tooling before implementing application features.

Do not introduce unnecessary dependencies or replace working infrastructure without justification and approval.

## 6. BACKEND ENGINEERING REQUIREMENTS

Use a layered architecture.

- Models: Database entities and relationships.
- Schemas: Validated API request and response structures.
- Services: Business logic and transaction management.
- CRUD: Database access.
- Routes: HTTP endpoints.
- Dependencies: Authentication and authorization.
- Migrations: Reproducible database schema changes.
- Tests: Service, route, security and database verification.

Do not place complex business rules exclusively inside API routes or frontend components.

Use UUID identifiers consistently with the existing repository.

Use foreign keys, appropriate constraints, restrictive deletion behavior where history must be preserved, and transactions for multi-record operations.

Use row locking or equivalent concurrency protection for leadership and membership changes.

## 7. AUTHENTICATION AND ACCOUNT MANAGEMENT

Implement:

- Registration.
- Login.
- Authenticated API access.
- Password recovery.
- Account deactivation.
- Account deletion with historical preservation.

Password recovery must return generic responses that do not disclose whether an email exists.

Inactive accounts must not log in or receive password recovery emails.

For accounts with project history, preserve the user UUID and historical relationships while anonymizing identifying information and disabling authentication.

Remove stored GitHub credentials during account deactivation.

## 8. PROJECT AND MEMBERSHIP MANAGEMENT

Implement:

- Project creation.
- Project listing for active members.
- Project detail retrieval.
- Project updates.
- Project archival.
- Active membership listing.
- Membership history.
- Adding existing registered users.
- Role changes.
- Soft removal.
- Leadership transfer.

Archived projects must restrict normal modification operations while preserving explicitly permitted historical access.

Every operation must verify the actor's active membership and role.

Former membership records must never grant current project permissions.

## 9. MILESTONE AND TASK MANAGEMENT

Milestones must support:

- Name.
- Description.
- Target date.
- Ordering.
- Status.

Tasks must support:

- Title.
- Description.
- Status.
- Priority.
- Due date.
- One assignee.
- Optional milestone association.
- Relevant activity history.

Provide filtering and sorting by:

- Status.
- Assignee.
- Milestone.
- Priority.
- Due date.

Validate task assignments against active membership and project role.

Faculty Mentors cannot be task assignees.

Define and test valid task-status transitions before implementing the workflow.

## 10. EVIDENCE SUBMISSION

Implement a submission lifecycle.

Each submission must contain:

- Associated project.
- Associated task.
- Submitting user.
- Written explanation.
- Associated files where applicable.
- Submission timestamp.
- Current status.
- Review history.

Retain previous submissions instead of overwriting them.

Initial allowed file types:

- PDF
- PNG
- JPG/JPEG
- TXT

Maximum file size: 10 MB, configurable.

Validate:
- Extension.
- MIME type.
- File signature.
- Maximum file size.
- Submitter authorization.

Use opaque server-generated storage keys.

Never use original filenames as storage keys.

Use private staging, safe promotion, retry handling and orphan cleanup.

All downloads must pass backend authorization.

Production deployment requires malware scanning.

## 11. REVIEW AND APPROVAL SYSTEM

Leaders and Faculty Mentors may review eligible submissions.

Each review must preserve:

- Reviewer.
- Submission.
- Decision.
- Feedback.
- Timestamp.

Retain review history.

Define the permitted decisions, resubmission behavior and submission status transitions before implementation.

Prevent unauthorized reviews and self-approval.

Submission state must remain consistent with its review history.

## 12. FRONTEND REQUIREMENTS

Create a complete, responsive React application.

Required interfaces:

- Registration and login.
- Main application dashboard.
- Project listing.
- Project creation.
- Project overview.
- Team member management.
- Membership history.
- Milestone management.
- Task management.
- Task assignment.
- Evidence submission.
- Submission history.
- Review queue.
- Review detail.
- Feedback and approval.
- Activity timeline.
- Notification center.
- GitHub integration settings.

Role-aware navigation must show the workflows relevant to the current project membership.

Frontend permission checks are for usability only. Backend authorization remains authoritative.

Every interface must handle:

- Loading.
- Empty states.
- Validation errors.
- API errors.
- Success feedback.
- Unauthorized access.
- Responsive layouts.

Never silently discard user input when an operation fails.

## 13. DASHBOARD AND NOTIFICATIONS

Dashboards must display information derived from actual persisted and authorized records.

Include:

- Current projects.
- Project status.
- Milestone progress.
- Task status distribution.
- Assigned tasks.
- Overdue tasks.
- Blocked tasks.
- Pending reviews.
- Recent project activity.

Notifications must be generated from actual domain events.

Initial events include:

- Member added.
- Role changed.
- Task assigned.
- Task due date approaching.
- Evidence submitted.
- Review completed.
- Feedback provided.
- Milestone approaching or completed.

Prevent duplicate notifications when jobs are retried.

Use a PostgreSQL-backed job queue and separate worker process initially. Do not introduce Redis/Celery without an approved architectural reason.

## 14. GITHUB INTEGRATION

Implement this as a later development stage.

Capabilities:

- Connect/disconnect repositories.
- Secure GitHub credential management.
- Project-repository association.
- Webhook endpoint.
- Webhook signature verification.
- Webhook event deduplication.
- Historical API synchronization.
- Commit activity.
- Pull request activity.
- Review activity.
- Activity timeline integration.

Every GitHub activity record must include provenance:

- webhook
- historical_api
- state_snapshot

Do not fabricate historical events from current state snapshots.

Use stable GitHub numeric IDs wherever available.

Do not infer account identity from similar usernames or email addresses.

Credentials must never be exposed to the frontend or application logs.

## 15. DEVELOPMENT STAGES

The current approved roadmap is in Section 28. Stages 1 through 5 are complete. Future work requires an explicitly approved scope and must follow Section 31. Do not infer implementation authorization from roadmap approval. Security-critical prerequisites must be implemented when required rather than automatically deferred to Stage 9. Optional capabilities must not block the core academic, corporate, or independent project workflows.

## 16. TESTING REQUIREMENTS

Testing must accompany every stage.

Backend tests must cover:

- Successful operations.
- Invalid requests.
- Unauthenticated users.
- Non-members.
- Every project role.
- Former members.
- Archived projects.
- Duplicate memberships.
- Leadership constraints.
- Concurrent membership operations.
- Transaction rollback.
- Database constraints.
- Account deactivation.
- File validation.
- File authorization.
- Review authorization.
- Webhook verification and deduplication.

Migration checks must include upgrade and safe downgrade verification.

Use a dedicated test database.

Environment variable:

BUILDTRACE_TEST_DATABASE_URL

The test suite must fail closed if this variable is missing.

Never silently use the development or production database for destructive test setup.

Run existing repository checks, including:

uv run ruff check .
uv run pytest tests -q

Run relevant frontend lint, type and build checks when frontend functionality is implemented.

## 17. GIT WORKFLOW

The verified repository workflow is branch `main` with remote `origin` and target `origin/main`. Inspect the actual branch, HEAD, tracking state, remotes, and working tree before any Git operation; do not rely on this document as a live checkpoint. Do not push to an unverified remote or branch.

For every authorized completed stage: inspect scope; implement only approved work; run focused and full regressions; run lint/static/migration checks; inspect tracked and untracked diffs for secrets and unrelated changes; obtain independent acceptance; remediate confirmed defects; stage only approved files; commit descriptively; push to verified `origin/main` only when authorized; verify GitHub Actions; and update progress accurately. Never stage `.vscode/`, `.env`, credentials, backups, or private evidence.

## 18. CODEX WORKING PROTOCOL

Follow this workflow for every stage.

STEP 1 — INSPECT

Inspect the current repository, branches, remotes, files, dependencies, database models, authentication, migrations and existing tests.

Do not assume the repository is empty or that the blueprint represents every completed implementation.

STEP 2 — PLAN

Before changing code, provide:

- Exact implementation scope.
- Existing files to reuse.
- Files to create or modify.
- Database models and relationships.
- API routes and schemas.
- Permission requirements.
- Transaction strategy.
- Migration approach.
- Tests to add.
- Risks and unresolved questions.
- Explicit exclusions.

Wait for approval before implementing the proposed stage.

STEP 3 — IMPLEMENT

Implement only the approved stage.

Keep changes small, coherent and reviewable.

Do not rewrite unrelated functionality.

Add tests alongside the implementation.

STEP 4 — VERIFY

Report:

- Files changed.
- Functionality implemented.
- API endpoints added.
- Database changes.
- Tests executed.
- Exact test results.
- Lint/type/build results.
- Security considerations.
- Remaining limitations.

STEP 5 — REVIEW

Review the complete diff.

Check authorization, business rules, database integrity, migration safety and accidental changes.

Correct failures before proceeding.

STEP 6 — COMMIT AND PUSH

Only after approval and successful verification, commit and push to the verified, authorized remote and branch (currently origin/main).

STEP 7 — UPDATE PROGRESS

Maintain a project progress document recording:

- Completed stage.
- Implemented scope.
- Architecture decisions.
- Migration revision.
- API routes.
- Tests and results.
- Commit hash.
- Push destination.
- GitHub Actions result.
- Known limitations.
- Next approved stage.

## 19. DEFINITION OF DONE

A stage is complete only when:

- All agreed functionality is implemented.
- Backend authorization is enforced.
- Business rules are tested.
- Error cases are handled.
- Database migrations are correct.
- No unrelated changes exist.
- No secrets are committed.
- Focused tests pass.
- Full relevant tests pass.
- Static checks pass.
- Diff review is complete.
- Commit is created when authorized.
- Commit is pushed to the verified remote and branch when authorized.
- GitHub Actions passes.
- Project progress is updated.

## 20. ORIGINAL REPOSITORY BOOTSTRAP INSTRUCTION

This section preserves the original bootstrap instruction as project history. It is not a current task authorization. For new work, inspect the actual repository and follow the approved scope/plan/implementation/review workflow. Preserve the existing architecture and project history; do not implement a stage before its scope is approved.

## 21. EXPANDED PRODUCT VISION AND IMPLEMENTATION STATUS

BuildTrace supports academic institutions, corporate organizations, and independent project teams. Retain the existing FastAPI, PostgreSQL, SQLAlchemy/SQLModel, Alembic, React, Vite, TypeScript, uv, and GitHub Actions architecture. Do not add frameworks, services, or dependencies without demonstrated need and approval.

**Implemented and accepted:** Stages 1 through 5, including project memberships, milestones/tasks, private evidence submission and recovery protections, immutable evidence reviews, review APIs, and derived review status. Stage 5A Phase 2.1 database foundations, Phase 2.2 authentication/authorization retrofits, Phase 2.3 security audit/operator foundations, and Phase 2.4 account recovery/email claiming are accepted. Phase 2.3 passed independent review and targeted correction confirmation; its historical verification baseline is 388 collected, 383 passed, 0 failed and 5 existing platform-specific skips. Phase 2.5 lifecycle implementation and targeted corrections are complete locally; targeted independent security re-review passed and administrative closure is authorized, with final Git/CI closure pending. Its accepted independent baseline is 540 collected, 535 passed, 0 failed, and 5 existing platform-specific skips. The dedicated test database was guarded at migration `0012_account_lifecycle`, capability `account_security_v3`, protocol `prepared`. The development database remains recorded at `0008_evidence_reviews` (not freshly verified). The Stage 1–5 recorded baseline is 266 collected, 261 passed, 0 failed, and 5 existing platform-specific skips; Stage 5 selection: 97 passed. Earlier CI status is user-confirmed; no new CI result is claimed for Phase 2.5. Current verification and limitations are recorded in `PROJECT_PROGRESS.md`.

**Current Stage 5A Phase 2.4 status:** Subphase 2.4 implementation and required verification are complete; targeted independent security re-review passed and administrative closure was authorized. Accepted baseline: 471 collected, 466 passed, 0 failed, and 5 existing platform-specific skips. Migration `0011_account_recovery` is verified with capability `account_security_v2` and protocol `prepared`. Production email and operator commands remain disabled. Development database remains recorded at `0008_evidence_reviews`, without fresh verification. Existing duplicate-registration HTTP 409 behavior and its enumeration limitation remain. CI for the Phase 2.4 closure commit was owner-confirmed green.

**Approved but not implemented:** organization workspaces and tenant isolation, project types, invitations, departments/teams, organization offboarding and audit history, advanced task collaboration, complete role-aware frontend, dashboards/reporting/notifications, optional integrations, and later-stage capabilities. Phase 2.5 account lifecycle (authenticated password change, deactivation, verified reactivation, anonymization and bounded cleanup) is implemented locally and targeted correction verification passed; targeted independent security re-review passed; administrative closure is in progress. Emergency holds, restoration and leadership transfer remain deferred to Phase 2.6.

## 22. PROJECT OWNERSHIP, TYPE, AND ROLE TERMINOLOGY

Organization ownership and project type are separate. Persist a nullable `projects.organization_id` that references a valid organization when non-null. A null value represents an independent project. Project type is a separate field with two initial values: `academic` and `corporate`; independent projects may select either type, and independent is not a third project type. Existing independent projects retain a null `organization_id`; legacy projects are classified as academic by the backfill and retain their identifiers and all history. In the initial release, organization association is selected only during initial project creation. The project update API and backend services must not allow organization association to be added, removed, or changed afterward. Moving a project between organizations, transferring an independent project into an organization, or transferring an organization-owned project to independent ownership each requires separate architectural design and explicit authorization. Association must never silently grant access to private project data.

Keep backend permission values `leader`, `faculty_mentor`, and `student`. Display labels are:

| Backend role | Academic | Corporate |
|---|---|---|
| Leader | Project Leader | Project Manager |
| Faculty Mentor | Faculty Mentor | Supervisor |
| Student | Student | Employee |

Corporate labels initially have exactly the existing permissions. Do not create a duplicate corporate authorization system. Permission differences require a separately approved permission matrix. Preserve exactly one structurally current Leader membership episode per non-archived project and one accountable task assignee. A security hold may temporarily make the current Leader operationally ineligible without ending that episode; the project is then governance-frozen and ordinary mutations are denied until verified restoration or an explicitly authorized, audited transfer. This is an accepted refinement of the original active-Leader rule, not a relaxation of structural accountability. Preserve project-scoped roles, historical membership episodes, backend authorization, and existing evidence submission/review restrictions.

## 23. ORGANIZATION WORKSPACES AND VISIBILITY

Future workspaces support academic institutions and corporate organizations, multiple organizations per user, independent projects, owners, administrators and members, membership history, departments, teams, invitations/onboarding, suspension/offboarding, and organization audit history. Organization roles are distinct from project roles. Begin with one accountable owner per organization; ownership transfer is atomic, and the sole owner cannot be removed or deactivated until ownership is resolved.

Define a permission/visibility matrix for organization owner, administrator, member, project Leader, Faculty Mentor, Student, and nonmember before implementation. Organization administrators may manage workspace settings, invitations, organization memberships, departments, and teams as allowed by that matrix, but do not thereby gain access to private project content, tasks, evidence, attachments, or review history. Organization discovery exposes only approved metadata. Reports and aggregates must not become an indirect authorization bypass.

Department and team membership is explicit and historical. It does not itself grant project access. Projects may be associated with organizational divisions where authorized. Do not introduce complex nested hierarchies in the initial release.

Invitations must expire, be single-use, use securely generated and stored tokens, bind intended recipient and organization, require authenticated acceptance, support cancellation, prevent duplicate active memberships, validate role assignment, be rate-limited, and generate audit history. Organization invitation acceptance does not automatically grant project membership. SSO is not required for the initial workspace release.

Apply the organization revocation boundary consistently to project reads/writes, tasks, evidence submission/download, review creation/history, notifications, reports/exports, and future integrations, while preserving project-level checks. Workspace discovery and organization-wide reporting may expose only explicitly approved metadata.

## 24. ACCOUNT LIFECYCLE, SUSPENSION, AND OFFBOARDING

Account lifecycle is a mandatory prerequisite for production organization onboarding and requires detailed security/privacy design. Requirements include secure recovery with expiring, single-use tokens; non-enumerating responses; rate limiting and abuse protection; deactivation that denies subsequent authenticated access and revokes or invalidates sessions/tokens; account deletion/anonymization that preserves stable historical identifiers; retaining evidence and review records; and revoking integration credentials when integrations exist. Define recovery delivery securely. Never expose recovery tokens through ordinary responses or logs. Normal deactivation, deletion/anonymization and offboarding require responsibility resolution. Emergency account holds are separate: they revoke access promptly, preserve the structurally current Leader episode, and governance-freeze projects lacking an operationally eligible Leader. Do not require an eligible successor before emergency revocation and never select one automatically.

Specify handling of existing tokens, organization ownership, project leadership, assigned tasks, pending invitations, project memberships, and later account reactivation. Offboarding must revoke access promptly; eventual cleanup alone is not an authorization boundary. Preserve the single structurally current Leader episode. If that Leader is operationally ineligible under an emergency hold, freeze ordinary project mutations and permit only authorized historical reads until verified restoration or separately approved auditable recovery. Preserve membership episodes and immutable history.

If cleanup spans transactions, define the revocation linearization point, persistent cleanup state, retry/idempotency behavior, failure visibility, and completion criteria. Prove the authorization of every intermediate state; do not adopt a two-phase or background cleanup design without that proof. Preserve the structurally current Leader membership episode and immutable history. A security hold may make the Leader temporarily ineligible; the project then denies ordinary writes while allowing only policy-authorized historical reads. Resolve this through verified restoration or a separately approved, auditable transfer; do not appoint an arbitrary successor. Account recovery and deletion require explicit privacy/retention decisions before implementation.

## 25. TENANT ISOLATION, TRANSACTIONS, AND LOCK ORDER

Enforce tenant scope in backend services and database relationships. Validate organization and project scope explicitly and use database constraints to prevent cross-tenant associations where appropriate. The frontend is never a security boundary. Do not introduce PostgreSQL row-level security in the initial implementation without a separately approved design for database roles, policies, transaction-local context, connection pooling, and tests.

Preserve project-first serialization unless a reviewed design proves a change necessary. Design organization and project locking together for organization creation/membership changes, organization-owned project creation, invitation acceptance, ownership transfer, project leadership transfer, offboarding, account deactivation, and multi-project operations. Acquire multiple project locks in ascending UUID order and same-type rows in stable identifier order. Account-only operations must not acquire an account lock and later wait on project or membership locks.

Before implementation, document the lock graph, transaction boundaries, how project authorization observes organization suspension, how project creation serializes with offboarding, and the precise revocation linearization point. Organization lifecycle operations must not retain a conflicting membership lock while waiting indefinitely for project locks. Define finite database lock and statement deadlines before potentially blocking operations, rollback and retry behavior, and sanitized timeout responses. Distinguish PostgreSQL lock/statement deadlines from network or other infrastructure timeout controls. Use real PostgreSQL concurrency tests with separate sessions and bounded deterministic synchronization. Do not claim every possible deadlock is eliminated.

Existing project-scoped project-first serialization and Stage 5 review ordering are accepted behavior. Future organization work must reconcile with them rather than silently changing existing services.

## 26. ADVANCED TASK MANAGEMENT - STAGE 5B

Stage 5B is approved to plan for subtasks, checklists, same-project task dependencies with cycle prevention, collaborators, watchers, comments, mentions, start dates, activity history, and basic task/project templates. Preserve one accountable task assignee. Collaborators receive only explicitly defined permissions; watchers receive authorized notifications and no mutation permissions. Neither automatically receives evidence submission rights: submission remains restricted to an eligible current assignee under existing rules. Comments and mentions require project authorization. Dependencies stay within one project unless a separately approved cross-project design exists. Recurring tasks, advanced templates, Gantt views, and advanced resource planning are optional later capabilities.

The Stage 5B backend uses additive migration `0020_task_collaboration` and allows checklist and discussion participation without changing existing evidence eligibility. Dependencies use project-scoped locks and cycle detection. Task templates create fresh task identities under an explicit assignee. The [Stage 5B architecture](docs/architecture/STAGE_5B_ARCHITECTURE.md) specifies authorization, dates, archival, and API contracts. Guarded acceptance passed with 846 passes and five verified platform skips out of 851 collected tests, and Gate E found no schema drift.

Specify interaction with assignment changes, task completion, archival, and evidence history before implementation. Activity history must reflect actual events.

## 27. EVIDENCE, APPROVALS, REPORTS, AND INTEGRATIONS

### Evidence and attachments

Preserve private storage, authorization, immutable evidence records, recovery controls, and existing PDF/PNG/JPEG/TXT support. DOCX, XLSX, PPTX, and external reference links are planned, not enabled. Before enabling office formats require actual content validation, bounded decompression and archive-bomb protection, macro/active-content policy, malware scanning, size/resource limits, private storage, authorized downloads, and fail-closed production behavior. Production scanner integration is a prerequisite for production use of expanded document types. External URLs are initially stored as references; do not fetch them server-side without an approved SSRF protection design.

### Review and approval

Preserve Stage 5: one immutable final `EvidenceReview` per submission; decisions `approved`, `changes_requested`, or `rejected`; no self-review; independent immutable resubmissions; historical reviewer identity; derived `review_status`; and persisted submission status `submitted`. Reviews do not automatically complete tasks or milestones. No review edit/delete endpoints. Multi-step approvals remain optional. If approved later, implement a separate versioned workflow layer with immutable execution history; do not replace historical reviews. Any relationship between workflow completion and the final review record requires explicit approval.

### Dashboards, reports, and notifications

Stage 7 is planned for persisted-data-based project/milestone progress, task status, workload distribution, deadlines/overdue tasks, bottlenecks, pending reviews, and authorized department summaries. It may include notifications, reminders, escalations, and authorized CSV, Excel, and PDF reports. Queries and exports must respect project visibility and private evidence rules; aggregates must not reveal unauthorized data. Do not implement invasive employee surveillance, hidden activity tracking, keystroke monitoring, or automatic employee rankings. Notifications derive from real domain events and remain safe under retries. Prefer the existing blueprint's PostgreSQL-backed job queue and separate worker unless an approved need justifies otherwise.

### Optional integrations and enterprise capabilities

GitHub is optional for every project type, disabled by default, and never required for core use. Future support may include private repositories, secure credential handling, enable/disconnect controls, and historical provenance. Preserve webhook signature validation, deduplication, stable external IDs, explicit identity mapping, provenance (`webhook`, `historical_api`, `state_snapshot`), and no fabricated history. Never expose credentials to frontend/logs. Additional providers require separate approval.

SSO, timesheets, budgets, resource allocation, restricted client access, advanced custom fields, organization branding, recurring reports, public API, external webhooks, advanced templates/workflows, and AI are optional. AI must not silently mutate records, approve evidence, or make consequential employment decisions.

## 28. APPROVED ROADMAP AND PRIORITIES

Stages 1 through 5 are complete. Approved future roadmap:

| Stage | Scope | Priority |
|---|---|---|
| 5A | Organization workspaces, tenant isolation, project types, account lifecycle, invitations, departments/teams, offboarding, organization audit | P0 |
| 5B | Advanced task management and collaboration | P1 |
| 6 | Complete academic/corporate role-aware frontend workflows | P0 for full product rollout after backend authorization exists |
| 7 | Dashboards, notifications, reminders, authorized reporting | P1 |
| 8 | Optional GitHub and other separately approved integrations | P2 |
| 9 | Production security, scalability, scanner integration, deployment-wide coordination, DB privilege separation, backups/recovery, monitoring, deployment readiness | P0 before production deployment |
| 10 | Optional AI capabilities | P2 |
| 11 | Optional advanced enterprise capabilities | P2 |

P0 means necessary for the secure workspace platform or production gate; P1 means important collaboration/management; P2 means optional/advanced. Priority does not authorize implementation or require every P0 item to ship together. Security-critical prerequisites must be delivered before dependent production use and are not automatically deferred to Stage 9.

## 29. STAGE 5A INITIAL PHASE STRUCTURE

These eight phase boundaries are approved for detailed planning and may be refined based on dependencies. They do not authorize implementation. The detailed design and acceptance criteria in [docs/architecture/STAGE_5A_ARCHITECTURE.md](docs/architecture/STAGE_5A_ARCHITECTURE.md) are the canonical Stage 5A architecture and supplement this master specification; applicable Stage 1–5 guarantees remain binding. The targeted architecture corrections recorded there supersede earlier conflicting descriptions.

1. **Architecture and policy:** permission/visibility matrix, tenant boundaries, lifecycle rules, lock graph, transaction design, privacy decisions, and acceptance criteria. The exact implementation protocol requires detailed Phase 1 architecture approval.
2. **Organization-independent account lifecycle and security foundations:** mandatory authentication-version enforcement and fresh-login cutover; global membership epochs; explicit email verification/legacy compatibility; secure recovery and verification token foundations with production delivery disabled until configured; generic responses, bounded timing mitigation, rate limits and abuse controls (without claiming complete timing non-enumeration); account-security append-only audit; deactivation and anonymization foundations; retrofits to every existing protected read and mutation path; responsibility safeguards for existing independent projects; global emergency security holds; verified restoration; and controlled independent-project emergency leadership recovery. A held sole Leader remains structurally current but operationally ineligible, freezing ordinary project mutation. Phase 2 alone does not complete organization-dependent lifecycle controls and must not expose partially retrofitted authentication or hold behavior.
3. **Organization data foundation:** organization models, persistent organization membership identities and historical episodes, organization-scoped authorization generations, additive migration, tenant-binding constraints, and append-only organization audit schema/protections. Preserve existing data and legacy independent projects. Audit foundations must exist before audited organization mutations are enabled.
4. **Organization services:** organization membership management, tenant authorization, ownership transfer foundations, and organization-scoped project creation.
5. **Departments, teams, and invitation foundations:** explicit historical department/team memberships and secure invitation functionality may be implemented and tested. Production organization onboarding remains disabled until all applicable lifecycle and tenant safeguards in the acceptance gate below are complete.
6. **Organization-owned project integration and lifecycle completion:** organization ownership safeguards and transfer interactions; organization-dependent account deactivation, deletion and anonymization; membership revocation and bounded project-membership cleanup; pending invitation handling; organization and project leadership resolution; outstanding task assignment resolution; tenant-scoped emergency recovery; immediate tenant authorization revocation; persistent cleanup state where necessary; idempotent retries and failure visibility; and historical record preservation.
7. **API integration, security, migration, and concurrency verification:** verify lifecycle, invitation, onboarding, offboarding, and tenant authorization requirements together, including PostgreSQL concurrency and migration compatibility.
8. **Independent acceptance and closure:** remediation, documentation, full verification, approved Git workflow, and CI.

### Production organization onboarding acceptance gate

Do not enable production organization onboarding until applicable account lifecycle controls are implemented and accepted; organization ownership safeguards are enforced; project leadership and task assignment invariants are preserved; invitation acceptance and revocation are secure; organization-dependent lifecycle integration is complete; tenant authorization is enforced across relevant access paths; offboarding promptly revokes access; and relevant authorization and concurrency tests pass. Completion of Phase 2 alone does not satisfy the complete account lifecycle requirement. The detailed implementation protocol remains subject to Phase 1 architecture approval.

**Phase 6 local acceptance (2026-12-25).** Revision `0019_project_tenant_integrity` adds tenant-bound project associations, generation-bound membership provenance and bounded cleanup of obsolete grants. Guarded focused and complete PostgreSQL regressions passed. The v4 application requires revision 0019. Supported older prepared v2/v3 schemas retain independent-project access and deny linked-project access. Deployment and protocol activation require separate approval.

**Stage 5A final acceptance.** Phases 7 and 8 independently reviewed and verified the integrated implementation. An organization with open linked projects cannot be archived. Held-owner policy limits administrative operations to authorized containment, while audited restore and archive endpoints share the legacy lifecycle transition service. The final guarded ledger covers 841 distinct tests with 836 passes, five verified platform skips, and zero failures or errors. No historical migration was changed during final acceptance.

## 30. MIGRATION, COMPATIBILITY, AND VERIFICATION

Use additive migrations after `0008_evidence_reviews`; never rewrite applied migrations. Preserve user/project identifiers, membership episodes, milestones, tasks, activity, submissions, files, reviews, and storage identity pairing. Backfill legacy projects to `academic` and leave them independent. Do not silently associate them with organizations or alter access semantics. Keep existing API behavior compatible where practical. Downgrades must refuse if removal would destroy meaningful new data; never reset or recreate databases as a migration strategy. Security rollout must drain incompatible workers before activation, require fresh authentication, and prohibit rollback to application versions that ignore persisted holds, auth versions, epochs, tenant generations, verification state, governance freezes, or tenant authorization. Prefer forward remediation or a separately verified compatible rollback; never reset security state to make old code work. Signing-key rotation may be required for token cutover but does not make authorization-incompatible code safe.

Retain the fail-closed `BUILDTRACE_TEST_DATABASE_URL` guard. Never run destructive fixtures against development/production databases. Use isolated schemas for migration tests and independent PostgreSQL sessions with bounded deterministic synchronization for concurrency tests. Restore or invalidate pooled connections safely. Run test suites sequentially when sharing the dedicated database. Keep the accepted Stage 1 through Stage 5 regressions; report actual counts and platform skips, not expected counts as results.

New acceptance coverage includes cross-tenant isolation, shared users across organizations, organization/project role boundaries, administrators denied private evidence, ownership transfer, recovery/token revocation, deactivation, invitation expiry/single-use, department/team membership, project creation/offboarding races, project writes/revocation races, evidence/review denial after offboarding, multi-project lock ordering, leadership/assignment preservation, migration backfill/downgrade refusal, historical record preservation, and independent-project compatibility. Continue focused/full backend tests, Ruff, compilation, Alembic current/check, relevant frontend checks, complete diff review, and actual CI verification.

## 31. CURRENT REPOSITORY WORKFLOW AND DOCUMENTATION STATUS

The verified repository uses branch `main` and remote `origin`; inspect live Git state for each operation. Workflow: inspect and plan; obtain scope approval; implement only approved scope; run focused/full regressions; independently review; remediate confirmed defects; stage only approved files; commit descriptively; push to verified `origin/main` only when authorized; confirm GitHub Actions; update progress accurately. Never stage `.vscode/`, `.env`, credentials, backups, or private evidence. Distinguish user-confirmed CI from independently inspected runs and never invent test counts.

`PROJECT_PROGRESS.md` is chronological implementation/operations history. This specification defines current accepted behavior and approved future requirements. Neither may imply that future work is accepted before review. The latest local migration is `0012_account_lifecycle`; the dedicated test database was verified at this revision using the fail-closed guard during Phase 2.5 implementation. The development database remains recorded at `0008_evidence_reviews` and was not migrated for Stage 5A. The Stage 1–5 baseline is stated in Section 21; current Stage 5A verification is recorded in `PROJECT_PROGRESS.md`.

## 32. STAGE 5A CANONICAL ARCHITECTURE AND ACTIVATION BOUNDARIES

The detailed accepted Stage 5A design is maintained in [`docs/architecture/STAGE_5A_ARCHITECTURE.md`](docs/architecture/STAGE_5A_ARCHITECTURE.md). It defines organization/project permission matrices, email identity and legacy-account handling, authentication versions, global membership epochs, tenant-specific authorization generations, emergency security authority, governance freezes, API/command contracts, audit, and operation-specific PostgreSQL transaction sequences. Phases 2.1?2.4 are accepted. Phase 2.5 implementation and targeted corrections are locally verified and independent security re-review passed and administrative closure is underway; final Git/CI closure is not yet verified or operationally activated. Organization-dependent features and Phases 2.6?2.7 remain unimplemented. The persistent security protocol remains prepared, and production operator command execution remains disabled because no approved host authenticator is configured. If a conflict is found, correct both documents through an approved documentation change before implementation; do not resolve conflicts by silently weakening existing guarantees.

Every protected read and write must enforce active account status, absence of a global security hold/anonymization, valid mandatory `auth_version`, and applicable current membership authorization. Project membership history is not itself authorization. Independent project memberships are fenced by `users.membership_epoch`; organization-owned project access additionally requires the active current organization membership episode and matching tenant-specific authorization generation. Permanent offboarding advances that tenant generation immediately; rejoining creates a new generation, and stale project membership episodes cannot authorize the new episode. Cleanup is bounded and generation-scoped. Organization administration and division membership do not grant project content access.

Email verification state is explicit. Legacy unverified accounts retain only the approved compatibility for existing independent-project workflows; organization onboarding requires verified mailbox ownership. Newly registered unverified accounts cannot acquire protected project history before a mailbox claim. An unverified pre-registered account must not retain potentially attacker-selected credentials after the legitimate mailbox owner establishes the claim. Recovery, verification and invitation tokens are purpose-bound, recipient/generation-bound, single-use and stored as digests; production delivery remains disabled until a secure delivery/retry mechanism is configured.

Account-only security operations follow Account → account-specific records and never acquire Organization or Project locks afterward. Project operations follow Project (UUID order) → Organization → Account → organization identity/membership → ProjectMembership → dependent rows; organization-only operations follow Organization → Accounts → organization memberships → organization-scoped records. New project creation is the documented exception because no project row yet exists. All authorization is rechecked under the relevant locks with finite PostgreSQL deadlines. Mandatory security audit events commit atomically with the mutation they record.

Emergency security holds are separate from ordinary deactivation, suspension, archival, and offboarding. Each non-archived project retains exactly one structurally current Leader episode. A held or otherwise ineligible Leader causes a derived governance freeze: ordinary mutations fail, policy-authorized historical reads remain subject to account, project and organization predicates, and no arbitrary successor is appointed. Phase 2 may activate global holds only after every existing protected path enforces the hold and freeze. It includes verified restoration and, only after operator/audit gates, controlled emergency transfer for independent projects to a specifically nominated eligible Student. If no eligible successor exists, the hold still takes effect and the project remains frozen pending restoration or separately approved audited recovery. Organization-dependent emergency ownership/leadership recovery belongs to Phase 6. Security operators have no private project/evidence/review access.

Production organization onboarding remains disabled until lifecycle, audit, invitation, tenant authorization, ownership/leadership/assignment safeguards, offboarding revocation, and relevant authorization and concurrency tests have all passed independent acceptance. Development/prod database migration is never performed by destructive reset; additive migrations preserve history and paired evidence-storage identity. Incompatible old application versions cannot be used after security-state activation; signing-key rotation alone does not make them safe.


### Current Phase 2.6 implementation status

This current status supersedes earlier roadmap snapshots in this specification that described Phase 2.6 as deferred or unimplemented. Phase 2.6 implementation is complete locally and remains pending final owner acceptance. The earlier Batch 5 regression was 682 collected, 677 passed, 0 failed, and 5 existing platform-specific skips. The later CR-2 implementation regression was 703 collected, 698 passed, 0 failed, and 5 existing skips (exit code 0; 14 minutes 29 seconds); preserved output: `C:/Users/user/AppData/Local/Temp/buildtrace-cr2-final-1fd881e245044052bbbc7d91e9f8e226/pytest-backend.log`. The earlier CR-3 infrastructure attempt had 3 scanner passes and 114 database-backed fixture setup errors, which were neither assertion failures nor successful verification. After owner-confirmed infrastructure recovery, guarded checks confirmed revision `0013_emergency_security`, capability `account_security_v4`, protocol `prepared`, the designation hold-generation column/constraint/history trigger, clean Alembic current/check, and no leftover migration schemas, test failpoints, or other idle transactions. CR-3 focused selections reported 37 passed, 54 passed, then 11 passed, 1 failed, and 2 existing platform-specific skips. The failure was `test_scanner_process_deadline_terminates_worker_and_releases_capacity`: the follow-up clean scanner did not enter scanner code within its 15-second bound. The independent full backend regression was withheld after this failure. Exact logs and details are in `PROJECT_PROGRESS.md`; no fresh CR-3 full-suite result is claimed.

CR-1 corrected governed operator-case expiry with fresh post-lock database time and introduced governance-first preflight reads in a rolled-back savepoint that preserves caller-owned root transactions. Reported actual-service migration races cover operator request/approval, custodian bootstrap/change request/change approval, emergency transfer request/execution, and emergency hold; the emergency migration suite contains 30 tests. CR-2 corrected a demonstrated audit-construction deepcopy mechanism by moving SQLAlchemy mapped column definitions to module scope; this evidence does not establish every historical R-06 cause. Bootstrap-expiry test search-path cleanup and scanner test-only timing/synchronization corrections are recorded; production scanner deadlines were unchanged. SEC-REV-01 through SEC-REV-04 received favorable source-level review, SEC-REV-05 was accepted, and scanner test integrity was accepted. R-01, R-03, R-04, R-05, and R-06 remain historical uncertainties; later passing runs do not establish every original cause. Earlier guarded Alembic target-resolution and installed-schema mismatch incidents remain documented. See `PROJECT_PROGRESS.md` for evidence and limitations.

Implemented contracts include immediate emergency holds and independent review; distinct-human emergency custodian bootstrap and subsequent governance; independent restoration identity verification and incident clearance; governed, challenge-based restoration with bounded cleanup; no automatic revival of suspended privileged authority; immutable episode-bound successor designation and consent with permanent hold-generation invalidation; frozen-project restrictions; and governed emergency transfer preserving exactly one Leader and task attribution. Public routes expose restoration challenge redemption and ordinary successor consent only; privileged emergency commands remain internal and governed. Full behavior, API contracts, transaction ordering, test evidence, production limitations, and historical uncertainties are recorded in `PROJECT_PROGRESS.md` and `docs/architecture/STAGE_5A_ARCHITECTURE.md`.

Phase 2.7, organization functionality, and production activation work have not started. Production delivery, host authentication, operator/custodian commands, identity verification, offline authority recovery, cleanup scheduling, and protocol activation remain disabled or unavailable. Old-worker draining and fencing remain prerequisites.

## Phase 2.6 SCAN-01 verification addendum

The scanner completion deadline uses a monotonic deadline and a process-sentinel wait. Completion is accepted only when the sentinel wait returns readiness and the readiness observation occurs strictly before the deadline. A result cannot become successful solely because the child exited before a later `is_alive()` check. The configured timeout is unchanged and begins after `Process.start()` returns; process startup remains outside the deadline. Termination, hard-stop, joining, quarantine, capacity retention/release, exit-code and scan-result validation remain in effect.

The deterministic regression covers late/exact-boundary and timely sentinel observations, empty wait results, invalid results, unsuccessful exits, and unconfirmed-termination quarantine. Real-process tests cover scanner timeout, termination, capacity reuse, and Windows abrupt-worker-exit lease recovery. The precise historical scheduling cause and earlier scanner child-initialization delays remain unknown; this correction does not claim to explain them.

The final backend run collected 708 tests: 703 passed, 0 failed, and 5 existing platform-specific skips. Ruff, in-memory compilation of 72 repository-owned Python files, guarded Alembic current/check, installed-schema consistency, cleanup inspection, and whitespace checks passed. The dedicated test database remains at `0013_emergency_security`, capability `account_security_v4`, protocol `prepared`. Phase 2.6 remains pending consolidated independent CR-3 review and final owner acceptance. Production infrastructure remains disabled, and old-worker drainage/fencing remain mandatory. See `PROJECT_PROGRESS.md` for exact commands, logs, focused results, skip reasons, and historical evidence.

**LIFE-01 and final implementation verification:** Lifecycle operation timestamps and default cleanup lease scheduling now use PostgreSQL `clock_timestamp()` consistently. A deterministic 25-second application-clock skew test failed before and passed after correction; lifecycle/concurrency/recovery passed 106, emergency cleanup/restoration passed 20, and the final full run passed 704 of 709 with 5 existing skips and exit code 0. This is not yet final targeted independent CR-3 acceptance. The initial independent 708-test failure remains preserved as historical evidence; its full details, correct physical timestamp mapping, logs, guarded database results, and remaining uncertainty are in `PROJECT_PROGRESS.md`. Phase 2.6 remains pending final independent acceptance and owner approval.

**Final targeted independent CR-3 acceptance:** LIFE-01 was independently reviewed; focused lifecycle/concurrency/recovery and emergency cleanup/restoration selections passed 106 and 20 tests, respectively. The full backend regression collected 709: 704 passed, 0 failed, and 5 existing platform-specific skips (exit code 0). Static, guarded migration and installed-schema checks passed. The prior 708/702/1/5 independent result and failure evidence remain preserved as history. CR-3 is ready for final owner acceptance; Phase 2.6 is not closed pending that approval. Production prerequisites include trusted administrative authentication, delivery and scanner configuration, disabled cleanup scheduling/activation, and old-worker drainage and fencing.

### Final owner acceptance — Stage 5A Phase 2.6

The owner accepted Phase 2.6 after independent CR-3 passed. Final independent regression: 709 collected, 704 passed, 0 failed, five existing platform-specific skips, 692.03 seconds, exit code 0. Acceptance is for prepared-mode development and does not imply deployment, production readiness, or activation. Commit/push and GitHub CI verification are pending. Phase 2.7 is next only after push and green CI. Production delivery, trusted administration, scanner deployment configuration, activation readiness, and old-worker drainage/fencing remain gates; protocol remains prepared.

SCAN-02 bounded collection correction: following independent review, the owner authorized replacing zero-duration polling with a 1 ms positive interval capped by the remaining original monotonic deadline. The implementation rechecks time after waiting, rejects unavailable and late exit status, and avoids waiting when status is already collected. Deadline and process cleanup protections remain unchanged. Deterministic scanner tests plus complete storage/evidence API modules passed 93 tests with 5 existing platform skips. Ruff, compilation and diff checks passed. The earlier full Windows regression predates this narrow correction; local Linux execution and GitHub Linux CI remain pending. The exact historical CI child status is unknown.

CI budget update: the latest Linux/Python 3.12.16 backend run exceeded 90% progress and ended at the 240-second timeout with exit 124. No assertion failure was reported, and the earlier scanner capacity failure did not recur; the incomplete run does not prove whether the tail was slow or stalled. The 240-second safeguard was introduced after an earlier Linux crash-handoff hang whose cleanup deadlock was later corrected, then retained when verbose diagnostics were removed. The backend CI limit is now 600 seconds with TERM and the existing 10-second KILL escalation; step/job limits are 12/20 minutes. Per-test progress, top-20 durations and bounded faulthandler diagnostics are enabled. Guards and individual operation deadlines are unchanged. Full Linux acceptance remains pending.

### Phase 2.6 closure and Phase 2.7 authorization - 2026-12-20

The owner has closed Phase 2.6 and confirmed GitHub CI green for commit `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`. Earlier counts, failures, uncertainties, and prepared-mode limits above remain historical evidence. Phase 2.7 implementation is authorized but has not started. The accepted architecture defines its broad integration and activation gates, but not the activation authority/quorum or the mandatory-versus-feature-disabled readiness matrix. No protocol or database state was changed while this decision remains open.

## 33. PHASE 2.7 — SECURITY PROTOCOL ACTIVATION (CURRENT ADDENDUM)

This section supersedes earlier roadmap/status snapshots in this document that described Phases 2.6 or 2.7 as unimplemented or awaiting activation-policy decisions. Phase 2.6 is owner-accepted and closed for prepared-mode development. Its final independent baseline is 709 collected, 704 passed, zero failed and five existing platform-specific skips (692.03 seconds, exit code 0); Phase 2.6 CI green was owner-confirmed for commit `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`. Historical failures, uncertainty records and previous counts remain historical evidence and are not erased. Phase 2.7 is authorized and under implementation; it is not independently accepted or production activated.

Migration `0014_protocol_activation` is additive after 0013. Activation requires revision `0014_protocol_activation`, capability `account_security_v4`, protocol version 1, and current `prepared` state. The only activation path is the existing governance-serialized internal security case: two distinct eligible security operators with distinct trusted human identities, current trusted host authentication, exact case/payload/operator-generation binding, fresh authoritative authentication/authority/case-expiry checks under the established lock order, at least three distinct eligible emergency custodians separate from operator humans, scoped trusted readiness evidence, and mandatory transactional audit. No custodian substitution, self-approval, JWT-only authorization, environment/configuration activation, automatic startup activation or unauthenticated CLI override is permitted. One pending activation is serialized; replay and already-active outcomes are explicit. Activation is an atomic prepared-to-active transition.

Database provenance binds the active singleton to its completed governed case, approval and typed activation audit event. Triggers prevent active-state reversal, deletion and truncation; protocol/key/capability state cannot move backward. Downgrade of 0014 refuses activated state or any activation case/event history; an empty prepared installation can downgrade. Migrations 0001–0013 remain immutable.

Production readiness is fail closed. Required deployment/provider evidence includes trusted administration authentication; two eligible operators and three distinct emergency custodians; functional mandatory audit; verified old-worker drainage, traffic fencing and reconnection prevention; bounded cleanup scheduling; offline authority recovery; trusted independent identity and incident-clearance providers; secure email and encryption keys; and account recovery/restoration infrastructure. The application checks schema/protocol/quorum/audit state and uses a trusted scoped readiness adapter for external facts it cannot observe. The production adapter is unavailable by default; caller assertions and configuration presence do not count. Isolated test adapters are not production readiness mechanisms.

Scanning is separately disabled only when evidence operations requiring it fail closed. Production `development_unscanned` mode is rejected. Optional GitHub, AI and unrelated future capabilities are not activation prerequisites. After activation, provider loss leaves protocol/security state active and immutable, marks readiness degraded, and fails closed only for affected operations where isolation is safe. Recovery is operational or forward-compatible; holds, versions, epochs, authority history and consent history are never reset.

Deployment must stop incompatible workers, drain in-flight operations, prevent reconnection and restrict traffic during activation; application startup checks cannot fence already-running binaries. Reopen traffic only after trusted verification that compatible workers are deployed. No ordinary `workers_drained` boolean is accepted. After activation, protocol/migration rollback is forbidden. An application rollback is allowed only to a version explicitly verified to preserve active v1/v4/revision-0014 security semantics. If no compatible version exists, keep traffic fenced and deploy a compatible forward fix.

Current Phase 2.7 verification and production limitations are maintained in `PROJECT_PROGRESS.md`. The guarded dedicated database remains prepared outside isolated activation tests. Phase 2.7 awaits consolidated independent acceptance; Phase 3 remains future work after that acceptance.

### Phase 2.7 current verification checkpoint

The focused activation/migration/startup selection passed 44 tests. The final full backend regression and guarded Alembic verification remain unrun. A manual Alembic `current` invocation omitted `BUILDTRACE_TEST_DATABASE_URL` and returned `0008_evidence_reviews`, matching the recorded development-database revision. It was a read-only command; the target is not independently established, so possible development-database access is recorded as unresolved. No more database operations were performed. Do not accept Phase 2.7 until the target incident is addressed and all final guarded checks pass. See `PROJECT_PROGRESS.md`.

### Phase 2.7 final target and regression reconciliation — 2026-12-20

The target resolver was statically verified: explicit `BUILDTRACE_TEST_DATABASE_URL` invokes strict local test-target validation; otherwise Alembic uses ordinary `DATABASE_URL` or application settings. The incident resulted from omitting the guard variable; no resolver defect was demonstrated. The actual target of the earlier command remains unknown. It was reported read-only and no mutation was reported, which does not prove whether development data was accessed or rule out unreported mutation. Follow-up did not contact the development database.

The explicitly guarded connection resolved to and confirmed `127.0.0.1:5433/buildtrace_test`, role `buildtrace`. Alembic current/check passed at revision `0014_protocol_activation`; capability `account_security_v4`, protocol `prepared`, activation provenance constraints, monotonicity/history protection triggers and foreign key were verified. There is no activation history in the persistent test database. Cleanup found no isolated migration schemas, failpoint triggers or other idle-in-transaction sessions.

The final complete backend regression passed: 738 collected, 733 passed, zero failed, five existing platform-specific skips; pytest duration 917.70 seconds, wrapper wall time 923.15 seconds, exit code 0. Full output is preserved at `C:\Users\user\AppData\Local\Temp\buildtrace-phase27-final-verified-53477938848b47988ad53d7b0178bb6d\\pytest-backend.log`. Earlier full-run failures remain recorded as intermediate evidence. Phase 2.7 implementation awaits consolidated independent acceptance; the persistent protocol remains prepared. Real production providers, recovery/delivery/cleanup infrastructure and trusted deployment worker-fencing remain production prerequisites. No production readiness or activation is claimed; Phase 3 follows independent acceptance.

### Phase 2.7 CR-1 corrective verification — 2026-12-20

Final governed activation now uses a trusted internal execution interface that owns one restricted transaction for governance validation, current authority/quorum checks, trusted readiness verification and consumption, approval, mandatory audit, case completion, activation provenance and the prepared-to-active transition. Actual isolated non-superuser roles verified ordinary-role denial of direct activation, readiness/provenance fabrication and executor-role assumption. The production executor and readiness boundary is unavailable; non-isolated production activation fails closed.

Readiness binds deployment, exact case, revision `0014_protocol_activation`, capability `account_security_v4`, protocol v1, attestor, issuance/expiry and required evidence. PostgreSQL `clock_timestamp()` is authoritative after locks. Future, expired, consumed, cross-case/cross-deployment and incompatible evidence is rejected. Maximum age and validity are 300 seconds, with exact boundaries rejected.

The demonstrated TEST-01 mechanism was three pooled observer connections retaining a session-level `search_path` to a temporary schema after that schema was dropped. The preflight lock/savepoint test now uses the scoped connection helper, which resets the search path before pool return. A same-backend pool-reuse regression verifies restoration. The historical focused run had 313 passed, three failed and four teardown errors. Its exact command, now supplied for independent reproduction, was `.\\.venv\\Scripts\\python.exe -m pytest tests/test_stage5a_protocol_activation.py tests/test_stage5a_protocol_activation_migrations.py tests/test_stage5a_security_operators.py tests/test_stage5a_authentication.py tests/test_stage5a_security_audit.py tests/test_stage5a_emergency_migrations.py tests/test_stage5a_account_lifecycle.py tests/test_stage5a_recovery.py -q`. Relevant grouped modules later passed 224 tests with zero failures/errors; the historical UndefinedTable failures are not all attributed to the reproduced observer leak.

Final backend regression: 743 collected, 738 passed, zero failed, five existing platform-specific skips; pytest 1,830.60 seconds, wrapper 1,835.09 seconds, exit code 0. Guarded Alembic current/check passed, and installed activation provenance/freshness constraints plus monotonicity/history triggers were present. The guarded database remains prepared with zero activation attestations/events, isolated schemas, temporary test roles, failpoint triggers or idle-in-transaction sessions. Phase 2.7 CR-1 awaits consolidated independent acceptance; production prerequisites remain unchanged.

The earlier independent focused result (313 passed, three failed, four teardown errors) remains historical evidence at `C:\Users\user\AppData\Local\Temp\buildtrace-phase27-independent-focused.log`. Its `UndefinedTable` traces are consistent with schema-path contamination, but the historical initiating connection was not recorded; the current reproduced observer leak is not asserted as the cause of every earlier failure.

### Phase 2.7 CR-1 final independent acceptance

ACT-01, ACT-02 and TEST-01 passed consolidated independent review. The exact eight-module selection passed 321 tests, zero failures/errors, in 485.11 seconds (wrapper 490.92 seconds, exit 0). The accepted implementation full regression remains 743 collected, 738 passed, zero failed and five existing platform-specific skips (pytest 1,830.60 seconds, wrapper 1,835.09 seconds, exit 0). The guarded database is at `0014_protocol_activation`, capability `account_security_v4`, protocol `prepared`, with no activation evidence/history; Alembic current/check passed. Phase 2.7 is accepted for prepared-mode development pending green Linux CI. Production activation and deployment readiness are not claimed.

### Stage 5A Phase 3 — organization data foundation (2026-12-20)

Phase 2, including Phase 2.7, is owner-accepted and closed. The owner confirmed GitHub CI green for commit 207fd4c811264b7ab09402183a6c22302e90cc78. Phase 3 adds migration 0015_organization_foundation after 0014_protocol_activation; it does not modify migrations 0001–0014 or activate the protocol.

Phase 3 implements academic and corporate organizations, organization lifecycle state, persistent (organization,user) membership identities, historical membership episodes, positive organization authorization generations, typed append-only organization audit events, and nullable projects.organization_id with a separate academic/corporate project_type. Existing projects remain independent (organization_id IS NULL) and retain academic compatibility by default. Project type and organization type are distinct. Database constraints provide a unique current membership episode, at most one structural owner, a deferred exactly-one-owner invariant for non-archived organizations, generation/history protections, restrictive foreign keys, and exact composite tenant/provenance bindings. Organization roles do not grant project-content access. No row-level security is introduced.

This is a data and integrity foundation, not organization APIs or an incomplete authorization layer. Following the detailed phase plan, departments, teams and invitations remain Phase 5; organization service paths are Phase 4; lifecycle/offboarding cleanup integration is Phase 6. The Phase 3 application binary requires schema head 0015 at startup because its ORM maps organization project columns. Rolling back to 0014 requires old-worker drainage/fencing and deployment of the compatible prior binary; startup checks cannot stop already-running workers. Activation readiness evidence remains bound to the v4 security contract introduced by 0014. The persistent guarded test database remains prepared.

Final Phase 3 guarded backend regression passed on 2026-12-21: 760 collected, 755 passed, zero failed and five existing platform-specific skips (pytest 981.84 seconds, wrapper 987.87 seconds, exit code 0). Migration 0015 is installed; guarded Alembic current/check passed; the persistent protocol remains prepared. Phase 3 awaits consolidated independent acceptance. Production onboarding remains unavailable pending later service authorization, lifecycle, cleanup and deployment acceptance.

**Phase 3 CR-1 interim access rule:** Until Phase 6 delivers complete tenant-aware project authorization, ordinary project-scoped access must fail closed for every project with non-null `organization_id`, irrespective of project membership, organization membership, role, ownership, or account eligibility. Shared service boundaries must enforce this for direct and indirect resources, including project data, members/history, milestones, tasks/activity, evidence/reviews, and emergency successor/transfer operations; list queries must exclude these projects. Existing independent-project behavior and account-level security/lifecycle protections remain intact. Use the established capability-aware compatibility path so earlier supported prepared schemas do not acquire unconditional `organization_id` references. Phase 6 must replace this temporary denial with complete tenant-aware authorization before organization-associated projects are accessible. This rule does not claim complete operational tenant authorization.


CR-1 verification: the affected focused selection passed 176 tests; the final full guarded backend regression collected 762, passed 757, failed zero and retained five existing platform-specific skips (pytest 1024.46 seconds, wrapper 1030.94 seconds, exit 0). The temporary organization-project denial remains in force until Phase 6 completes tenant-aware authorization.

### Phase 3 CR-2 governance case timestamp correction

Default operator/bootstrap security case creation uses PostgreSQL authoritative time after governance and required account/operator locks. Explicit test or caller timestamp overrides retain their documented behavior. The case transition trigger remains unchanged and continues to reject terminal transitions, missing resolution timestamps and `resolved_at < created_at`. A controlled +25-second application-clock offset reproduced the failure before the correction and passed after it. The original failure's stored creation timestamp was not captured, so its exact historical cause is unresolved. The final guarded backend regression passed 763 collected, 758 passed, zero failed and five existing platform-specific skips (1,108.52 seconds pytest; 1,112.68 seconds wrapper; exit 0). Phase 3 awaits final independent acceptance.

### Phase 3 CR-2 independent acceptance status

A consolidated independent focused run was interrupted after six visible failure markers at 40%. Its captured output has no test identifiers, traceback summary, counts or process exit code. It is not a passing verification result; no rerun was made. Post-interruption guarded cleanup found revision `0015_organization_foundation`, capability `account_security_v4`, protocol `prepared`, and no isolated schemas, idle transactions, organization records, linked projects or activation attestations. Final Phase 3 acceptance remains pending.

### Phase 3 independent verification recovery status

The bounded verbose recovery run stopped while `test_cleanup_completes_with_small_and_exact_batch_backlogs[17]` was in progress. No test failure, traceback, complete test count or pytest exit code was captured. The output wrapper did not enforce its time cap promptly because its pipe read blocked; this is an execution-wrapper limitation and does not establish a test or production defect. No retry was performed. Independent acceptance remains pending.
# Phase 3 independent verification recovery status

The bounded diagnostic runner passed its synthetic process and timeout checks. The exact cleanup-test run failed before test assertions because the fixture's fixed recovery-token UUID `01000000-0000-0000-0000-000000000000` collided with a row already in the guarded test database. Actual pytest exit was 1; no retry or subsequent grouped run was performed. Fixture teardown removed the colliding row, and post-run guarded checks found no organization or linked-project test data, isolated migration schemas, or idle-in-transaction sessions. This is a test-data isolation blocker; the provenance of the conflicting row, the earlier six failure markers, and the historical apparent stall remain unknown. Phase 3 acceptance is pending correction and independent verification. See `PROJECT_PROGRESS.md` for exact evidence.

## Phase 3 CR-3 fixture isolation status

The collision mechanism was reproduced deterministically and corrected in both test-only recovery backlog generators using invocation-specific ordered UUID blocks. The regression passed with two independently seeded backlogs and the legacy-range record preserved. The deterministic regression, both cleanup parameterizations, full lifecycle module and a 114-test related recovery/concurrency group passed. The full security-operator module exceeded the external runner cap without a pytest summary; no complete backend regression was started. The test-fixture correction is in place, but Phase 3 acceptance remains blocked pending bounded verification completion. The earlier six markers and interrupted execution remain unattributed. See `PROJECT_PROGRESS.md` for results and logs.

## CR-3 monitor and verification status

After runner recovery, the targeted operator concurrency case, both parameters and the complete security-operator module passed. The corrected external monitor records heartbeat gaps, uses Windows Job Object process-tree containment and runs guarded diagnostics separately with a short timeout. Gate E collected 764 tests but was interrupted after a 6,388-second heartbeat gap; it has no final pytest result. The monitor detected the expired deadline after resumption and terminated the owned process tree. The cause of the execution gap is not established; an in-process monitor cannot enforce a deadline while unscheduled. The full regression was not automatically repeated. Phase 3 acceptance remains pending Gate E completion. See `PROJECT_PROGRESS.md` for exact logs and timings.

### CR-3 final Gate E recovery

The single authorized controlled recovery completed: 764 collected, 759 passed, zero failed, five existing platform-specific skips and 269 warnings; pytest duration 1,361.83 seconds, wrapper duration 1,369.569 seconds, exit code 0. It ran under the validated external heartbeat runner and Windows Job Object containment. The earlier 6,388-second monitoring gap remains unexplained and is not evidence of a test failure or host-suspension cause. The six original markers and interrupted 356-test selection remain unattributed. The guarded database remained prepared at revision 0015 with null activation provenance; cleanup, Alembic current/check and final static checks passed. Phase 3 is ready for final independent acceptance, not declared accepted here.

### Final independent acceptance blocker

Independent focused verification passed: 357 passed, zero failed/skipped, 188 warnings, pytest duration 953.10 seconds, runner duration 968.04 seconds, exit 0. Final read-only cleanup found `stage5a_lifecycle_f9ba751752b349d58f4e23b788221a96` with lifecycle/security rows. It matches the isolated lifecycle schema naming pattern, but provenance is unknown; it was not deleted. Persistent guarded protocol state remains prepared at revision 0015 with null activation provenance. Final acceptance and commit remain pending resolution of this cleanup blocker; no production or test-source correction is implicated by the focused result.

### Final isolated-schema resolution and local acceptance

The residual schema was established as disposable migration-test data through its exact UUID naming pattern, fixture source, synthetic user pattern, lifecycle/audit aggregate, prepared protocol state, absent activation provenance, and lack of cross-schema references or active sessions. The exact schema was removed with the cleanup form used by the test helper. Post-cleanup guarded verification confirmed zero isolated schemas, zero organization/linked-project test records, zero attestations, and preserved persistent revision 0015/prepared protocol state. Alembic current/check passed. Phase 3 and CR-1/CR-2/CR-3 are locally accepted pending green Linux CI. Exact provenance of the original six markers and earlier monitoring gaps remains unknown; production readiness is not claimed.

# Phase 4–5 implementation status (2026-12-23)

Phase 3 is officially closed by owner decision and green CI at `408259eb8f7e48cdb71c38d547faf521951544ea`. The current combined Phase 4/5 batch implements organization and membership services, ownership transfer, departments, teams, explicit historical division membership, and secure invitation flows. Detailed specification phase boundaries remain binding: Phase 6 owns complete organization-project operational authorization and organization-dependent account lifecycle integration. The Phase 3 fail-closed restriction remains in force, and organization ownership/administration never grants private project access.

Revisions 0016–0018 are additive and preserve migrations 0001–0015. They add tenant-bound division identities and membership episodes, invitation state/history, invitation rate limiting and terminal timestamp checks. Downgrade guards preserve meaningful history. Organization invitation tokens are cryptographically random and stored as digests; acceptance is single-use, expiry and recipient/email-generation bound, and creates no project membership. Production delivery remains disabled and fails closed until the trusted encrypted invitation delivery worker is available. The current verified local database is the guarded test database at `0018_invitation_integrity`, `account_security_v4`, `prepared`; no protocol activation or production readiness is claimed. Final backend regression and independent acceptance remain pending.

The initial full integration run did not pass: 740 passed, 27 failed, five existing skips. Investigation identified stale tests that treated 0015 as the head after `upgrade head`, migration downgrade lock-order inversion against organization-before-account operations, and state-only invitation cancellation updates rejected by the existing terminal-time constraint. Corrections were made in the new migrations, affected migration tests, and invitation service; committed migrations 0001–0015 and their constraints were not changed. The corrected migration/concurrency group passed 114 tests; the expanded operation suite passed 10. Final complete regression is pending, so implementation verification is not yet complete.

Final verification blocker: the full 775-test run returned 769 passed, one failed, five existing Windows/platform skips and exit 1. Failure: `tests/test_stage5a_security_operators.py::test_custodian_grant_revocation_and_hold_races_fail_closed`; PostgreSQL rejected the case transition through `guard_platform_security_case_update()`. Relevant source paths use application `datetime.now(UTC)` for default custodian-change case creation and PostgreSQL `clock_timestamp()` for approval resolution after locks. The exact persisted `created_at` was not captured, so no precise historical clock offset is claimed. This is new evidence affecting accepted emergency-security behavior and needs owner authorization for a narrowly scoped correction. Final Phase 4/5 verification remains blocked.

Before the final regression, guarded Alembic current/check passed at revision 0018 with the protocol prepared. The post-regression guarded connection timed out; database-side cleanup and final current/check therefore remain unverified. The service was not restarted or mutated.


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

### Temporary Linux verification record (2026-12-23)

For the authorized owner-assisted verification only, CI is adjusted on the temporary branch to create disposable PostgreSQL 18 state, validate the guarded test role and revision `0018_invitation_integrity`, and require capability `account_security_v4`, prepared protocol and null activation provenance. The backend step has an 1,800-second test deadline, TERM plus bounded 10-second escalation, sufficient step/job limits, and artifacts retained on failure. The evidence validator requires the expected Linux result of 776 collected, 775 passed, one expected Windows-specific skip, and zero failures/errors. Local YAML, Python and Bash syntax checks and synthetic pass/failure validation passed. No remote branch or Linux test has run; this record does not establish implementation acceptance.


### Phase 4/5 CR2 verified-account and invitation correction ? 2026-12-24

Organization creation and invitation issue/rotation/cancellation now require the authoritative locked actor account to be verified. This remains local to organization operations; the global account eligibility helper and legacy-unverified independent-project workflows are unchanged. Invitation acceptance still requires an authenticated verified account. A mailbox-bound pre-registration claim may complete only an active, unheld, non-anonymized `pending_claim` account, and only when the invitation email generation and any bound account UUID match. Claiming replaces the pending password, verifies the account, advances `auth_version`, and commits membership, invitation acceptance, and organization audit together. Legacy historical accounts, manual-review accounts, and accounts with protected history remain ineligible for mailbox claim.

The independent source reviewer confirmed the invitation correction and found no other material source issue in the inspected Phase 4/5 areas. Guarded PostgreSQL focused verification passed: the organization operations module passed 26 tests; the consolidated organization/authentication/lifecycle/recovery/project-authorization selection passed 199 tests with eight warnings (93.98 seconds, exit 0). Full collection is 792. The temporary Linux CI validator now requires 792 collected, 791 passed, one established Windows-only scanner skip, zero failures/errors, and successful command/tee exits; offline checks accepted valid synthetic evidence and rejected wrong counts, skip identity/reason, extra skips, failures, timeouts, nonzero exits, and incomplete logs. Guarded Alembic current/check reports `0018_invitation_integrity` with no drift; protocol remains `prepared`, activation provenance is null, and post-test organization/invitation/audit/attestation counts are zero.

The earlier Linux run #29 (776 collected) is historical evidence for its earlier source snapshot; it is superseded for CR2 verification by GitHub Actions run #30 on commit `6c5d6bbd7fda2f747f4a8b9c7d711d3e6193f204` (`verification/stage5a-phase45-cr1`). The supplied backend artifact confirms 792 collected, 791 passed, one expected Windows-only skip (`test_scanner_lease_survives_abrupt_api_worker_exit_windows`), zero failures/errors, 272 warnings, pytest duration 268.46 seconds, pytest exit 0, tee exit 0, and no timeout. The status file records both zero exits and `timed_out=false`; the workflow validator was replayed offline against the saved log/status and accepted the evidence. The database preflight records `buildtrace_test` / `buildtrace_test`, revision `0018_invitation_integrity`, `account_security_v4`, prepared protocol, and null activation provenance; guarded Alembic current/check passed. The supplied Actions screenshot shows backend and frontend success (backend 5m 5s, frontend 14s, total 5m 11s). The screenshot and artifact do not expose the complete validator console line, so validator acceptance is supported by the green backend job and the exact offline replay.

At the approved `main` baseline, the backend test step limit is 600 seconds and the job limit is 20 minutes. The final pytest run took 268.46 seconds and the complete Actions workflow took 5m 11s, so these observed timings do not justify a permanent timeout increase. The temporary workflow's 1,800-second test budget remains verification-only and is excluded from the 25-file product integration. CI warnings include Starlette/httpx and Alembic configuration deprecations, a Pydantic serializer warning, and SQLAlchemy transaction deassociation warnings emitted by passing injected-audit rollback cases; they did not fail the run. There is no dedicated pending-claim audit-failure regression, although password replacement, verification, membership, invitation state, and audit are performed before the same commit boundary and the generic mandatory-audit rollback regression passes.

The reviewed CR2 commit is the current source snapshot; no tracked worktree changes remain. Local `origin/main` is still `408259eb8f7e48cdb71c38d547faf521951544ea`, but live `git ls-remote` access was unavailable during this verification, so the remote main ref still needs owner-provided confirmation before integration. Final integration remains pending owner approval. No production readiness or Phase 6 work is claimed.
