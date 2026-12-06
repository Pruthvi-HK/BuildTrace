# BUILDTRACE — MASTER CODEX DEVELOPMENT SPECIFICATION

## 1. PROJECT IDENTITY

**Project Name:** BuildTrace

**Product Type:** Full-stack web application

**Purpose:** Build a secure, role-based project management and work-verification platform for college students, project leaders and faculty mentors.

BuildTrace must manage the complete lifecycle of engineering and software projects, including team formation, task allocation, milestones, evidence submission, reviews, approvals, progress tracking and repository activity.

This is a real application with persistent database records, backend authorization and reliable historical tracking. It must not be implemented as a static dashboard or frontend-only prototype.

## 2. PRIMARY OBJECTIVE

Build the application with the following capabilities:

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

BuildTrace has three project-level roles:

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

IMPORTANT:
Roles are scoped to individual projects. Never use a global account role as a substitute for project membership authorization.

A user can have different roles in different projects.

Global platform administrators must remain separate from project-level roles.

## 4. CRITICAL BUSINESS RULES

These rules must be enforced by the backend and database wherever possible.

1. Every non-archived project must have exactly one active Leader.
2. A project and its initial Leader membership must be created in one database transaction.
3. A project cannot have duplicate active memberships for the same user.
4. More than one active Leader must never exist.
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

Implement the project in this exact order.

Stage 1: Project foundation and memberships.

Stage 2: Membership management and authorization.

Stage 3: Milestones and task management.

Stage 4: Evidence submission and private file handling.

Stage 5: Review and approval workflow.

Stage 6: Frontend application and role-aware workflows.

Stage 7: Dashboard, activity timeline and notifications.

Stage 8: GitHub repository integration.

Stage 9: Security hardening, deployment and production readiness.

Stage 10: Optional AI-assisted insights.

Do not skip stages or start unrelated future-stage functionality without approval.

AI functionality is not part of the initial MVP.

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

## 17. GITHUB WORKFLOW

There are two remotes:

- origin: Original upstream FastAPI template.
- personal: Personal BuildTrace GitHub repository.

The working branch is master.

The personal repository target branch is main.

IMPORTANT:

Never push BuildTrace work to origin.

Use:

git push personal master:main

For every completed stage:

1. Review the agreed scope.
2. Implement the functionality.
3. Run focused tests.
4. Run the full relevant test suite.
5. Run lint and static checks.
6. Verify migrations where applicable.
7. Inspect the complete diff.
8. Check for secrets and unrelated modifications.
9. Commit using a descriptive conventional commit message.
10. Push to personal:main.
11. Verify GitHub Actions.
12. Update the project progress log.

Do not commit or push incomplete, unreviewed functionality.

Never commit real .env files, passwords, tokens or private keys.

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

Only after approval and successful verification, commit and push to the personal repository.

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
- Commit is created.
- Commit is pushed to personal:main.
- GitHub Actions passes.
- Project progress is updated.

## 20. FIRST INSTRUCTION TO CODEX

You are starting development of BuildTrace.

Read and understand this complete specification before taking action.

First inspect the repository and determine its actual state.

If an existing FastAPI template is present, preserve and reuse its working infrastructure.

If the repository is empty, establish the specified architecture without changing the product requirements.

Do not immediately generate the entire application.

Your first response must contain:

1. Your understanding of BuildTrace.
2. Current repository structure and existing functionality.
3. Which development stages are already implemented, if any.
4. Missing functionality.
5. Proposed implementation plan for the first incomplete stage.
6. Expected files to be created or modified.
7. Database and migration strategy.
8. Authorization and security considerations.
9. Testing and acceptance criteria.
10. Risks and unresolved decisions.

Do not write or modify code until the implementation plan has been reviewed and explicitly approved.

BuildTrace must be developed as a reliable, secure, maintainable application, not as a quick prototype.

**Follow the blueprint's product rules and preserve project history, authorization and data integrity throughout development.**