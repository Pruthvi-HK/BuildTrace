# Stage 5B task collaboration

Stage 5B passed independent source review and guarded acceptance. The final ledger combines 442 validated outcomes and 409 resumed passes for 851 exact test identities, with zero failures or errors. Gate E confirmed revision 0020 at head, no schema drift, and prepared protocol with null activation provenance.

Revision `0020_task_collaboration` adds seven tables without backfilling or changing existing task, evidence, or review rows. Existing task endpoints remain compatible with revision 0019. Collaboration endpoints require 0020. The upgrade extends the protocol revision allowlist and leaves protocol state and activation provenance intact. Downgrade refuses collaboration rows and collaboration activity history.

## Authorization

Every request uses the existing account, project membership, global epoch, tenant episode, and generation checks. Ordinary writes pass through the project mutation boundary, including held-owner containment and archive checks. Organization or division roles alone do not authorize these routes.

| Operation | Authority |
|---|---|
| Read collaboration or discussion | Project leaders, mentors, the assigned student, or an explicitly enrolled collaborator with a current grant |
| Create and detach subtasks, schedule tasks, change dependencies, manage collaborators and templates | Current project leader |
| Mutate checklist | Current leader, assignee, or explicitly enrolled student collaborator |
| Watch and unwatch | Self-service for accounts that can read the collaboration view |
| Write a comment | An account that can read the collaboration view |
| Edit or remove a comment | The current author episode for edits or removal, with leader moderation by removal |

Collaboration opens the collaboration view only. It leaves assignment, existing task mutation, evidence submission, downloads, and review privileges on their original authorization paths. Watchers add no privileges. Mentions bind an explicit user UUID to a current readable project membership, deduplicate within the comment, and create no delivery jobs. The API returns comment text as data. Deletion retains attribution and returns a tombstone. Editing replaces the body and records activity while preserving the original mention set without emitting new mentions.

## Data and transactions

Composite foreign keys bind task and membership references to the same project. The existing project identity determines the tenant. A subtask is a fresh ordinary task with one accountable assignee and a one-level parent relationship. Its fields use the existing task PATCH endpoint. Detaching ends the relationship while preserving the task, evidence, and activity. Active relationships and checklist ordering use position and UUID ties. Checklist removals retain the record, and completion progress never changes task status.

The task schedule uses calendar dates. Start dates are optional, omitted due dates preserve the existing due date, and explicit null clears it. PostgreSQL validates start and due dates from both write paths. Dependencies are prerequisite edges within one project. A project update lock serializes graph validation and edge creation, preventing reciprocal concurrent insertions through the service. Related-task reads hide inaccessible prerequisites and subtasks. The blocked flag explicitly describes the visible prerequisites; it does not expose a hidden prerequisite's status. Detaching a subtask leaves its independent task dependencies intact. Archiving the project fences ordinary mutations while preserving historical reads.

Write lock order is project, organization where applicable, accounts, membership authority, task, then collaboration records and audit. Project writes and archival use the same project lock. Organization revocation uses the existing organization boundary. Terminal membership history and stale generations cannot serve as active collaborator or watcher grants. Replaced and permanently obsolete subscriptions are retained as ended history when the task's active participation is modified. A temporarily suspended or held account reserves its existing slot while access is denied. Mutations and their activity and applicable organization audit commit together.

Templates are project-scoped blueprints with bounded title, description, checklist, optional one-level children, and optional duration in calendar days. Applying a template takes an explicit eligible assignee, creates fresh tasks in one transaction and carries no evidence, historical activity, or identity grants from another task. If no start date is supplied, the duration does not generate dates.

## HTTP

Under `/api/v1/projects/{project_id}/tasks/{task_id}`, `GET /collaboration` returns current authorized checklist, visible relationships, schedule and participation. The mutation families are `/schedule`, `/subtasks`, `/dependencies`, `/checklist`, `/collaborators`, `/watch`, and `/comments`. Comments and the project-level `/task-templates` collection use bounded limit and offset with deterministic ordering. Applying a template uses `POST /task-templates/{template_id}/apply`. OpenAPI declares the exact paths and payloads. Notification transport, automatic scheduling, and the Stage 6 frontend remain outside this stage.
