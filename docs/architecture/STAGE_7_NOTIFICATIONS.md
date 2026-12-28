# Phase 7.3 notifications

The centre is a chronological assignment register. Reuse Ink Navy #192A3C, Blueprint #214B72, Drawing Paper #F1F5F8, Sheet #FFFFFF, Oxide #9B482F and Slate #526476 with their existing dark equivalents. Keep display typography for the title and body typography for controls, titles and timestamps.

First sketch

    Notifications          [Mark all]
    [All] [Unread] [Assignment]
    [card: action | date] [card: action | date]

The card arrangement breaks chronological scanning and duplicates the shell indicator. The revised design uses compact register rows and one explicit unread marker in text.

    Notifications                 [Mark all as read]
    [Read state] [Category]
    [Previous] [Next]
    Task title                         Occurred time
    Assigned by the Project Leader / Unread           [Mark as read]
    ...

Left-align titles and preserve wrapping. On mobile, controls and row actions form a second line. Loading, no results and failures have distinct text. The shell shows a count only after the authenticated server request completes. Opening a task never implicitly marks the item read.

## Accepted assignment baseline

Task creation, reassignment, subtask creation and bounded template application use immutable task activity IDs. Each eligible assignment binds the exact project membership episode, with actor self-notifications excluded. Reassigning to the same assignee creates no new activity. Titles and task links resolve at read time. Reassignment away, revoked membership, stale epoch or tenant generation, held accounts and suspended organizations suppress access. Authorized archived project records remain accessible. The projected role attribution is the Project Leader or Project Manager role that authorized the assignment. The immutable activity retains the actor identity.

The assignment acceptance snapshot did not yet include membership, evidence, discussion, watched-task or milestone notices. The catalogue expansion below supplies their typed sources and authorization rules. The implementation does not replay older activity history.

## Durability, read contracts and operations

Revision `0022_notification_jobs` adds an indexed queue with project-bound event and recipient membership foreign keys. Pending jobs and their events commit in the same transaction as the business mutation. Downgrade refuses to discard any job history. The isolated test database was migrated through the pinned guarded runner. The development database was not migrated.

Run one explicit bounded batch from the repository root with `python -m backend.app.notification_worker --limit 20` using the intended, migrated application database. The default is 20 and the maximum is 100. An operator owns invocation and failure review. No scheduler or process starts automatically. Selection orders due jobs by database time and event ID. Each worker takes the canonical project authorization locks before claiming a single job with `FOR UPDATE SKIP LOCKED`. Recipient insertion and final state commit together; a process exit before commit releases the database lock and leaves the job available. A lease and external delivery are unnecessary for this database-only transaction. The uniqueness constraints deduplicate business events and recipient episodes. Known revocations suppress the job; unexpected failures roll back it and record bounded exponential backoff in a separate transaction. Five failures produce a terminal state. The command returns a nonzero exit code for retries or terminal failures observed in that batch. Existing terminal rows stay queryable for operational review.

- `GET /api/v1/notifications` accepts `state=all|unread`, optional `category=task_assigned`, and paired `before` and `before_id` cursor fields. The page size defaults to 20 and is capped at 50. Rows sort by creation timestamp and notification ID in descending order; the client preserves submillisecond timestamps.
- `GET /api/v1/notifications/unread-count` counts currently visible unread rows for the authenticated account.
- `POST /api/v1/notifications/{id}/read` uses locked project authorization and changes the owned timestamp once.
- `POST /api/v1/notifications/read-all` accepts the timestamp and ID of a visible recipient-owned row. The statement validates the anchor and updates currently eligible rows through that inclusive boundary. Newer notifications remain unread. An invalid or inaccessible anchor changes nothing.

List, count and mark-all each evaluate visibility and result within one SQL statement snapshot, with exact account version, membership episode, tenant generation and current assignment checks. Page display resolves titles and projects set-wise. Each destination route independently checks ordinary task access. Successful read actions refresh the count and reconcile the page with persisted state. The count refreshes on authenticated entry, explicit notification navigation, successful reads and foreground return. No background polling or private browser storage is used.

The measured frontend bundle is 88.96 kB initial and 117.67 kB total JavaScript gzip, with 4.82 kB initial and 7.70 kB total CSS gzip. The lazy notification chunk is 1.39 kB JavaScript and 0.56 kB CSS. No dependency changed. The delayed synthetic flow observed 17 API requests across sign-in, filters, paging and read mutations. PostgreSQL production-scale plans, mark-all work at unusually high per-user volumes, and worker throughput at scale remain unmeasured.

## Rendered review

Chromium rehearsed widths 320 through 1920 px in both themes. Sampled axe checks at 390 and 1440 px reported zero violations. Inspection moved pagination ahead of the long register so users can reach it without tabbing through every row. The heading regains focus after pagination and successful read actions. The delayed rehearsal verified keyboard sign-in, category and unread filters, next and previous pages, failed read feedback, successful read reconciliation and an empty unread filter. Independent rendering engines and interactive screen-reader verification remain outstanding.

## Guarded verification record

Recovered evidence includes the isolated migration, six focused worker and legacy assignment cases, and eight API and migration-head cases. The worker suite exposed a final-retry flush ordering issue. Reading the database time before updating the retry count keeps the terminal state and count in the same flush. Successful validations were retained when later checks failed.

A new collaboration assignment case passed. The live Chromium test then passed with 182 source and asset fingerprints, 39 heartbeats, Windows Job Object containment and a 0.148-second maximum monitoring gap. It used academic and corporate project assignments, desktop keyboard read actions, exact task navigation and a mobile organization administrator account without project membership. Earlier browser runs identified a reserved fixture email suffix rejected by the existing members endpoint. The fixture uses accepted synthetic addresses and verifies the member request before the browser journey.

The guarded postflight left the test database at `0022_notification_jobs` with no schema drift, competing sessions, prepared transactions or rows in the notification event, job and recipient tables. The security protocol stayed prepared. The historical backend suite and earlier live scenarios were not repeated.

A bounded PostgreSQL planner case also passed. A 12-job fixture measured 81 SELECTs for one five-job projection batch, including five indexed revalidation plans and the capped due-job selection. The list and unread-count routes each used four SELECTs including authentication, with one set-wise notification query per request. Their plan roots were Limit and Aggregate. These are fixture-level query counts and planner observations; no production latency or throughput conclusion follows.

Final accounting is 17 distinct guarded backend cases and one guarded Chromium case. The 59-test frontend suite, TypeScript, ESLint, Vite build, fixture exclusion check, Ruff, Python compilation, PowerShell 5.1 parser check and Git whitespace check passed.

## Catalogue completion review

At the catalogue review checkpoint the schema and worker expressed one assignment event, one task activity, one project and one queued recipient. The inbox, unread count and both read operations also enforce assignment-specific visibility. Adding enum values or UI labels alone would leave legitimate recipients ineligible or require removing tenant and recipient safeguards.

| Required events | Authoritative source | Material contract needed |
| --- | --- | --- |
| Project membership added and role changed | The newly persisted membership episode and the authorized mutation actor | A project source that can exist without a task, and visibility based on the exact new episode. Independent projects cannot rely on organization audit entries for attribution. |
| Organization membership added and role changed | The accepted invitation or role-change audit operation and its resulting organization membership episode | An organization-scoped event and recipient reference keyed to the exact episode and generation. Access must work for a member who has no project membership. |
| Evidence submitted | The immutable submission and its submitter | A submission-bound event, bounded fan-out to current eligible reviewers, and independent checks for self-review exclusion, current reviewer role and exact submission visibility. |
| Evidence approved, rejected and changes requested | The immutable review record, decision and reviewer | A review-bound event linked to the exact submission and its eligible author. No task-assignee substitute is safe. |
| Comment mentions | The persisted comment and mention rows with exact project episodes | A comment-bound source and recipient checks for continued task access and visible comment or mention state. |
| Relevant watched-task activity | A selected persisted task activity and exact watcher participation | Multiple jobs per activity with recipient episode and watcher revalidation. Current event uniqueness and the job primary key cannot represent fan-out. |
| Milestone completion | The authorized milestone update | The current service updates mutable status and timestamp. Its organization audit record is generic and unavailable for independent projects. A new immutable, attributed transition record must be written only on a genuine transition into completed, with a distinct identity after reopening and recompletion. |

The safe extension is additive within the existing event, job and recipient system. It requires typed source and scope constraints, distinct organization and project recipient references, bounded work keyed per event and recipient episode, and one category-aware visibility contract shared by listing, unread counts and read mutations. The accepted assignment rules remain a distinct branch of that contract. Delivery should follow focused guarded migration and authorization verification plus new-event live browser coverage. That checkpoint recorded the design before the implementation below.

### Approved expansion in progress

Revision `0023_milestone_status_history` adds the immutable source for milestone completion notifications. Each actual status change records the project, milestone, actor, previous status, new status and database timestamp in the business transaction. This covers explicit milestone updates and automatic reopening when a completed task is reopened. A no-op status update records nothing. The migration does not backfill prior milestones. Project-bound foreign keys constrain source identity, and PostgreSQL blocks updates, deletes and truncation. Downgrade refuses to discard any transition records.

This checkpoint supplied the authoritative milestone source. The subsequent expansion uses it directly and preserves the accepted transition history.

For the next catalogue increment, source constraints need to distinguish the task activity, membership episode, organization episode, evidence submission, review, comment and milestone transition identities. Queue identity must distinguish recipient work from event identity so a retry cannot suppress another recipient. For fan-out, eligibility must be tied to the event timestamp and the recorded membership or participation episode before projection. A worker must also recheck current scope after taking authorization locks and before writing the inbox record. The assignment path still creates one recipient job while catalogue fan-out creates separate jobs for each eligible recipient.

The final milestone-source snapshot passed six guarded cases, including populated assignment event/job/read-state preservation, immutable transition history, empty downgrade, refusal to downgrade populated history, task-driven reopening and the assignment inbox regression. Final postflight confirmed the new head, prepared protocol, no schema drift, no competing sessions or prepared transactions, and empty notification and milestone history tables.

## Expanded catalogue

| Category | Persisted source and recipient | Destination and revalidation |
| --- | --- | --- |
| Assignment and reassignment | Task activity and the eligible accountable assignee's exact membership | Task. Current assignment remains required. |
| Project membership added and role changed | Newly persisted membership episode. Ordinary add, role update and leadership transfer notify the affected member | Project members. The exact new episode and current project tenant provenance are required. |
| Organization membership added and role changed | Activated invitation membership episode with inviter attribution, or the replacement episode from role update and ownership transfer | Organization overview. The account epoch, exact organization episode and generation must still be current. |
| Evidence submitted | Exact submission and its submitter. Fan-out selects eligible leaders and mentors who belonged to the project at submission | Exact submission. Self-review, closed review work and revoked reviewer access are excluded. |
| Evidence approved, rejected and changes requested | Exact review and its reviewer. Fan-out targets the submission author | Exact submission. The recorded decision must match the event kind and the exact project membership must remain eligible. |
| Comment mentioned | Persisted comment and structured mention of the recipient episode | Associated task. The comment must remain visible and the recipient needs current task access. |
| Watched task status | Persisted status-change activity. Only watchers from the event time with preserved task access qualify | Task. The watcher and its project episode must still match. Comments are excluded from watcher production to avoid duplicate mention and watcher notices. |
| Milestone completed | Immutable transition into completed. Eligible project leaders and mentors are considered | Exact milestone. Reopening has no completion notice. A later completion has a different source ID. |

The actor is excluded from routine notifications. Organization invite acceptance records the invitation's persisted inviter as the source actor. The public payload resolves names for currently authorized scopes and keeps actor identifiers, evidence text, comment bodies and attachments out of notification responses. Scoped destination handlers still authorize their own reads.

Revision `0024_notification_catalogue` adds typed, tenant-bound sources and separate organization recipient fields within the existing tables. Assignment identities and read timestamps remain intact. Queue identity is now the event and recipient, with the exact membership episode stored in each job. Version `0025_notification_fanout_retry` adds durable page retry state. Catalogue downgrade refuses to discard non-assignment history and the retry downgrade refuses to discard failed page history.

One explicit invocation expands at most one 32-membership page and attempts at most the requested 1–100 recipient jobs. Fan-out records the cursor and queue inserts together. It uses event-time membership and participation boundaries and revalidates current authorization while processing each job. Pending events and jobs use skip-locked claims. Page failure rolls back the cursor and any recipient jobs from the page, then records bounded backoff. Progress resets the attempt count for the next page. The fifth page or job failure remains visible in PostgreSQL and makes the command exit nonzero for that batch. No background schedule or external provider is enabled.

List, unread count, single-read and bulk-read use the same set-based category visibility predicate. Bulk read still requires an owned visible anchor and leaves newer arrivals unread. The register uses the existing layout and shows typed category labels, assignment role terminology, exact links and responsive controls.

### Catalogue acceptance evidence

The final catalogue snapshot passed 14 focused PostgreSQL cases with 124 fingerprints. This includes six new catalogue, retry and migration cases and eight directly affected assignment, worker and planner cases. The earlier 17-case assignment evidence and 117-entry milestone-source snapshot remain retained. The separate guarded catalogue Chromium case passed with 193 fingerprints, 42 heartbeats, Windows Job Object containment and a 0.139-second maximum monitoring gap. It exercised desktop and mobile navigation, membership and mention notices, exact reviewed-submission and milestone links, and an unauthorized account with no notifications.

Final guarded postflight confirmed revision `0025_notification_fanout_retry`, no schema drift, prepared security protocol, zero competing sessions or prepared transactions, and empty event, job, recipient and milestone transition tables. The test scanner staging directory was empty. Only the guarded test database was migrated.

The mixed catalogue rendered from the production build in Chromium. Responsive checks covered 320–1920 px in light and dark, with zero sampled axe violations at 390 and 1440 px. Keyboard entry and authorized destination navigation were exercised in the live journey. The final frontend inventory is 60 passing tests. Browser zoom, independent rendering engines, interactive screen readers and production throughput remain unverified.

The final bounded PostgreSQL sample measured four SELECTs each for listing and unread count, with a set-wise notification query per request, and 82 SELECTs for five projection jobs including the fan-out selection. These are fixture measurements. The production bundle measured 89.40 kB initial and 118.17 kB total JavaScript gzip, and 4.82 kB initial and 7.70 kB total CSS gzip. The lazy notification chunk measured 1.45 kB JavaScript and 0.56 kB CSS. No dependency was added.

### Exact-commit CI correction

The initial catalogue delivery at `559b65b6468f0ba26964e492e7ecbd68faadfddc` passed frontend CI. Backend CI reported 883 passes, three failures and one expected platform skip. The three failing cases were reproduced individually in guarded PostgreSQL. Enqueuing an organization notice could flush a pending mandatory audit before the rollback handler ran, leaving the session unusable after failure. The enqueue now runs within the same rollback boundary as the commit. The regression checks that the claim, membership, audit and notification writes cannot partially persist.

The milestone immutability test now includes the notification foreign-key dependents in its isolated TRUNCATE statement so it exercises the append-only trigger. The reporting migration test checks the historical 0020/0021 round trip separately from current ORM schema drift at repository head. Production constraints and migration revisions remain intact.

The corrective guarded batch passed all seven exact cases with zero failures, errors or skips. The batch covered all three reproductions plus pending-account claim success, role change and ownership transfer, organization-recipient isolation, and refusal to downgrade populated reporting history. All 124 fingerprints matched. Runner and test exit codes were both zero, with Windows Job Object containment, 107 heartbeats and a 0.299-second maximum runner monitoring gap. Final postflight passed at `0025_notification_fanout_retry`. Earlier catalogue, browser and frontend evidence was retained.

The [deadline reminder extension](STAGE_7_REMINDERS.md) adds six scheduled categories. These events have no human actor. The worker, inbox, unread counts and read mutations enforce current deadline, resource and membership eligibility for the same recorded occurrence.
