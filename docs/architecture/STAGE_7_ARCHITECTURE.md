# Stage 7 architecture

Phase 7.1 establishes internal reporting and notification persistence. Phase 7.2 adds role-aware dashboards. Phase 7.3 wires producers, a persistent notification centre and a bounded worker. Phase 7.4 adds reminders and escalations. Phase 7.5 adds reporting and authorized exports. Phase 7.6 integrates and verifies the stage.

## Existing boundaries

Project reads already serialize with project, organization, account and membership changes. Use the same authorization path, including principal version, account eligibility, membership epoch, explicit project episode, tenant membership identity and authorization generation. Preserve the existing ordering and transaction timeouts. Task activities provide stable operation IDs. Evidence review and organization audit remain authoritative within their own domains. Account email delivery carries special security requirements. Its outbox and credentials stay separate from notifications. Existing bounded lifecycle cleanup provides a worker design precedent.

## Dashboard contracts

| Scope | Current audience | Permitted aggregation |
| --- | --- | --- |
| Personal | Eligible authenticated principal | Own assigned tasks across explicitly authorized projects. Resolve each role separately. Reviews require the existing reviewer boundary. Watched tasks add context only where currently visible. |
| Project | Explicit current membership | Leader and mentor see project-visible tasks. Students see only their assigned tasks. Academic and corporate labels differ while the underlying permissions remain identical. |
| Organization | Current eligible organization membership | Organization metadata and management information by organization role. Any task or project aggregate is limited to the intersection with explicitly accessible projects. |

Phase 7.1 implements only the project task count summary. It returns bounded scalar counts and the UTC database date used as the cutoff. The canonical project authorization helper applies account and tenant rules, and the existing task visibility rule applies before aggregation. Archived project history remains visible where the normal task read permits it. Deadline attention counts are zero for archived projects. Suspended organizations are unavailable through the canonical project read.

| Metric | Definition |
| --- | --- |
| Total, to do, in progress, blocked, completed | Count distinct visible task rows by persisted status. Subtasks are task rows and count once each. A checklist, watcher, collaborator or evidence review does not add a task or change its status. Zero means no rows in scope. |
| Completion ratio | Completed divided by total at query time. The frontend may format the ratio in 7.2. An empty scope has no ratio. There is no weighted progress. |
| Overdue and upcoming | Active project, non-completed task with a due date. Overdue is strictly before the UTC database date. Upcoming includes today through six days later. Undated rows are excluded. Future timestamp deadlines use UTC instants and half-open intervals. |
| Priority, milestone and workload (planned) | Group the same visible task set by stored priority, milestone or accountable assignee. Active milestone attention excludes archived milestones. Historical reports label archived milestones explicitly. Workload describes assigned work, with no productivity ranking. |
| Incomplete prerequisites (planned) | Count visible dependent task IDs once where an authorized prerequisite has a non-completed status. This differs from the blocked status count. |
| Evidence and reviews (planned) | Pending means a visible submitted record without a decision, using the existing reviewer service. Feedback derives from immutable visible review decisions. Approval does not complete a task. |
| Activity (planned) | Bounded authorized event records in stable timestamp and ID order. Current records do not establish historical metric snapshots. |

Future cross-project pages use set-based membership filtering and stable bounded cursors. Scope and filters apply before count, group and pagination. Omit inaccessible resources from counts, labels, destinations and empty-state explanations. Avoid caches until a safe recipient and authorization-generation key is justified.

## Notification catalogue

Use typed categories. Store source ID, resource ID, project ID and occurrence time, deriving attribution from the source. Resolve text and destination only after an authorized read. The actor is excluded from routine notices. Event identity is the source record ID within its category and recipient identity is the exact eligible membership episode.

| Category | Source and actor | Recipient and destination | Timing and identity |
| --- | --- | --- | --- |
| Project or organization membership added, role changed | Committed membership episode or audit operation and recorded actor | Target current member, to authorized membership or workspace | Immediate, operation ID and recipient episode |
| Task assigned or reassigned | Assignment task activity and recorded actor | Eligible current assignee, to task | Immediate, task activity ID |
| Relevant task status or watched activity | Selected committed task activity and actor | Assignee or explicit eligible watchers, to task | Immediate, task activity ID. Defer noisy minor updates |
| Evidence submitted | Immutable submission and submitter | Eligible reviewers, to submission queue under evidence rules | Immediate, submission ID |
| Evidence approved, rejected, changes requested | Immutable review and reviewer | Eligible submitter with submission read access, to exact submission | Immediate, review ID. Feedback is retrieved from the source |
| Comment mention | Structured committed mention and comment author | Current explicitly mentioned member with task access, to discussion | Immediate, comment and recipient episode |
| Milestone completed | Persisted milestone transition and actor | Authorized accountable project roles where actionable, to milestone | Immediate, persisted transition ID required |
| Task or milestone upcoming and overdue | Current deadline and eligible assignee or accountable role, system actor | Authorized responsible user, to task or milestone | Scheduled, resource, deadline, window, rule and recipient episode |
| Pending review and authorized escalation | Existing authorized queue, system actor | Current eligible reviewer or explicit management role | Scheduled, source and policy window |
| Dependency attention | Persisted dependency edge/status change and actor | Authorized affected assignee only | Deferred until actionable transitions and privacy are specified |

Phase 7.1 enables one internal projection for created or reassigned task activities, one assignee per event. The event and recipient insert share the caller's transaction and never commit independently. The service can consume a flushed activity in the mutation transaction. Production route wiring is deferred, so the foundation emits no notices during normal application requests. There is no backfill. Concurrent insert replays use PostgreSQL unique conflicts, with a fixed actor/resource source and exact membership binding. The inbox lookup rechecks the same project and membership locks, live authorization and current assignment. Archived historical reads follow the canonical project read. Inaccessible recipients are suppressed without changing the event or restoring access after rejoining.

Read state belongs to the recipient. Attribution and occurrence time remain on the referenced task activity. Future listing and counts use the same filtered inbox, stable cursor order and bounded limits. The internal mark-read service sets a timestamp once for an owned, accessible row in the caller transaction. Mark all will operate on a bounded eligible scope and a server-issued upper cursor. Dismissal and retention deletion require a separate policy. No data is deleted by account or organization operations.

## Worker, scheduling and retention

Later fan-out will use a dedicated PostgreSQL outbox or processing table referencing the immutable event. Persist required producer events atomically with business writes. Claim bounded batches with `FOR UPDATE SKIP LOCKED`, commit the claim before execution, fence completion using lease owner and generation, and retry with capped backoff and a terminal diagnostic state. Derive recipient eligibility again before projection, listing and destination navigation. Idempotent unique insertion survives crashes after projection. No network calls occur under business transaction locks. The worker and lease schema are deferred until a multi-recipient producer requires them.

Reminder windows are evaluated using database time. Start with one upcoming window and one overdue window, and bound review reminders by policy and recipient. Recheck assignment, deadline, current state and role at processing time, suppress on completion, lifecycle changes or stale generations. A changed deadline produces a new deduplication identity. Escalation targets must be explicit authorized responsible roles. Reminders do not mutate work state. No recurring job is enabled in Phase 7.1.

Retain event and recipient rows until an explicit retention policy is approved. Restrictive foreign keys preserve attributed history. Event payloads contain identifiers only, with no credentials, email, comments, evidence contents or copied feedback. Recipient visibility and read state do not grant authorization to any source.

## Reports, exports and UI

Later reports cover milestones, task status/workload, overdue and blocked work, review history, membership and scoped activity. Apply identical authorized filters to interactive and exported data. Use deterministic timestamp and ID cursors and a single bounded database snapshot per export. CSV is the initial format. XLSX and PDF require justified capacity and rendering controls. Set row, time, size and concurrent-job limits before deployment. Neutralize spreadsheet formulas in user strings, use safe download names and private expiring files, reauthorize on download, audit generation and access, and schedule cleanup. No format generator ships here.

Preserve Ink Navy, Blueprint, Drawing Paper, Sheet, Oxide and Slate, both themes, established typography and responsive navigation. Put actionable work before summaries. Use a register of overdue and review work, a compact project status summary, and an attributed trail. On narrow screens preserve status, due date and assignee. Loading, empty, restricted and error messages explain only what the current user can know. Notification rows link to authorized contextual destinations. Reserve numerals for useful workload information rather than decorative KPI cards.

## Migration and release

The additive revision introduces an assignment event source link and a recipient row with composite project and membership foreign keys. A unique source key and recipient uniqueness enforce replay protection. A recipient index supports scoped lookup and later listing. Downgrade acquires exclusive locks and refuses to drop meaningful rows. Existing project capability and protocol revision guards recognize the new head without changing activation state. Reporting uses SQL aggregates and existing task indexes. Production query plans and load evaluation remain Stage 9 work.

Use a dedicated guarded test database, focused project and notification tests, migration round trips and a prepared protocol/schema drift check. No dashboards, public reporting API, notification inbox API, producers in ordinary routes, worker, external delivery, scheduler or export library are enabled in 7.1.

## Phase 7.1 guarded verification

The approved PostgreSQL 18 test database advanced from `0020_task_collaboration` to `0021_reporting_notifications`. The guarded runner checked the Docker port mapping and connected database identity before migration. The development database was outside the procedure. Final read-only postflight reported no schema drift, competing database sessions, prepared transactions or unexpected residue. Both notification tables were empty and the security protocol remained prepared. Focused evidence migration regressions completed their fixture cleanup.

The exact 17-case ledger contains four original passes and 13 passes after recovery. The original run stopped at an invalid suspended-organization fixture. A direct timestamp repair still let an autoflush write an incomplete lifecycle row. The fixture now uses the existing suspension service. The stale-generation case now exercises actual offboarding and re-invitation after the database rejected a direct generation update. Neither recovery required changes to production authorization or to the migration. Transient competing-process checks failed closed before running cases. Accepted cases were not repeated.

The final 12-case batch completed with both exit codes zero, 198 heartbeats, Windows Job Object containment and a maximum monitor gap of 0.127 seconds. The other resumed pass came from the cleanly contained run that later stopped at the stale-generation fixture. The final ledger has zero outstanding cases or skips. Each contributing evidence snapshot has 104 inputs with matching fingerprints. AST comparison confirmed that retained test definitions did not change. Ruff, Python compilation, PostgreSQL DDL compilation, Alembic head resolution, PowerShell 5.1 parsing and Git whitespace checks passed. The 851-case baseline was retained.

The guarded procedure is `& .\tests\verify-stage71.ps1` in PowerShell with the existing approved test environment. For an interrupted run, preserve the evidence and use `-Step Verify -Node @(...)` with only the approved outstanding exact identities. This uses the existing pinned Docker check, Guard A predicates, Job Object runner and evidence validator, with Phase 7 notification-table checks. No further owner execution is required for the current snapshot. Production notification wiring, worker and provider behavior, public dashboard/reporting APIs, and production-scale performance remain later work.

Owner acceptance closed Phase 7.1. Public reporting APIs, ordinary-route notification producers, notification workers, reminders, exports and delivery remain planned. The accepted foundation provides a project task summary and single-recipient assignment projection through internal services.

## Phase 7.2 dashboards

The [dashboard design and API contract](STAGE_7_DASHBOARDS.md) describes the three read-only endpoints, metric definitions, scope boundaries and verification record. Dashboard reads use the existing authorization locks and do not emit notifications.

Phase 7.2 closure verified the reporting boundaries against committed membership removal, demotion and offboarding. The bounded personal authorization path and observed SELECT counts are recorded in the dashboard contract. PostgreSQL remains at `0021_reporting_notifications` and the security protocol remains prepared.

## Phase 7.3 notification centre

See the [notification contract and operations record](STAGE_7_NOTIFICATIONS.md) for the implemented assignment catalogue, durable batch projection, retry states, authorized read contracts and frontend verification. The worker runs on explicit invocation. Scheduled reminders, escalations and external delivery remain later work.

The expanded immediate catalogue uses scoped event sources and recipient-specific jobs in the same notification tables. Project and organization membership have separate visibility rules. A bounded PostgreSQL fan-out pass preserves source-time membership eligibility and retries a failed page without advancing its cursor. See the [expanded catalogue and verification record](STAGE_7_NOTIFICATIONS.md).

Phase 7.4 uses typed PostgreSQL deadline occurrences and the existing notification worker. The architecture defines UTC windows for accountable-assignee reminders and escalations to active project management and review roles. See the [reminder architecture](STAGE_7_REMINDERS.md).

Phase 7.5 provides project reports and authorized personal and organization summaries, using bounded synchronous exports with the existing reporting and authorization paths. [Reporting architecture and metrics](STAGE_7_REPORTING.md)

Phase 7.6 consolidates the requirements, operating limits and evidence for the academic and corporate journeys in the [Stage 7 acceptance record](STAGE_7_ACCEPTANCE.md).
