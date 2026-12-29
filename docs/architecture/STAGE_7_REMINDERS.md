# Stage 7 Phase 7.4 deadline reminders

Phase 7.4 extends the existing in-app notification catalogue. The scheduler records deadline occurrences and the existing worker expands and projects those events. Neither command changes work status, priority or assignment.

## Timing and recipients

| Window | UTC calendar days relative to deadline | Task | Milestone |
| --- | --- | --- | --- |
| Due soon | Three days before through the deadline | Accountable assignee | Project Leader and Faculty Mentors, or Project Manager and Supervisors |
| Overdue | One through six days after deadline | Accountable assignee | The same project management and review roles |
| Escalated | Seven or more days after deadline | The same project management and review roles | The same project management and review roles |

Each window can generate one occurrence per task, deadline and assignee or per milestone and deadline. There is no daily recurrence. Catch-up evaluates the current window and does not replay older windows. Persisted blocked tasks can escalate under the same overdue policy. An undated blocked task has no elapsed deadline, and does not generate a deadline escalation.

Missing deadlines, completed work and archived milestones or projects do not qualify. Organization projects require an active organization. A deadline change or task reassignment makes the previous occurrence ineligible and allows a new occurrence if the new deduplication identity qualifies. Reopening under the same identity does not generate a duplicate. Existing notifications retain their recorded read state and are visible only while their exact resource, window and recipient eligibility qualify.

## Scheduling and authorization

From the application environment configured for the intended database:

```powershell
python -m backend.app.reminder_scheduler --limit 20
python -m backend.app.notification_worker --limit 20
```

The scheduler uses PostgreSQL statement time converted to UTC. Its transaction-scoped advisory lock allows one evaluator to proceed at a time. An invocation selects up to the limit per resource type, ordered by deadline then UUID, using partial candidate indexes and a uniqueness-backed anti-join to skip recorded occurrences. An insert conflict is harmless. The transaction commits both types together and releases the advisory lock on commit or rollback. Explicit subsequent invocations drain the current-window work that remains. Transactions have a five-second statement timeout and two-second lock timeout. The bound controls rows enqueued, while scan cost depends on data and remains subject to the statement timeout.

Deadline notifications use typed project-bound task and milestone references and a persisted deadline date. They have no human actor. Fan-out uses existing event-time project membership bounds. Projection and inbox visibility check the current deadline, status, accountable assignee and permitted role, along with the established account, exact membership episode and organization generation checks. Organization administration, watching and collaboration confer no reminder access. Destination routes apply their own checks.

Revision `0026_deadline_reminders` adds source fields, constraints and partial indexes while retaining prior occurrence IDs, jobs and read timestamps. Downgrade refuses to discard deadline notification history. The scheduler is invoked explicitly and does not depend on an API thread, external provider or automatic production scheduler.

## Interface

The notification register keeps its existing filters and inline navigation. Deadline rows add a date-only due label alongside the recorded event time. Six filter options distinguish work type and severity without relying on color. Task and milestone links resolve to the exact resource.

## Measured behavior

The guarded planner fixture recorded one advisory-lock SELECT and two INSERT SELECT statements per scheduler invocation, with a Limit node in both PostgreSQL plans. The task plan used an index scan. The small milestone fixture used a sequential scan and sort. Four SELECTs each served the inbox and unread count. The existing five-job worker regression recorded 82 SELECTs. These observations describe bounded fixtures and do not establish production throughput.

The production build transformed 75 modules. Vite reported 89.59 kB initial JavaScript gzip and 4.82 kB initial CSS gzip. Summing the reported chunks gives 118.44 kB JavaScript and 7.73 kB CSS. The lazy inbox chunk measured 1.53 kB JavaScript and 0.59 kB CSS. No dependencies were added.

The delayed synthetic Chromium journey verified keyboard sign-in and reminder navigation as separate authenticated users, exact due dates and destinations, and an empty unauthorized inbox. Screenshots at 390, 768 and 1440 px in both themes showed the existing register reflowing without page overflow. Review separated the due date from the recorded event timestamp. Sampled axe checks at 390 and 1440 px reported zero violations in both themes after theme transitions settled. These checks do not establish WCAG conformance or independent browser-engine coverage.

## Guarded acceptance

Thirteen distinct focused PostgreSQL cases passed in four accepted batches, with fourteen successful executions because the populated assignment migration case was rerun after extending it through 0026. The batches matched 127, 128, 129 and 130 fingerprints. Cases covered UTC boundaries, evaluator serialization, deduplication, rollback, plan shape, archive and completion suppression, deadline and assignment changes, organization and role invalidation, account deactivation, worker retry and concurrency, read state, and populated migration preservation and refusal.

The live Chromium reminder case passed with 199 matching fingerprints, 48 heartbeats, a 0.144-second maximum monitoring gap, Windows Job Object containment and runner and test exit codes of zero. It exercised actual scheduler and worker output, task and milestone routing, expected dates, and outsider exclusion. The first browser attempt used a reserved synthetic member email suffix rejected by the members API. The corrected fixture uses the accepted synthetic mail domain and checks destination API readiness explicitly.

Guarded postflight passed at `0026_deadline_reminders` with no schema drift, no unexpected records, no competing sessions or prepared transactions, and the security protocol prepared. Notification, job, recipient and milestone transition tables were empty. The scenario created no attachments. Frontend verification passed 61 tests, ESLint, TypeScript, production build and fixture exclusion. Ruff, Python compilation, PowerShell parsing and Git whitespace checks passed.

### Phase 7.4 delivery evidence

Automated reminders and escalations were delivered at `4c2d98cfc5236aba5c0cf218a11063067e4e58c4`, with both exact-commit CI jobs passing. The accepted evidence was recovered during Stage 7 closure and remains retained. [Phase 7.4 GitHub Actions](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52339531760)
