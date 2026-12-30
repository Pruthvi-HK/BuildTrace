# Stage 8.3 GitHub webhooks

Phase 8.3 adds a disabled-by-default GitHub App receiver and an explicitly invoked PostgreSQL worker. It starts from commit adfd30a65347b48e533b867851401f2328d07d55 and schema 0028_github_authorization. [Phase 8.2 baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52590146770)

## Receiver and delivery identity

POST /api/v1/integrations/github/webhook accepts only application/json with identity encoding. The application requires the integration and webhook flags, a configured App ID and a server-side webhook secret. It reads at most 1 MiB with a three-second body deadline and compares HMAC-SHA256 on the exact bytes against one X-Hub-Signature-256 header in constant time. Parsing follows authentication. A malformed recognized delivery returns 400, an invalid signature returns 401, an oversized body returns 413 and an unsupported encoding returns 415. An authenticated unsupported event or action returns 204 without storage. A supported delivery returns 202 after the database transaction commits. No provider request runs in the receiver.

The receipt key is App ID plus GitHub delivery GUID. Successful redelivery returns 202 with no new targets. A different signed body or event under the original GUID returns 409. GitHub signs the body but delivery and event labels are headers. A second unique constraint on the App ID and body digest collapses byte-identical repetitions under another GUID. It may also collapse separate deliveries with identical bytes. GitHub recommends a 2XX response within ten seconds and reuses the GUID on redelivery. Production safe handling requires ingress request timeouts and body limits in addition to application and database bounds. [Signature contract](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) and [delivery and response behavior](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks).

## Catalogue and privacy

| Event | Supported actions and retained fields |
| --- | --- |
| push | Branch refs only. Before and after SHAs, branch creation/deletion and force flags, sender ID and up to 64 listed commit SHAs with supplied timestamps. Coverage is always listed-only. |
| pull_request | opened, closed, reopened, synchronize, ready_for_review. Stable ID and number, observed state, resource timestamps and sender ID. |
| issues | opened, closed, reopened. Stable ID and number, observed state, resource timestamps and sender ID. |
| pull_request_review | submitted, dismissed. Stable review ID, parent PR number, reported review state, submission timestamp and sender ID. |
| repository | renamed records an observation after current authorization. deleted, transferred, privatized and archived close matching connections conservatively. |
| installation | deleted, suspend and new_permissions_accepted close matching connections conservatively. |
| installation_repositories | removed closes connections for the listed IDs. When GitHub reports selected access with an empty removal array, it closes the affected installation connections conservatively. |

Other actions, tag pushes, installation creation and unsuspension are acknowledged without storing an observation or changing access. Lifecycle revocation requires fresh consent to reconnect. GitHub may omit push commits or decline to deliver large events. The webhook pipeline records listed identities and can be supplemented by the separate default-branch import, which has its own coverage limits. [GitHub events and payload fields](https://docs.github.com/en/webhooks/webhook-events-and-payloads).

The database retains only selected metadata, a body digest and the provider delivery identity. Deliveries without eligible connection targets retain identity and shallow disposition only. It stores no raw payload, signatures, source, commit messages, private bodies or credentials. Normalized observations are bounded to 16 KiB and are retained as history. Receipt and processing times use database time. Commit and resource timestamps retain the supplied meaning. Resource updated time and review submission time are not used as event occurrence timestamps. A missing event time stays unknown. Delivery UUID ordering provides a stable cursor, without implying provider ordering.

## Routing, leases and reconciliation

Receiver eligibility is scoped by configured App, installation and stable repository and owner identifiers. The receipt transaction captures up to 128 existing active connection targets, each with its own foreign keys. If more match, the transaction rolls back and responds 503. The worker never re-enumerates targets, so later connections cannot inherit earlier deliveries. Revocation closes affected connections in the receipt transaction, which fences both historical and webhook workers through their existing connection check. Archived projects, stale consent episodes and suspended organizations are suppressed by current authorization. Renames retain numeric identity and do not rewrite the original consent.

The worker claims one connection target with SKIP LOCKED, a random fence and a 75-second lease based on database time. It verifies repository access with a scoped GitHub token between transactions. Finalization locks the current connection, rechecks the fence and lease, and records completion with any resource inserts in one transaction. Retry starts at one minute and doubles, honoring longer provider retry delays. Five attempts at a target lead to terminal failure. A new worker can claim an expired lease. Each explicit invocation processes 10 claims by default and at most 25 through the service interface.

A webhook event is an observed delivery, distinct from historical API imports and current API snapshots. Both paths share connection-scoped commit, issue, pull request and review identities. Webhooks may seed a missing resource identity but never overwrite existing state with a delivered snapshot. The history worker can fill a sparse resource identity with an API snapshot. It compares supplied version timestamps and refuses an older or unversioned snapshot when a stored version is known. Providers without reliable version times rely on serialized, fenced API refreshes. Distinct observations remain separate without reconstructing transitions from snapshots. No webhook changes a BuildTrace task, membership, assignment, evidence decision or milestone.

The connection-scoped webhook-observations endpoint returns completed observations only, with the same current consent and live repository checks as imported resource access. It exposes neither global deliveries nor pending targets. Operational metadata lives in the guarded database tables. Inspect states and counts without querying raw provider content. GitHub redelivery is idempotent and does not reset terminal work or reassign targets.

## Migration and operations

Revision 0029_github_webhooks adds the delivery and target tables, an active installation lookup index and a nullable provider snapshot version on resources. It preserves existing connections and synchronization records. An empty downgrade succeeds. Downgrade refuses when it would lose delivery history or stored version metadata.

For future deployment, provision a dedicated GitHub App secret of 32 to 256 bytes through trusted backend configuration. Use GITHUB_WEBHOOK_SECRET with GITHUB_WEBHOOK_ENABLED and the existing GITHUB_INTEGRATION_ENABLED flag. Subscribe only to the relevant catalogue, configure HTTPS and verify ingress request bounds and body-preserving forwarding. Only after confirming the environment, invoke python -m backend.app.github_webhook_worker for a bounded batch. No public endpoint or production scheduler is configured in this phase. Missing or delayed lifecycle webhooks leave detection to fresh provider checks during reads or worker operations. Idle connections have no wall-clock revocation guarantee. Production delivery throughput and live GitHub interoperability remain unverified.

## Verification and measured limits

Five receiver and projection cases passed outside PostgreSQL. Seven distinct guarded cases passed without failures, errors or skips. The first batch selected six cases. The final batch repeated three materially affected receiver and worker cases and added the authenticated read and query-plan case. Both batches used Windows Job Object containment. They recorded 55 and 31 heartbeats and maximum monitoring gaps of 0.149 and 0.139 seconds. The final snapshot matched all 156 fingerprints. Postflight confirmed revision 0029_github_webhooks with no schema drift, competing sessions, prepared transactions or unexpected residue. The connection, webhook and historical import test data was cleaned up, and the security protocol remains prepared.

The synthetic two-connection example issued seven SQL statements on acceptance and six on exact redelivery. Processing both targets issued 86 SQL statements, including canonical authorization before the external call and again before persistence. EXPLAIN with sequential scans disabled confirmed that the active installation routing index and ready-work partial index apply. The fixture demonstrates bounded queries and index applicability, without establishing PostgreSQL planner choices or throughput at production scale.

Phase 8.4 captures structured webhook sender and resource contributor observations separately. The activity query supports exact push branch and receipt-time filtering. [Development activity contracts](STAGE_8_DEVELOPMENT_ACTIVITY.md)
