# Stage 8.2 GitHub authorization and historical synchronization

The accepted baseline is commit bb461c14ebb7f7d783f45c0f8125eeef08a816a7 at revision 0027_github_connections. [Baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52585032417)

## Provider boundary

GitHub integration defaults to disabled. Enabling the flag requires an App ID, client ID, client secret, RSA private key and one registered HTTPS callback URL. Configuration errors fail closed. The App JWT uses RS256, a 60-second iat allowance and an eight-minute nominal expiry. The adapter requests installation tokens specifying one repository ID and Metadata, Contents, Pull requests and Issues read permissions. It checks expiry and starts each operation with a new token. User and installation credentials remain in request or worker memory. HTTPX is promoted from the existing development dependency to a runtime dependency.

The transport uses GitHub.com and api.github.com, rejects redirects, declines environment proxy configuration, and limits inactivity to five seconds per HTTP operation. It checks response bodies against a 2 MiB cap and a 15-second elapsed budget while streaming. Each next-page Link must stay on the expected GitHub API route or exact numeric repository alias, preserve the requested filters and advance by one page. BuildTrace constructs the next request itself. Provider error bodies are discarded. [GitHub App user authorization](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) and [installation token permissions](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).

## Connection and consent API

The endpoints below are relative to /api/v1/projects/{project_id}/integrations/github.

| Method and suffix | Behavior |
| --- | --- |
| GET / | Capability and bounded local connection history. Archived leaders retain diagnostic access. |
| POST /authorization | Begins discovery or explicit consent for a repository selected from a discovery page. |
| POST /authorization/callback | Accepts the one-use state, PKCE verifier and GitHub code in the authenticated request body. A valid state and verifier without a code consumes a cancellation. |
| POST /connections/{id}/disconnect | Ends the connection without deleting consent, synchronization or imported history. |
| GET /connections/{id}/repository | Refreshes provider metadata under current consent and installation access. |
| POST /connections/{id}/synchronizations | Requests synchronization or returns the existing active job. |
| GET /connections/{id}/synchronizations/{job_id} | Returns scoped job state, progress and timestamps. |
| GET /connections/{id}/activity | Returns a bounded, cursor-paginated metadata page after fresh provider validation. |

The trusted callback client generates a random PKCE verifier and sends the S256 challenge at initiation. The server creates a 256-bit random state, stores its digest, and binds the attempt to project, requester, exact membership and bearer credential digest. One attempt per project is retained for up to five minutes. A new attempt replaces it. A valid callback consumes it transactionally before any exchange. The trusted client forwards the code, state and verifier only in the request body. It must prevent callback query logging or third-party resources on the callback page. This phase provides an API contract and no built-in callback page or integration workspace.

Discovery starts with an installation identifier from the App setup context. That identifier selects which user-scoped GitHub endpoint to query. GitHub must confirm that the user can access it. Discovery returns at most 25 entries per page and filters out repositories where the GitHub account lacks administration permission. Provider totals are omitted. Up to 40 pages can be requested. The client starts a fresh authorization when requesting another page or selecting a repository for connection, since user tokens are not retained.

Selection requires an explicit project sharing approval, the exact selected repository ID and discovery page, a GitHub user ID from the authenticated user resource, current repository administration permission and proof that the installation can access the same repository and owner. The final transaction rechecks BuildTrace leadership, archive status, account eligibility, exact membership and organization scope. Only the current consent actor may request synchronization or read imported private metadata through these verification routes. Organization administration alone grants no project access. The general project activity reader belongs to a later phase.

## Historical coverage and checkpoints

The explicitly invoked worker processes up to 10 claims per invocation by default. Each claim covers at most one import page of 25 provider records. Jobs allow up to 500 page steps before reporting limited progress. Three top-level streams run in order, followed by review pages for previously imported pull request numbers. Current metadata and repository identity are rechecked before each page.

| GitHub endpoint under /repos/{owner}/{repo} | Coverage and provenance |
| --- | --- |
| /commits | Reachable history from the default branch tip observed on page one, then pinned to that commit SHA. Historical API provenance. Other branches are outside this coverage. |
| /pulls | Open and closed pull request snapshots, ordered by creation. |
| /issues | Open and closed issue snapshots, ordered by creation. GitHub issue entries representing pull requests are excluded. |
| /pulls/{number}/reviews | Review snapshots with submitted time when GitHub supplies it. |

Snapshots may change between pages. A completed job means the bounded streams exhausted their provider cursors. It does not establish a point-in-time view across all GitHub resources. A rerun starts again at the current default branch tip, updates mutable snapshots and preserves immutable imported commit records. It does not fill gaps beyond the job cap. State snapshots preserve supplied creation or submission times and missing values. Closing a snapshot does not create historical close or reopen events. Only IDs, typed state, timestamps, numeric resource references and derived canonical links are retained. Commit messages, names and emails in Git signatures, source, patches, bodies and attachments are excluded. [Commits API](https://docs.github.com/en/rest/commits/commits) and [pull requests API](https://docs.github.com/en/rest/pulls/pulls).

## Durability and revocation

PostgreSQL claims use SKIP LOCKED and a 90-second lease. A new fence replaces an expired claim. Finalization checks the same fence, unexpired lease, current connection and current consent episode in a short transaction. Job transitions and page upserts commit together. Stable connection-scoped keys deduplicate records. The partial unique index bounds active jobs per connection. Expired claims recover on the next invocation. Five failed attempts at one checkpoint terminate the job. Retry delays start at one minute and double, honoring longer GitHub Retry-After and primary limit resets. [GitHub REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api).

Provider checks run outside database transactions. Revocation is detected when the next provider operation rejects the installation or repository. There is no wall-clock detection guarantee while the integration is idle. Every imported data read revalidates the installation and current project authority. Repository rename is resolved using the current name returned by the scoped installation. Owner transfer or narrowing a public consent to private invalidates use. Strong evidence of provider access loss during synchronization closes the connection as revoked. Ambiguous provider failures suppress the read and trigger bounded retry during a job. Disconnected, revoked or archived resources cannot serve imported data through these routes. The original consent record remains intact.

## Migration and owner setup

Revision 0028_github_authorization adds the authorization attempt, synchronization job and resource tables while preserving revision 0027 connection records. The downgrade invalidates pending short-lived attempts and refuses to destroy synchronization history. Existing business tables and the security protocol state remain independent of synchronization.

For future deployment, register a GitHub.com App with repository Metadata, Contents, Issues and Pull requests read access. Configure the exact HTTPS callback on a trusted client and enable expiring user access tokens. Do not subscribe to webhook events for this phase. Install only on explicitly approved repositories, and provision GITHUB_APP_ID, GITHUB_APP_CLIENT_ID, GITHUB_APP_CLIENT_SECRET, GITHUB_APP_PRIVATE_KEY and GITHUB_APP_CALLBACK_URL through the trusted backend configuration path. Enable GITHUB_INTEGRATION_ENABLED only when the callback and log redaction controls are deployed. Run python -m backend.app.github_sync against the intended database only after verifying the deployment database and App scope. Automatic scheduling, production throughput, provider interoperability testing with a live App, and the integration workspace remain future work.

## Verification and measured limits

Twelve isolated provider tests passed. Eleven guarded PostgreSQL cases passed with zero failures, errors or skips across a nine-case workflow and compatibility batch and a two-case expiry and retry batch. Both accepted batches verified 150 entries. The final snapshot matches every file in the delivery workspace. The intervening changes from the nine-case snapshot were additional tests and the guard allowlist. Job Object containment was active in both runs. They recorded 77 and 29 heartbeats and maximum monitor gaps of 0.135 and 0.116 seconds. Postflight found no schema drift, competing sessions, prepared transactions or unexpected residue, including all four GitHub tables. The security protocol remains prepared.

The initial workflow test found that an ORM autoflush could update the disconnect state before writing its end timestamp. Reading the database timestamp first corrected the transaction. An added transport test changed a fingerprint during the first extra verification batch. The two affected guarded cases were rerun on the frozen snapshot.

A rate-limited one-page attempt on the small fixture executed 38 database statements including claim, both authorization checks and retry persistence. PostgreSQL EXPLAIN confirmed that the ready-job partial index and imported-record primary key are applicable with sequential scans disabled. This checks index usability on a small fixture and does not establish production planner choices or throughput. Queue age under sustained load, installation-wide rate limits, large history throughput and real GitHub interoperability remain operational verification work.

Revision 0029_github_webhooks adds webhook observations alongside historical imports. Both paths share connection-scoped resource IDs. GitHub webhook actions are retained separately, and known newer API snapshots are protected from older observations. Signed provider access-loss notices can close connections before an in-flight synchronization claim settles. [Reconciliation and revocation](STAGE_8_WEBHOOKS.md)

Phase 8.4 observes structured GitHub account IDs and profile metadata as historical API pages are processed. Identity ownership requires a separate account-owner authorization. [Contributor observations and mapping](STAGE_8_DEVELOPMENT_ACTIVITY.md)
