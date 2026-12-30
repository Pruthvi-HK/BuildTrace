# Stage 8 GitHub integration architecture

Stage 8 adds optional, project-scoped access to GitHub development activity. Both academic and corporate projects use the same authorization rules, whether independent or organization-owned.

| Phase | Delivery boundary |
| --- | --- |
| 8.1 | Connection persistence, capability report and security contract |
| 8.2 | GitHub App authentication, repository discovery and historical synchronization |
| 8.3 | Webhook ingestion and durable processing |
| 8.4 | Explicit task links, contributor mapping and development activity |
| 8.5 | Integration workspace and reporting |
| 8.6 | Integrated acceptance |

## Trust and permissions

Use a GitHub App with installation-scoped read permissions. Start with mandatory repository Metadata access. Enable Contents, Pull requests or Issues read permission only when their import paths ship and require them. Each installation token must be restricted to the explicitly approved repository and smallest permission set for the operation. GitHub installation tokens expire after one hour. BuildTrace authentication remains independent.

The GitHub App setup callback supplies an installation identifier that can be forged. Phase 8.2 must bind an expiring single-use state to the BuildTrace session, actor and project. Verify the installation ID, repository ID, owner and repository access against GitHub. Verify the GitHub identity and its administrative sharing authority with GitHub before committing the repository authorization. Recheck BuildTrace leadership and current lifecycle state in the write transaction. Perform external requests outside database locks. Mere installation access or possession of a repository ID provides insufficient proof of sharing authority.

| Operation | Authorization |
| --- | --- |
| Read Phase 8.1 connection diagnostics | Current explicit project Project Leader or Project Manager under the canonical locked membership path. Archived projects retain this read. |
| Activate or disconnect a connection | Future endpoint. Current project leadership and a writable project. Activation additionally requires the verified GitHub authority and explicit project sharing approval. |
| Read imported activity | Future endpoint. Resolve current project membership and the recorded project sharing scope independently of administration. Check connection validity and resource access before returning metadata, counts or links. |

The established project access path enforces active account state, emergency holds, exact membership, membership epoch, applicable organization generation and organization lifecycle. Organization administrators without project membership cannot see repository records. Private repository sharing requires explicit and attributable consent identifying the project, repository and permitted audience. The future reader fails closed whenever consent or provider authorization is uncertain. Repo visibility and contributor identity grant no BuildTrace permissions.

Official contract references are [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app), [setup URL validation](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url), [app JWT requirements](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/obtaining-a-json-web-token-jwt-for-a-github-app) and [installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).

## Foundation delivered

Migration 0027_github_connections adds one connection history table. A connection has a local UUID, restrictive project foreign key, composite foreign key binding the project, actor and exact membership episode, stable positive GitHub app, installation, repository, owner and authorizer identifiers, and the metadata snapshot taken at authorization. The project supplies the applicable tenant. The partial unique index permits one current connection per project and repository. Each project needs its own authorization. The history index supports scoped UUID keyset pagination.

The database permits a connected record to end once as revoked or disconnected. Terminal records and all attribution fields are immutable. Update, delete and truncate guards preserve history. Revocation, provider deletion and installation removal must stop imports. A repository rename leaves its numeric identity intact and the original name remains a consent snapshot. A repository transfer requires new sharing approval and a new record after closing the prior binding. An empty table can be downgraded. A populated table refuses downgrade. The revision is added to the existing protocol schema compatibility checks.

GET /api/v1/projects/{project_id}/integrations/github returns capability, archive state, and local connection IDs, lifecycle states and timestamps. It uses private no-store responses and a UUID cursor with 25 rows by default and at most 100 rows per page. Empty connections represents an empty visible history. GITHUB_INTEGRATION_ENABLED defaults to false. A true flag reports unavailable because the trusted application adapter belongs to Phase 8.2. Earlier compatible schemas return an empty history. Phase 8.1 has no provider requests, activation endpoint, credential issuance or imported activity endpoint.

Provision the App private key and webhook secret through a trusted server-side secret store before later-phase enablement. Keep them out of persistent application records, builds, URLs, logs and audits. Installation and user tokens stay server-side and ephemeral. Any later cache must be narrowly scoped, honor expiry, and invalidate on revocation or denied access. Use synthetic adapters for tests. Permit requests only to fixed provider destinations and set explicit timeouts. Repository metadata cannot set request URLs.

## Synchronization, provenance and task boundaries

Import commits, pull requests, issues and reviews with stable repository-scoped provider identifiers, provider timestamps and separately recorded ingestion timestamps. Keep API imports, webhook deliveries and current state snapshots distinct. Do not manufacture historical transition events from snapshots. Contributor mapping is an explicit attributed approval against a stable provider identity. Names and emails alone provide insufficient identity evidence.

Persist bounded pagination checkpoints and apply rate-limit headers, bounded retry/backoff and per-installation request budgets. Recheck repository scope and consent after external requests and before persisting each page. Future webhooks use [GitHub signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) on the original body, bounded payloads, durable unique delivery IDs and short transactions. Durable PostgreSQL claims, transactional completion and idempotent writes should follow established processing patterns. Out-of-order deliveries retain source timestamps and cannot overwrite newer authoritative state blindly.

Task links are explicit and attributed. Imports cannot mutate task status or assignment, memberships, milestone completion, evidence decisions or reviews. BuildTrace remains authoritative for these workflows.

## Frontend plan and critique

The first layout placed repository cards ahead of connection status and activity. This repeated metadata, privileged repository branding and pushed revocation context below the fold. The revised layout puts capability and access status first, with leader-only connection settings and a separate scoped activity register. A future task detail link opens the exact authorized activity record. On narrow layouts, status, dates and the primary action remain visible in reading order.

Use existing Ink Navy, Blueprint, Drawing Paper, Sheet, Oxide and Slate tokens, typography and theme styles. Use concise state text and focusable recovery actions. Differentiate disabled, unavailable, empty, connected and terminal histories with text. Use centralized academic and corporate terminology. Phase 8.1 ships no frontend changes.

## Verification

The accepted starting point was Stage 7 commit 1bbec8e8c2b8260fcbe6850971dec99cb3fe58b7. [Baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52581975797)

Five exact guarded PostgreSQL tests passed with zero failures, errors or skips and all 142 snapshot entries matched. They exercised independent academic and organization-owned corporate read gates, disabled and unavailable states, private metadata exclusion, connection deduplication and immutable history, populated migration preservation, empty downgrade, downgrade refusal with connection history, and current-head Alembic metadata. The Windows Job Object runner recorded 27 heartbeats, a maximum monitoring gap of 0.141 seconds and exit codes 0/0. Guarded postflight reported no schema drift, zero unexpected rows including the GitHub and notification tables, zero competing sessions, zero prepared transactions, and prepared security protocol state.

The initial guarded upgrade exposed an ORM enum mapping mismatch. Explicit bounded string mapping resolved it without another schema revision. Deployment still requires verified App configuration, scoped repository authorization and production secret provisioning. Historical imports, public webhook intake and end-user activity remain later Phase 8 work.

For the Phase 8.2 backend authorization and synchronization contract, including the trusted callback client and the explicit worker, see [GitHub authorization and historical synchronization](STAGE_8_SYNCHRONIZATION.md).

Phase 8.3 defines an authenticated receiver, captured connection targets and separately retained webhook provenance. [Webhook catalogue, processing and operations](STAGE_8_WEBHOOKS.md)

Phase 8.4 adds task link history, contributor verification and an authorized development register. [Development activity and identity contracts](STAGE_8_DEVELOPMENT_ACTIVITY.md)

Phase 8.5 integrates the development and account workflows using the existing BuildTrace session and project routes. [Frontend design and integration contracts](STAGE_8_FRONTEND.md)

Phase 8.6 records the integrated verification matrix, preserved private metadata policy and Stage 9 handoff. [Integrated acceptance](STAGE_8_ACCEPTANCE.md)
