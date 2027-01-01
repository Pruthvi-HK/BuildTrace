# Stage 9.6 deployment runbook

The INR 0 feasibility assessment records candidate providers and the prerequisites for a restricted synthetic demonstration. This runbook continues to define the production deployment boundary. [Free hosting feasibility](STAGE_9_FREE_HOSTING_FEASIBILITY.md)

The separate restricted demonstration command and hosted frontend settings are documented with the synthetic fixture and promotion prerequisites. [Demonstration profile](STAGE_9_DEMONSTRATION_PROFILE.md)

## Services and trust boundaries

Use the Linux Compose reference in `deploy/compose.yaml`. Its only published listeners belong to nginx. The frontend serves Vite's built files on the edge network. The API listens on a private backend bridge and accepts Uvicorn proxy headers from the ingress IP alone. Ingress overwrites the client forwarding headers. Set a non-overlapping subnet and matching proxy address. Never publish the API or attach unrelated workloads to either bridge.

The API and evidence-recovery worker share a dedicated private evidence volume. Other workers receive individual PostgreSQL logins and no evidence mount. Start workers explicitly after validating their privileges. The `workers` profile contains lifecycle cleanup, evidence recovery, notification fan-out and reminders. The `mail` profile contains ordinary and invitation delivery. The `github` profile is optional, and its app and webhook flags default to false. Emergency restoration remains on its separate restricted execution and delivery boundary.

## Build and supply chain

```sh
sha=$(git rev-parse HEAD)
docker build -f deploy/backend.Dockerfile --build-arg "RELEASE_SHA=$sha" -t "buildtrace-api:$sha" .
docker build -f deploy/frontend.Dockerfile --build-arg "RELEASE_SHA=$sha" -t "buildtrace-web:$sha" .
```

The base images are pinned by digest. The backend uses the locked runtime dependency group and runs as UID 10001. The frontend installs the npm lock in its builder and ships only the rendered Vite bundle in an nginx runtime running as UID 101. Both application filesystems are read-only at runtime in Compose. Reserve disk space for explicit writable evidence, bounded temporary mounts and private service logs. Record the commit and image digest before promotion. Review CI's OCI archives, SBOMs and vulnerability scan results. Track Python and OS findings independently. A completed scan is an inventory and requires disposition before promotion.

## Configure and provision

Copy `deploy/compose.env.example` outside the repository to the operator-managed deployment directory. Use `deploy/common.env.example` as the non-secret `common.env`. Create per-service `<service>.env` files with only non-secret configuration. Set `BUILDTRACE_WORKER_LOGIN` in each worker's file to its matching database username. Set SMTP transport host and sender only for the API and approved delivery workers. An optional GitHub deployment also needs the approved App ID, client ID and exact HTTPS callback. Keep administrative trust, attestation and incident clearance on the separate Stage 9.3 control plane.

Use `deploy/runtime.json.example` as a field reference. Mount one service-specific JSON document at `/run/secrets/runtime`. Only the migration document may contain the migration database URL, and it needs no other field. Add `SMTP_USERNAME` and `SMTP_PASSWORD` to permitted mail profiles. Use dedicated approved GitHub credentials in profiles that actually call GitHub. Never pass real credentials on a command line or in Compose interpolation variables. Ensure mounted files are readable by the designated container UID and protected by the host secret store and file permissions. Mount the database trust root at `/run/secrets/database-ca.pem` and require `sslmode=verify-full`. Use separate outbox, identity digest and rate-limit keys with the approved key versions.

Choose a PostgreSQL 18-compatible cluster and database with a private route from the application tier. Provision the documented workload grants through `backend.app.production_grants.grant_runtime_profile`. Start from fresh NOINHERIT logins without superuser, role-creation, schema ownership, bypass-RLS or membership in administrative roles. Set per-role connection limits. The migration login owns the application schema and is isolated from runtime services. On a pristine cluster, the database administrator must provision the three existing NOLOGIN protocol capability roles before migration 0014, and temporarily allow the migration owner to assign the required function ownership to `buildtrace_protocol_activation_owner`. Remove temporary membership and temporary schema CREATE after bootstrap. Keep executor and attestor membership restricted to their independently authorized operators. See the [grant record](STAGE_9_SECURITY.md#delivery-and-grant-profiles).

Set statement, lock and idle-in-transaction limits on workload sessions to values measured in staging. Current worker batches open a pool of three connections with no overflow. PostgreSQL must reserve space for migrations, monitoring and recovery beyond the measured application connection maximum. Start from the [capacity planning reference](STAGE_9_CAPACITY.md).

For example, a single API process at `DATABASE_POOL_SIZE=4` and five ordinary non-mail workers reserve up to 19 application connections. Adding both mail workers raises this budget to 25, before migrations, administrative access or monitoring. The synthetic staging limit of 24 applies to the API and one notification worker plus test jobs.

For a new cluster, run the bootstrap below as the approved database provisioner connected to the new application database. Replace `buildtrace_migration` with your dedicated login. Inject login passwords through the database provider's credential mechanism. Apply the temporary grants only for the schema bootstrap that transfers ownership in migration 0014. The migration harness exercises the same sequence against a disposable database.

```sql
CREATE ROLE buildtrace_protocol_activation_owner NOLOGIN NOINHERIT;
CREATE ROLE buildtrace_protocol_activation_executor NOLOGIN NOINHERIT;
CREATE ROLE buildtrace_protocol_readiness_attestor NOLOGIN NOINHERIT;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO buildtrace_protocol_activation_owner;
GRANT buildtrace_protocol_activation_owner TO buildtrace_migration WITH INHERIT TRUE;
```

Immediately after bootstrap, revoke that membership and the temporary schema CREATE privilege. Apply workload grants from an approved schema-owner connection. Verify that ordinary logins cannot create schema objects, update protected audit or protocol tables, or assume activation or attestation roles. Check `pg_stat_ssl` for the active sessions as a second check on encrypted transport.

Reapply the API grant manifest when adopting Phase 9.6 on an existing provisioned deployment. Evidence review locks the submission row before inserting a final review. PostgreSQL needs a column UPDATE privilege for that lock. The manifest grants only `UPDATE (id)` on submissions, and the existing database trigger still rejects every attempted modification.

## Migration and cutover

Verify the paired backup and record the current schema and image releases. Withdraw write traffic and fence workers before incompatible changes. Configure `BUILDTRACE_MIGRATION_DATABASE` and `BUILDTRACE_MIGRATION_LOGIN` in `migration.env`. Use a separate migration secret and run one job per rollout.

```sh
docker compose --env-file /srv/buildtrace/compose.env -f deploy/compose.yaml run --rm migrate migrate upgrade
docker compose --env-file /srv/buildtrace/compose.env -f deploy/compose.yaml run --rm migrate migrate check
docker compose --env-file /srv/buildtrace/compose.env -f deploy/compose.yaml up -d api frontend ingress
```

The migration job checks the connected login and database, refuses unknown or unversioned populated targets, takes a PostgreSQL session advisory lock, verifies the image head and checks schema drift before committing. An unsuccessful job stops the rollout. API replicas never run migrations. Initialize the evidence root once using `backend.app.evidence_storage_admin.initialize_evidence_storage` with a dedicated provisioning identity and the intended private volume. Match its database identity and preserve restrictive permissions when moving the volume. Never adopt an arbitrary nonempty root.

Install the approved public certificate chain and private key as ingress-only secrets, and change the placeholder canonical host consistently in the nginx configuration and frontend origin. Issue and renew certificates through the owner-approved provider. Validate the renewed certificate and reload ingress before expiration. Preserve the route-specific 31 MiB evidence envelope and the 1 MiB ordinary and webhook limit. Keep private attachments outside the static site root.

## Monitoring, backup and recovery

Use `/health` for liveness and `/ready` for dependency and governance readiness. Both return coarse status. Poll worker heartbeats and bounded queue counters through private supervisor logs and use a separate read-only operational DB login for server metrics. Alert on missing heartbeats, repeated failures, oldest eligible job age, sustained pool usage above 70%, private storage usage above 75%, stale backup manifests and scanner or mail unavailability. Configure alert destinations through an authorized operator. Limit log retention, protect operational access and exclude secret values and HTTP callback query strings.

Production readiness remains unavailable while governed delivery prerequisites are missing. An operator must resolve that gate before admitting production traffic or enabling mail. After approved readiness, start only the authorized profiles. Record the API and worker image digests together with the schema and Compose configuration version.

Run the [paired recovery procedure](STAGE_9_RECOVERY.md) with writes and workers fenced. Store encrypted copies off-host and retain required keys separately. Start with a daily snapshot, 24-hour provisional RPO and four-hour provisional RTO. Back up before an incompatible change. Restore to a new isolated database and volume, reconcile old leases or sends, and validate integrity before restoring service.

For an image or configuration failure, keep ingress admission fenced, select the prior verified digests, verify schema compatibility and re-deploy the affected services. For an incompatible or failed schema change, prefer reviewed forward recovery. Use an isolated restore only with a recovery decision and quantified data loss. Never downgrade blindly or revert active security governance state.

Deploy ingress and static frontend from the same verified frontend digest. Compose applies the ingress configuration and certificate mounts independently. See the [production promotion policy](STAGE_9_FINAL_SECURITY.md#production-promotion-policy) for mandatory image and finding disposition evidence.
