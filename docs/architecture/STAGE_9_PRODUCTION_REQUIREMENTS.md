# Stage 9.7B infrastructure and governance handoff

Production provisioning requires separate owner authorization. Technical verification uses disposable infrastructure and cannot close the external acceptance gates.

| Service | Required deployment boundary | Acceptance owner |
| --- | --- | --- |
| Hosting and deployment | Linux containers, immutable verified images, private API and worker networks, protected deployment approvals | Hosting operator |
| PostgreSQL | PostgreSQL 18-compatible service, verified TLS, restricted API and worker logins, independent migration and privileged provisioning identities | Database provisioner |
| Evidence storage | Durable private volume shared only by approved workloads, verified database/storage binding, capacity and quarantine monitoring | Storage operator |
| HTTPS ingress | Authorized DNS and renewable public certificate, exact host allowlist, trusted proxy IP, no direct API or evidence access | Network operator |
| Scanner | Fail-closed private scanner with current signatures, monitored availability and incident procedures | Security operations |
| Transactional mail | Authenticated TLS, deduplication or reconciliation, protected sender credentials, governed delivery and real acceptance | Delivery operator |
| Secrets | Audited runtime injection and rotation, scoped credentials and independent encryption keys, backup recovery material held separately | Security operations |
| Off-host backups | Encrypted independent retention, paired database and evidence manifest, rehearsed off-host restore under separate custody | Backup operator and recovery custodians |
| Monitoring and alerting | Private logs, coarse public health, queue and storage alerts, designated incident responders | Operations |
| Trusted identity | Independently verified operator identity with issuer, key, audience and revocation controls | Identity authority |
| Incident clearance | Separately controlled issuer and scope-bound clearance, independent of execution | Clearance authority |
| Restricted execution | Dedicated process and transport, no ordinary application or worker authority, case-bound access | Restricted operator |
| Independent attestation | Dedicated trusted identity and scope-bound approval evidence, independent of execution | Independent attestor |

GitHub is optional. Leave it disabled until the authorized App, ingress callback and webhook, incident response, and revocation procedures pass independent acceptance.

Start planning at **4 vCPU and 8 GiB for the application tier** and **4 vCPU and 16 GiB for PostgreSQL**. Account for the combined API and per-worker pool bounds, scanner work, evidence storage growth, backup traffic and retention, and operational monitoring. Use **24-hour RPO** and **four-hour RTO** as provisional objectives. Establish real capacity and recovery measurements before committing to service objectives. Shared hosting may run ingress, frontend, API and ordinary workers with isolation. Independent trust issuers, credential custody and governance duties require distinct security control even where a provider is shared.

## Human authorization

- Assign two eligible administrative operators and three distinct emergency custodians under the existing quorum and eligibility rules.
- Confirm the independent identity, incident-clearance, restricted execution and attestation roles. Verify that no operator can satisfy multiple duties where separation is required.
- Designate backup recovery-key custodians, incident response leads, and an authorized release approver. Rehearse recovery and revocation before activation.
- Record production acceptance for the actual providers, images and digests. Keep `account_security_v4` prepared until canonical authorization and evidence requirements are satisfied.

Recurring costs depend on reserved compute, database storage and backups, private-volume retention, scanner and email throughput, monitoring retention, certificate and DNS operations, and staffed emergency coverage.
