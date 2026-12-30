# Stage 9.2 authorization-preserving optimization

Baseline `a977d089bd5743c36287bf4a0d2cfd54f81395c9`. [Baseline CI](https://github.com/Pruthvi-HK/BuildTrace/actions/runs/52764924592)

## Design and invariants

The bounded personal scope uses one PostgreSQL share-lock statement over the candidate project IDs in UUID order. This matches the fixed-width canonical UUID string order used by existing writers. It keeps the project locks before organization, account and membership stages. Candidate enumeration still takes the 101st row as an explicit over-budget signal. Once locks are held, the service checks current account authorization, exact membership epochs, explicit tenant identity, the current organization membership episode and its generation. Project and organization dashboards retain their separate access and aggregation paths. Reports that already use the bounded personal scope receive the same optimization. The unbounded project register retains its existing contract.

The parent schema capability is checked once for the listing operation. The membership query loads three tenant provenance columns in the same statement on supported schemas. These columns are deliberately deferred on the ORM model for older revisions. The first implementation still performed three SELECTs per independent membership through lazy loading. Eager selection removed those round trips on supported schemas while leaving older schema compatibility intact. Tenant identity and episode lookups remain ordered and scoped per organization. The mixed fixture does not establish constant query count as the number of organizations grows.

GitHub routes now reuse the exact leadership episode already authorized under current project, organization and account locks when locking a connection. The connection lock filters by project, consent actor, exact consent membership and connected state in SQL. The provider check still runs between transactions. A new authorization phase after provider I/O locks and revalidates the current consent. Task-link creation obtains that leadership episode through its existing locked writable task scope, then applies the same connection predicates, preserving the resource constraint, uniqueness, attribution and rollback boundaries. Workers still establish authority independently on each claim and settle and use the same final connection lock predicates. Current provider checks remain one bounded verification per repository access, independent of result cardinality.

No index, schema, dependency or frontend change was justified. The activity register keeps deterministic keyset ordering, page-scoped semantics and the existing filters. The provider cannot change BuildTrace tasks or reviews. Report export limits, final authorization, cleanup and notification behavior retain their existing contracts.

## Method

Use the guarded PowerShell runner on the isolated PostgreSQL 18 test target and Windows Job Object containment. Dashboard samples use the existing corporate-leader fixture with two tasks and progressively add independent projects. Each size uses one warm-up, five identical measured requests and exact response checks. The SQLAlchemy listener counts SELECT statements. Request medians use monotonic wall time around the in-process request. Transaction medians use SQLAlchemy connection begin-to-end events. Default-planner EXPLAIN runs in a separate diagnostic pass outside timings. UUIDs are synthetic and regenerated for each snapshot. The sample has no production P95 value.

GitHub baseline count fixtures count all SQL, including authorization queries, for both snapshots. The activity volume fixture increases distinct imported issue and task associations on one authorized repository. It isolates provider cost with an in-process synthetic adapter, measures repeated bounded reads and verifies the number of provider calls. Fixture results do not model provider latency or production database contention.

PostgreSQL documents that the outer ORDER BY runs before row locking at read committed. Immutable project IDs are the ordering keys. The test also observes a real blocked reader via `pg_blocking_pids` and verifies that a competing transaction can still acquire the higher UUID before the lower UUID is released. [PostgreSQL SELECT and locking](https://www.postgresql.org/docs/18/sql-select.html)

## Phase 9.3 and 9.5 handoff

Carry forward five locked Linux runtime advisory findings and one moderate frontend build-tool finding. Runtime reachability and remediation remain Phase 9.3 decisions. Production governance, delivery and scanning remain outside this phase.

Phase 9.5 should measure realistic project and organization distributions, high-fan-out GitHub targets, deep activity paging, report rendering contention, connection checkout and pool saturation. Re-test provisional P95 targets with enough samples under controlled load. The unbounded project register, tenant checks across many distinct organizations, worker throughput, provider rate limits and production storage capacity remain open scalability concerns.

## Comparative results

| Personal candidates | SELECTs before → after | Median request ms before → after | Median transaction ms before → after |
| ---: | ---: | ---: | ---: |
| 1 | 31 → 24 | 135.3 → 99.6 | 64.8 → 40.1 |
| 10 | 85 → 24 | 276.8 → 98.8 | 124.1 → 43.6 |
| 50 | 325 → 24 | 829.0 → 107.6 | 389.0 → 44.8 |
| 100 | 625 → 24 | 1370.5 → 111.2 | 570.1 → 47.5 |

At 100 candidates the SELECT reduction was 96.2% and the local median request reduction was 91.9%. The repeatable regression budget is at most 40 SELECTs for the profiled mixed fixture at each size. The 101-candidate request still rejects instead of returning partial data. The project and organization dashboard samples remain 28 and 14 SELECTs. Default-planner EXPLAIN showed the batched project row lock with an index scan, ordered membership access under LockRows, and bounded attention plans. Baseline plans showed separate project row locks. The lock-order test verifies actual blocking regardless of the chosen scan plan. This audit records estimated plan shapes and index applicability. Buffer measurements and production-cardinality EXPLAIN ANALYZE remain future controlled work.

| GitHub operation | SQL before → after | Reduction |
| --- | ---: | ---: |
| Task link creation | 112 → 75 | 33.0% |
| Linked activity | 101 → 71 | 29.7% |
| Development register | 69 → 39 | 43.5% |
| Contributor identity verification | 18 retained → 18 | 0% |
| Webhook accept / duplicate / two-target processing | 7 / 6 / 88 → 7 / 6 / 88 | 0% |
| Rate-limited history page | 38 → 38 | 0% |

The fresh two-target baseline was 88 total statements. The prior Stage 8 report recorded 86. The fresh before and after used the same test method and both recorded 88. Worker optimization stops at the shared consent predicate because the measured transactions still require independent authority and fencing. Notification and export costs remain retained Phase 7 evidence.

| Resources and links | Register median ms before → after | Linked median ms before → after |
| ---: | ---: | ---: |
| 2 | 192.6 → 92.4 | 296.3 → 349.1 |
| 25 | 232.3 → 103.6 | 328.8 → 297.2 |
| 80 | 198.8 → 134.8 | 296.5 → 248.6 |

Across the three sizes, register and linked requests retain constant SQL counts and each performs one installation token request and one repository metadata request through the synthetic provider. The two-row linked workload had a slower median despite fewer SQL statements. The small timing samples and synthetic provider do not establish a guaranteed linked-route speedup. GitHub create timing and transaction-duration comparisons were outside the timed fixture.

The locally accepted frontend gzip baseline remains 90.89 kB initial JavaScript, 130.18 kB total JavaScript, 7.73 kB GitHub lazy JavaScript, 4.82 kB initial CSS and 9.13 kB total CSS. No browser or frontend suite was repeated locally.

## Guarded acceptance

| Execution | Passing cases | Snapshot entries | Heartbeats | Max monitor gap |
| --- | ---: | ---: | ---: | ---: |
| Baseline SQL reproduction | 4 | 164 | 24 | 0.111 s |
| Baseline dashboard repeated timing | 1 | 164 | 56 | 0.115 s |
| Baseline GitHub bounded scale | 1 | 165 | 43 | 0.123 s |
| Optimized performance and affected regression batch | 25 | 165 | 133 | 0.120 s |
| Optimized account-deactivation race | 1 | 165 | 24 | 0.117 s |

This is 26 distinct optimized cases and six baseline executions across five of those same case IDs. All accepted batches had zero failures, skips or errors and zero pytest and wrapper exit codes. The intermediate query-budget failure was resolved by reading deferred provenance fields together and is excluded from the passing inventory. The accepted 823 fingerprint entries span snapshots and include duplicates. Tests exercised the actual lock order, committed removal, offboarding and account deactivation, role change, concurrent duplicate links, provider revocation, webhook retry and rollback, historical worker leases, organizational administrator exclusion and independent academic/corporate workflow invariants.

Final guard confirmed revision 0030_github_development, zero drift, no competing processes or database sessions, zero prepared transactions and no unexpected benchmark, evidence or integration residue. The security protocol remains prepared. Application source was unchanged between the optimized batch and focused account race. The development database was outside verification scope.
