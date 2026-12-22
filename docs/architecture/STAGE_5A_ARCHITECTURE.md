# BuildTrace Stage 5A Architecture

**Status:** The architecture is accepted. Subphases 2.1-2.4 are complete and accepted. Phase 2.5 implementation and mandatory verification are complete locally; targeted independent security re-review passed and administrative closure is authorized. GitHub CI for the resulting commit remains pending verification; no production activation is claimed. Migration `0012_account_lifecycle` adds lifecycle cleanup history and the reactivation token purpose, with capability `account_security_v3`; the persistent protocol remains `prepared`. Production operator commands remain disabled because no approved trusted host authenticator is configured; production email delivery remains disabled because no provider or production keys are configured. No production cleanup scheduler is configured. Old-worker draining and fencing remain prerequisites before operational migration. No production activation is authorized.

**Relationship to the master specification:** `spec.md` remains the master product and development specification. Its Stage 5A sections state the binding requirements and roadmap and link here for detailed policy, schema, transaction and API design. If wording conflicts, this detailed document records the accepted Stage 5A decisions; the discrepancy must be corrected in both documents before implementation. This document does not supersede applicable Stage 1–5 requirements.

## 1. Purpose, scope and status

Stage 5A adds organization workspaces, tenant isolation and account lifecycle safeguards to the existing BuildTrace application. It extends the existing FastAPI, PostgreSQL, SQLModel/SQLAlchemy, Alembic and React architecture. It does not rebuild the product, authorize implementation, or add organization features to the current implementation.

Stages 1–5 are recorded complete. The recorded local baseline is 266 tests collected, 261 passed, 0 failed and 5 platform-specific skips; the recorded Stage 5 selection is 97 passed. The recorded development and dedicated test database revision is `0008_evidence_reviews`. CI is recorded as green and user-confirmed. These are checkpoint records, not verification performed while preparing this document.

## 2. Accepted decision register

| ID | Decision |
|---|---|
| D01 | One current accountable organization owner. Only the owner transfers ownership or appoints/removes administrators. Administrators manage ordinary members, invitations, divisions and allowlisted settings. Organization authority never grants private project access. |
| D02 | Projects are private by default. Initially, project discovery requires project membership; do not expose nonmember project metadata. |
| D03 | Active organization owners and administrators may create organization projects. Creator and initial Leader must satisfy organization and project eligibility. |
| D04 | Organization type and project type are independent. Project type is `academic` or `corporate`; independent is an ownership mode, not a type. Project type and nullable organization association are creation-only initially. |
| D05 | Flat departments and teams; a team may optionally belong to one department. A project has at most one of each. When both are provided, a department-bound team must match the project department. Division membership grants no project access. |
| D06 | Normal deactivation, anonymization and offboarding require responsibility resolution. Emergency security revocation is separate and immediate. |
| D07 | Initial configurable recommendations: 30-minute JWT, 15-minute recovery token, 256-bit recovery/invitation token entropy, 3 recovery sends per canonical identifier/hour, and 72-hour invitation expiry. Additional source/redemption limits are in Section 30. |
| D08 | Reactivation requires verified identity and a new auth version. Ended membership episodes are never restored automatically. Anonymized accounts cannot reactivate. |
| D09 | Anonymization preserves UUID references and immutable history, removes unnecessary identity/credentials and revokes tokens/invitations. Residual content and retention limits remain explicit; no legal compliance claim is made. |
| D10 | Offboarding uses an immediate authorization fence and persistent, bounded, idempotent cleanup. No new worker framework without approval. |
| D11 | Suspended organizations deny ordinary project reads and writes; narrowly scoped recovery/audit remains. Suspension can be restored by an authorized workflow. Organization archival is terminal initially and permits authorized historical reads only. |
| D12 | A download is authorized at the verified file-open point. An already opened stream may finish; a new authorization/open after revocation fails. |

## 3. Project types, ownership and roles

`projects.organization_id` is nullable: null means independent; non-null references one organization. Legacy projects are backfilled as academic and remain independent. Project type has exactly two initial values, academic and corporate, and is independent of organization type. Association and type are chosen at initial creation and cannot be changed by project update APIs or backend services. Transfers between organizations or between independent and organization-owned status require separate design and authorization.

Backend project roles remain `leader`, `faculty_mentor`, and `student`:

| Backend role | Academic label | Corporate label |
|---|---|---|
| Leader | Project Leader | Project Manager |
| Faculty Mentor | Faculty Mentor | Supervisor |
| Student | Student | Employee |

Corporate labels retain existing permissions. Exactly one structurally current Leader membership episode exists for every non-archived project. This does not mean the account is necessarily operationally eligible during an emergency hold; see Section 20. One task has one accountable assignee. Current assignment eligibility and evidence submission remain backend-enforced.

## 4. Organization authority and lifecycle

Organization roles are separate from project roles. Active organizations have one current owner membership episode. The same accountable owner episode remains recorded for suspended and archived organizations; an owner hold may make authority temporarily ineligible but does not silently appoint a replacement.

- **Owner:** manages organization settings; transfers ownership; appoints/removes administrators; suspends/restores/archives the organization; manages ordinary members and divisions.
- **Administrator:** manages ordinary members, member invitations, divisions and specifically allowlisted settings. Cannot modify/remove the owner, appoint administrators, transfer ownership, archive/suspend the organization, or access private project content without project membership.
- **Member:** may access only explicitly allowed workspace metadata and their own membership information; project access requires project membership.
- **Suspended member / former member / nonmember:** no ordinary project access. Former membership history does not authorize access.
- **Inactive, security-held or anonymized account:** no authenticated application access.

Administrators may perform only containment operations allowed by the permission matrix during a held-owner condition: suspend ordinary members, cancel invitations, and read authorized organization audit. They cannot grant new authority, create projects or expand access. Owner-only actions remain blocked until owner restoration or approved owner recovery.

An organization can transition active → suspended → active through an authorized restoration, and active or suspended → archived. Archived is terminal initially. Suspension denies ordinary project reads and writes. Archival denies writes but permits historical reads only to members satisfying the current account, organization generation and project membership predicates. Archival requires responsibility resolution and safe cleanup/fencing; it does not delete project or membership history.

## 5. Organization permission matrix

| Actor/state | Workspace settings and divisions | Ordinary membership/invitation | Owner/admin management | Project discovery/content | Organization audit |
|---|---|---|---|---|---|
| Active owner | Yes | Yes | Owner-only actions permitted | Content only with project membership; no discovery by default | Authorized organization events |
| Active administrator | Allowlisted settings; departments/teams | Ordinary members and member invitations | Cannot change owner/admin roles | Content only with project membership | Scoped admin events |
| Active member | Read own membership and explicitly permitted workspace metadata | No administration | No | Only if separately a current project member | Own membership events |
| Suspended member | Recovery/appeal only | No | No | No | No ordinary audit access |
| Former member/nonmember | No | No | No | No | No |
| Inactive/held/anonymized account | No authenticated operations | No | No | No | Recovery/security channel only |
| Suspended organization | Narrow owner/admin recovery | No ordinary invitations | Restoration authority only | No ordinary project reads or writes | Authorized security/audit only |
| Archived organization | Historical organization metadata | No | No changes; terminal | Authorized historical reads only | Authorized retained audit |

Organization ownership, administration, departments, teams, reports, notifications and project metadata never provide an alternate route to private project data. Organization project discovery initially returns no projects to nonmembers.

## 6. Project permission matrix

| Project context | Read | Write |
|---|---|---|
| Independent, non-archived | Active account plus current project membership and role-specific visibility | Same, non-archived, permitted role/action, operationally eligible Leader |
| Organization-owned, active organization | Active account, active current organization episode/generation and current project membership | Same, non-archived, permitted role/action, operationally eligible Leader |
| Suspended organization | No ordinary project read | No ordinary project write |
| Archived organization | Authorized historical read by active current-generation organization and project members | No write |
| Suspended/former/stale-generation member | No project read, including history and files | No write |
| Organization owner/admin without project membership | No project content | No project mutation |
| Department/team member without project membership | No project content | No project mutation |
| Archived project | Authorized historical reads if all other predicates hold | No write |
| Governance-frozen project | Authorized historical reads if organization state permits | Ordinary mutations denied |
| Inactive, held or anonymized account | No authenticated access | No write |

These rules apply to project detail, membership lists/history, milestones, tasks/activity, evidence submission/list/detail, downloads, review creation/history/queue, and future reports/exports/notifications/integrations. Cross-tenant and guessed identifiers use hidden-resource behavior. Reports and aggregates must not bypass these rules.

## 7. Account lifecycle and historical identity

Account state covers active, inactive/deactivated, security-held, and anonymized conditions. Normal deactivation/anonymization is rejected until applicable organization ownership, project leadership and active-project task responsibilities are resolved. Assigned tasks in active projects, including completed tasks, must be resolved; archived-project task assignments are historical and cannot be modified. Emergency hold is not normal deactivation and does not wait for responsibility resolution.

Reactivation requires securely verified identity, increments auth version and global membership epoch, and does not restore ended membership episodes. Anonymized accounts cannot reactivate. Existing user UUIDs remain stable; evidence, reviews, task activity and audit references are preserved. Future integration credentials must be revoked where integrations exist.

## 8. Explicit email-verification states and legacy compatibility

Use an explicit `email_verification_state`; do not infer identity state from a nullable timestamp alone:

- `pending_claim`: new registration, no authenticated project history or project membership permitted.
- `verified`: mailbox ownership established through the approved secure claim flow.
- `legacy_unverified`: migrated account without verification evidence; may continue existing independent-project workflows, but cannot use organization onboarding/invitations.
- `manual_review_required`: legacy historical account whose identity cannot be established safely by mailbox possession alone; historical project/evidence access is not transferred to another account.

Keep `email_verified_at` for the verification time and constrain consistency with the enum. Migration explicitly classifies legacy users; it does not invent verification evidence. A legacy historical account needing recovery/verification requires restricted manual identity resolution. New registrations cannot acquire project records before mailbox claim.

Canonicalization must match the existing account-uniqueness convention (validated address converted through the shared existing normalization policy, currently lowercase). Do not add provider-specific alias rewriting. Detect normalization collisions before introducing new uniqueness rules.

## 9. Pre-registration safeguards

New unverified accounts cannot log in to protected workflows, create projects, join projects, accept invitations or acquire historical records. A delivered claim token permits the mailbox owner to set a new password, replacing any possibly attacker-selected pending password, and mark the new account verified atomically.

For a legacy historical account, receiving a token at the current email alone cannot transfer its UUID/history. Use restricted manual identity resolution. Email equality is not proof that a new or replacement account owns the old account’s history.

## 10. Recovery and verification tokens

Generate at least 256 bits of cryptographic randomness; store only a purpose-bound digest, never the raw token. Token purposes include password recovery, new-account claim, and email change/verification. Store account UUID, canonical-recipient snapshot or identity-generation binding, issue/expiry/consumption/revocation timestamps, and a unique digest. Use restrictive FKs and one-use conditional consumption.

Recovery and claim requests return the same generic accepted response for unknown, inactive and eligible accounts. A 200 ms minimum response-time floor is applied after transaction cleanup on the synchronous request worker; it reduces observable timing differences but does not prove complete non-enumeration. Database contention and infrastructure latency remain residual signals. Inactive accounts do not receive recovery delivery. A successful reset changes the password, increments auth version, revokes other account-specific tokens and writes mandatory account-security audit in one transaction. New unverified claim replaces the pending password. Legacy historical recovery uses manual resolution.

No raw token is returned by ordinary API or written to logs. Production recovery and verification delivery remain disabled until a secure delivery provider and retry mechanism are configured and accepted. Test delivery may use an isolated capture adapter, never a production response/log.

## 11. Invitations and delivery

Invitation records bind organization, canonical email identity and generation, optional existing account UUID, role, inviter, token digest, state, expiry and delivery/acceptance/cancellation times. Admin-created invitations grant ordinary member status only; administrator appointment is owner-only. Acceptance creates organization membership only, never project membership.

- Verified existing account: authenticated UUID and verified canonical email must match the bound invitation.
- Unverified new account: invitation token is a mailbox claim; acceptance resets its pending password, verifies email and creates organization membership atomically.
- Legacy unverified historical account: no automatic invite acceptance or identity transfer; restricted manual resolution applies.
- Email change/anonymization: advances email identity generation, immediately making old invitations unusable; cleanup cancels them later.
- Existing-account invitation: bound UUID prevents acceptance by a replacement account.
- Pre-registration invitation: bound email identity generation prevents acceptance after email reuse; an authorized resend is required.
- Suspended/offboarded account or organization and expired/cancelled invitation: acceptance fails without revealing private resource existence.

Resend rotates the invitation token and invalidates the prior digest. Recovery issuance does not invalidate other unexpired tokens, preventing request-based victim lockout. Delivery failure revokes the attempted digest and records a safe delivery outcome; retry generates a new token. Production delivery remains disabled until configured.

## 12. Authentication version and revocation

Add mandatory positive integer `users.auth_version`, backfilled to `1`. New JWTs include it. Reject missing, malformed, boolean, negative and stale claims with generic 401. The authenticated principal carries both user UUID and token version. Existing JWTs require fresh login at cutover.

Every protected read rechecks account state/version at its authorization and response-materialization boundary. Every protected mutation rechecks under the account lock in its transaction. Downloads hold authorization locks through the file-open point. Password reset/change, deactivation, reactivation, anonymization and global security hold increment auth version. Tenant-only suspension does not invalidate global tokens or access to other organizations.

To avoid hashing under locks, verify/hash outside the transaction, then lock Account and recheck the observed credential/version before writing or issuing a token. Login/reset races have one serialized result: a reset that wins invalidates the old login observation; a login that wins issues the version that a subsequent reset invalidates.

## 13. Global membership epochs

Add `users.membership_epoch BIGINT NOT NULL CHECK (membership_epoch > 0)`. Project membership episodes store `user_membership_epoch`. Normal deactivation, anonymization and reactivation transitions that invalidate old project access advance the epoch atomically. Authorization requires exact equality. Rejoining after reactivation requires new membership authorization; an old open episode does not regain access.

## 14. Tenant membership generations

Keep a stable `organization_members` identity per organization/user and a monotonic `authorization_generation`. Organization project-membership episodes store the stable identity UUID and the generation under which they were authorized. Project authorization requires exact generation equality and an active current organization-membership episode.

Role changes and ownership transfers preserve the generation, so continuing project access remains valid. Suspension denies access through episode state; explicit restoration of a suspended non-ended episode may restore continuing access. Permanent offboarding advances generation at the immediate revocation fence. Rejoin creates a new membership episode and generation. Cleanup records the revoked generation and may close only project-membership episodes matching that old identity/generation. Delayed cleanup cannot affect new membership or restore access.

If rejoin occurs before cleanup and an old project membership episode remains structurally open, a fresh project grant takes Project-first locks, then applicable Organization, Account, stable organization-member, organization-membership, and ProjectMembership locks. It proves the old episode's account epoch or tenant generation is stale and therefore non-authorizing, closes that episode, and inserts a new episode carrying current epochs/generations in one transaction. The existing unique-current project-membership constraint remains in force; do not weaken it to permit overlap. Cleanup is scoped to the obsolete epoch/generation and cannot close the new row. Ordinary role changes preserve valid continuing project access; suspension denies access until explicit restoration of the same non-ended episode. This also applies when a global account membership epoch changed. Multiple organizations are fenced independently.

## 15. Email identity generations

Maintain an email identity-generation record keyed by a keyed digest of the canonical address. Registrations, invitation issuance/acceptance, claims, email changes, anonymization and reuse bind to the current generation. Email change/anonymization advances the old address generation, immediately invalidating invitations tied to it. Existing-account invitations also bind the UUID.

Initialize a missing generation safely with `INSERT ... ON CONFLICT DO NOTHING`, then `SELECT ... FOR UPDATE` and re-read the winning row before using it. Concurrent registration/invitation initialization must converge on one row/generation.

Keyed-digest rotation must never reset a generation or make old invitations valid. Retain key-version metadata and preserve mappings/generation across rotation. The exact cryptographic key migration process is an activation gate: no production identity-generation/invitation feature until rotation, recovery and collision behavior are separately reviewed. Do not store raw email in rate-limit or generation keys.

## 16. Membership episodes and division continuity

Organization role change closes one role episode and creates another atomically. Continuing department/team associations close against the old episode and are recreated against the new one in the same transaction. Ownership transfer carries valid division associations forward. Suspension/restoration retains the non-ended episode and association history; authorization still requires active state. Offboarding ends associations and membership; rejoining creates new episode history and a new generation. Role changes on suspended members preserve suspended state and cannot reactivate access.

Departments and teams are flat, organization-owned, archiveable and historically retained. A team may optionally reference one department in the same organization. Project associations are at most one department and one team; if both are supplied and the team has a department, it must match. Division membership never grants project access.

## 17. Normal offboarding and persistent cleanup

Normal offboarding requires resolution of owner/Leader and active-project task responsibilities before final removal. The final organization transaction writes a revocation fence, advances tenant generation, inserts a persistent cleanup operation and organization audit event atomically. This is the revocation linearization point.

Cleanup is bounded, idempotent and retryable. It processes projects in ascending UUID, one project per transaction, closes only episodes matching the operation’s target identity/generation, records safe failure codes and completion. Failure visibility must not disclose project content. Immediate authorization does not depend on cleanup finishing. No Redis/Celery or new worker framework is implied.

## 18. Platform Security Operator

The Platform Security Operator is separate from organization/project roles and receives no private project, attachment, review, impersonation or general organization-admin access. Initially use a restricted administrative command, not a public HTTP API. Bootstrap from a controlled administrative host with strong host authentication, two-person initial provisioning, distinct operator identities, case identifiers and append-only event records. Subsequent provisioning rejects an identity already held by an active operator under governance serialization, and the minimum operational operator count is measured by distinct eligible human identities rather than accounts. Urgent holds may be applied promptly by one authorized operator with mandatory second-person review; restoration and emergency transfers require dual approval.

Commands accept only target identity/scope, action, case ID, expected state/version and—when eligible—a specifically authorized successor. Responses return operation state only. Database administrators remain a privileged trust boundary.

## 19. Global and tenant emergency holds

- **Global account hold:** immediately increments auth version and denies all authenticated access across organizations and independent projects. It does not wait for responsibility cleanup.
- **Tenant-only hold:** under Organization-first ordering, suspends that membership and denies access only within that organization. Other organizations and independent projects remain usable.
- **Normal deactivation/offboarding:** remains responsibility-resolution-first.

Global hold preserves historical accountability and does not end the Leader membership episode. Tenant suspension does not delete memberships. Restoration requires secure verification/incident clearance, audit and fresh authentication. No operator is granted project-content access.

## 20. Leader invariant and derived governance freeze

Distinguish three states:

1. **Structurally current Leader:** one open Leader membership episode exists for each non-archived project. PostgreSQL uniqueness/deferred integrity protections preserve this invariant.
2. **Operationally eligible Leader:** the current Leader’s account is active, not security-held/anonymized, token/account state is valid, and for organization projects the organization and current tenant membership are active at the required generation.
3. **Governance-frozen project:** a structurally current Leader exists but is not operationally eligible. Ordinary project mutations are denied; allowed historical reads remain subject to organization/project read rules.

This is an explicit accepted refinement of the master specification, not a weakening of leadership integrity. Every ordinary project mutation locks and rechecks current Leader eligibility. Holds do not remove or replace the Leader episode automatically.

Where an eligible independent-project emergency successor exists, the active Leader may nominate that current active Student. A controlled emergency transfer can use only the valid recorded nominee. Where no eligible Student exists, emergency revocation still takes effect, the project freezes, and recovery requires verified Leader restoration or a separately approved, auditable recovery procedure. No arbitrary successor is appointed and no platform operator gets private project access. This is an operational availability limitation.

## 21. Emergency restoration and transfer

Restoration is a controlled command after identity/incident verification. It increments auth version, revokes old tokens and requires fresh login. It does not restore ended episodes. A held but non-ended Leader may resume after restoration if project/organization state remains eligible.

Independent-project emergency leadership transfer is a Phase 2 capability only after audit foundations, full protected-path retrofit, operator provisioning and command controls are active. It requires dual approval and the valid predesignated eligible Student; transaction is Project-first and atomically ends the held Leader episode and creates the successor Leader episode. Task assignments are not automatically changed; the new Leader may reassign through ordinary authorization. If no valid successor exists, transfer is unavailable and the project remains frozen pending restoration or a separately approved recovery procedure.

Organization-dependent owner/Leader transfer and tenant emergency recovery are Phase 6. A global hold may not bypass normal owner or project role rules for organization data.

## 22. Organization suspension and archival

Suspension immediately blocks ordinary project reads and writes for the organization, including historical evidence and downloads. Only scoped recovery, containment and authorized audit operations remain. Restoration requires authorized owner workflow and audit; membership episodes are not silently ended or recreated.

Archival is terminal. It blocks writes and onboarding but allows historical reads only to active current-generation organization members who also hold current project membership. Suspended, former or stale-generation members and inactive/held/anonymized accounts remain denied. No archival cascade deletes historical records.

## 23. Exact read and write authorization predicates

For any protected request, require a valid JWT, active account, no security hold/anonymization and matching `auth_version`.

**Project membership is operationally current** only if the membership episode has no departure timestamp and its stored user epoch equals the User’s current `membership_epoch`.

**Independent project read:** current project membership plus account predicate; archived project reads remain allowed under existing role/history rules.

**Organization project read:** current project membership and account predicate; matching stable organization-member identity/generation; active current organization-membership episode; organization is active or archived. Suspended organization/member is denied. Archived organization permits historical reads only.

**Project write:** the relevant read predicates plus non-archived project, active organization, active tenant episode/generation where applicable, permitted project role/action, operationally eligible current Leader and current task/assignment eligibility. Archived projects and organizations reject writes.

These predicates govern project list queries and every project/resource read and write as well as resource-ID routes. A guessed identifier or hidden tenant resource returns the established hidden-resource behavior. Archived organizations permit historical reads only, and only for active, non-held, non-anonymized users with a current project-membership episode and matching current organization generation; suspended organizations deny ordinary project reads and writes. Suspended members, former members, stale generations, inactive accounts, held accounts and anonymized accounts cannot read archived history. The same predicates apply to project details, membership history, milestones, tasks/activity, evidence, reviews, file downloads and future reports/exports. Downloads recheck authorization through successful verified file-open; already-open streams may finish.

## 24. Proposed database entities and constraints

| Entity | Purpose and constraints |
|---|---|
| `users` | Existing UUID retained; add positive `auth_version`, positive `membership_epoch`, explicit email-verification state/timestamp, hold/anonymization fields. Checks enforce coherent state. Never delete historical User rows. |
| `account_recovery_tokens` | User UUID, purpose, 32-byte digest, recipient binding, expiry/consume/revoke timestamps; unique digest, one-use transaction, FK RESTRICT. |
| `account_security_events` | Append-only account lifecycle/recovery audit; stable actor/subject UUID, event/time/correlation and safe metadata; no credentials/tokens. |
| `platform_security_operators` / `platform_security_events` | Narrow command authority and append-only hold/transfer/provisioning audit. No content access. |
| `email_identity_generations` | Keyed email digest, key version and positive generation; unique digest/version rules, safe concurrent initialization. Key rotation is an activation gate. |
| `security_rate_limit_buckets` | Optional database-backed fixed windows keyed by keyed digest; bounded retention; no raw identifiers. |
| `organizations` | UUID, type, status, name/normalized slug, timestamps and creator FK RESTRICT. Unique normalized slug; valid state/type checks; owner invariant via unique current-owner constraint plus transactional/deferred existence check. |
| `organization_members` | Stable organization/user identity, unique pair, restrictive FKs, authorization generation. |
| `organization_membership_episodes` | Role/state/time history; at most one current episode; owner uniqueness; restrictive FKs. Role change creates a new episode. |
| `departments`, `teams` | Organization-scoped UUIDs, state/name; Team has optional same-organization department. Composite unique/FKs prevent cross-tenant links. |
| `department_membership_episodes`, `team_membership_episodes` | Historical links to division and organization-member episode; tenant-aware composite FKs and unique current association. Close/recreate with role episode changes. |
| `organization_invitations` | Org, canonical recipient digest/generation, optional bound User UUID, member role, inviter, token digest/state/expiry/delivery lifecycle. Unique digest; explicit pending-state uniqueness; restrictive FKs. |
| `organization_audit_events` | Append-only org actor/target/event/time/correlation/safe metadata. Update/delete/truncate protection. |
| `organization_lifecycle_operations` | Persistent target identity/generation, state/retry/lease/safe error, unique open operation. Optional bounded per-project item rows. |
| `projects` | Add nullable organization FK, academic/corporate project type, optional department/team. Immutable after creation. Legacy academic/null backfill. Composite FKs and a narrow consistency rule for team/department. |
| `memberships` | Preserve existing project episodes/unique-current constraint; add global user epoch and nullable tenant identity/generation. Check both tenant fields null together or populated together. |

All historical FKs use restrictive deletion. Database constraints enforce identity and tenant relationships; service transactions enforce dynamic active/role/epoch predicates. No PostgreSQL RLS without separate approval.

## 25. PostgreSQL transaction and lock hierarchy

Set finite transaction-local lock and statement deadlines before potentially blocking operations. Roll back failures and return sanitized retryable timeout errors. No claim is made that static ordering proves all deadlocks impossible.

**Existing project operations:** Project rows ascending UUID → Organization rows ascending UUID → Accounts ascending UUID → organization-member identities → organization-membership episodes → ProjectMembership episodes → dependent records. Use `FOR UPDATE` on changed rows and `FOR SHARE` on authorization rows that must remain stable through read/open or commit. Lock the current Leader’s account on every ordinary mutation.

**Organization-only operations:** Organization → Accounts sorted → organization-member identities → membership episodes → invitation/division/audit/cleanup records. Never acquire an existing Project lock afterward.

**Account-only operations:** Account → account-specific recovery, verification, email-identity, rate-limit, account-audit and cleanup records. Never acquire Project or Organization locks afterward.

**New project creation:** no existing project row is lockable. Independent creation starts with Account. Organization-owned creation starts with Organization → Accounts → organization-member rows, then inserts Project/initial Leader atomically. Do not expose it until all tenant authorization paths are enabled.

Use `FOR UPDATE` for lifecycle/membership/Leader/Task rows being changed; `FOR SHARE` for stable authorization checks. Account lifecycle updates must conflict with the account share/update locks held by project operations. Foreign-key `FOR KEY SHARE`, implicit `FOR NO KEY UPDATE`, unique-index waits, ORM flush/autoflush and deferred triggers must be included in implementation review; none substitutes for explicit authorization locks. Acquire explicit locks before ORM flush. Do not hide cross-table lock acquisition in triggers.

## 26. Existing-service retrofit inventory

Phase 2 must retrofit these actual paths before activating holds or version enforcement:

| Existing path | Required retrofit |
|---|---|
| Registration/login/current-user (`routes.py`, `dependencies.py`, `security.py`) | Explicit account verification state, versioned principal, claim flow, locked credential/version recheck. |
| `list_projects_for_user`, `get_project_for_member` | Filter account state, user epoch, membership episode and later tenant generation; history cannot authorize. |
| `update_project`, `archive_project` | Project-first lock; account/token recheck; current Leader account eligibility and governance freeze. |
| `add_project_member`, role change, removal, leadership transfer | Project-first; sorted actor/target accounts; validate epochs/roles; close stale current episode before fresh grant; preserve partial unique constraint. |
| Milestone create/update/archive | Project-first; check actor/current Leader account; freeze check. |
| Task create/update/reassign/reopen | Project-first; lock actor/assignee accounts sorted, membership episodes, Task/Milestone; preserve completed-task responsibility and reopen semantics. |
| Evidence authorize/create | Keep staging outside row locks; final Project-first transaction checks account/version/epoch/tenant/assignment. |
| Review creation | Project-first; account/version, tenant and project membership, submission lock; preserve unique final review and immutable record. |
| Project/task/evidence/review reads and queues | Apply complete account/epoch/tenant predicates and share locks through materialization. |
| Evidence download | Apply predicates through verified file-open before releasing DB locks; already-open stream may finish. |

Task reopening retains current Stage 3 status rules and milestone reopening transaction. Completed tasks remain assigned until explicitly reassigned in active projects and are included in normal responsibility checks. Archived project task assignments are historical. No review automatically changes task or milestone state.

## 27. High-risk concurrency sequences

| Race | Required order and result |
|---|---|
| Global hold vs project mutation | Project → current Leader/actor/target Accounts. Hold is Account-only. Mutation commits first or resumes after hold and rejects. Hold never waits on Project. |
| Hold vs leadership transfer | Transfer locks Project, then sorted Accounts/memberships. If hold wins, ordinary transfer rejects; controlled command can only use recorded eligible nominee. |
| Hold vs ownership transfer | Transfer locks Organization then sorted owner/target Accounts. Account-only hold never requests Organization. Recheck both after locking. |
| Hold vs task assignment | Project → sorted Accounts → memberships → Task. Hold wins and assignment rejects, or assignment commits and normal deactivation sees responsibility. |
| Tenant offboard vs project write | Project write takes Project then Organization/share and member-generation locks. Offboard takes Organization/account/member and commits fence without Project. Either prior write commits before fence, or later write sees revoked generation. |
| Offboard/rejoin/cleanup | Offboard increments tenant generation; rejoin creates another generation. Cleanup targets only recorded old generation. |
| Anonymization vs invitation acceptance | Acceptance takes Organization → Account → email identity → Invitation. Anonymization takes Account → email identity and no Organization. Winner is rechecked after locks; anonymization cannot cycle with acceptance. |
| Email change vs acceptance | Same Account/email identity serialization; old-generation invitation fails after change. |
| Concurrent generation initialization | Unique keyed identity row plus `INSERT ON CONFLICT DO NOTHING`, then locked read. All contenders use the persisted winning generation. |
| Recovery token redemption | Account → token rows; one transaction consumes; concurrent loser sees consumed state. |

Use real PostgreSQL separate sessions, bounded barriers/events, lock observation where needed, propagated worker errors and reliable cleanup. Do not use arbitrary sleeps as primary synchronization.

## 28. Proposed API and command contracts

Recovery, claiming, email-change and Phase 2.5 account-lifecycle routes in this table are implemented locally. Phase 2.5 targeted corrections passed independent re-review; administrative closure is authorized. Organization, invitation, offboarding, emergency operator and other later-phase routes remain future contracts.

| Operation | Purpose/request/response | Authorization, transaction, audit and errors |
|---|---|---|
| Recovery request | `POST /api/v1/auth/recovery-requests`, `{email}` → same generic `202` body for all account states | Implemented locally; public, source- and recipient-rate-limited. Eligible active verified accounts only receive delivery. Generic status/body reduce direct enumeration; the timing floor is mitigation, not a complete non-enumeration guarantee. |
| Recovery redemption | `POST /api/v1/auth/recovery-redemptions`, `{token,new_password}` → `204` | Account → token; one-use reset, auth-version increment, token revocation and audit atomic. Invalid/expired tokens receive generic failure. |
| New-account claim | `POST /api/v1/auth/email-claims`, `{token,new_password}` → `204` | Implemented locally. Purpose and recipient generation bound; atomically replaces pending password, verifies mailbox and audits. No protected history before claim. |
| Email change | `POST /api/v1/auth/email-change-requests` and `/email-change-confirmations`; request/confirm token → safe verification state, `202`/`204` | Implemented locally. Authenticated verified account with current-password reauthentication; proof at new mailbox, account+email generation lock, increment auth version and audit. |
| Password change | `PATCH /api/v1/auth/password`, `{current_password,new_password}` → `204` | Authenticated; expensive hashing outside locks, account credential/version recheck and audit in transaction. |
| Deactivation | `POST /api/v1/account/deactivation`, `{current_password,confirmation:true}` → `{operation_id}`, `202` or sanitized `401`/`409` | Authenticated current-password reauthentication; account-only responsibility recheck; increment auth version/global epoch; mandatory audit and durable cleanup operation. Reject unresolved ordinary responsibilities. |
| Reactivation request/redemption | `POST /api/v1/auth/reactivation-requests`, `{email}` → generic `{accepted:true}`, `202`; `POST /api/v1/auth/reactivations`, `{token,new_password}` → `204` | Public request is source-limited and non-enumerating; redemption requires verified deactivated account and purpose/account/auth-version/identity-generation binding. Establishes a fresh password, increments auth version/global epoch, and preserves ended episodes. Anonymized accounts cannot reactivate. |
| Anonymization | `POST /api/v1/account/anonymization`, `{current_password,confirmation:true}` → `{operation_id}`, `202` or sanitized `401`/`409` | Authenticated current-password reauthentication; account-only responsibility recheck, credential/token/email-generation revocation, persistent cleanup and audit; stable UUID/history retained and no organization/project lock acquired. |
| Organization creation/settings | `POST /api/v1/organizations`, or `PATCH /api/v1/organizations/{id}` with allowlisted metadata → safe organization metadata, `201`/`200` | Authenticated eligible creator/owner; atomic initial owner and audit. Owner/admin settings scope; org-first locks. |
| Organization membership/ownership | Scoped membership role/suspension and ownership-transfer routes → safe episode/operation result, `200`/`201`/`409` | Owner-only ownership/admin elevation; admins only ordinary-member scope; no project access grant. Org-first locks and same-transaction audit. |
| Invitation create/resend/cancel/accept | Org-scoped request `{email,member_role}`; authenticated accept `{token}` → safe invitation/membership state, `201`/`200`/`204` | Recipient and email generation bound; Organization → Account → identity → Invitation; one use; no project membership. Generic invalid/cancelled/expired result. |
| Offboarding/status/retry | Offboard target membership/reason; `GET` operation status; authorized retry command → operation ID/state, `202`/`200`/`409` | Owner/admin within scope; immediate generation fence and audit; bounded idempotent cleanup. Retry allowed only to authorized operator with safe failure status. |
| Organization restore/archive | `POST /api/v1/organizations/{id}/restore` or `/archive`, `{reason_code}` → state/event ID, `200`/`409` | Owner-only normal workflow; archive terminal and responsibility-safe; restoration only from suspended. Org-first, audit atomic. |
| Platform command `account-hold` / `account-restore` | Target UUID, global/tenant scope, action, case ID, expected state/version → operation state only | Controlled host, strong authentication, append-only audit, no project data. Urgent hold may be single-operator with mandatory second-person review; restore requires dual approval. |
| Platform command `independent-project-emergency-transfer` | Project UUID, recorded eligible nominee, case ID and dual approval → operation state only | Project-first; nominated current eligible Student only; rejects absent/ineligible nominee; no arbitrary successor or private-content access. |

Standard errors: unauthenticated/inactive/held `401`; hidden tenant resource `404`; authenticated disallowed action `403`; invalid state/duplicate `409`; schema invalid `422`; source throttling `429`. Recovery issuance remains generic `202`.

## 29. Account, platform and organization audit

Phase 2 account/platform audit foundations precede account lifecycle and hold mutations. Phase 3 organization append-only audit foundations precede organization mutations. Business change and mandatory audit event commit or roll back together.

Events retain actor/target UUID, event type, UTC timestamp, correlation/case ID and allowlisted safe metadata. Never store passwords, raw tokens, integration credentials, private evidence contents or unnecessary personal data. Security events are restricted to the affected user or authorized security operator; organization audit is scoped to owners/authorized administrators and a member’s own membership events. Immutable triggers reject update/delete/truncate. An audit insertion failure aborts the associated mutation.

## 30. Rate limits, anonymization and retention

Initial configurable limits: 3 recovery sends per canonical identifier/hour; source 10/minute and 30/hour; redemption 5 failed attempts/source/15 minutes and 20/hour; invitation creation 10/actor/org/hour and 30/source/hour; acceptance 10/source/minute and 30/hour. Tune operationally without permanent target-account lockout. Use keyed digests and fixed windows with bounded cleanup; never store raw email/IP in rate-limit keys.

Anonymization disables the account, replaces email with a unique synthetic non-deliverable address, replaces password hash with an unusable random credential, clears verification state, increments auth/membership epochs, revokes account tokens and advances prior email generation. It retains UUIDs and immutable history. Invitation cleanup is separate and generation-scoped. Potential residual identification remains in evidence text/files, filenames, review feedback, project/task content and historical metadata. Retention/legal policy requires separate assessment; do not claim legal compliance.

## 31. Migration, compatibility, deployment and rollback

Use additive migrations after `0008_evidence_reviews`; do not rewrite applied migrations or reset databases. Backfill legacy projects academic/null and legacy email state as unverified/manual-review where applicable. Preserve all identifiers, membership/task/evidence/review history and storage identity pairing. Composite tenant FKs, checks, partial unique indexes and append-only triggers must be migration-tested. Downgrade refuses when meaningful lifecycle, epoch, audit or tenant history would be lost.

Before activating security semantics, drain incompatible workers, perform additive migration/backfill checks, provision operators, verify audit capability and retrofit all protected reads/writes. New workers must check a minimum application security protocol/schema capability and fail closed. Set the activation gate only after the complete retrofit and independent verification. Existing incompatible workers must be stopped and prevented from reconnecting; key rotation is not sufficient to make them authorization-compatible.

Prefer forward fixes. Roll back only to a separately verified build that enforces all persisted security state. Never lower protocol state or reset epochs/versions. Rotate signing keys when token compatibility requires it and require fresh login; this does not authorize incompatible old code. If no compatible rollback exists, keep traffic gated and remediate forward.

## 32. Eight-phase Stage 5A roadmap

1. **Architecture and policy:** this document, permissions, epochs, emergency rules, lock graph, privacy and acceptance gates.
2. **Organization-independent account lifecycle:** explicit email states, recovery/claim, auth version/global epoch, account/platform audit, normal responsibility safeguards, global holds and independent-project recovery. No organization features.
3. **Organization data and audit foundations:** additive org/member/division/invitation/cleanup schemas, organization audit protections, project type/nullable organization fields. No exposed mutation before audit exists.
4. **Organization services and tenant authorization:** organization membership/ownership services and complete tenant guard across every project/evidence path. Organization project access remains gated until all paths are protected.
5. **Departments, teams and invitation foundations:** historical division associations and secure invitation flows; delivery/onboarding production-gated.
6. **Organization project integration and lifecycle completion:** org projects, owner/Leader succession, tenant emergency holds, offboarding, organization-dependent deactivation/anonymization and audit.
7. **Integrated API/security/migration/concurrency verification:** lifecycle, invitations, all access paths, migration and PostgreSQL races together.
8. **Independent acceptance and closure:** remediate, document, verify and use the approved Git workflow.

Phase boundaries may be refined only without weakening approved requirements. Security-critical prerequisites are delivered before dependent use, not deferred automatically to Stage 9.

## 33. Phase 2 implementation subphases

Phase 2 implementation is split into ordered subphases. Each requires separate implementation authorization and independent acceptance before dependent functionality is enabled:

1. **2.1 — Database schema and explicit migration states:** additive account security, global membership epoch, email verification-state, token and identity-generation, account/platform audit, and prepared compatibility-state foundations. No new behavior is activated.
2. **2.2 — Authentication principal and existing-service retrofits:** strict versioned tokens, transaction-bound account checks, membership epoch enforcement, Leader eligibility and complete protected-path retrofits. Versionless tokens require fresh login. No lifecycle mutation is activated.
3. **2.3 — Security audit and operator foundations:** transactional audit writers/readers, controlled operator identity and provisioning, case-bound dual approval, expected-state revalidation, and append-only provisioning/revocation history. No account holds, restoration, project transfer, or public operator API is activated. Administrative commands fail closed unless an approved strong host authenticator is configured.
4. **2.4 — Recovery, verification, email claim and abuse controls:** purpose-bound single-use token services, rate-limit storage and cleanup, legacy manual-resolution rules, and secure delivery/retry integration. Production delivery remains disabled until approved and configured.
5. **2.5 — Normal account lifecycle and bounded cleanup:** responsibility-safe deactivation/reactivation/anonymization and persistent idempotent cleanup; account-only transactions do not acquire project or organization locks.
6. **2.6 — Independent-project emergency recovery:** global holds, verified restoration, and controlled transfer to a specifically nominated eligible successor where one exists. No successor is selected automatically; absence never delays revocation and leaves the project frozen pending restoration or separately approved recovery.
7. **2.7 — Phase 2 activation and acceptance:** integrated migration and protected-path verification, operator/audit and compatibility checks, worker drain and traffic fencing drills, compatible rollback validation, and independent acceptance. No security protocol activation precedes these gates.

Organization-dependent security and lifecycle operations remain assigned to Phases 3–7 of the approved eight-phase roadmap.

For Subphase 2.3, a case starts `pending` and may transition only once to `completed`, `rejected`, `cancelled`, or `expired`; these are terminal states. The requester supplies the first authorization, and an independently verified, distinct current operator supplies the second. Approval recording, case completion and the authorized operator mutation are one caller-owned transaction; there is no separate `approved` state. A failed transaction rolls back its approval and mutation, leaving the case pending for a safe retry until expiry. Expiry, rejection and cancellation are audited terminal outcomes. The case digest binds operation, target and expected account/operator state; idempotency keys are requester-scoped, and an already-pending provision target is rejected while the governance singleton is locked. Bootstrap is one-time and refuses any prior operator or case history.

## 34. Phase-specific acceptance tests

**Phase 2:** tests are assigned to the subphase that implements the corresponding organization-independent capability: schema/backfill and safe downgrade in 2.1; strict token and login checks plus every independent-project protected path in 2.2; audit atomicity, audit immutability, operator bootstrap/provision/revocation, distinct case-bound approval, replay prevention and operator concurrency in 2.3; token purposes, mailbox claim, recovery, rate limits and delivery failure in 2.4; lifecycle responsibility and persistent cleanup in 2.5; global hold/restoration and nominated independent-project transfer in 2.6. Integrated worker/traffic activation and compatible rollback drills belong to 2.7. No organization-generation or invitation tests are assigned to Phase 2.

**Phase 3:** additive organization, persistent membership identity/episode and audit foundation; positive organization membership generations, unique/current owner constraints, project tenant binding, safe downgrade refusal, and history preservation. Departments, teams and invitations remain Phase 5; lifecycle cleanup integration remains Phase 6.

## 35. Phase 2.4 implementation status

Migration `0011_account_recovery` adds account-security capability v2, authentication-version snapshots for newly inserted recovery tokens, persistent rate-limit buckets and reservations, the encrypted delivery outbox, and immutable key-version compatibility state. The implementation adds password recovery, fresh-password claim for pending and eligible legacy-unverified accounts, and authenticated email-change request/confirmation routes. Production delivery remains unavailable because no approved provider or production keys are configured; v2 registration fails closed in that environment. The test-only delivery adapter is isolated from ordinary production configuration. The persistent protocol remains `prepared`; this implementation does not activate it or production operator commands. The accepted Phase 2.4 backend run collected 471 tests: 466 passed, 0 failed, and 5 existing platform-specific skips. Review corrections cover validation-secret redaction, effective-key separation, bounded response timing, reachable claim-history races, dependent task/evidence writer prerequisites, email-change races, competing delivery finalization, audit rollback, interrupted reservations and concurrent hourly limits. Isolated-schema migration/registration races pass in both orders. One preceding full-suite run had two unchanged Stage 4 timing failures; both passed individually and a subsequent full run passed, but their root cause is unproven. The earlier migration-harness source was not retained, so its original hang cause is also unknown; the replacement harness is bounded and passes both orders. Targeted independent security re-review passed; administrative closure was authorized. Generic public response bodies and the timing floor reduce direct enumeration signals but do not prove complete non-enumeration; contention and infrastructure latency remain residual signals.

## 36. Phase 2.5 implementation status

Migration `0012_account_lifecycle` adds the v3 schema capability, the reactivation token purpose, and immutable lifecycle cleanup-operation records. The local implementation adds authenticated password change; responsibility-checked account deactivation and irreversible anonymization; verified reactivation using a single-use recovery token and fresh password; and bounded, fenced cleanup of obsolete token/outbox state and expired membership epochs. Lifecycle transitions advance authentication versions, and deactivation/reactivation/anonymization advance the global membership epoch. Cleanup does not reopen ended membership episodes. Account-only transitions acquire no project or organization locks; bounded project cleanup uses project-first ordering. Test-only delivery readiness remains restricted to the test adapter; production email delivery and operator commands remain disabled, protocol remains prepared, and no operational cleanup scheduler is activated. Targeted correction verification passed: workflow/schema 25, concurrency 39, migration 5, two independent high-risk concurrency/migration repeats of 44 each, and full backend 540 collected (535 passed, 0 failed, 5 existing platform-specific skips). Corrections include bounded successive cleanup batches with lease-fenced completion, PostgreSQL reactivation audit rollback, genuine anonymization-first address reuse, same-project cleanup/grant and reactivation/membership-cleanup races, and lifecycle reauthentication abuse-control tests. A test-harness PID capture issue in one intermediate run was corrected at the authoritative lock boundary and the final run passed. Targeted independent security re-review passed; administrative closure is authorized. GitHub CI for the resulting commit remains pending verification. Organization-dependent responsibilities and emergency holds/restoration remain excluded and deferred.

**Phase 4:** organization/project role separation, cross-tenant isolation, every read/write path, organization project activation gate, project lock order and admin denied private evidence.

**Phase 5:** email-generation invitation binding, verified/unverified cases, expiry/resend/cancel/delivery failure, concurrent acceptance, role validation and division continuity.

**Phase 6:** generation fence before cleanup, rejoin-before-cleanup, safe retry, owner/Leader responsibility, organization suspension/archive read/write matrix, tenant emergency holds/transfers, immutable history.

**Phase 7:** integrated multi-session races, account/tenant generations, project creation/offboarding, evidence/download/review authorization, archived/suspended semantics, migrations, timeouts and all Stage 1–5 regressions. Use the fail-closed dedicated DB guard, real PostgreSQL sessions, bounded deterministic synchronization and sequential suites.

**Phase 8:** independent acceptance, remediation, documentation and approved Git workflow. No phase may weaken earlier accepted tests.

## 35. Activation gates and exclusions

Global holds activate only after complete account/version/epoch enforcement across protected paths, audit foundations, operator bootstrap and compatibility checks. Independent-project emergency transfer is available only through controlled commands and a verified eligible nominee; no nominee means revocation plus freeze, not denial of emergency revocation. Organization onboarding remains disabled until lifecycle, tenant, audit, invitation, offboarding and concurrency acceptance is complete.

Explicit exclusions: each Phase 2 subphase still requires its own implementation authorization; no public superuser API, impersonation, arbitrary successor selection, RLS, worker framework, email provider, corporate-specific permission system, project ownership transfers, frontend workflows, advanced enterprise features or unrelated functionality.

## 36. Security and availability limitations

Emergency revocation prioritizes access denial over project availability. A held sole Leader with no eligible successor leaves the project frozen. A held sole owner blocks owner-only organization governance. Verified restoration or separately approved auditable recovery is required; operators do not receive private project access. This is an explicit operational availability limitation, not an invitation to auto-appoint successors.

## 37. Documentation and implementation status

This architecture and its documentation are accepted. Phases 2.1?2.4 are accepted; Phase 2.3's accepted backend baseline was 388 collected, 383 passed, 0 failed and 5 existing platform-specific skips. Phase 2.4 is independently accepted; its accepted baseline was 471 collected, 466 passed, 0 failed and 5 existing skips, with guarded database `0011_account_recovery`, capability `account_security_v2`, protocol `prepared`; the repository owner confirmed that commit's CI green. Production operator commands and email delivery remain disabled. The development DB remains recorded at `0008_evidence_reviews`, without fresh verification; the earlier unguarded database-read target remains unknown. Generic recovery/claim responses and bounded timing reduce enumeration signals but do not prove complete timing non-enumeration. Upgrade-versus-registration contention passed in both orders; downgrade-versus-v2-registration is not directly established. Old-worker draining/fencing remain mandatory, with no live-unfenced-worker safety claim. Earlier review-snapshot, migration-harness and Stage 4 intermittent failures remain unexplained; later passing runs do not prove their original causes. Phase 2.5 implementation and targeted corrections passed targeted independent security re-review; administrative closure is authorized, with CI for the new commit pending verification. Current backend run: 540 collected, 535 passed, 0 failed, 5 existing platform-specific skips. Lifecycle workflow/schema: 25; concurrency: 39; migrations: 5; two independent high-risk concurrency/migration repeats: 44 passed each. Guarded DB: `0012_account_lifecycle`, capability `account_security_v3`, protocol `prepared`. Corrections include bounded cleanup batching and lease-fenced completion, reactivation audit rollback, anonymization-first address reuse, same-project cleanup/grant and reactivation/membership-cleanup races, and lifecycle route reauthentication abuse-control coverage. An intermediate run exposed stale backend-PID capture in test instrumentation; capture was moved to the authoritative lock boundary, after which the concurrency module, both repeats and final full run passed. The malformed temporary-directory run was invalid and excluded. Production email, operator commands and cleanup scheduling remain disabled; no approved production host authenticator exists. Phase 2.6 has not started. Final Git/CI closure remains pending; no production activation is claimed; current verification history is in `PROJECT_PROGRESS.md`.


## 38. Phase 2.6 implementation status and integrated contracts

This current implementation status supersedes older status snapshots in this architecture document that described Phase 2.6 as not started. The architecture decisions D-01 through D-11 and safeguards S-01 through S-06 remain binding. Phase 2.6 implementation is complete locally and pending final owner acceptance; it is not independently accepted, deployed, activated, or production-ready. The earlier Batch 5 regression was 682 collected, 677 passed, 0 failed, and 5 existing platform-specific skips. The later CR-2 implementation regression was 703 collected, 698 passed, 0 failed, and 5 existing skips (exit code 0; 14 minutes 29 seconds); preserved log: `C:/Users/user/AppData/Local/Temp/buildtrace-cr2-final-1fd881e245044052bbbc7d91e9f8e226/pytest-backend.log`. The first CR-3 infrastructure attempt had 3 scanner passes and 114 database-backed fixture setup errors; these were not assertion failures or successful verification. After owner-confirmed recovery, guarded checks verified revision `0013_emergency_security`, capability `account_security_v4`, protocol `prepared`, the designation hold-generation column/check/history trigger, no Alembic drift, and no remaining isolated schemas, failpoint triggers, or idle-in-transaction sessions. CR-3 focused selections passed 37 and 54 tests, followed by 11 passes, 1 failure, and 2 existing platform-specific skips. `test_scanner_process_deadline_terminates_worker_and_releases_capacity` failed because its follow-up clean scanner did not enter scanner code within 15 seconds. The full independent backend regression was withheld after this focused failure; the exact logs and evidence are recorded in `PROJECT_PROGRESS.md`.

CR-1 corrected governed operator-case expiry using fresh database time after locks and added governance-first transaction preflight in a rolled-back savepoint that preserves caller-owned root transactions. Reported actual-service migration races cover operator request/approval, custodian bootstrap/change request/change approval, emergency transfer request/execution, and emergency hold; the emergency migration suite has 30 tests. CR-2 corrected the demonstrated R-06 audit-construction deepcopy mechanism by moving mapped SQLAlchemy column definitions to module scope; this does not establish every historical occurrence's cause. Bootstrap-expiry test search-path cleanup and scanner test-only timing/synchronization corrections are recorded; production scanner deadlines were not changed. SEC-REV-01 through SEC-REV-04 received favorable source-level review, SEC-REV-05 was accepted, and scanner test integrity was accepted. R-01, R-03, R-04, R-05, and R-06 remain historical uncertainties, with later passing runs not establishing every original cause. Earlier guarded Alembic target-resolution and installed-schema mismatch incidents remain documented. Current CR-3 verification and historical evidence are recorded in `PROJECT_PROGRESS.md`.

Migration `0013_emergency_security` adds capability `account_security_v4`; protocol state remains `prepared`. Emergency holds authenticate the initiating authority before DB locks, then serialize governance-first and lock the target Account before taking an immutable account-version/membership-epoch snapshot. They immediately advance auth_version, preserve membership_epoch and membership history, suspend active privileged episodes, create bounded cleanup work, and require independent review within 24 hours. Overdue or rejected review never releases a hold. Custodian bootstrap is one-time, requires two authenticated authorities and three independently verified recipients across five distinct humans, and is atomic. Subsequent grants/revocations use independent eligible custodians, exact case and generation bindings, and the three-eligible-custodian routine minimum; no automatic replacement or root override exists.

Restoration requires independent identity verification, incident clearance, distinct governance approvals, current authority generations, and a case/hold/account/identity-bound restoration challenge. The challenge has at least 256-bit entropy, digest-only token persistence, 15-minute expiry, and single-use redemption under governance-first locking. Redemption sets a fresh user-selected password, advances auth_version, releases only the matching hold, preserves prior lifecycle/verification state and membership_epoch, invalidates obsolete credentials through bounded cleanup, and issues no JWT. Suspended operator/custodian episodes remain suspended; new privileged authority requires a fresh governed grant.

Successor designation is bound to the exact project, Leader and nominee membership episodes, account epoch, and immutable designation-time nominee hold generation. Pending consent expires after seven days. Any hold-generation mismatch permanently invalidates pending or accepted consent; hold/restoration does not enumerate projects or acquire Project locks. Ordinary project operations lock Project before sorted Accounts and memberships. The sole frozen-project write exception is the exact eligible nominee withdrawing accepted consent. Emergency transfer is limited to an independently owned, non-archived project with a held structural Leader and exact accepted eligible Student successor. Its governed internal execution closes the outgoing Leader and nominee Student episodes, creates the nominee Leader episode, consumes consent, preserves exactly one structural Leader and task assignments, and never creates a replacement membership for the former Leader.

Public Phase 2.6 routes comprise user redemption of an approved restoration challenge and ordinary authenticated successor designation, removal, acceptance, decline, and withdrawal. Hold, review, bootstrap, custodian governance, restoration authorization/challenge issuance, and emergency transfer remain restricted internal governed operations. Typed immutable platform/project/account audit events are inserted transactionally; failure rolls back the associated mutation. Ordinary recovery and held-account delivery remain denied; only the exact authorized restoration purpose receives the narrow delivery exception. Cleanup is bounded, generation-bound, lease-fenced, retry-safe, and preserves newer legitimate restoration credentials and encrypted outbox payloads.

Batch 5 migration concurrency verification exercises the actual emergency hold service against actual PostgreSQL downgrade locks in both orders. Governance/Project/Account migration lock ordering aligns with governed and project-scoped operations. A hold-first transaction blocks downgrade until its committed history causes safe refusal; downgrade-first blocks the hold command until the old capability is visible, after which the service fails closed without partial emergency state. Installed latest-schema column, constraints, immutability trigger, v4/prepared state, and guarded Alembic checks are verified. Final full-regression counts and cleanup checks are recorded in `PROJECT_PROGRESS.md` after execution.

Production delivery, trusted host authentication, operator/custodian commands, identity-verification and incident-clearance providers, offline authority recovery, cleanup scheduling, and protocol activation remain disabled or unavailable. Old-worker draining and fencing remain mandatory before activation. Phase 2.7 and organization functionality have not started.

### SCAN-01 deadline correction and current verification

The scanner service now waits on its spawned process sentinel using a monotonic deadline. It accepts completion only when sentinel readiness is returned and observed strictly before the deadline; post-wait `is_alive()` no longer determines timeliness. The configured duration and bounded terminate/kill/quarantine behavior are unchanged. The deadline starts after `Process.start()` returns. Deterministic tests cover late, exact-boundary and timely readiness, invalid results, failed child exit, and capacity retention when termination is unconfirmed; real spawned-process tests cover termination, capacity reuse, and Windows staged-file lease recovery. The exact historical scheduling cause remains unknown, as do the distinct historical child-initialization delays.

The final implementation regression collected 708 tests: 703 passed, 0 failed, and 5 existing platform-specific skips. Ruff, 72-file repository-owned Python compilation, guarded Alembic current/check, installed-schema validation, cleanup checks, and whitespace checks passed. CR-3 remains pending consolidated independent review and final owner acceptance. The dedicated database remains at `0013_emergency_security`, capability `account_security_v4`, protocol `prepared`. Stage 9 may assess lightweight scanner dependency extraction and separate startup-budget semantics; neither is represented as the SCAN-01 correction. Exact results and historical logs are in `PROJECT_PROGRESS.md`.

**LIFE-01 and final implementation verification:** Lifecycle operation timestamps and default cleanup lease scheduling now use PostgreSQL `clock_timestamp()` consistently. A deterministic 25-second application-clock skew test failed before and passed after correction; lifecycle/concurrency/recovery passed 106, emergency cleanup/restoration passed 20, and the final full run passed 704 of 709 with 5 existing skips and exit code 0. This is not yet final targeted independent CR-3 acceptance. The initial independent 708-test failure remains preserved as historical evidence; its full details, correct physical timestamp mapping, logs, guarded database results, and remaining uncertainty are in `PROJECT_PROGRESS.md`. Phase 2.6 remains pending final independent acceptance and owner approval.

**Final targeted independent CR-3 acceptance:** LIFE-01 clock-domain correction and regression were independently reviewed. Focused lifecycle/concurrency/recovery tests passed 106; emergency cleanup/restoration tests passed 20. The independent full regression collected 709 tests: 704 passed, 0 failed, and 5 existing platform-specific skips; exit code 0. Ruff, Python compilation, whitespace and guarded schema checks passed. CR-3 is ready for final owner acceptance; this does not close Phase 2.6. The exact historical LIFE-01 clock event and prior R-01/R-03/R-04/R-05/R-06 and scanner scheduling uncertainties remain documented. Production scanner configuration, trusted administrative authentication, delivery infrastructure, activation readiness, and old-worker drainage/fencing remain outstanding.

### Final owner acceptance — Stage 5A Phase 2.6

The owner accepted all five implementation batches and independent CR-3. Final independent regression: 709 collected, 704 passed, zero failed, five existing platform-specific skips; 692.03 seconds; exit code 0. Phase 2.6 is accepted for prepared-mode development only; no production activation or deployment is claimed. Commit/push and GitHub CI verification remain pending. Phase 2.7 is next after the accepted commit is pushed and CI is confirmed green. Production delivery, trusted administrative authentication, scanner configuration and deployment, activation readiness, and mandatory old-worker drainage/fencing remain prerequisites. Protocol state remains prepared.

SCAN-02 bounded collection: with explicit owner authorization, POSIX exit-status collection uses positive 1 ms polling waits capped to the remaining original monotonic deadline. It rechecks the deadline after each wait, rejects unavailable or late status, and does not wait when status is immediately available. Deterministic tests and the complete storage/evidence API modules passed 93 tests with 5 existing skips. The previous full Windows regression predates this narrow correction. Linux runtime and GitHub Linux CI remain pending; the exact historical failing child's exit status is unknown.

Backend CI budget follow-up: a Linux/Python 3.12.16 run exceeded 90% progress and ended with exit 124 at the 240-second GNU timeout. No assertion failure was reported and the earlier SCAN-02 capacity failure did not recur, but the available evidence cannot distinguish an insufficient aggregate budget from a stalled tail. The 240-second guard dates to a prior Linux crash-handoff hang; that specific cleanup deadlock was corrected later. CI now allows 600 seconds for pytest, with TERM then the existing 10-second KILL escalation, a 12-minute step and 20-minute backend job. Verbose progress, top-20 durations and a 60-second faulthandler threshold support diagnosis. Full Linux regression remains pending; no test, database guard or production deadline was changed.

### Phase 2.6 closure and Phase 2.7 status - 2026-12-20

Phase 2.6 is owner-accepted and closed; GitHub CI was owner-confirmed green for `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`. Phase 2.7 is authorized. Its canonical scope requires integrated compatibility and protected-path verification, operator/audit checks, worker drain and traffic-fencing drills, compatible rollback validation, and independent acceptance. The canonical decision record does not specify activation authority/quorum or the mandatory-versus-separately-disabled readiness classification for unavailable production services. Implementation is paused pending those security-policy decisions; no protocol state or database was changed.

## Phase 2.7 — activation, compatibility and recovery

Phase 2.6 is owner-accepted and closed for prepared-mode development; its accepted final independent regression was 709 collected, 704 passed, zero failed and five existing platform-specific skips (692.03 seconds, exit code 0), with owner-confirmed green CI on `40b7c36c31ca4c4ad7ff6e57010f5540346b2fb9`. Phase 2.7 is implementation-authorized and awaits consolidated independent acceptance.

The additive `0014_protocol_activation` migration binds active protocol state to a completed governed security case and immutable audit provenance. It permits downgrade only while prepared and free of activation history; once activated, triggers prohibit reversal, deletion and truncation. Activation requires exact schema revision 0014, capability v4 and protocol version 1.

The only activation authority is the existing governance case: two distinct eligible operators and trusted human identities, host authentication and approval bound to the exact case/payload, current account and authority generations, fresh expiry/eligibility checks after governance-first locks, at least three separate eligible custodians, a scoped trusted readiness attestation, and mandatory audit in the same transaction. No self-approval, custodians substituting for operators, JWT-only path, configuration/environment override, startup activation or unauthenticated CLI is allowed. Replays and already-active requests are rejected explicitly.

Readiness checks include database compatibility, actual operator/custodian quorum and audit operation, plus trusted external evidence for host authentication, worker drainage/fencing, cleanup scheduling, offline authority recovery, identity verification, incident clearance, secure delivery/keys and recovery/restoration. The production attestation adapter is intentionally unavailable by default; deployment facts the application cannot observe require a trusted external contract. Test adapters are isolated and are not production bypasses.

Evidence scanning is separately optional only while dependent uploads/operations remain unavailable and fail closed. Production unscanned mode is rejected. Optional GitHub/AI features are not global activation prerequisites. After activation, provider loss preserves active protocol/security state and yields degraded readiness; affected operations fail closed, unaffected emergency protections continue where safe, and recovery is operational/forward-only.

Pre-activation operations procedure: restrict traffic; stop incompatible workers; drain in-flight work; fence old-worker credentials/reconnection and leases; deploy a compatible binary; verify readiness through trusted infrastructure; execute the governed activation; inspect revision, capability, case and audit provenance; reopen traffic only to verified compatible workers. Application startup checks reject unsupported state/revision but cannot fence old binaries. Production activation fails closed without the deployment attestor.

Rollback is monotonic. Pre-activation empty-schema downgrade is permitted by migration policy. Activated protocol and migration history cannot be rolled back. Application rollback is allowed only to a separately verified version that understands active v1/v4/revision-0014 state and preserves all authorization, hold, epoch, generation and immutable-history invariants. If no compatible binary exists, retain traffic fencing and apply a compatible forward fix; never reset security state.

Production prerequisites remain disabled/unavailable: trusted admin/provider adapters, independent identity and incident-clearance providers, secure mail and key configuration, offline authority recovery, bounded cleanup scheduling, old-worker drainage and fencing, and production scanner configuration for uploads. Current protocol state remains prepared outside isolated tests. Phase 3 is planned after Phase 2.7 independent acceptance; no production deployment or activation is claimed.

### CR-1 activation execution and test isolation checkpoint — 2026-12-20

The final activation mutation crosses a dedicated trusted execution boundary. The executor owns a single restricted PostgreSQL connection/transaction and performs authoritative governance, operator/custodian quorum, case/approval, authentication-generation, readiness and protocol validation inside that transaction. It consumes the attestation and commits the approval, mandatory audit, case completion, durable provenance and monotonic state transition together. Ordinary worker code has no executor credential or production execution adapter; unavailable production infrastructure fails closed. The isolated test adapters connect through temporary non-superuser roles with narrowly granted memberships, and tests verify actual effective privileges. These tests do not claim protection against superusers or trusted infrastructure administrators.

Trusted readiness remains separately issued and deployment/case/schema/capability/protocol bound. PostgreSQL `clock_timestamp()` is authoritative after relevant locks. Attestations expire at 300 seconds maximum age or validity; future-issued, exact-boundary, stale, replayed, consumed and mismatched evidence is rejected. External worker drainage, provider health and other infrastructure observations must be supplied by trusted production verification boundaries, not fabricated as database-observed facts.

TEST-01 was caused by three observer connections in the preflight savepoint test returning to the SQLAlchemy pool with `SET search_path` still pointing at a temporary schema. The schema was then dropped, and later sessions resolved no application tables. The observers now use the scoped helper that rolls back, resets session settings, commits cleanup, then returns the connection. A deterministic same-backend pool-reuse test verifies `current_schema()` is `public`. Separate requester-expiry concurrency test cleanup now retains the session-owned PID query transaction so the observer tracks the actual worker connection rather than a connection released and reacquired from the pool.

Verification: grouped authentication, audit, operator, activation and migration tests passed 224/224; full backend passed 738 with zero failures and five existing platform-specific skips (743 collected), pytest 1,830.60 seconds, wrapper 1,835.09 seconds, exit code 0. Guarded Alembic current/check passed. Installed activation binding/freshness constraints and monotonicity/history triggers were verified; the persistent guarded database remains at revision `0014_protocol_activation`, capability `account_security_v4`, state `prepared`, with no activation or readiness attestations. Phase 2.7 CR-1 awaits consolidated independent acceptance. Production activation remains unavailable until trusted executor/readiness adapters and other operational prerequisites are deployed.

The earlier independent focused record (313 passed, three failed, four teardown errors) is retained in `PROJECT_PROGRESS.md`. Its log records missing `users` and `evidence_files` relations, but does not preserve the initiating connection identity or exact command. The observer leak reproduced during this corrective execution is a demonstrated defect and correction, without attributing every earlier failure to it.

### Phase 2.7 verification checkpoint

The activation/migration/startup focused suite passed 44 tests. Full backend regression and final guarded migration checks are pending. A manual Alembic `current` was run without the explicit test-database guard and reported `0008_evidence_reviews`, consistent with the historically recorded development database. No migration write occurred, but the connection target is not independently established; this possible read-only development-database access remains unresolved. No further database operation was performed. Phase 2.7 remains incomplete and must not be represented as ready for independent acceptance until the target incident is resolved and the full guarded gate passes. Detailed evidence is in `PROJECT_PROGRESS.md`.

### Phase 2.7 target incident resolution and final verification — 2026-12-20

Static source review confirmed the Alembic target resolver distinguishes an explicitly guarded test URL from ordinary development/application migration configuration. The incident was an omitted `BUILDTRACE_TEST_DATABASE_URL`; no resolver defect was demonstrated. The reported `0008_evidence_reviews` output matches the recorded development revision, but the actual target remains unestablished. The command was reported read-only and no migration or mutation was reported; this does not establish whether development data was accessed or prove absence of unreported mutation. No development database was contacted in follow-up.

The validated test target was `127.0.0.1:5433/buildtrace_test`, role `buildtrace`, with connected identity confirmed. Guarded Alembic current/check passed at `0014_protocol_activation`; `account_security_v4` and `prepared` were confirmed. Activation provenance checks/foreign key and monotonic protocol/history protection triggers are installed. No activation event, isolated migration schema, failpoint trigger or other idle-in-transaction session remained after final inspection.

The final full backend regression passed with 738 collected, 733 passed, zero failed and five existing platform-specific skips; pytest duration 917.70 seconds, wrapper 923.15 seconds, exit code 0. Log: `C:\Users\user\AppData\Local\Temp\buildtrace-phase27-final-verified-53477938848b47988ad53d7b0178bb6d\\pytest-backend.log`. Previous failed attempts and their corrections remain in `PROJECT_PROGRESS.md`. Phase 2.7 awaits consolidated independent acceptance. Production activation remains unauthorized and unclaimed; authentic production providers, operational recovery/delivery/cleanup and old-worker/traffic fencing remain external prerequisites. Phase 3 follows independent acceptance.

### Phase 2.7 CR-1 final independent acceptance

ACT-01, ACT-02 and TEST-01 passed consolidated independent review. The exact eight-module selection supplied for reproduction passed 321 tests with zero failures/errors (485.11 seconds pytest, 490.92 seconds wrapper, exit 0). The accepted implementation full regression remains 743 collected, 738 passed, zero failed and five existing platform-specific skips (1,830.60 seconds pytest, 1,835.09 seconds wrapper, exit 0). Guarded Alembic current/check passed; the database remains at `0014_protocol_activation`, capability `account_security_v4`, state `prepared`, with no activation evidence/history. Phase 2.7 is accepted for prepared-mode development pending green Linux CI. Trusted production executor/readiness infrastructure and external operational prerequisites remain required; production activation/readiness is not claimed.

### Stage 5A Phase 3 — organization data foundation (2026-12-20)

Phase 2, including Phase 2.7, is owner-accepted and closed. The owner confirmed GitHub CI green for commit 207fd4c811264b7ab09402183a6c22302e90cc78. Phase 3 introduces additive migration 0015_organization_foundation; committed migrations 0001–0014 remain unchanged and the persistent protocol remains prepared.

The schema supports academic and corporate organizations; active, suspended and archived lifecycle states; persistent per-organization/user membership identities; owner/admin/member historical episodes; and a positive tenant-specific authorization generation separate from users.membership_epoch. Role changes preserve generation, suspension denies operational authorization, explicit restoration retains the episode/generation, and permanent offboarding is terminal; a later episode requires the next generation. Non-archived organizations have exactly one structural owner at transaction commit, with a partial unique index preventing two current owners. Restrictive/composite foreign keys bind episodes and organization audit provenance to the correct organization, user and generation.

Projects gain nullable organization_id and a separate academic/corporate project_type. Existing independent projects remain unassociated and default to academic. Project type and organization type are independent dimensions. No organization role automatically creates project membership or grants private project access. Typed organization audit rows have bounded allowlisted JSON metadata, exact actor/target episode bindings, and append-only update/delete/truncate protections. No RLS or service/API behavior is introduced in this foundation batch.

The Phase 3 application binary requires schema head 0015 for the v4 capability at startup because its ORM maps organization project columns. A rollback to 0014 requires draining/fencing Phase 3 workers and deploying the compatible prior binary; startup checks cannot stop already-running workers. Activation readiness evidence remains bound to the v4 security contract introduced by 0014. Downgrade of 0015 is permitted only while no organization membership/audit history or non-default project association/type exists. Departments, teams and invitations are deferred to Phase 5 under the detailed specification; services remain Phase 4 and lifecycle/offboarding cleanup integration remains Phase 6. Final guarded verification passed on 2026-12-21: 760 collected, 755 passed, zero failed, five existing platform-specific skips (pytest 981.84 seconds, wrapper 987.87 seconds, exit 0). Migration 0015 is installed and Alembic current/check passed. The persistent guarded protocol remains prepared. Phase 3 awaits consolidated independent acceptance; production onboarding/deployment readiness is not claimed.

#### CR-1 interim authorization boundary

Until Phase 6 implements and accepts complete tenant-aware project authorization, ordinary access to any project whose `organization_id` is non-null is denied. This applies to project membership holders, organization members, owners and administrators alike. Shared service project-load paths enforce the rule after authoritative row locking; listing queries exclude organization-associated rows. Covered families include project metadata and membership, leadership changes, milestones, tasks/activity, evidence and reviews, and emergency successor/transfer operations. Rejections use the existing non-disclosing not-found convention. Independent-project behavior is unchanged. Account-level holds, membership-epoch invalidation, audit and lifecycle cleanup remain independently enforced. A capability-aware helper consults `organization_id` only for `account_security_v4`. This temporary boundary is not complete tenant isolation; Phase 6 must replace it before organization-project access is enabled.


CR-1 verification passed: focused affected selection 176 passed; final full guarded backend regression 762 collected, 757 passed, zero failed and five existing skips (pytest 1024.46 seconds; wrapper 1030.94 seconds; exit 0). Guarded Alembic current/check passed at 0015; persistent protocol remained prepared. Ruff, in-memory compilation and whitespace checks passed. Full output and stale temporary-schema cleanup evidence are recorded in `PROJECT_PROGRESS.md`.

#### Phase 3 CR-2 ? authoritative governance case timestamps

Security case creation defaults are now sourced from PostgreSQL `clock_timestamp()` after governance and relevant account/operator locks. This prevents application/database clock disagreement from creating a case timestamp later than the database time used to resolve it. The immutable case guard was not weakened; explicit timestamp overrides remain supported. A deterministic application-clock-ahead regression reproduced the `resolved_at < created_at` rejection before the correction and passed afterward. The earlier failure did not capture stored `created_at`, so the historical machine clock event remains unknown. The final guarded regression passed 763 collected, 758 passed, zero failed and five existing platform skips; Phase 3 remains pending final independent acceptance. See `PROJECT_PROGRESS.md` for exact commands, logs and the reconstructed-selection limitation.

#### Phase 3 CR-2 independent acceptance status

The independent consolidated focused selection was interrupted after six visible failures at 40% progress. Because pytest had not emitted identifiers, tracebacks, a summary or exit code, this is incomplete evidence and not an acceptance pass. The preserved log is `C:/Users/user/AppData/Local/Temp/buildtrace-phase3-cr2-independent-vo4rcy9n/pytest-focused.log`; it contains progress output only. Guarded cleanup afterward verified the persistent prepared v4 database and zero isolated schemas, idle transactions or organization/activation test data. Final acceptance remains pending.

#### Phase 3 independent verification recovery status

The verbose fail-fast recovery command stopped during `test_cleanup_completes_with_small_and_exact_batch_backlogs[17]` without a confirmed result or traceback. The wrapper's blocking pipe read delayed enforcement of its intended time budget. This run neither confirms nor explains the six markers from the earlier interrupted attempt. No rerun occurred. Guarded database cleanup passed; Phase 3 final acceptance remains pending. See `PROJECT_PROGRESS.md` for exact command and external log.
# Phase 3 independent verification recovery status

The independent recovery's corrected diagnostic runner passed five synthetic process checks. The exact parameterized lifecycle cleanup test then exited with a PostgreSQL primary-key unique violation while seeding a recovery token with fixed UUID `01000000-0000-0000-0000-000000000000`; the cleanup behavior itself was not exercised. Pytest exit code was 1 after 6.61 seconds, not a timeout. Test teardown removed the row. The collision proves the fixture is not isolated from persistent test data, while the row's provenance remains unknown. No source correction or retry was made. Phase 3 independent acceptance remains blocked; the earlier incomplete run and six unidentified markers remain unresolved. Detailed commands and evidence are recorded in `PROJECT_PROGRESS.md`.

### Phase 3 CR-3 — recovery backlog fixture isolation

Recovery cleanup test fixtures now assign each generated backlog a separate ordered UUID namespace. The sequence within a backlog remains monotonic for cleanup pagination tests; distinct helper invocations no longer reuse the fixed historical range. The test regression proves that an owned token and outbox at the legacy ID remain intact while two new backlogs are independently seeded and retain their ordering and associations. Gates A–C and D1 passed; Gate D2, the full security-operator module, hit its bounded runner cap without a pytest summary. The full backend regression is pending, so Phase 3 acceptance remains blocked. This fixture correction does not attribute the original six failure markers or earlier interrupted run. Full verification details are in `PROJECT_PROGRESS.md`.

### CR-3 execution-monitor recovery and Gate E status

The external runner now records heartbeat and timing sidecars, uses Windows Job Object process-tree containment, and performs guarded database diagnostics after termination under an independent timeout. Synthetic slow-callback and child-process checks passed; the guarded snapshot probe passed independently. The last-observed operator concurrency parameter, both parameters and the full operator module passed (125 passed). Gate E collected 764 tests but stopped after a 6,388-second heartbeat gap; the monitor detected its expired budget after resumption and terminated the owned process tree. No assertion failure or final pytest result was captured. The execution suspension/scheduling cause is not established; a suspended in-process monitor cannot enforce a deadline. The full regression was not automatically repeated. Phase 3 acceptance remains blocked pending a completed Gate E.

#### Final Gate E recovery

One controlled detached Windows PowerShell execution completed the full guarded regression using the validated runner, direct external log capture, 1,800-second cap and Job Object containment: 764 collected, 759 passed, zero failed, five existing platform-specific skips and 269 warnings. Pytest duration was 1,361.83 seconds, wrapper duration 1,369.569 seconds and actual exit code 0. The maximum heartbeat gap was 0.346 seconds across 2,479 heartbeats. The previous 6,388-second gap's cause remains unknown and the interrupted run has no pytest result. Guarded schema/protocol checks and cleanup passed; the database remained prepared with null activation provenance. This evidence advances Phase 3 to final independent acceptance and does not assert final owner acceptance or production readiness. See `PROJECT_PROGRESS.md` for full command, log and warnings.

#### Final independent verification blocker

The same-process 12-module selection passed 357 tests with zero failures or skips (188 warnings; pytest 953.10 seconds; runner 968.04 seconds; exit 0). The final guarded database cleanup inspection found a single `stage5a_lifecycle_<uuid>` schema containing lifecycle/security records. Its name matches the migration-test isolation pattern, but exact provenance is not established. The schema and its contents were preserved. The persistent database remains at revision `0015_organization_foundation`, capability `account_security_v4`, protocol `prepared`, and null activation provenance. This unresolved cleanup state blocks final acceptance and commit; preserve this limitation until the schema is safely accounted for.

#### Final isolated-schema resolution

The single residual schema was matched to the UUID-namespaced lifecycle migration-test helper and contained the expected synthetic user, pending deactivation plus matching audit event, and migration-created security baseline. It had no activation provenance or attestations, no cross-schema foreign keys or non-internal external dependents, and no active sessions. The exact originating test remains unknown. After preserving aggregate evidence, the exact schema was removed with the fixture�s established cascade cleanup. Post-cleanup guarded verification confirmed no isolated schemas or residual test data; persistent schema 0015, `account_security_v4`, prepared protocol and null activation provenance were preserved. Alembic current/check passed. Phase 3 and CR-1/CR-2/CR-3 are locally accepted pending green Linux CI. Earlier unidentified markers and monitoring gaps remain unresolved; production deployment readiness is not claimed.
