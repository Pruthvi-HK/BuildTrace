# Run from the repository root with the approved test database URL already set.
param(
    [ValidateSet('Account','Organizations','Projects','Work','Collaboration','Evidence','Overview','CorporateEvidence')][string]$Scenario = 'Account',
    [string]$ResumeHttpEvidence,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ResumeManifestSha256,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ResumeBrowserDriverSha256,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedCorporateSnapshotSha256
)
$ErrorActionPreference = 'Stop'
if (-not $env:BUILDTRACE_TEST_DATABASE_URL) { throw 'The approved guarded test database URL is missing.' }
$repo = (Resolve-Path -LiteralPath '.').Path
$python = Join-Path $repo '.venv/Scripts/python.exe'
$guard = Join-Path $env:TEMP 'BuildTrace-Stage5B-Resume.ps1'
$runner = Join-Path $env:TEMP 'buildtrace-diag-runner-v3-20261222/runner.py'
if ((Get-FileHash -LiteralPath $guard).Hash -cne 'BE4ACBE1059746DAE8090753CAE88E7F5A797D372DCA414172C23AC70E3645D8') {
    throw 'Stage 5B integrity gate differs from the reviewed copy.'
}
if ((Get-FileHash -LiteralPath $runner).Hash -cne '0BCFBC03B5BAB977E3754FC62D4708BC5102392267C93A0AE309508A78D12CFE') {
    throw 'Windows Job Object runner differs from the reviewed copy.'
}
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Repository Python is required.' }
if (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Google/Chrome/Application/chrome.exe') -PathType Leaf)) { throw 'Chrome is required.' }
$nodeVersion = node --version
if ($LASTEXITCODE -ne 0) { throw 'Could not read the installed Node.js version.' }
$parsedNodeVersion = [version]'0.0'
if ($nodeVersion -isnot [string] -or
    $nodeVersion.Trim() -cnotmatch '^v([0-9]+\.[0-9]+\.[0-9]+)$' -or
    -not [version]::TryParse($Matches[1], [ref]$parsedNodeVersion) -or
    $parsedNodeVersion.Major -lt 22) {
    throw 'Node 22 or newer is required.'
}
git diff --quiet 2f1e827086a50e980c1e9bf6a863629be8288c93 -- backend tests alembic alembic.ini pyproject.toml
if ($LASTEXITCODE -ne 0) { throw 'The approved backend, fixtures, or migrations changed.' }
$root = Join-Path (Resolve-Path -LiteralPath $env:TEMP).Path (('BuildTrace-' + $Scenario + '-Live-') + [guid]::NewGuid().ToString('N'))
if ($root.StartsWith($repo + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The verification directory must be outside the repository.'
}
$snapshot = Join-Path $root 'snapshot'
$targets = @(
    'tests/test_stage5a_authentication.py::test_login_holds_authoritative_account_lock_until_versioned_token_commit',
    'tests/test_stage5a_recovery.py::test_pending_registration_requires_fresh_password_claim',
    'tests/test_stage5a_recovery.py::test_v2_registration_fails_closed_when_production_delivery_is_unconfigured',
    'tests/test_stage5a_recovery.py::test_email_change_reauthenticates_preserves_account_and_advances_old_generation',
    'tests/test_stage5a_recovery.py::test_recovery_requests_are_non_enumerating_and_preserve_prior_tokens',
    'tests/test_stage5a_account_lifecycle.py::test_authenticated_password_change_advances_auth_only_and_old_jwt_fails',
    'tests/test_stage5a_account_lifecycle.py::test_deactivation_requires_delivery_and_commits_security_fence_and_receipt',
    'tests/test_stage5a_account_lifecycle.py::test_reactivation_uses_bound_token_fresh_password_and_does_not_revive_memberships',
    'tests/test_stage5a_account_lifecycle.py::test_anonymization_is_irreversible_and_preserves_uuid'
)
if ($Scenario -eq 'Organizations') {
    $targets = @(
        'tests/test_stage5a_organization_operations.py::test_organization_creation_audit_divisions_and_tenant_binding',
        'tests/test_stage5a_organization_operations.py::test_organization_creation_requires_verified_email_and_leaves_no_history',
        'tests/test_stage5a_organization_operations.py::test_division_membership_is_explicit_historical_and_ends_on_archive',
        'tests/test_stage5a_organization_operations.py::test_role_change_preserves_generation_and_owner_transfer_is_atomic',
        'tests/test_stage5a_organization_operations.py::test_cross_tenant_team_department_association_is_rejected',
        'tests/test_stage5a_organization_operations.py::test_invitation_delivery_fails_closed_without_trusted_adapter',
        'tests/test_stage5a_organization_operations.py::test_invitation_rotation_cancellation_and_expiry_fail_closed',
        'tests/test_stage5a_organization_operations.py::test_invitation_acceptance_binds_verified_identity_and_is_single_use',
        'tests/test_stage5a_organization_operations.py::test_pre_registration_invitation_claim_resets_existing_pending_account',
        'tests/test_stage6_project_tenant.py::test_organization_role_does_not_grant_project_access_and_explicit_member_does',
        'tests/test_stage6_project_tenant.py::test_linked_project_http_access_tracks_organization_lifecycle',
        'tests/test_stage6_project_tenant.py::test_indirect_project_resource_identifiers_fail_closed_for_org_admin'
    )
}

if ($Scenario -eq 'Projects') {
    $targets = @(
        'tests/test_stage2_projects.py::test_project_detail_and_mutation_authorization_for_each_role',
        'tests/test_stage2_projects.py::test_former_member_loses_current_access_but_history_remains',
        'tests/test_stage2_projects.py::test_membership_episode_role_change_and_readd_preserve_history',
        'tests/test_stage2_projects.py::test_project_mutations_reject_nonleaders_and_duplicate_member',
        'tests/test_stage2_projects.py::test_archive_allows_reads_and_rejects_all_normal_mutations',
        'tests/test_stage2_projects.py::test_leadership_transfer_creates_two_history_episodes_atomically',
        'tests/test_stage3_api.py::test_member_role_change_and_removal_require_reassigning_all_tasks',
        'tests/test_stage6_project_tenant.py::test_organization_role_does_not_grant_project_access_and_explicit_member_does',
        'tests/test_stage6_project_tenant.py::test_linked_project_http_access_tracks_organization_lifecycle',
        'tests/test_stage6_project_tenant.py::test_indirect_project_resource_identifiers_fail_closed_for_org_admin',
        'tests/test_stage6_project_tenant.py::test_replacement_requires_explicit_leader_and_preserves_history'
    )
}

if ($Scenario -eq 'Work') {
    $targets = @(
        'tests/test_stage3_api.py::test_milestone_endpoints_authorization_and_archive_history',
        'tests/test_stage3_api.py::test_milestone_completion_requires_all_tasks_and_cross_project_ids_are_hidden',
        'tests/test_stage3_api.py::test_task_visibility_permissions_assignment_and_activity_snapshots',
        'tests/test_stage3_api.py::test_combined_task_patch_records_events_and_rejects_incomplete_completed_milestone',
        'tests/test_stage3_api.py::test_task_status_graph_completion_milestone_reopen_and_archived_project',
        'tests/test_stage3_api.py::test_task_rejects_ineligible_assignees_milestones_and_cross_project_ids',
        'tests/test_stage3_api.py::test_former_members_cannot_read_tasks_or_activity',
        'tests/test_stage3_api.py::test_member_role_change_and_removal_require_reassigning_all_tasks',
        'tests/test_stage6_project_tenant.py::test_linked_project_http_access_tracks_organization_lifecycle',
        'tests/test_stage6_project_tenant.py::test_indirect_project_resource_identifiers_fail_closed_for_org_admin'
    )
}

if ($Scenario -eq 'Collaboration') {
    $targets = @(
        'tests/test_stage5b_collaboration.py::test_stage5b_integrated_task_lifecycle[None]',
        'tests/test_stage5b_collaboration.py::test_stage5b_integrated_task_lifecycle[academic]',
        'tests/test_stage5b_collaboration.py::test_stage5b_integrated_task_lifecycle[corporate]',
        'tests/test_stage5b_collaboration.py::test_stage5b_collaborator_does_not_inherit_evidence_or_assignment',
        'tests/test_stage5b_collaboration.py::test_stage5b_template_rolls_back_after_later_mandatory_audit_failure',
        'tests/test_stage5b_collaboration.py::test_stage5b_checklist_write_serializes_with_authority_boundary[archive]',
        'tests/test_stage5b_collaboration.py::test_stage5b_checklist_write_serializes_with_authority_boundary[revoke]',
        'tests/test_stage5b_collaboration.py::test_stage5b_dependency_race_serializes_reciprocal_edges'
    )
}

if ($Scenario -eq 'Evidence') {
    $targets = @(
        'tests/test_stage4_api.py::test_submission_download_and_task_status_are_unchanged',
        'tests/test_stage4_api.py::test_invalid_multipart_and_filename_header_injection_are_safe',
        'tests/test_stage4_api.py::test_production_attachment_without_operational_scanner_fails_closed',
        'tests/test_stage5_review_api.py::test_create_review_http_contract_and_evidence_projection[approved-None]',
        'tests/test_stage5_review_api.py::test_review_queue_filters_paginates_and_hides_cross_project_task',
        'tests/test_stage5_review_concurrency.py::test_concurrent_http_reviews_create_exactly_one_final_review',
        'tests/test_stage5_end_to_end.py::test_end_to_end_submission_review_resubmission_and_archive',
        'tests/test_stage5b_collaboration.py::test_stage5b_collaborator_does_not_inherit_evidence_or_assignment',
        'tests/test_stage6_project_tenant.py::test_indirect_project_resource_identifiers_fail_closed_for_org_admin',
        'tests/test_stage5_review_api.py::test_archived_projects_allow_history_and_queue_reads_but_not_reviews'
    )
}

if ($Scenario -eq 'Overview') {
    $targets = @(
        'tests/test_stage2_projects.py::test_project_detail_and_mutation_authorization_for_each_role',
        'tests/test_stage2_projects.py::test_former_member_loses_current_access_but_history_remains',
        'tests/test_stage3_api.py::test_milestone_endpoints_authorization_and_archive_history',
        'tests/test_stage3_api.py::test_task_visibility_permissions_assignment_and_activity_snapshots',
        'tests/test_stage3_api.py::test_former_members_cannot_read_tasks_or_activity',
        'tests/test_stage5_review_api.py::test_review_queue_filters_paginates_and_hides_cross_project_task',
        'tests/test_stage5_review_api.py::test_archived_projects_allow_history_and_queue_reads_but_not_reviews',
        'tests/test_stage5b_collaboration.py::test_stage5b_integrated_task_lifecycle[corporate]',
        'tests/test_stage6_project_tenant.py::test_indirect_project_resource_identifiers_fail_closed_for_org_admin',
        'tests/test_stage6_project_tenant.py::test_linked_project_http_access_tracks_organization_lifecycle'
    )
}

# Pytest selectors may expand to multiple concrete nodes.
$httpNodes = @($targets | ForEach-Object {
    if ($_ -like '*::test_organization_creation_requires_verified_email_and_leaves_no_history') {
        foreach ($variant in @('legacy_unverified-ForbiddenError','pending_claim-UnauthorizedError','manual_review_required-UnauthorizedError')) {
            "$_[$variant]"
        }
    } else { $_ }
})
$browserNode = 'frontend/tests/live_account_smoke.py::test_live_account_smoke'
$files = @(git ls-files -- backend tests alembic alembic.ini pyproject.toml)
if ($LASTEXITCODE -ne 0 -or $files.Count -eq 0) { throw 'Cannot enumerate backend sources.' }
$files += @('frontend/tests/live_account_smoke.py','frontend/tests/live-account-smoke.mjs')
if ($Scenario -in @('Projects','Work','Collaboration','Evidence','Overview','CorporateEvidence')) {
    $frontendFiles = @(git ls-files --cached --others --exclude-standard -- frontend/src frontend/index.html frontend/package.json frontend/package-lock.json frontend/vite.config.ts frontend/tsconfig.json frontend/tsconfig.app.json frontend/tsconfig.node.json)
    if ($LASTEXITCODE -ne 0 -or $frontendFiles.Count -eq 0) { throw 'Cannot enumerate frontend sources.' }
    $files += $frontendFiles
}

function Assert-SelectionEvidence([string]$log, [string[]]$nodes, [string[]]$selection) {
    $meta = Get-Content -LiteralPath "$log.runner.json" -Raw | ConvertFrom-Json
    $expected = $nodes.Count
    $summary = @(Select-String -LiteralPath $log -Pattern ("^=+\s+$expected passed(?:, [0-9]+ warnings?)? in [0-9]+(?:\.[0-9]+)?s(?: \([0-9]+:[0-5][0-9]:[0-5][0-9]\))?\s+=+\s*$"))
    $collection = @(Select-String -LiteralPath $log -Pattern ("^collecting \.\.\. collected $expected items?$"))
    $unexpected = @(Select-String -LiteralPath $log -Pattern '^(?:\S+::\S+ )?(?:FAILED|ERROR|SKIPPED|XFAIL|XPASS)(?:\s|$)')
    $heartbeat = [IO.Path]::ChangeExtension($log, '.heartbeat.json')
    $ticks = @(Get-Content -LiteralPath $heartbeat | ForEach-Object { $_ | ConvertFrom-Json })
    $command = @($meta.command)
    $separator = [array]::IndexOf($command, '--tb=short')
    if ($separator -lt 0 -or $separator -ge $command.Count - 1) { throw "Missing pytest selector arguments in $log" }
    $actualSelection = @($command[($separator + 1)..($command.Count - 1)])
    if ($summary.Count -ne 1 -or $collection.Count -ne 1 -or $unexpected.Count -ne 0 -or $meta.status -ne 'exited' -or
        $meta.pytest_exit_code -ne 0 -or $meta.wrapper_exit_code -ne 0 -or
        $meta.timeout_seconds -ne 300 -or $meta.elapsed_monotonic_seconds -ge 300 -or
        $meta.job_containment.enabled -ne $true -or $meta.child_termination_status -ne $null -or
        $ticks.Count -lt 1 -or $ticks.Count -ne $meta.heartbeat_count -or
        $meta.log -cne $log -or $meta.heartbeat_log -cne $heartbeat -or
        ($actualSelection -join [char]31) -cne ($selection -join [char]31)) {
        throw "Evidence is incomplete or unexpected in $log"
    }
    $previous = -1
    foreach ($tick in $ticks) {
        if ($tick.monotonic_elapsed_seconds -le $previous -or
            $tick.monotonic_elapsed_seconds -gt $meta.elapsed_monotonic_seconds) {
            throw "Invalid heartbeat sequence in $log"
        }
        $previous = $tick.monotonic_elapsed_seconds
    }
    $passed = @(Select-String -LiteralPath $log -Pattern '^(tests/[^ ]+::[^ ]+) PASSED \[\s*\d+%\]\s*$' |
        ForEach-Object { $_.Matches[0].Groups[1].Value })
    if ($expected -eq 1 -and $nodes[0] -ceq $browserNode) {
        $marker = @(Select-String -LiteralPath $log -Pattern '^LIVE BROWSER PASS$')
        $identity = @(Select-String -LiteralPath $log -Pattern ('^' + [regex]::Escape($browserNode) + '(?:\s|$)') |
            Where-Object { $_.LineNumber -lt $marker[0].LineNumber })
        $outcome = @(Select-String -LiteralPath $log -Pattern '^PASSED$')
        if ($identity.Count -ne 1 -or $marker.Count -ne 1 -or $outcome.Count -ne 1 -or
            $identity[0].LineNumber -gt $marker[0].LineNumber -or $marker[0].LineNumber -ge $outcome[0].LineNumber) {
            throw "Missing live browser pass evidence in $log"
        }
    } elseif ($passed.Count -ne $nodes.Count -or
        (($passed | Sort-Object) -join [char]31) -cne (($nodes | Sort-Object) -join [char]31)) {
        throw "Executed test identities differ from the selected inventory in $log"
    }
}

if ($ResumeHttpEvidence) {
    if ($Scenario -notin @('Organizations', 'Projects', 'Work', 'Collaboration', 'Evidence', 'Overview') -or -not $ResumeManifestSha256) {
        throw 'Resume requires a supported scenario and an explicit retained snapshot manifest SHA-256.'
    }
    $retained = (Resolve-Path -LiteralPath $ResumeHttpEvidence).Path
    $oldSnapshot = Join-Path $retained 'snapshot'
    $oldPrefix = $oldSnapshot + [IO.Path]::DirectorySeparatorChar
    if ($oldPrefix.StartsWith($repo + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Retained evidence must be outside the repository.'
    }
    $oldManifest = Join-Path $retained 'snapshot-hashes.json'
    if ((Get-FileHash -LiteralPath $oldManifest).Hash -ne $ResumeManifestSha256) { throw 'Retained snapshot manifest changed.' }
    $oldLog = Join-Path $retained 'account-http.log'
    Assert-SelectionEvidence $oldLog $httpNodes $targets
    $entries = Get-Content -LiteralPath $oldManifest -Raw | ConvertFrom-Json
    $assetFiles = @(Get-ChildItem -LiteralPath (Join-Path $repo 'frontend/dist') -Recurse -File -Force |
        ForEach-Object { $_.FullName.Substring($repo.Length + 1).Replace('\','/') })
    $expectedFiles = @($files) + $assetFiles
    $seen = @{}
    $browserDriver = 'frontend/tests/live-account-smoke.mjs'
    foreach ($entry in $entries) {
        if (-not $entry.Path.StartsWith($oldPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Manifest includes a path outside the retained snapshot.'
        }
        $relative = $entry.Path.Substring($oldPrefix.Length).Replace('\','/')
        if ($relative -cnotin $expectedFiles -or $seen.ContainsKey($relative)) { throw "Unexpected snapshot path: $relative" }
        $expectedHash = $entry.Hash
        if ($relative -ceq $browserDriver -and $ResumeBrowserDriverSha256) {
            $expectedHash = $ResumeBrowserDriverSha256.ToUpperInvariant()
        }
        $seen[$relative] = $expectedHash
        if ((Get-FileHash -LiteralPath $entry.Path).Hash -cne $entry.Hash -or
            (Get-FileHash -LiteralPath (Join-Path $repo $relative)).Hash -cne $expectedHash) {
            throw "Retained or current fingerprint mismatch: $relative"
        }
    }
    if ($seen.Count -ne $expectedFiles.Count) { throw 'Retained snapshot manifest is incomplete.' }
    New-Item -ItemType Directory -Path $snapshot | Out-Null
    foreach ($relative in $seen.Keys) {
        $destination = Join-Path $snapshot $relative
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
        $source = if ($relative -ceq $browserDriver -and $ResumeBrowserDriverSha256) { $repo } else { $oldSnapshot }
        [IO.File]::Copy((Join-Path $source $relative), $destination, $false)
        if ((Get-FileHash -LiteralPath $destination).Hash -cne $seen[$relative]) { throw 'Copied snapshot changed.' }
    }
    [ordered]@{
        log = $oldLog
        verifiedNodes = $httpNodes
        replacementBrowserDriverSha256 = $ResumeBrowserDriverSha256
        evidenceHashes = @(Get-FileHash -LiteralPath @($oldLog, "$oldLog.runner.json", (Join-Path $retained 'account-http.heartbeat.json'), $oldManifest))
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'retained-http.json') -Encoding utf8
    Write-Host "Retained HTTP selection verified: $($httpNodes.Count) passed."
} else {
    if ($ResumeManifestSha256 -or $ResumeBrowserDriverSha256) { throw 'Specify the retained HTTP evidence directory with resume hashes.' }
    New-Item -ItemType Directory -Path $snapshot | Out-Null
    Push-Location (Join-Path $repo 'frontend')
    try {
        npm.cmd run build
        if ($LASTEXITCODE) { throw 'Frontend build failed.' }
    } finally { Pop-Location }
    foreach ($file in $files) {
        $destination = Join-Path $snapshot $file
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
        [IO.File]::Copy((Join-Path $repo $file), $destination, $false)
    }
    Copy-Item -LiteralPath (Join-Path $repo 'frontend/dist') -Destination (Join-Path $snapshot 'frontend/dist') -Recurse
}
Get-ChildItem -LiteralPath $snapshot -File -Recurse | Get-FileHash |
    Select-Object Hash, Path | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'snapshot-hashes.json') -Encoding utf8
$snapshotHashes = Get-Content -LiteralPath (Join-Path $root 'snapshot-hashes.json') -Raw | ConvertFrom-Json

if ($Scenario -eq 'CorporateEvidence') {
    if (-not $ExpectedCorporateSnapshotSha256) { throw 'Corporate evidence requires an explicit snapshot digest.' }
    $relativeEntries = @($snapshotHashes | ForEach-Object {
        $relative = $_.Path.Substring($snapshot.Length + 1).Replace('\','/')
        "$($_.Hash)  $relative"
    } | Sort-Object)
    $content = [Text.Encoding]::UTF8.GetBytes(($relativeEntries -join "`n"))
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($algorithm.ComputeHash($content)).Replace('-','') }
    finally { $algorithm.Dispose() }
    if ($digest -cne $ExpectedCorporateSnapshotSha256.ToUpperInvariant()) {
        throw "Corporate snapshot digest mismatch: $digest"
    }
    Write-Host "Corporate snapshot verified: $($snapshotHashes.Count) entries, $digest"
}

# Read-only identity, 0020, prepared protocol, database cleanliness and Alembic checks.
& $guard -GateName E
$environment = @{}
$keys = @('BT_LIVE_SCENARIO','DATABASE_URL','APP_ENVIRONMENT','PYTHONPATH','PYTEST_ADDOPTS','PYTEST_PLUGINS','JWT_SECRET',
    'EVIDENCE_SCANNER_MODE','EVIDENCE_STORAGE_ROOT','PYTHONDONTWRITEBYTECODE','ACCOUNT_IDENTITY_HMAC_KEY',
    'ACCOUNT_OUTBOX_AEAD_KEY','ACCOUNT_RATE_LIMIT_HMAC_KEY','ACCOUNT_IDENTITY_HMAC_KEY_VERSION',
    'ACCOUNT_OUTBOX_AEAD_KEY_VERSION','ACCOUNT_RATE_LIMIT_HMAC_KEY_VERSION')
foreach ($key in $keys) {
    $environment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}
function Invoke-AccountSelection([string]$name, [string[]]$selection, [string[]]$nodes) {
    $log = Join-Path $root "$name.log"
    $heartbeat = Join-Path $root "$name.heartbeat.json"
    $base = Join-Path $root "$name-temp"
    $options = @('--timeout','300','--log',$log,'--heartbeat',$heartbeat,'--repo-root',$snapshot,'--')
    & $python -B -u $runner @options $python -B -u -m pytest -p no:cacheprovider --basetemp $base -v -x --tb=short @selection
    if ($LASTEXITCODE) { throw "$name failed. Preserve evidence at $root." }
    Assert-SelectionEvidence $log $nodes $selection
}
$primary = $null
$postflight = $null
Push-Location -LiteralPath $snapshot
try {
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
    $env:DATABASE_URL = $env:BUILDTRACE_TEST_DATABASE_URL
    $env:APP_ENVIRONMENT = 'test'
    $env:EVIDENCE_SCANNER_MODE = 'disabled'
    $env:EVIDENCE_STORAGE_ROOT = Join-Path $root 'storage'
    $env:PYTHONDONTWRITEBYTECODE = '1'
    if (-not $ResumeHttpEvidence -and $Scenario -ne 'CorporateEvidence') {
        Invoke-AccountSelection 'account-http' $targets $httpNodes
        Push-Location -LiteralPath $repo
        try { & $guard -GateName E } finally { Pop-Location }
    }
    $env:PYTHONPATH = $snapshot + [IO.Path]::PathSeparator + (Join-Path $snapshot 'tests')
    $env:BT_LIVE_SCENARIO = $Scenario.ToLowerInvariant()
    Invoke-AccountSelection 'account-browser' @('-s','-p','conftest','frontend/tests/live_account_smoke.py') @($browserNode)
    if ($Scenario -in @('Projects','Work','Collaboration','Evidence','Overview','CorporateEvidence')) {
        foreach ($entry in $snapshotHashes) {
            $relative = $entry.Path.Substring($snapshot.Length + 1)
            if ((Get-FileHash -LiteralPath $entry.Path).Hash -cne $entry.Hash -or
                (Get-FileHash -LiteralPath (Join-Path $repo $relative)).Hash -cne $entry.Hash) {
                throw "Verified project source or asset changed: $relative"
            }
        }
    }
} catch { $primary = $_ }
finally {
    Pop-Location
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $environment[$key], 'Process') }
    try { & $guard -GateName E } catch { $postflight = $_ }
}
Write-Host "Workspace verification evidence: $root"
if ($postflight) { Write-Warning $postflight.Exception.Message }
if ($primary) { throw $primary }
if ($postflight) { throw $postflight }
Write-Host 'Guarded verification passed.'
