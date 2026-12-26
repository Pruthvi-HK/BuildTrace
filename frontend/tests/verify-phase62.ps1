# Run from the repository root with the approved test database URL already set.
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
$root = Join-Path (Resolve-Path -LiteralPath $env:TEMP).Path ('BuildTrace-Phase62-Live-' + [guid]::NewGuid().ToString('N'))
if ($root.StartsWith($repo + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The verification directory must be outside the repository.'
}
$snapshot = Join-Path $root 'snapshot'
New-Item -ItemType Directory -Path $snapshot | Out-Null
Push-Location (Join-Path $repo 'frontend')
try {
    npm.cmd run build
    if ($LASTEXITCODE) { throw 'Frontend build failed.' }
} finally { Pop-Location }
$files = @(git ls-files -- backend tests alembic alembic.ini pyproject.toml)
if ($LASTEXITCODE -ne 0 -or $files.Count -eq 0) { throw 'Cannot enumerate backend sources.' }
$files += @('frontend/tests/live_account_smoke.py','frontend/tests/live-account-smoke.mjs')
foreach ($file in $files) {
    $destination = Join-Path $snapshot $file
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
    [IO.File]::Copy((Join-Path $repo $file), $destination, $false)
}
Copy-Item -LiteralPath (Join-Path $repo 'frontend/dist') -Destination (Join-Path $snapshot 'frontend/dist') -Recurse
Get-ChildItem -LiteralPath $snapshot -File -Recurse | Get-FileHash |
    Select-Object Hash, Path | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'snapshot-hashes.json') -Encoding utf8

# Read-only identity, 0020, prepared protocol, database cleanliness and Alembic checks.
& $guard -GateName E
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
$environment = @{}
$keys = @('DATABASE_URL','APP_ENVIRONMENT','PYTHONPATH','PYTEST_ADDOPTS','PYTEST_PLUGINS','JWT_SECRET',
    'EVIDENCE_SCANNER_MODE','EVIDENCE_STORAGE_ROOT','PYTHONDONTWRITEBYTECODE','ACCOUNT_IDENTITY_HMAC_KEY',
    'ACCOUNT_OUTBOX_AEAD_KEY','ACCOUNT_RATE_LIMIT_HMAC_KEY','ACCOUNT_IDENTITY_HMAC_KEY_VERSION',
    'ACCOUNT_OUTBOX_AEAD_KEY_VERSION','ACCOUNT_RATE_LIMIT_HMAC_KEY_VERSION')
foreach ($key in $keys) {
    $environment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}
function Invoke-AccountSelection([string]$name, [string[]]$selection) {
    $log = Join-Path $root "$name.log"
    $heartbeat = Join-Path $root "$name.heartbeat.json"
    $base = Join-Path $root "$name-temp"
    $options = @('--timeout','300','--log',$log,'--heartbeat',$heartbeat,'--repo-root',$snapshot,'--')
    & $python -B -u $runner @options $python -B -u -m pytest -p no:cacheprovider --basetemp $base -v -x --tb=short @selection
    if ($LASTEXITCODE) { throw "$name failed. Preserve evidence at $root." }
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
    Invoke-AccountSelection 'account-http' $targets
    Push-Location -LiteralPath $repo
    try { & $guard -GateName E } finally { Pop-Location }
    $env:PYTHONPATH = $snapshot + [IO.Path]::PathSeparator + (Join-Path $snapshot 'tests')
    Invoke-AccountSelection 'account-browser' @('-s','-p','conftest','frontend/tests/live_account_smoke.py')
} catch { $primary = $_ }
finally {
    Pop-Location
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key, $environment[$key], 'Process') }
    try { & $guard -GateName E } catch { $postflight = $_ }
}
Write-Host "Phase 6.2 evidence: $root"
if ($postflight) { Write-Warning $postflight.Exception.Message }
if ($primary) { throw $primary }
if ($postflight) { throw $postflight }
Write-Host 'Phase 6.2 guarded verification passed.'
