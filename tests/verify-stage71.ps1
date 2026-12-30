# Run from the repository root with the existing approved test environment.
param(
    [ValidateSet('All','Verify','Browser','NotificationBrowser','CatalogueBrowser','RemindersBrowser','ReportsBrowser','Stage7Browser','GithubBrowser','GithubZoom','GithubAcademic','GithubCorporate','Migrate')][string]$Step = 'All',
    [string[]]$Node = @()
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $env:BUILDTRACE_TEST_DATABASE_URL) { throw 'The approved guarded database environment is required.' }
$repoRoot = (Resolve-Path -LiteralPath '.').Path
$python = Join-Path $repoRoot '.venv/Scripts/python.exe'
$guard = Join-Path $env:TEMP 'BuildTrace-Stage5B-Resume.ps1'
$runner = Join-Path $env:TEMP 'buildtrace-diag-runner-v3-20261222/runner.py'
$validator = Join-Path $env:TEMP 'buildtrace-pytest-evidence-validator-20261223.py'
foreach ($pin in @(
    @{ Path = $guard; Hash = 'BE4ACBE1059746DAE8090753CAE88E7F5A797D372DCA414172C23AC70E3645D8' },
    @{ Path = $runner; Hash = '0BCFBC03B5BAB977E3754FC62D4708BC5102392267C93A0AE309508A78D12CFE' },
    @{ Path = $validator; Hash = '011F81E214860089CA0B878AC2E66CEAF9B21FAF755F20CAB7F7D109CDC27901' }
)) {
    if ((Get-FileHash -LiteralPath $pin.Path).Hash -cne $pin.Hash) { throw 'Guard tool fingerprint mismatch.' }
}
$expectedContainer = 'project-postgres-1'
$expectedImage = 'postgres:18'
$expectedHost = '127.0.0.1'
$expectedPort = 5433
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($guard, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Pinned guard contains syntax errors.' }
$environmentCheck = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Confirm-BuildTraceEnvironment'
}, $true)
if (-not $environmentCheck) { throw 'Pinned guard lacks its Docker and process check.' }
. ([scriptblock]::Create($environmentCheck.Extent.Text))

$base = (Resolve-Path -LiteralPath $env:TEMP).Path
if ($base -eq $repoRoot -or $base.StartsWith($repoRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Evidence must be outside the repository.'
}
$root = Join-Path $base ('BuildTrace-Stage71-' + [guid]::NewGuid().ToString('N'))
$snapshot = Join-Path $root 'snapshot'
$evidence = Join-Path $root 'evidence'
[void][IO.Directory]::CreateDirectory($evidence)
if ($Step -in @('Browser','NotificationBrowser','CatalogueBrowser','RemindersBrowser','ReportsBrowser','Stage7Browser','GithubBrowser','GithubZoom','GithubAcademic','GithubCorporate')) {
    if ($Node.Count) { throw 'Browser mode uses its fixed scenario.' }
    $nodeVersion = & node --version
    if ($LASTEXITCODE -or $nodeVersion -notmatch '^v(?<major>\d+)\.') { throw 'Node version is unavailable.' }
    if ([int]$Matches.major -lt 22) { throw 'Node 22 or newer is required.' }
    $Node = if ($Step -eq 'GithubZoom') {
        @('tests/stage85_github_browser.py::test_live_github_zoom')
    } elseif ($Step -eq 'GithubAcademic') {
        @('tests/stage85_github_browser.py::test_live_github_integrated_academic')
    } elseif ($Step -eq 'GithubCorporate') {
        @('tests/stage85_github_browser.py::test_live_github_integrated_corporate')
    } elseif ($Step -eq 'GithubBrowser') {
        @('tests/stage85_github_browser.py::test_live_github_development')
    } elseif ($Step -eq 'Stage7Browser') {
        @(
            'tests/stage76_integrated_browser.py::test_stage7_integrated_browser[academic]',
            'tests/stage76_integrated_browser.py::test_stage7_integrated_browser[corporate]'
        )
    } elseif ($Step -eq 'ReportsBrowser') {
        @('tests/stage75_reports_browser.py::test_live_project_reports')
    } elseif ($Step -eq 'RemindersBrowser') {
        @('tests/stage74_reminders_browser.py::test_live_deadline_reminders')
    } elseif ($Step -eq 'CatalogueBrowser') {
        @('tests/stage73_catalogue_browser.py::test_live_notification_catalogue')
    } elseif ($Step -eq 'NotificationBrowser') {
        @('tests/stage73_notifications_browser.py::test_live_notifications')
    } else { @('tests/stage72_dashboard_browser.py::test_live_dashboards') }
}
$files = @(git ls-files --cached --others --exclude-standard -- backend tests alembic alembic.ini pyproject.toml uv.lock)
if ($LASTEXITCODE -or -not $files.Count) { throw 'Unable to enumerate backend inputs.' }
if ($Step -in @('Browser','NotificationBrowser','CatalogueBrowser','RemindersBrowser','ReportsBrowser','Stage7Browser','GithubBrowser','GithubZoom','GithubAcademic','GithubCorporate')) {
    $frontendFiles = @(git ls-files --cached --others --exclude-standard -- frontend/src frontend/public frontend/index.html frontend/package.json frontend/package-lock.json 'frontend/tsconfig*.json' frontend/vite.config.ts frontend/tests/live_account_smoke.py frontend/tests/live-account-smoke.mjs)
    if ($LASTEXITCODE -or -not $frontendFiles.Count) { throw 'Unable to enumerate frontend inputs.' }
    $dist = Join-Path $repoRoot 'frontend/dist'
    if (-not (Test-Path -LiteralPath (Join-Path $dist 'index.html') -PathType Leaf)) { throw 'Build the production frontend before Browser mode.' }
    $assetFiles = @(Get-ChildItem -LiteralPath $dist -Recurse -File | ForEach-Object {
        $_.FullName.Substring($repoRoot.Length + 1).Replace('\','/')
    })
    $files += $frontendFiles + $assetFiles
}
$manifest = @{}
foreach ($file in ($files | Sort-Object -Unique)) {
    if ($file -cnotmatch '^(?:(?:tests|backend|alembic)/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.(?:py|ps1)|tests/verify-stage71\.ps1|alembic/script\.py\.mako|alembic\.ini|pyproject\.toml|uv\.lock)$') {
        if ($Step -notin @('Browser','NotificationBrowser','CatalogueBrowser','RemindersBrowser','ReportsBrowser','Stage7Browser','GithubBrowser','GithubZoom','GithubAcademic','GithubCorporate') -or $file -cnotmatch '^frontend/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+$') {
            throw "Unexpected input path: $file"
        }
    }
    $source = Join-Path $repoRoot $file
    $destination = Join-Path $snapshot $file
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
    [IO.File]::Copy($source, $destination, $false)
    $manifest[$file] = (Get-FileHash -LiteralPath $source).Hash
}
$manifest | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidence 'manifest.json') -Encoding utf8
Write-Host "Stage 7.1 evidence: $evidence"
$keys = @('BT_DIAG_INTERNAL_IPS','APP_ENVIRONMENT','DATABASE_URL','PYTHONDONTWRITEBYTECODE','PYTHONPATH','PYTEST_ADDOPTS','PYTEST_PLUGINS')
$prior = @{}
foreach ($key in $keys) { $prior[$key] = [Environment]::GetEnvironmentVariable($key,'Process') }
function Invoke-GuardedStage([string]$name) {
    Confirm-BuildTraceEnvironment
    if ($Node.Count -and $Step -eq 'All') { throw 'A focused selection requires Verify mode.' }
    & $python -B -u -m tests.stage71_guard $name $evidence $repoRoot $guard $runner $validator @Node |
        Tee-Object -FilePath (Join-Path $evidence "$name-status.txt")
    if ($LASTEXITCODE) { throw "Stage 7.1 $name failed. Preserve $evidence." }
}
Push-Location -LiteralPath $snapshot
try {
    $env:APP_ENVIRONMENT = 'test'
    $env:DATABASE_URL = $env:BUILDTRACE_TEST_DATABASE_URL
    $env:PYTHONDONTWRITEBYTECODE = '1'
    $env:PYTHONPATH = $snapshot
    $env:PYTEST_ADDOPTS = $null
    $env:PYTEST_PLUGINS = $null
    try {
        if ($Step -in @('All','Migrate')) { Invoke-GuardedStage 'migration' }
        if ($Step -ne 'Migrate') {
            Invoke-GuardedStage 'collection'
            Invoke-GuardedStage 'focused'
        }
    } finally {
        Invoke-GuardedStage 'post'
    }
    'Stage 7.1 PASS' | Set-Content -LiteralPath (Join-Path $evidence 'PASS.txt')
} finally {
    Pop-Location
    foreach ($key in $keys) { [Environment]::SetEnvironmentVariable($key,$prior[$key],'Process') }
}
