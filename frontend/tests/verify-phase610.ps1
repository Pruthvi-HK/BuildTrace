# Run from the repository root with the approved guarded test environment already set.
param(
    [ValidateSet('All','Backend','Account','Organizations','Projects','Work','Collaboration','Evidence','Overview')]
    [string]$Step = 'All',
    [string]$ResumeHttpEvidence,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ResumeManifestSha256
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath '.').Path
$frontend = Join-Path $repo 'frontend'
$verifier = Join-Path $frontend 'tests/verify-phase62.ps1'
$guard = Join-Path $env:TEMP 'BuildTrace-Stage5B-Resume.ps1'
if ((Get-FileHash -LiteralPath $guard).Hash -cne 'BE4ACBE1059746DAE8090753CAE88E7F5A797D372DCA414172C23AC70E3645D8' -or
    (Get-FileHash -LiteralPath $verifier).Hash -cne '14ADF1E878AB8DF8122BD5428FC404710869892E0753A79667ACF2489E9374D7') {
    throw 'A guarded verifier differs from the reviewed version.'
}
if (-not $env:BUILDTRACE_TEST_DATABASE_URL) { throw 'The approved guarded database environment is required.' }
$browserScenarios = @('Account','Organizations','Projects','Work','Collaboration','Evidence','Overview')
if (($ResumeHttpEvidence -or $ResumeManifestSha256) -and
    ($Step -notin $browserScenarios -or -not $ResumeHttpEvidence -or -not $ResumeManifestSha256)) {
    throw 'HTTP resume requires a single browser scenario, its retained directory and manifest hash.'
}
$inputs = @(git ls-files --cached --others --exclude-standard -- frontend/src frontend/tests frontend/package.json frontend/package-lock.json frontend/index.html frontend/vite.config.ts 'frontend/tsconfig*.json')
if ($LASTEXITCODE -ne 0 -or $inputs.Count -eq 0) { throw 'Cannot enumerate frontend inputs.' }
$source = @(Get-FileHash -LiteralPath ($inputs | Sort-Object -Unique))
function Confirm-Source {
    foreach ($entry in $source) {
        if ((Get-FileHash -LiteralPath $entry.Path).Hash -cne $entry.Hash) {
            throw "Frontend input changed: $($entry.Path)"
        }
    }
}

if ($Step -eq 'All') {
    git diff --check
    if ($LASTEXITCODE) { throw 'Git whitespace check failed.' }
    & (Join-Path $frontend 'tests/evidence-validator.test.ps1')
    Push-Location -LiteralPath $frontend
    try {
        npm.cmd test
        if ($LASTEXITCODE) { throw 'Frontend tests failed.' }
        npm.cmd run lint
        if ($LASTEXITCODE) { throw 'Frontend lint failed.' }
        npm.cmd run build
        if ($LASTEXITCODE) { throw 'Frontend build failed.' }
        $assets = Get-ChildItem -LiteralPath 'dist/assets' -File
        if (-not $assets -or (Select-String -LiteralPath $assets.FullName -Pattern 'WorkspacePreview|preview=workspace|synthetic-password' -Quiet)) {
            throw 'Production assets are missing or contain fixture markers.'
        }
    } finally { Pop-Location }
}
if ($Step -in @('All','Backend')) {
    & $guard -GateName D
    & $guard -GateName E
}
foreach ($scenario in $browserScenarios) {
    if ($Step -ne 'All' -and $Step -ne $scenario) { continue }
    Confirm-Source
    if ($ResumeHttpEvidence) {
        & $verifier -Scenario $scenario -ResumeHttpEvidence $ResumeHttpEvidence -ResumeManifestSha256 $ResumeManifestSha256
    } else {
        & $verifier -Scenario $scenario
    }
    Confirm-Source
    Write-Host "Phase 6.10 scenario accepted: $scenario"
}
