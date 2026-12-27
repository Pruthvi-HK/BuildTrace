$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$script = Join-Path $PSScriptRoot 'verify-phase62.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Verifier has syntax errors.' }
$definition = $ast.Find({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-SelectionEvidence'
}, $true)
. ([scriptblock]::Create($definition.Extent.Text))

$directory = Join-Path ([IO.Path]::GetTempPath()) ('BuildTrace-validator-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($directory)
$log = Join-Path $directory 'test.log'
$heartbeat = [IO.Path]::ChangeExtension($log, '.heartbeat.json')
$node = 'tests/test_example.py::test_example[corporate]'
$row = "$node PASSED [100%]"
$collection = 'collecting ... collected 1 item'
$short = '=== 1 passed in 1.23s ==='
$long = '=== 1 passed, 3 warnings in 86.40s (0:01:26) ==='
$metadata = @{
    status = 'exited'
    pytest_exit_code = 0
    wrapper_exit_code = 0
    timeout_seconds = 300
    elapsed_monotonic_seconds = 90
    job_containment = @{ enabled = $true }
    child_termination_status = $null
    heartbeat_count = 1
    log = $log
    heartbeat_log = $heartbeat
    command = @('pytest', '--tb=short', $node)
}
function Check-Example([string[]]$lines, [bool]$expected) {
    Set-Content -LiteralPath $log -Value $lines
    $metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$log.runner.json"
    $accepted = $true
    try { Assert-SelectionEvidence $log @($node) @($node) } catch { $accepted = $false }
    if ($accepted -ne $expected) { throw "Unexpected validator result for $($lines -join ' | ')" }
}
try {
    Set-Content -LiteralPath $heartbeat -Value '{"monotonic_elapsed_seconds": 1}'
    Check-Example @($collection, $row, $short) $true
    Check-Example @($collection, $row, $long) $true
    Check-Example @($collection, $long) $false
    Check-Example @($collection, $row.Replace('[corporate]', '[academic]'), $long) $false
    foreach ($outcome in @('FAILED', 'ERROR', 'SKIPPED', 'XFAIL', 'XPASS')) {
        Check-Example @($collection, $row, $row.Replace('PASSED', $outcome), $long) $false
    }
    Check-Example @($collection, $row, $row, $long) $false
    Check-Example @($collection, $row, $long.Replace('1 passed', '2 passed')) $false
    Check-Example @($collection, $row) $false
    $metadata.wrapper_exit_code = 1
    Check-Example @($collection, $row, $long) $false
    Write-Host 'Evidence validator regression checks passed.'
} finally {
    foreach ($file in @($log, "$log.runner.json", $heartbeat)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $directory
}
