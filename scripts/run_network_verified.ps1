[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common/ProjectPaths.ps1')
$projectPaths = Get-PqPepProjectPaths -ScriptsDirectory $PSScriptRoot
$projectRoot = $projectPaths.Root
function Invoke-DockerChecked([string[]]$DockerArguments) {
    & docker @DockerArguments
    if ($LASTEXITCODE -ne 0) { throw ('Docker failed: docker ' + ($DockerArguments -join ' ')) }
}
if (-not (Test-Path -LiteralPath (Join-Path $projectRoot 'lab/compose.yaml') -PathType Leaf)) {
    throw 'lab/compose.yaml is missing. Keep lab/ alongside scripts/ in the project root.'
}
$previousProfile = $env:PQPEP_PROFILE
$previousIdentifier = $env:PQPEP_LAB_ID
Push-Location -LiteralPath $projectRoot
try {
    foreach ($path in @('lab\material\offline-prf-epoch.bin', 'lab\material\a\role.bin', 'lab\material\b\role.bin', 'lab\material\transcryptor\role.bin')) {
        if (-not (Test-Path -LiteralPath $path)) { throw ('Missing existing material: ' + $path + '. Run the fresh setup commands in README.md before using this launcher.') }
    }
    $compose = @('compose', '-f', 'lab/compose.yaml')
    Invoke-DockerChecked ($compose + @('down'))
    Invoke-DockerChecked ($compose + @('--profile', 'setup', 'build', 'setup'))
    # Bundles define the actual parameter profile; do not override the caller's selection.
    if (-not $env:PQPEP_LAB_ID) { $env:PQPEP_LAB_ID = 'patient-demo-001' }
    if (-not (Test-Path -LiteralPath 'lab\material\b\lab-reference.bin')) {
        Invoke-DockerChecked ($compose + @('--profile', 'setup', 'run', '--rm', '-e', ('PQPEP_LAB_ID=' + $env:PQPEP_LAB_ID), '--entrypoint', 'pqpep-lab', 'setup', 'reference', '/material'))
    } else {
        Write-Host '[REFERENCE] Keeping the existing lab-reference.bin. B will check its context and exact results.'
    }
    Invoke-DockerChecked ($compose + @('up', '-d', '--no-build', 'transcryptor', 'recipient'))
    $deadline = (Get-Date).AddMinutes(10)
    foreach ($service in @('transcryptor', 'recipient')) {
        Write-Host ('[WAIT] Waiting for ' + $service + ' [READY]...')
        while ($true) {
            $logs = & docker @compose logs --no-color $service 2>&1
            if ($LASTEXITCODE -ne 0) { throw ('Cannot read logs for ' + $service) }
            $text = $logs -join "`n"
            if ($text -match '\[READY\]') { break }
            if ($text -match '\[ERROR\]') { throw $text }
            if ((Get-Date) -gt $deadline) { throw ('Readiness timeout: ' + $service + '. Inspect docker compose logs.') }
            Start-Sleep -Seconds 2
        }
    }
    Invoke-DockerChecked ($compose + @('--profile', 'send', 'run', '--rm', 'source'))
    Invoke-DockerChecked ($compose + @('logs', '--timestamps', 'transcryptor', 'recipient'))
    Write-Host '[DONE] Verified network transaction completed. Existing keys preserved.'

} finally {
    Pop-Location
    $env:PQPEP_PROFILE = $previousProfile
    $env:PQPEP_LAB_ID = $previousIdentifier
}
