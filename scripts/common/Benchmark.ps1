# Shared capture for local Cargo benchmarks (Windows PowerShell 5.1 or PowerShell 7).
. (Join-Path $PSScriptRoot 'ProjectPaths.ps1')

function Invoke-PqPepBenchmark {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ScriptsDirectory,
        [Parameter(Mandatory = $true)][string]$RunName,
        [Parameter(Mandatory = $true)][string]$TestTarget,
        [Parameter(Mandatory = $true)][string]$TestName,
        [string]$Features = '',
        [string]$Description = '',
        [string]$SamplePattern = '',
        [int]$ExpectedSamples = 0,
        [string]$SummaryPattern = '',
        [int]$ExpectedSummaries = 0,
        [string]$RequiredPattern = '',
        [switch]$SelfTest
    )
    $ErrorActionPreference = 'Stop'
    $paths = Get-PqPepProjectPaths -ScriptsDirectory $ScriptsDirectory
    $basePath = $env:LOCALAPPDATA
    if (-not $basePath) { $basePath = [System.IO.Path]::GetTempPath() }
    $runId = $RunName + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $runDirectory = Join-Path (Join-Path $basePath 'PQlibPEP/benchmarks') $runId
    New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
    $logPath = Join-Path $runDirectory 'output.txt'
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $writer = New-Object System.IO.StreamWriter($logPath, $false, $utf8)
    $writer.AutoFlush = $true
    $process = $null
    $readers = @()
    $exitCode = 1

    function Write-RunLine([string]$Line) {
        Write-Host $Line
        $writer.WriteLine($Line)
    }
    function Drain-Output {
        foreach ($entry in $readers) {
            $chunk = $entry.ReadToEnd()
            if ($chunk.Length -gt 0) {
                Write-Host -NoNewline $chunk
                $writer.Write($chunk)
            }
        }
    }

    try {
        Write-RunLine ('[START] ' + (Get-Date -Format o))
        Write-RunLine ('[LOG] Persistent live log: ' + $logPath)
        Write-RunLine ('[RAW] stdout/stderr retained in: ' + $runDirectory)
        if ($SelfTest) {
            Write-RunLine '[SELFTEST] Logging check only; no cryptographic benchmark.'
            $childPath = Join-Path $runDirectory 'logging-test.ps1'
            [System.IO.File]::WriteAllText($childPath, "[Console]::Out.WriteLine('SELFTEST_STDOUT'); Start-Sleep -Milliseconds 200; [Console]::Error.WriteLine('SELFTEST_STDERR'); exit 0", $utf8)
            $executable = (Get-Process -Id $PID).Path
            $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $childPath + '"'))
        } else {
            $executable = Get-PqPepCargoPath
            $arguments = @('test', '--locked', '--release')
            if ($Features) { $arguments += @('--features', $Features) }
            $arguments += @('--test', $TestTarget, $TestName, '--', '--exact', '--ignored', '--nocapture', '--test-threads=1')
            Write-RunLine ('[BENCHMARK] ' + $Description)
        }
        Write-RunLine ('[COMMAND] ' + $executable + ' ' + ($arguments -join ' '))
        $stdoutPath = Join-Path $runDirectory 'stdout.txt'
        $stderrPath = Join-Path $runDirectory 'stderr.txt'
        $process = Start-Process -FilePath $executable -ArgumentList $arguments -WorkingDirectory $paths.Root -NoNewWindow -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
        $null = $process.Handle
        foreach ($path in @($stdoutPath, $stderrPath)) {
            $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $readers += New-Object System.IO.StreamReader($stream, $utf8, $true)
        }
        $heartbeat = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not $process.HasExited) {
            Drain-Output
            if ($heartbeat.Elapsed.TotalSeconds -ge 30) {
                Write-Host ('[RUNNING] ' + (Get-Date -Format T) + ' - live log: ' + $logPath)
                $heartbeat.Restart()
            }
            Start-Sleep -Milliseconds 500
            $process.Refresh()
        }
        $process.WaitForExit()
        Drain-Output
        if ($null -eq $process.ExitCode) { throw 'Could not obtain child process exit code; inspect retained raw logs.' }
        $exitCode = [int]$process.ExitCode
        Write-RunLine ('[EXIT] Child process exit code: ' + $exitCode)
        if ($exitCode -eq 0) {
            # Allow the open writer handle when checking the complete live log on Windows.
            $writer.Flush()
            $checkStream = [System.IO.File]::Open($logPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $checkReader = New-Object System.IO.StreamReader($checkStream, $utf8, $true)
            try { $contents = $checkReader.ReadToEnd() } finally { $checkReader.Dispose() }
            if ($SelfTest) {
                if ($contents -notmatch 'SELFTEST_STDOUT' -or $contents -notmatch 'SELFTEST_STDERR') { throw 'Logging self-test failed: stdout or stderr missing.' }
                Write-RunLine '[PASS] Both stdout and stderr were saved to the live log.'
            } else {
                if ($contents -notmatch 'test result: ok\. 1 passed') { throw 'Expected one passing Rust benchmark test; inspect retained raw logs.' }
                if ($SamplePattern -and ([regex]::Matches($contents, $SamplePattern)).Count -ne $ExpectedSamples) { throw 'Incomplete benchmark sample output; inspect retained raw logs.' }
                if ($SummaryPattern -and ([regex]::Matches($contents, $SummaryPattern)).Count -ne $ExpectedSummaries) { throw 'Incomplete benchmark summary output; inspect retained raw logs.' }
                if ($RequiredPattern -and $contents -notmatch $RequiredPattern) { throw 'Benchmark correctness marker missing; inspect retained raw logs.' }
                Write-RunLine '[PASS] Benchmark completed and required output checks passed.'
            }
        }
    } catch {
        $exitCode = 1
        Write-RunLine ('[ERROR] ' + $_.Exception.Message)
    } finally {
        if ($null -ne $process -and -not $process.HasExited) {
            Write-RunLine '[INTERRUPTED] The child process may still be active; inspect it before starting another run.'
        }
        foreach ($reader in $readers) { $reader.Dispose() }
        $writer.Dispose()
        if (-not $SelfTest) {
            try {
                $projectRun = Join-Path (Join-Path $paths.Results 'runs') $runId
                New-Item -ItemType Directory -Path $projectRun -Force -ErrorAction Stop | Out-Null
                $projectLog = Join-Path $projectRun 'output.txt'
                Copy-Item -LiteralPath $logPath -Destination $projectLog -ErrorAction Stop
                if ((Get-Item -LiteralPath $projectLog).Length -ne (Get-Item -LiteralPath $logPath).Length) { throw 'Copied log length differs.' }
                Write-Host ('[COPY] Project log: ' + $projectLog)
            } catch {
                Write-Warning ('Project copy failed. Use the authoritative log: ' + $logPath + ' - ' + $_.Exception.Message)
            }
        }
        Write-Host ('[SAVED] Authoritative log: ' + $logPath)
        Write-Host ('[SAVED] Raw output retained: ' + $runDirectory)
    }
    return $exitCode
}
