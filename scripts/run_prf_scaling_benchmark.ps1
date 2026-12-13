[CmdletBinding()]
param(
    [ValidateSet('all', '16', '32', '64')][string]$OutputBytes = 'all',
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common/Benchmark.ps1')
$suffix = if ($OutputBytes -eq 'all') { '' } else { '_' + $OutputBytes }
$cases = if ($OutputBytes -eq 'all') { 3 } else { 1 }
$run = @{
    ScriptsDirectory = $PSScriptRoot
    RunName = 'prf-scaling-' + $OutputBytes
    TestTarget = 'pep_prf_scaling' + $suffix + '_benchmark'
    TestName = 'prf_output_length_scaling' + $suffix
    Features = 'fast-prf-tfhe-private-input'
    Description = "Paper PRF output bytes: $OutputBytes; 10 samples and one excluded warm-up per length. Shared setup and fixed input."
    SamplePattern = '\[SAMPLE\] PRF eval '
    ExpectedSamples = 10 * $cases
    SummaryPattern = '\[STATS\] PRF evaluation, '
    ExpectedSummaries = $cases
    RequiredPattern = '\[PASS\] All \d+ output symbols match the clear PRF reference\.'
    SelfTest = $SelfTest
}
exit (Invoke-PqPepBenchmark @run)
