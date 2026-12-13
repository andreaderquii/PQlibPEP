[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common/Benchmark.ps1')
$previousRepetitions = $env:PQPEP_BENCH_REPETITIONS
try {
    $env:PQPEP_BENCH_REPETITIONS = '10'
    $run = @{
        ScriptsDirectory = $PSScriptRoot
        RunName = 'pep-operations'
        TestTarget = 'pep_api_paper_test'
        TestName = 'paper_operations_benchmark'
        Features = 'fast-prf-tfhe-private-input'
        Description = 'Local operation/API benchmark; 10 measured repetitions.'
        RequiredPattern = '\[PASS\] 32-byte PID equals reference; domain/epoch match; all attributes unchanged\.'
        SelfTest = $SelfTest
    }
    $exitCode = Invoke-PqPepBenchmark @run
} finally {
    $env:PQPEP_BENCH_REPETITIONS = $previousRepetitions
}
exit $exitCode
