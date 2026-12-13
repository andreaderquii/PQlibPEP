[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common/Benchmark.ps1')
$run = @{
    ScriptsDirectory = $PSScriptRoot
    RunName = 'rlwe-hop-noise'
    TestTarget = 'rlwe_hop_noise_benchmark'
    TestName = 'rlwe_hop_noise_sweep'
    Description = 'RLWE attributes only; 10 chains of 10 rekeying/rerandomisation hops.'
    RequiredPattern = '\[PASS\] All 10 chains decrypted correctly through 10 hops\.'
    SelfTest = $SelfTest
}
exit (Invoke-PqPepBenchmark @run)
