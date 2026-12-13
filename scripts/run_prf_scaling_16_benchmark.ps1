# Compatibility entry point; implementation lives in the shared scaling launcher.
[CmdletBinding()]
param([switch]$SelfTest)
& (Join-Path $PSScriptRoot 'run_prf_scaling_benchmark.ps1') -OutputBytes 16 -SelfTest:$SelfTest
exit $LASTEXITCODE
