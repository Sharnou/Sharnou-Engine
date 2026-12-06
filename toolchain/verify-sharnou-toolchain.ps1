[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$evidenceVerifier = Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1'
if (-not (Test-Path -LiteralPath $evidenceVerifier -PathType Leaf)) {
    throw 'The independent Sharnou Engine evidence verifier is missing.'
}
$manifest = Join-Path $PSScriptRoot '..\Build\Evidence\EngineBuildEvidence.json'
if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
    throw 'No qualified native Engine build evidence exists yet. Run build-sharnou-engine.ps1 first.'
}
& $evidenceVerifier -VerifyEvidence
