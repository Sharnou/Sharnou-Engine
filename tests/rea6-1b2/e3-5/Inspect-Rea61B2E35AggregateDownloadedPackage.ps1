$ErrorActionPreference = 'Stop'
$repoRoot = (& git rev-parse --show-toplevel).Trim()
if (-not $repoRoot) { throw 'Unable to resolve exact checked-out repository root.' }
$bundlePath = Join-Path $repoRoot 'tools/e35d/E3.5-D-runner-sources.b64'
$expectedSha = '54a26cb97ef79439fd7455bde84a4726423b3dc4c45b18b8e4f58d44488522aa'
$zipBytes = [Convert]::FromBase64String((Get-Content -Raw -LiteralPath $bundlePath).Trim())
$sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($zipBytes)).Replace('-', '').ToLowerInvariant()
if ($sha -ne $expectedSha) { throw "E3.5-D independent reviewer source bundle SHA-256 mismatch: $sha" }
$zipPath = Join-Path $env:RUNNER_TEMP 'e35d-reviewer-source.zip'
$sourceRoot = Join-Path $env:RUNNER_TEMP 'e35d-reviewer-source'
[IO.File]::WriteAllBytes($zipPath, $zipBytes)
if (Test-Path $sourceRoot) { Remove-Item -LiteralPath $sourceRoot -Recurse -Force }
Expand-Archive -LiteralPath $zipPath -DestinationPath $sourceRoot -Force
$script = Join-Path $sourceRoot 'e35d_reviewer.py'
if (-not (Test-Path -LiteralPath $script)) { throw 'Pinned E3.5-D independent reviewer source is missing.' }
if (-not $env:E35D_AGGREGATE_ARTIFACT_ID) { throw 'Exact D aggregate artifact ID is required.' }
python $script --head $env:GITHUB_SHA --aggregate-artifact-id $env:E35D_AGGREGATE_ARTIFACT_ID --out (Join-Path $repoRoot 'e35d-review-out')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
