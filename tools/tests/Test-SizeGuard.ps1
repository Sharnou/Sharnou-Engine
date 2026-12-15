[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$guard = Join-Path $repo 'tools\size_guard.ps1'
if (-not (Test-Path -LiteralPath $guard -PathType Leaf)) {
    throw "Size guard not found: $guard"
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-size-guard-tests-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null

$script:passed = 0
$script:failed = 0
$script:failures = New-Object 'System.Collections.Generic.List[string]'

function Write-Utf8Json {
    param([string]$Path, [object]$Value)
    $json = $Value | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

function New-PackageFixture {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [hashtable]$Files = $null
    )
    $root = Join-Path $temp $Name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    if ($null -eq $Files) {
        $Files = @{ 'SharnouEngine.exe' = 'EXEC' }
    }

    $members = New-Object 'System.Collections.Generic.List[object]'
    foreach ($relative in $Files.Keys) {
        $filePath = Join-Path $root $relative
        $parent = Split-Path -Parent $filePath
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $content = [System.Text.Encoding]::UTF8.GetBytes([string]$Files[$relative])
        [System.IO.File]::WriteAllBytes($filePath, $content)
        $members.Add([pscustomobject]@{
            path = ($relative -replace '\\', '/')
            role = if ([System.IO.Path]::GetExtension($relative) -ieq '.exe') { 'primary-executable' } else { 'runtime-dll' }
            bytes = $content.Length
            sha256 = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }

    $manifestPath = Join-Path $temp ($Name + '.manifest.json')
    $manifest = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        primaryExecutable = 'SharnouEngine.exe'
        members = @($members.ToArray())
    }
    Write-Utf8Json -Path $manifestPath -Value $manifest

    return [pscustomobject]@{
        root = $root
        manifest = $manifestPath
        document = $manifest
    }
}

function Invoke-GuardCase {
    param(
        [string]$Name,
        [string]$ManifestPath,
        [string]$PackageRoot,
        [UInt64]$LimitBytes = 100,
        [bool]$ExpectedPass,
        [string]$ReportPathOverride = ''
    )
    $reportPath = if ([string]::IsNullOrWhiteSpace($ReportPathOverride)) {
        Join-Path $temp ($Name + '.report.json')
    } else {
        $ReportPathOverride
    }
    $actualPass = $false
    $errorText = ''
    try {
        $null = & $guard -ManifestPath $ManifestPath -PackageRoot $PackageRoot -LimitBytes $LimitBytes -ReportPath $reportPath
        $actualPass = $true
    } catch {
        $errorText = $_.Exception.Message
        $actualPass = $false
    }

    if ($actualPass -eq $ExpectedPass) {
        $script:passed++
    } else {
        $script:failed++
        $script:failures.Add("$Name expected pass=$ExpectedPass actual pass=$actualPass error=$errorText")
    }
    return [pscustomobject]@{
        name = $Name
        expected = if ($ExpectedPass) { 'PASS' } else { 'REJECT' }
        actual = if ($actualPass) { 'PASS' } else { 'REJECT' }
        error = $errorText
    }
}

try {
    $results = New-Object 'System.Collections.Generic.List[object]'

    $under = New-PackageFixture -Name 'under-limit'
    $results.Add((Invoke-GuardCase -Name 'valid-under-limit' -ManifestPath $under.manifest -PackageRoot $under.root -LimitBytes 5 -ExpectedPass $true))

    $exact = New-PackageFixture -Name 'exact-limit'
    $results.Add((Invoke-GuardCase -Name 'exact-limit-accepted' -ManifestPath $exact.manifest -PackageRoot $exact.root -LimitBytes 4 -ExpectedPass $true))

    $over = New-PackageFixture -Name 'over-limit'
    $results.Add((Invoke-GuardCase -Name 'one-byte-over-limit-rejected' -ManifestPath $over.manifest -PackageRoot $over.root -LimitBytes 3 -ExpectedPass $false))

    $missingManifest = New-PackageFixture -Name 'missing-manifest'
    $results.Add((Invoke-GuardCase -Name 'missing-manifest-rejected' -ManifestPath (Join-Path $temp 'absent.json') -PackageRoot $missingManifest.root -ExpectedPass $false))

    $empty = New-PackageFixture -Name 'empty-members'
    $empty.document.members = @()
    Write-Utf8Json -Path $empty.manifest -Value $empty.document
    $results.Add((Invoke-GuardCase -Name 'empty-member-list-rejected' -ManifestPath $empty.manifest -PackageRoot $empty.root -ExpectedPass $false))

    $wrongRole = New-PackageFixture -Name 'wrong-primary-role'
    $wrongRole.document.members[0].role = 'runtime-dll'
    Write-Utf8Json -Path $wrongRole.manifest -Value $wrongRole.document
    $results.Add((Invoke-GuardCase -Name 'missing-primary-role-rejected' -ManifestPath $wrongRole.manifest -PackageRoot $wrongRole.root -ExpectedPass $false))

    $duplicate = New-PackageFixture -Name 'duplicate-path'
    $duplicate.document.members = @($duplicate.document.members) + @([pscustomobject]@{
        path = 'sharnouengine.EXE'
        role = 'primary-executable'
        bytes = 4
        sha256 = $duplicate.document.members[0].sha256
    })
    Write-Utf8Json -Path $duplicate.manifest -Value $duplicate.document
    $results.Add((Invoke-GuardCase -Name 'duplicate-path-rejected' -ManifestPath $duplicate.manifest -PackageRoot $duplicate.root -ExpectedPass $false))

    $traversal = New-PackageFixture -Name 'traversal-path'
    $traversal.document.members[0].path = '../outside.exe'
    Write-Utf8Json -Path $traversal.manifest -Value $traversal.document
    $results.Add((Invoke-GuardCase -Name 'traversal-path-rejected' -ManifestPath $traversal.manifest -PackageRoot $traversal.root -ExpectedPass $false))

    $absolute = New-PackageFixture -Name 'absolute-path'
    $absolute.document.members[0].path = [System.IO.Path]::GetFullPath($absolute.root + '\SharnouEngine.exe')
    Write-Utf8Json -Path $absolute.manifest -Value $absolute.document
    $results.Add((Invoke-GuardCase -Name 'absolute-path-rejected' -ManifestPath $absolute.manifest -PackageRoot $absolute.root -ExpectedPass $false))

    $lengthMismatch = New-PackageFixture -Name 'length-mismatch'
    $lengthMismatch.document.members[0].bytes = 999
    Write-Utf8Json -Path $lengthMismatch.manifest -Value $lengthMismatch.document
    $results.Add((Invoke-GuardCase -Name 'byte-count-mismatch-rejected' -ManifestPath $lengthMismatch.manifest -PackageRoot $lengthMismatch.root -ExpectedPass $false))

    $hashMismatch = New-PackageFixture -Name 'hash-mismatch'
    $hashMismatch.document.members[0].sha256 = ('0' * 64)
    Write-Utf8Json -Path $hashMismatch.manifest -Value $hashMismatch.document
    $results.Add((Invoke-GuardCase -Name 'hash-mismatch-rejected' -ManifestPath $hashMismatch.manifest -PackageRoot $hashMismatch.root -ExpectedPass $false))

    $unlisted = New-PackageFixture -Name 'unlisted-file'
    [System.IO.File]::WriteAllText((Join-Path $unlisted.root 'extra.dll'), 'UNLISTED', [System.Text.UTF8Encoding]::new($false))
    $results.Add((Invoke-GuardCase -Name 'unlisted-package-file-rejected' -ManifestPath $unlisted.manifest -PackageRoot $unlisted.root -ExpectedPass $false))

    $wrongSchema = New-PackageFixture -Name 'wrong-schema'
    $wrongSchema.document.schema = 'sharnou-runtime-package/999'
    Write-Utf8Json -Path $wrongSchema.manifest -Value $wrongSchema.document
    $results.Add((Invoke-GuardCase -Name 'unsupported-schema-rejected' -ManifestPath $wrongSchema.manifest -PackageRoot $wrongSchema.root -ExpectedPass $false))

    $extraExe = New-PackageFixture -Name 'extra-executable-mislabeled-as-data'
    $extraExePath = Join-Path $extraExe.root 'Helper.exe'
    [System.IO.File]::WriteAllText($extraExePath, 'HELPER', [System.Text.UTF8Encoding]::new($false))
    $extraExeBytes = [System.IO.File]::ReadAllBytes($extraExePath)
    $extraExe.document.members = @($extraExe.document.members) + @([pscustomobject]@{
        path = 'Helper.exe'
        role = 'runtime-data'
        bytes = $extraExeBytes.Length
        sha256 = (Get-FileHash -LiteralPath $extraExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    })
    Write-Utf8Json -Path $extraExe.manifest -Value $extraExe.document
    $results.Add((Invoke-GuardCase -Name 'additional-executable-cannot-be-mislabeled-as-data' -ManifestPath $extraExe.manifest -PackageRoot $extraExe.root -ExpectedPass $false))

    $wrongDllRole = New-PackageFixture -Name 'dll-mislabeled-as-data' -Files @{
        'SharnouEngine.exe' = 'EXEC'
        'Runtime.dll' = 'DLL'
    }
    $wrongDllRole.document.members[1].role = 'runtime-data'
    Write-Utf8Json -Path $wrongDllRole.manifest -Value $wrongDllRole.document
    $results.Add((Invoke-GuardCase -Name 'dll-cannot-be-mislabeled-as-runtime-data' -ManifestPath $wrongDllRole.manifest -PackageRoot $wrongDllRole.root -ExpectedPass $false))

    $missingMember = New-PackageFixture -Name 'missing-listed-member'
    Remove-Item -LiteralPath (Join-Path $missingMember.root 'SharnouEngine.exe') -Force
    $results.Add((Invoke-GuardCase -Name 'manifest-listed-executable-must-exist' -ManifestPath $missingMember.manifest -PackageRoot $missingMember.root -ExpectedPass $false))

    # Runtime-data files remain hash-checked and included in package closure, but the 1 GiB
    # binary guard applies only to the primary EXE and runtime DLLs.
    $runtimeData = New-PackageFixture -Name 'runtime-data-budget'
    $dataDirectory = Join-Path $runtimeData.root 'Data'
    New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
    $dataPath = Join-Path $dataDirectory 'scene.ktx2'
    $dataBytes = New-Object byte[] 256
    for ($i = 0; $i -lt $dataBytes.Length; $i++) { $dataBytes[$i] = [byte]($i % 251) }
    [System.IO.File]::WriteAllBytes($dataPath, $dataBytes)
    $runtimeData.document.members = @($runtimeData.document.members) + @([pscustomobject]@{
        path = 'Data/scene.ktx2'
        role = 'runtime-data'
        bytes = $dataBytes.Length
        sha256 = (Get-FileHash -LiteralPath $dataPath -Algorithm SHA256).Hash.ToLowerInvariant()
    })
    Write-Utf8Json -Path $runtimeData.manifest -Value $runtimeData.document
    $results.Add((Invoke-GuardCase -Name 'runtime-data-verified-but-excluded-from-binary-budget' -ManifestPath $runtimeData.manifest -PackageRoot $runtimeData.root -LimitBytes 4 -ExpectedPass $true))
    $runtimeDataReportPath = Join-Path $temp 'runtime-data-verified-but-excluded-from-binary-budget.report.json'
    $runtimeDataReport = Get-Content -LiteralPath $runtimeDataReportPath -Raw | ConvertFrom-Json
    if ($runtimeDataReport.schema -cne 'sharnou-size-guard-report/2' -or
        $runtimeDataReport.binary_total_bytes -ne 4 -or
        $runtimeDataReport.runtime_data_total_bytes -ne 256 -or
        $runtimeDataReport.package_total_bytes -ne 260 -or
        $runtimeDataReport.limit_scope -cne 'primary-executable-and-runtime-dll') {
        throw 'The size report did not separate runtime binaries from runtime data.'
    }
    $script:passed++

    $dllBudget = New-PackageFixture -Name 'dll-counts-toward-binary-budget' -Files @{
        'SharnouEngine.exe' = 'EXEC'
        'Runtime/Renderer.dll' = 'DLL'
    }
    $results.Add((Invoke-GuardCase -Name 'runtime-dll-counted-in-binary-budget' -ManifestPath $dllBudget.manifest -PackageRoot $dllBudget.root -LimitBytes 6 -ExpectedPass $false))

    $reportCollision = New-PackageFixture -Name 'report-collides-with-manifest'
    $manifestBeforeCollision = (Get-FileHash -LiteralPath $reportCollision.manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    $results.Add((Invoke-GuardCase -Name 'report-cannot-overwrite-manifest' -ManifestPath $reportCollision.manifest -PackageRoot $reportCollision.root -ExpectedPass $false -ReportPathOverride $reportCollision.manifest))
    $manifestAfterCollision = (Get-FileHash -LiteralPath $reportCollision.manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($manifestAfterCollision -cne $manifestBeforeCollision) {
        throw 'A colliding ReportPath overwrote the package manifest.'
    }
    $script:passed++

    $positiveReport = Join-Path $temp 'valid-under-limit.report.json'
    if (-not (Test-Path -LiteralPath $positiveReport -PathType Leaf)) {
        $diagnostics = $results | ConvertTo-Json -Depth 8
        throw ('Positive case did not emit its machine-readable report. Prior case results: ' + $diagnostics)
    }
    $report = Get-Content -LiteralPath $positiveReport -Raw | ConvertFrom-Json
    if ($report.schema -cne 'sharnou-size-guard-report/2' -or $report.outcome -cne 'PASS' -or
        $report.binary_total_bytes -ne 4 -or $report.runtime_data_total_bytes -ne 0 -or
        $report.package_total_bytes -ne 4 -or $report.member_count -ne 1 -or
        $report.binary_member_count -ne 1 -or $report.runtime_data_member_count -ne 0 -or
        $report.manifest_sha256 -notmatch '^[0-9a-f]{64}
        throw 'Machine-readable size-guard report did not match the accepted package facts.'
    }
    $script:passed++

    $outcome = [pscustomobject]@{
        schema = 'sharnou-size-guard-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($results.ToArray())
        failures = @($script:failures.ToArray())
    }
    $json = $outcome | ConvertTo-Json -Depth 10
    Write-Output $json
    if ($script:failed -ne 0) {
        throw "Size guard tests failed: $($script:failed) failure(s)."
    }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
) {
        throw 'Machine-readable size-guard report did not match the accepted package facts.'
    }
    $script:passed++

    $outcome = [pscustomobject]@{
        schema = 'sharnou-size-guard-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($results.ToArray())
        failures = @($script:failures.ToArray())
    }
    $json = $outcome | ConvertTo-Json -Depth 10
    Write-Output $json
    if ($script:failed -ne 0) {
        throw "Size guard tests failed: $($script:failed) failure(s)."
    }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
