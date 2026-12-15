# Windows PowerShell 5.1 regression tests for tools/size_guard.ps1.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$guardPath = Join-Path $repoRoot 'tools\size_guard.ps1'
if (-not (Test-Path -LiteralPath $guardPath -PathType Leaf)) {
    throw "Size guard under test is missing: $guardPath"
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('SharnouSizeGuardTests-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$total = 0
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-JsonFile {
    param([string] $Path, [object] $Value)
    $json = ConvertTo-Json -InputObject $Value -Depth 12
    [System.IO.File]::WriteAllText($Path, $json, $script:utf8NoBom)
}

function Add-TestFile {
    param([string] $Root, [string] $RelativePath, [string] $Text)
    $fullPath = Join-Path $Root ($RelativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    [System.IO.File]::WriteAllBytes($fullPath, [System.Text.Encoding]::ASCII.GetBytes($Text))
    return $fullPath
}

function New-Package {
    param(
        [string] $Name,
        [System.Collections.IDictionary] $Files
    )
    $root = Join-Path $script:testRoot $Name
    $null = New-Item -ItemType Directory -Path $root -Force
    foreach ($key in $Files.Keys) {
        Add-TestFile -Root $root -RelativePath ([string]$key) -Text ([string]$Files[$key]) | Out-Null
    }
    $manifestPath = Join-Path $root 'package.manifest.json'
    Write-PackageManifest -Root $root -ManifestPath $manifestPath -MemberPaths @($Files.Keys)
    return [pscustomobject]@{ Root = $root; Manifest = $manifestPath }
}

function Write-PackageManifest {
    param(
        [string] $Root,
        [string] $ManifestPath,
        [string[]] $MemberPaths,
        [string[]] $RequiredMembers = @('SharnouEngine.exe')
    )
    $records = @()
    foreach ($relativePath in $MemberPaths) {
        $fullPath = Join-Path $Root ($relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
            $item = Get-Item -LiteralPath $fullPath
            $records += [pscustomobject]@{
                path = $relativePath
                size_bytes = [long]$item.Length
                sha256 = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        } else {
            $records += [pscustomobject]@{
                path = $relativePath
                size_bytes = 1
                sha256 = ('0' * 64)
            }
        }
    }
    $document = [pscustomobject]@{
        schema = 'sharnou-runtime-package-manifest/1'
        required_runtime_members = @($RequiredMembers)
        files = @($records)
    }
    Write-JsonFile -Path $ManifestPath -Value $document
}

function Invoke-Guard {
    param([string] $ManifestPath, [long] $MaximumBytes)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = 'powershell.exe'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:guardPath + '" -ManifestPath "' + $ManifestPath + '" -MaximumBytes ' + $MaximumBytes
    $start.WorkingDirectory = $script:repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Could not start powershell.exe for size-guard test.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Size guard exceeded the 30-second test watchdog.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.Result
            StdErr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Assert-GuardCase {
    param(
        [string] $Name,
        [string] $ManifestPath,
        [long] $MaximumBytes,
        [int] $ExpectedExitCode,
        [string] $ExpectedDiagnostic = ''
    )
    $script:total++
    $result = Invoke-Guard -ManifestPath $ManifestPath -MaximumBytes $MaximumBytes
    $ok = $result.ExitCode -eq $ExpectedExitCode
    if ($ok -and $ExpectedExitCode -eq 0) {
        $ok = $result.StdOut -match '"outcome"\s*:\s*"PASS"'
    }
    if ($ok -and $ExpectedExitCode -ne 0) {
        $ok = $result.StdErr -match 'SIZE_GUARD_FAIL:'
    }
    if ($ok -and -not [string]::IsNullOrWhiteSpace($ExpectedDiagnostic)) {
        $ok = ($result.StdErr + $result.StdOut).IndexOf($ExpectedDiagnostic, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    if (-not $ok) {
        Write-Host ("FAIL: {0} expected exit={1} actual exit={2}" -f $Name, $ExpectedExitCode, $result.ExitCode) -ForegroundColor Red
        if ($result.StdOut) { Write-Host ("stdout: " + $result.StdOut) }
        if ($result.StdErr) { Write-Host ("stderr: " + $result.StdErr) }
        return
    }
    $script:passed++
    Write-Host ("PASS: " + $Name) -ForegroundColor Green
}

try {
    # A real package whose payload is strictly below the configured test limit.
    $under = New-Package -Name 'under-limit' -Files ([ordered]@{
        'SharnouEngine.exe' = 'EXE!'
        'runtime.dll' = ('D' * 95)
    })
    Assert-GuardCase -Name 'under-limit package accepted' -ManifestPath $under.Manifest -MaximumBytes 100 -ExpectedExitCode 0

    # Exactly-at-limit is valid: the limit is inclusive; only values greater than it fail.
    $exact = New-Package -Name 'exact-limit' -Files ([ordered]@{
        'SharnouEngine.exe' = 'EXE!'
        'runtime.dll' = ('D' * 96)
    })
    Assert-GuardCase -Name 'exact-limit package accepted' -ManifestPath $exact.Manifest -MaximumBytes 100 -ExpectedExitCode 0

    $over = New-Package -Name 'over-limit' -Files ([ordered]@{
        'SharnouEngine.exe' = 'EXE!'
        'runtime.dll' = ('D' * 97)
    })
    Assert-GuardCase -Name 'over-limit package rejected' -ManifestPath $over.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'exceeds the configured limit'

    $missingManifest = Join-Path $testRoot 'missing-manifest\package.manifest.json'
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $missingManifest) -Force
    Assert-GuardCase -Name 'missing manifest rejected' -ManifestPath $missingManifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'manifest is missing'

    $empty = Join-Path $testRoot 'empty-manifest'
    $null = New-Item -ItemType Directory -Path $empty -Force
    $emptyManifest = Join-Path $empty 'package.manifest.json'
    [System.IO.File]::WriteAllText($emptyManifest, '', $utf8NoBom)
    Assert-GuardCase -Name 'empty manifest rejected' -ManifestPath $emptyManifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'manifest is empty'

    $malformed = Join-Path $testRoot 'malformed-manifest'
    $null = New-Item -ItemType Directory -Path $malformed -Force
    $malformedManifest = Join-Path $malformed 'package.manifest.json'
    [System.IO.File]::WriteAllText($malformedManifest, '{', $utf8NoBom)
    Assert-GuardCase -Name 'malformed JSON rejected' -ManifestPath $malformedManifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'not valid JSON'

    $emptyFiles = New-Package -Name 'empty-files' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $emptyFilesDoc = Get-Content -LiteralPath $emptyFiles.Manifest -Raw | ConvertFrom-Json
    $emptyFilesDoc.files = @()
    Write-JsonFile -Path $emptyFiles.Manifest -Value $emptyFilesDoc
    Assert-GuardCase -Name 'empty files array rejected' -ManifestPath $emptyFiles.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'files must be a non-empty'

    $missingRequired = New-Package -Name 'missing-required' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $missingRequired.Manifest -Raw | ConvertFrom-Json
    $doc.required_runtime_members = @('Other.exe')
    Write-JsonFile -Path $missingRequired.Manifest -Value $doc
    Assert-GuardCase -Name 'required Engine executable cannot be omitted' -ManifestPath $missingRequired.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic "must include 'SharnouEngine.exe'"

    $missingFile = New-Package -Name 'missing-member' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    Write-PackageManifest -Root $missingFile.Root -ManifestPath $missingFile.Manifest -MemberPaths @('SharnouEngine.exe', 'missing.dll')
    Assert-GuardCase -Name 'missing manifest-listed member rejected' -ManifestPath $missingFile.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'is missing'

    $badSize = New-Package -Name 'wrong-size' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $badSize.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].size_bytes = 99
    Write-JsonFile -Path $badSize.Manifest -Value $doc
    Assert-GuardCase -Name 'member byte-count mismatch rejected' -ManifestPath $badSize.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'Byte-count mismatch'

    $badHash = New-Package -Name 'wrong-hash' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $badHash.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].sha256 = ('0' * 64)
    Write-JsonFile -Path $badHash.Manifest -Value $doc
    Assert-GuardCase -Name 'member SHA-256 mismatch rejected' -ManifestPath $badHash.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'SHA-256 mismatch'

    $duplicate = New-Package -Name 'duplicate-member' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $duplicate.Manifest -Raw | ConvertFrom-Json
    $doc.files = @($doc.files[0], $doc.files[0])
    Write-JsonFile -Path $duplicate.Manifest -Value $doc
    Assert-GuardCase -Name 'duplicate member rejected' -ManifestPath $duplicate.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'Duplicate package member'

    $traversal = New-Package -Name 'traversal-member' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $traversal.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].path = '../escape.bin'
    Write-JsonFile -Path $traversal.Manifest -Value $doc
    Assert-GuardCase -Name 'path traversal rejected' -ManifestPath $traversal.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'traversal segment'

    $extra = New-Package -Name 'unmanifested-member' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    Add-TestFile -Root $extra.Root -RelativePath 'unmanifested.dll' -Text 'EXTRA' | Out-Null
    Assert-GuardCase -Name 'unmanifested package member rejected' -ManifestPath $extra.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'unmanifested file'

    $unsupported = New-Package -Name 'unsupported-schema' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $unsupported.Manifest -Raw | ConvertFrom-Json
    $doc.schema = 'sharnou-runtime-package-manifest/99'
    Write-JsonFile -Path $unsupported.Manifest -Value $doc
    Assert-GuardCase -Name 'unsupported manifest schema rejected' -ManifestPath $unsupported.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'Unsupported package manifest schema'

    $emptyRequired = New-Package -Name 'empty-required' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $emptyRequired.Manifest -Raw | ConvertFrom-Json
    $doc.required_runtime_members = @()
    Write-JsonFile -Path $emptyRequired.Manifest -Value $doc
    Assert-GuardCase -Name 'empty required-runtime array rejected' -ManifestPath $emptyRequired.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'required_runtime_members must be a non-empty'

    $absolute = New-Package -Name 'absolute-member-path' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $absolute.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].path = 'C:/outside.exe'
    Write-JsonFile -Path $absolute.Manifest -Value $doc
    Assert-GuardCase -Name 'drive-qualified member path rejected' -ManifestPath $absolute.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'rooted or contains'

    $requiredDll = New-Package -Name 'required-runtime-dll' -Files ([ordered]@{
        'SharnouEngine.exe' = 'EXE!'
        'Runtime/SharnouRbxAbi.dll' = 'DLL!'
    })
    $doc = Get-Content -LiteralPath $requiredDll.Manifest -Raw | ConvertFrom-Json
    $doc.required_runtime_members = @('SharnouEngine.exe', 'Runtime/SharnouRbxAbi.dll')
    Write-JsonFile -Path $requiredDll.Manifest -Value $doc
    Assert-GuardCase -Name 'required runtime DLL accepted alongside Engine executable' -ManifestPath $requiredDll.Manifest -MaximumBytes 100 -ExpectedExitCode 0

    $trailingPeriod = New-Package -Name 'trailing-period-path' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $trailingPeriod.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].path = 'SharnouEngine.exe.'
    Write-JsonFile -Path $trailingPeriod.Manifest -Value $doc
    Assert-GuardCase -Name 'Windows trailing-period member path rejected' -ManifestPath $trailingPeriod.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'trailing space or period'

    $reservedDevice = New-Package -Name 'reserved-device-path' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $reservedDevice.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].path = 'Runtime/CON.dll'
    Write-JsonFile -Path $reservedDevice.Manifest -Value $doc
    Assert-GuardCase -Name 'reserved Windows device-name member path rejected' -ManifestPath $reservedDevice.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'reserved Windows device name'

    $negativeSize = New-Package -Name 'negative-member-size' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    $doc = Get-Content -LiteralPath $negativeSize.Manifest -Raw | ConvertFrom-Json
    $doc.files[0].size_bytes = -1
    Write-JsonFile -Path $negativeSize.Manifest -Value $doc
    Assert-GuardCase -Name 'negative member size rejected' -ManifestPath $negativeSize.Manifest -MaximumBytes 100 -ExpectedExitCode 1 -ExpectedDiagnostic 'Invalid non-negative integer'

    $invalidLimit = New-Package -Name 'invalid-limit' -Files ([ordered]@{ 'SharnouEngine.exe' = 'EXE!' })
    Assert-GuardCase -Name 'non-positive size limit rejected' -ManifestPath $invalidLimit.Manifest -MaximumBytes 0 -ExpectedExitCode 1 -ExpectedDiagnostic 'MaximumBytes must be greater than zero'

    Write-Host ("SIZE_GUARD_TESTS={0} passed={1} total={2}" -f $(if ($passed -eq $total) { 'PASS' } else { 'FAIL' }), $passed, $total)
    if ($passed -ne $total) {
        exit 1
    }
    exit 0
} finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
