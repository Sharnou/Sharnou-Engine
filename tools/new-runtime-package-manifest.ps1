[CmdletBinding()]
param(
    [string] $PackageRoot = '',
    [string] $ManifestPath = '',
    [string] $ReportPath = '',
    [long] $LimitBytes = 1073741824,
    [ValidateRange(1, 100000)]
    [int] $MaximumMembers = 100000,
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:MaximumManifestPathLength = 1024
$script:MaximumPathSegments = 64
$script:MaximumPathSegmentLength = 255
$temporaryPath = $null

function Stop-PackageManifest {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Package manifest generation failed: $Message"
}

function Assert-NoReparseAncestors {
    param([Parameter(Mandatory = $true)][string] $FullPath)

    $full = [System.IO.Path]::GetFullPath($FullPath)
    $volumeRoot = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($volumeRoot)) {
        Stop-PackageManifest "Path has no filesystem root: $FullPath"
    }

    $cursor = $volumeRoot
    $relative = $full.Substring($volumeRoot.Length)
    foreach ($segment in ($relative -split '[\\/]')) {
        if ([string]::IsNullOrEmpty($segment)) { continue }
        $cursor = Join-Path $cursor $segment
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifest "Reparse-point path component is not allowed: $cursor"
            }
        }
    }
}

function Get-PackageRelativePath {
    param(
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][string] $FullPath
    )

    $prefix = $RootPath.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $FullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifest "File escaped the selected package root: $FullPath"
    }
    return $FullPath.Substring($prefix.Length).Replace([string][char]92, '/')
}

function Assert-SafePackagePath {
    param([Parameter(Mandatory = $true)][string] $RelativePath)

    if ([string]::IsNullOrWhiteSpace($RelativePath) -or
        $RelativePath.Length -gt $script:MaximumManifestPathLength -or
        $RelativePath.Contains([string][char]92) -or
        $RelativePath.StartsWith('/') -or
        $RelativePath -match '^[A-Za-z]:' -or
        $RelativePath -match '^[A-Za-z][A-Za-z0-9+.-]*:' -or
        $RelativePath -match '(^|/)\.\.?(/|$)' -or
        $RelativePath -match '//' -or
        $RelativePath -match '[<>:"|?*\x00-\x1F]') {
        Stop-PackageManifest "Unsafe package-relative path: '$RelativePath'."
    }

    $segments = @($RelativePath -split '/')
    if ($segments.Count -gt $script:MaximumPathSegments) {
        Stop-PackageManifest "Path exceeds the maximum depth of $($script:MaximumPathSegments) segments."
    }
    foreach ($segment in $segments) {
        if ([string]::IsNullOrEmpty($segment) -or
            $segment.Length -gt $script:MaximumPathSegmentLength -or
            $segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-PackageManifest "Invalid Windows package path segment in '$RelativePath'."
        }
        $deviceBase = ($segment -split '\.')[0]
        if ($deviceBase -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            Stop-PackageManifest "Reserved Windows device name in package path '$RelativePath'."
        }
    }
}

function Get-FileIdentity {
    param([Parameter(Mandatory = $true)][string] $Path)

    $stream = $null
    $hasher = $null
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::None
        )
        $initialLength = [long]$stream.Length
        $hasher = [System.Security.Cryptography.SHA256]::Create()
        $digestBytes = $hasher.ComputeHash($stream)
        $finalLength = [long]$stream.Length
        if ($initialLength -ne $finalLength) {
            Stop-PackageManifest "File length changed while hashing: $Path"
        }
        $digest = [System.BitConverter]::ToString($digestBytes).Replace('-', '').ToLowerInvariant()
        return [pscustomobject]@{
            size_bytes = $initialLength
            sha256 = $digest
        }
    }
    finally {
        if ($null -ne $hasher) { $hasher.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Assert-PathOutsidePackage {
    param(
        [Parameter(Mandatory = $true)][string] $PackageRootPath,
        [Parameter(Mandatory = $true)][string] $CandidatePath,
        [Parameter(Mandatory = $true)][string] $Description
    )

    $candidate = [System.IO.Path]::GetFullPath($CandidatePath)
    $prefix = $PackageRootPath.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
    if ([System.StringComparer]::OrdinalIgnoreCase.Equals($candidate, $PackageRootPath) -or
        $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifest "$Description must be outside the runtime package root."
    }
}

try {
    $repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
        $PackageRoot = Join-Path $repositoryRoot 'Build\Package'
    }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath = Join-Path $repositoryRoot 'Build\PackageManifest.json'
    }
    if ([string]::IsNullOrWhiteSpace($ReportPath)) {
        $ReportPath = Join-Path $repositoryRoot 'Build\Evidence\PackageSizeReport.json'
    }
    if ($LimitBytes -le 0) { Stop-PackageManifest 'LimitBytes must be a positive integer.' }

    if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
        Stop-PackageManifest "Package root is missing: $PackageRoot"
    }
    $rootPath = [System.IO.Path]::GetFullPath($PackageRoot).TrimEnd([char[]]@([char]92, [char]47))
    $volumeRoot = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($PackageRoot)).TrimEnd([char[]]@([char]92, [char]47))
    if ([System.StringComparer]::OrdinalIgnoreCase.Equals($rootPath, $volumeRoot)) {
        Stop-PackageManifest 'Package root must not be a filesystem volume root.'
    }
    Assert-NoReparseAncestors -FullPath $rootPath
    $rootItem = Get-Item -LiteralPath $rootPath -Force
    if (-not $rootItem.PSIsContainer) { Stop-PackageManifest 'Package root must be a directory.' }

    $manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath)
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    Assert-PathOutsidePackage -PackageRootPath $rootPath -CandidatePath $manifestFullPath -Description 'Manifest path'
    Assert-PathOutsidePackage -PackageRootPath $rootPath -CandidatePath $reportFullPath -Description 'Report path'
    if ([System.StringComparer]::OrdinalIgnoreCase.Equals($manifestFullPath, $reportFullPath)) {
        Stop-PackageManifest 'Manifest path and size report path must be different files.'
    }
    if (Test-Path -LiteralPath $manifestFullPath) {
        $existingManifest = Get-Item -LiteralPath $manifestFullPath -Force
        if ($existingManifest.PSIsContainer) {
            Stop-PackageManifest "Manifest path is an existing directory: $manifestFullPath"
        }
        if (($existingManifest.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest "Existing manifest path is a reparse point: $manifestFullPath"
        }
        if (-not $Force.IsPresent) {
            Stop-PackageManifest "Manifest already exists; pass -Force to replace it: $manifestFullPath"
        }
    }

    if (Test-Path -LiteralPath $reportFullPath) {
        $existingReport = Get-Item -LiteralPath $reportFullPath -Force
        if ($existingReport.PSIsContainer) {
            Stop-PackageManifest "Report path is an existing directory: $reportFullPath"
        }
        if (($existingReport.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest "Existing report path is a reparse point: $reportFullPath"
        }
    }
    Assert-NoReparseAncestors -FullPath $reportFullPath

    $manifestParent = Split-Path -Parent $manifestFullPath
    if (-not (Test-Path -LiteralPath $manifestParent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $manifestParent -Force
    }
    Assert-NoReparseAncestors -FullPath $manifestParent

    $sortedMembers = New-Object 'System.Collections.Generic.SortedDictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $directoryStack = New-Object 'System.Collections.Generic.Stack[string]'
    $directoryStack.Push($rootPath)
    $entryCount = 0
    $rootExecutableCount = 0

    while ($directoryStack.Count -gt 0) {
        $currentDirectory = $directoryStack.Pop()
        $children = @(Get-ChildItem -LiteralPath $currentDirectory -Force -ErrorAction Stop)
        foreach ($child in $children) {
            $entryCount++
            if ($entryCount -gt $MaximumMembers) {
                Stop-PackageManifest "Package inventory exceeds maximum entry count $MaximumMembers."
            }
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifest "Package contains a reparse point: $($child.FullName)"
            }

            $relativePath = Get-PackageRelativePath -RootPath $rootPath -FullPath $child.FullName
            Assert-SafePackagePath -RelativePath $relativePath
            if ($child.PSIsContainer) {
                $directoryStack.Push($child.FullName)
                continue
            }

            if ([System.StringComparer]::Ordinal.Equals($relativePath, 'SharnouEngine.exe')) {
                $rootExecutableCount++
            }
            $identity = Get-FileIdentity -Path $child.FullName
            if ($sortedMembers.ContainsKey($relativePath)) {
                Stop-PackageManifest "Duplicate package path under Windows case-insensitive comparison: '$relativePath'."
            }
            $sortedMembers.Add($relativePath, [pscustomobject]@{
                path = $relativePath
                size_bytes = $identity.size_bytes
                sha256 = $identity.sha256
            })
        }
    }

    if ($sortedMembers.Count -eq 0) { Stop-PackageManifest 'Package contains no files.' }
    if ($rootExecutableCount -ne 1) {
        Stop-PackageManifest "Package must contain exactly one root-level SharnouEngine.exe; count=$rootExecutableCount."
    }

    $members = @($sortedMembers.Values)
    $manifestObject = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        members = $members
    }
    $manifestJson = $manifestObject | ConvertTo-Json -Depth 8
    $manifestJson = $manifestJson.Replace("`r`n", "`n").Replace("`r", "`n")
    $manifestJson = $manifestJson.TrimEnd([char[]]@([char]13, [char]10)) + "`n"
    $manifestBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($manifestJson)

    $temporaryPath = Join-Path $manifestParent ('.' + [System.IO.Path]::GetFileName($manifestFullPath) + '.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    [System.IO.File]::WriteAllBytes($temporaryPath, $manifestBytes)
    Assert-NoReparseAncestors -FullPath $temporaryPath

    if (Test-Path -LiteralPath $manifestFullPath -PathType Leaf) {
        if (-not $Force.IsPresent) {
            Stop-PackageManifest "Manifest appeared during generation; pass -Force to replace it: $manifestFullPath"
        }
        $backupPath = $temporaryPath + '.backup'
        [System.IO.File]::Replace($temporaryPath, $manifestFullPath, $backupPath, $true)
        if (Test-Path -LiteralPath $backupPath) {
            Remove-Item -LiteralPath $backupPath -Force
        }
    }
    else {
        [System.IO.File]::Move($temporaryPath, $manifestFullPath)
    }

    $manifestHash = (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sizeGuardPath = Join-Path $PSScriptRoot 'size_guard.ps1'
    if (-not (Test-Path -LiteralPath $sizeGuardPath -PathType Leaf)) {
        Stop-PackageManifest "Required size guard is missing: $sizeGuardPath"
    }
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf)) {
        Stop-PackageManifest 'Windows PowerShell executable could not be located for independent size-guard replay.'
    }

    $guardArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $sizeGuardPath,
        '-PackageRoot', $rootPath,
        '-ManifestPath', $manifestFullPath,
        '-ReportPath', $reportFullPath,
        '-LimitBytes', [string]$LimitBytes,
        '-MaximumMembers', [string]$MaximumMembers
    )
    $guardOutput = & $windowsPowerShell @guardArguments 2>&1 | Out-String
    $guardExitCode = [int]$LASTEXITCODE
    Write-Host $guardOutput
    if ($guardExitCode -ne 0) {
        Stop-PackageManifest "Independent size-guard replay failed with exit code $guardExitCode."
    }
    if (-not (Test-Path -LiteralPath $reportFullPath -PathType Leaf)) {
        Stop-PackageManifest 'Independent size-guard report was not produced.'
    }

    $sizeReport = Get-Content -LiteralPath $reportFullPath -Raw | ConvertFrom-Json
    if ($sizeReport.schema -cne 'sharnou-package-size-report/1' -or
        $sizeReport.outcome -cne 'PASS' -or
        $sizeReport.manifest_sha256 -cne $manifestHash -or
        -not [System.StringComparer]::OrdinalIgnoreCase.Equals([string]$sizeReport.package_root, $rootPath) -or
        [long]$sizeReport.limit_bytes -ne $LimitBytes -or
        [long]$sizeReport.total_bytes -gt $LimitBytes -or
        [int]$sizeReport.member_count -ne $sortedMembers.Count) {
        Stop-PackageManifest 'Size-guard report does not reconcile with the generated manifest and package inventory.'
    }

    $reportMembers = @($sizeReport.members)
    if ($reportMembers.Count -ne $members.Count) {
        Stop-PackageManifest 'Size-guard report member array length differs from the generated manifest.'
    }
    for ($memberIndex = 0; $memberIndex -lt $members.Count; $memberIndex++) {
        $expectedMember = $members[$memberIndex]
        $actualMember = $reportMembers[$memberIndex]
        if ([string]$actualMember.path -cne [string]$expectedMember.path -or
            [long]$actualMember.size_bytes -ne [long]$expectedMember.size_bytes -or
            [string]$actualMember.sha256 -cne [string]$expectedMember.sha256) {
            Stop-PackageManifest "Size-guard report member mismatch at index $memberIndex."
        }
    }

    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host "PACKAGE_MANIFEST_PATH=$manifestFullPath"
    Write-Host "PACKAGE_MANIFEST_SHA256=$manifestHash"
    Write-Host "PACKAGE_MEMBER_COUNT=$($sortedMembers.Count)"
    Write-Host "PACKAGE_TOTAL_BYTES=$($sizeReport.total_bytes)"
    Write-Host 'PACKAGE_CLAIM=MANIFEST_INTEGRITY_AND_SIZE_ONLY_NOT_ENGINE_QUALIFICATION'
    exit 0
}
catch {
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("PACKAGE_MANIFEST_ERROR=$message")
    exit 1
}
finally {
    if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath -PathType Leaf)) {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}
