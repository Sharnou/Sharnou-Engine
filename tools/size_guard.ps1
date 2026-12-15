[CmdletBinding()]
param(
    [string] $ManifestPath = (Join-Path $PSScriptRoot '..\Build\PackageManifest.json'),
    [string] $PackageRoot = (Join-Path $PSScriptRoot '..\Build\Package'),
    [long] $LimitBytes = 1073741824,
    [string[]] $RequiredMember = @('SharnouEngine.exe'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([string] $Message)
    throw "SIZE_GUARD_REJECTED: $Message"
}
function Get-Sha256 {
    param([string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Resolve-SafeMemberPath {
    param([string] $Root, [string] $RelativePath)
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { Stop-SizeGuard 'A package member has an empty path.' }
    if ($RelativePath -match '[\x00-\x1F]' -or $RelativePath -match '^[\\/]' -or
        $RelativePath -match '^[A-Za-z]:' -or $RelativePath -match '^[A-Za-z][A-Za-z0-9+.-]*:') {
        Stop-SizeGuard "Absolute, URI, or control-character package path is forbidden: $RelativePath"
    }
    $segments = $RelativePath -split '[\\/]'
    foreach ($segment in $segments) {
        if ([string]::IsNullOrWhiteSpace($segment) -or $segment -eq '.' -or $segment -eq '..') {
            Stop-SizeGuard "Empty, dot, or traversal path component is forbidden: $RelativePath"
        }
        if ($segment -match '[<>:"|?*]') { Stop-SizeGuard "Invalid Windows filename character in package path: $RelativePath" }
    }
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $Root ($segments -join [System.IO.Path]::DirectorySeparatorChar)))
    $rootPrefix = $Root.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $candidate.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Package path resolves outside the package root: $RelativePath"
    }
    return $candidate
}

try {
    if ($LimitBytes -le 0) { Stop-SizeGuard 'LimitBytes must be greater than zero.' }
    $manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath)
    if (-not (Test-Path -LiteralPath $manifestFullPath -PathType Leaf)) { Stop-SizeGuard "Package manifest is missing: $manifestFullPath" }
    $manifestItem = Get-Item -LiteralPath $manifestFullPath -Force
    if (($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { Stop-SizeGuard 'Package manifest must not be a reparse point.' }

    if ([string]::IsNullOrWhiteSpace($PackageRoot)) { $PackageRoot = Split-Path -Parent $manifestFullPath }
    $rootFullPath = [System.IO.Path]::GetFullPath($PackageRoot)
    if (-not (Test-Path -LiteralPath $rootFullPath -PathType Container)) { Stop-SizeGuard "Package root is missing: $rootFullPath" }
    $rootItem = Get-Item -LiteralPath $rootFullPath -Force
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { Stop-SizeGuard 'Package root must not be a reparse point.' }

    $manifestBytes = [System.IO.File]::ReadAllBytes($manifestFullPath)
    if ($manifestBytes.Length -eq 0) { Stop-SizeGuard 'Package manifest is empty.' }
    $manifestText = [System.Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)
    $manifest = $manifestText | ConvertFrom-Json
    if ($manifest.schema -cne 'sharnou-runtime-package/1') { Stop-SizeGuard 'Unsupported package manifest schema.' }
    if ($null -eq $manifest.members) { Stop-SizeGuard 'Package manifest members are missing.' }

    $members = @($manifest.members)
    if ($members.Count -eq 0) { Stop-SizeGuard 'Package manifest contains no members.' }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $verified = New-Object 'System.Collections.Generic.List[object]'
    [long] $totalBytes = 0

    foreach ($member in $members) {
        if ($null -eq $member.path -or $null -eq $member.size_bytes -or $null -eq $member.sha256) {
            Stop-SizeGuard 'Every package member requires path, size_bytes, and sha256.'
        }
        $relativePath = ([string]$member.path).Replace('\', '/')
        if (-not $seen.Add($relativePath)) { Stop-SizeGuard "Duplicate package member path: $relativePath" }
        $memberPath = Resolve-SafeMemberPath -Root $rootFullPath -RelativePath $relativePath

        $current = $rootFullPath
        foreach ($segment in ($relativePath -split '[\\/]')) {
            $current = Join-Path $current $segment
            if (-not (Test-Path -LiteralPath $current)) { Stop-SizeGuard "Package member is missing: $relativePath" }
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-SizeGuard "Reparse points are not permitted in package members: $relativePath"
            }
        }
        $file = Get-Item -LiteralPath $memberPath -Force
        if ($file.PSIsContainer) { Stop-SizeGuard "A package member must be a file: $relativePath" }

        [long] $declaredBytes = 0
        if (-not [long]::TryParse([string]$member.size_bytes, [ref]$declaredBytes) -or $declaredBytes -lt 0) {
            Stop-SizeGuard "Invalid size_bytes value for package member: $relativePath"
        }
        if ($file.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for $relativePath. Declared $declaredBytes; actual $($file.Length)."
        }
        $declaredHash = ([string]$member.sha256).ToLowerInvariant()
        if ($declaredHash -notmatch '^[0-9a-f]{64}$') { Stop-SizeGuard "Invalid SHA-256 value for package member: $relativePath" }
        $actualHash = Get-Sha256 -Path $memberPath
        if ($actualHash -cne $declaredHash) { Stop-SizeGuard "SHA-256 mismatch for package member: $relativePath" }

        if ($totalBytes -gt ([long]::MaxValue - $file.Length)) { Stop-SizeGuard 'Package byte total overflowed Int64.' }
        $totalBytes += [long]$file.Length
        $verified.Add([pscustomobject]@{
            path = $relativePath.Replace('\', '/')
            size_bytes = [long]$file.Length
            sha256 = $actualHash
        })
    }

    foreach ($required in $RequiredMember) {
        if (-not $seen.Contains([string]$required)) { Stop-SizeGuard "Required package member is not listed: $required" }
    }
    if (-not $seen.Contains('SharnouEngine.exe')) { Stop-SizeGuard 'The canonical SharnouEngine.exe member is required.' }

    # Every file shipped beneath the root must be in the manifest. Reparse points
    # are rejected rather than followed, so the inventory cannot escape its root.
    $actualFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $pendingDirectories = New-Object 'System.Collections.Generic.Stack[string]'
    $pendingDirectories.Push($rootFullPath)
    while ($pendingDirectories.Count -gt 0) {
        $directory = $pendingDirectories.Pop()
        foreach ($entry in (Get-ChildItem -LiteralPath $directory -Force)) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-SizeGuard "Reparse point found beneath package root: $($entry.FullName)"
            }
            if ($entry.PSIsContainer) {
                $pendingDirectories.Push($entry.FullName)
            } else {
                $relative = $entry.FullName.Substring($rootFullPath.TrimEnd([char[]]@('\', '/')).Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
                if (-not $actualFiles.Add($relative)) { Stop-SizeGuard "Duplicate filesystem member under Windows path comparison: $relative" }
            }
        }
    }
    foreach ($actual in $actualFiles) {
        if (-not $seen.Contains($actual)) { Stop-SizeGuard "Unmanifested package file: $actual" }
    }
    foreach ($listed in $seen) {
        if (-not $actualFiles.Contains($listed.Replace('\', '/'))) { Stop-SizeGuard "Manifest member was not found in closed package inventory: $listed" }
    }
    if ($totalBytes -gt $LimitBytes) { Stop-SizeGuard "Package size $totalBytes exceeds limit $LimitBytes bytes." }

    $report = [pscustomobject]@{
        schema = 'sharnou-size-guard-report/1'
        outcome = 'PASS'
        manifest_sha256 = Get-Sha256 -Path $manifestFullPath
        package_root = $rootFullPath
        limit_bytes = $LimitBytes
        total_bytes = $totalBytes
        member_count = $verified.Count
        members = @($verified.ToArray())
    }
    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
        $reportParent = Split-Path -Parent $reportFullPath
        if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) { New-Item -ItemType Directory -Path $reportParent -Force | Out-Null }
        $json = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    }
    Write-Host 'SIZE_GUARD_RESULT=PASS'
    Write-Host "SIZE_GUARD_TOTAL_BYTES=$totalBytes"
    Write-Host "SIZE_GUARD_LIMIT_BYTES=$LimitBytes"
    Write-Output ($report | ConvertTo-Json -Depth 8 -Compress)
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
