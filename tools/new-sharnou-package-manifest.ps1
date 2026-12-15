[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $PackageRoot,
    [string] $ManifestPath = (Join-Path $PSScriptRoot '..\Build\PackageManifest.json'),
    [string[]] $RequiredMember = @('SharnouEngine.exe'),
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PackageManifest {
    param([string] $Message)
    throw "PACKAGE_MANIFEST_REJECTED: $Message"
}

function Assert-NoReparseAncestor {
    param([string] $Path)

    $current = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifest "Reparse-point path component is forbidden: $current"
            }
        }
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent -or [string]::Equals($parent.FullName, $current, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent.FullName
    }
}

function Get-SafeRelativePackagePath {
    param(
        [string] $RootPath,
        [string] $FullPath
    )

    $rootPrefix = $RootPath
    if (-not $rootPrefix.EndsWith([string][System.IO.Path]::DirectorySeparatorChar)) {
        $rootPrefix += [System.IO.Path]::DirectorySeparatorChar
    }
    if (-not $FullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifest "Package member is outside the selected root: $FullPath"
    }

    $relative = $FullPath.Substring($rootPrefix.Length).Replace('\', '/')
    if ([string]::IsNullOrWhiteSpace($relative) -or $relative -match '[\x00-\x1F]') {
        Stop-PackageManifest "Package member has an empty or invalid relative path: $FullPath"
    }

    foreach ($segment in ($relative -split '/')) {
        if ([string]::IsNullOrWhiteSpace($segment) -or $segment -eq '.' -or $segment -eq '..') {
            Stop-PackageManifest "Empty, dot, or traversal path component is forbidden: $relative"
        }
        if ($segment -match '[<>:"|?*]' -or $segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-PackageManifest "Invalid Windows filename component: $relative"
        }
        $deviceStem = ($segment -split '\.', 2)[0]
        if ($deviceStem -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            Stop-PackageManifest "Reserved Windows device name is forbidden: $relative"
        }
    }

    return $relative
}

function Get-LockedFileDigest {
    param([string] $Path)

    $stream = $null
    $sha = $null
    try {
        # FileShare.Read prevents another process from replacing or writing the
        # member while its length and digest are being captured.
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        [long]$lengthBefore = $stream.Length
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($stream)
        [long]$lengthAfter = $stream.Length
        if ($lengthBefore -ne $lengthAfter) {
            Stop-PackageManifest "Package member changed length while hashing: $Path"
        }

        return [pscustomobject]@{
            size_bytes = $lengthAfter
            sha256 = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
        }
    }
    finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

$temporaryPath = ''
try {
    $rootFullPath = [System.IO.Path]::GetFullPath($PackageRoot)
    $volumeRoot = [System.IO.Path]::GetPathRoot($rootFullPath)
    if (-not [string]::Equals($rootFullPath, $volumeRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rootFullPath = $rootFullPath.TrimEnd([char[]]@('\', '/'))
    }
    if (-not (Test-Path -LiteralPath $rootFullPath -PathType Container)) {
        Stop-PackageManifest "Package root does not exist: $rootFullPath"
    }

    Assert-NoReparseAncestor -Path $rootFullPath

    $manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath)
    $rootPrefix = $rootFullPath
    if (-not $rootPrefix.EndsWith([string][System.IO.Path]::DirectorySeparatorChar)) {
        $rootPrefix += [System.IO.Path]::DirectorySeparatorChar
    }
    if ($manifestFullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifest 'Manifest output must be outside the package root.'
    }
    if ([System.StringComparer]::OrdinalIgnoreCase.Equals($manifestFullPath, $rootFullPath)) {
        Stop-PackageManifest 'Manifest output cannot equal the package-root directory.'
    }

    $manifestParent = Split-Path -Parent $manifestFullPath
    if ([string]::IsNullOrWhiteSpace($manifestParent)) {
        Stop-PackageManifest 'Manifest output must have a parent directory.'
    }
    if (-not (Test-Path -LiteralPath $manifestParent -PathType Container)) {
        New-Item -ItemType Directory -Path $manifestParent -Force | Out-Null
    }
    Assert-NoReparseAncestor -Path $manifestParent

    if ((Test-Path -LiteralPath $manifestFullPath -PathType Leaf) -and -not $Force) {
        Stop-PackageManifest "Manifest already exists; specify -Force to replace it: $manifestFullPath"
    }
    if ((Test-Path -LiteralPath $manifestFullPath) -and (Test-Path -LiteralPath $manifestFullPath -PathType Container)) {
        Stop-PackageManifest "Manifest output path is a directory: $manifestFullPath"
    }
    if (Test-Path -LiteralPath $manifestFullPath -PathType Leaf) {
        $oldManifest = Get-Item -LiteralPath $manifestFullPath -Force
        if (($oldManifest.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest 'Existing manifest output must not be a reparse point.'
        }
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $members = New-Object 'System.Collections.Generic.List[object]'
    $pendingDirectories = New-Object 'System.Collections.Generic.Stack[string]'
    $pendingDirectories.Push($rootFullPath)

    while ($pendingDirectories.Count -gt 0) {
        $directory = $pendingDirectories.Pop()
        foreach ($entry in (Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifest "Reparse points are not permitted in package members: $($entry.FullName)"
            }

            if ($entry.PSIsContainer) {
                $pendingDirectories.Push($entry.FullName)
                continue
            }

            $relativePath = Get-SafeRelativePackagePath -RootPath $rootFullPath -FullPath $entry.FullName
            if (-not $seen.Add($relativePath)) {
                Stop-PackageManifest "Duplicate package member path under Windows case-insensitive comparison: $relativePath"
            }

            $digest = Get-LockedFileDigest -Path $entry.FullName
            $members.Add([pscustomobject]@{
                path = $relativePath
                size_bytes = [long]$digest.size_bytes
                sha256 = [string]$digest.sha256
            })
        }
    }

    if ($members.Count -eq 0) {
        Stop-PackageManifest 'Package root contains no files.'
    }

    $required = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $required.Add('SharnouEngine.exe') | Out-Null
    foreach ($item in $RequiredMember) {
        if ([string]::IsNullOrWhiteSpace($item)) {
            Stop-PackageManifest 'RequiredMember contains an empty path.'
        }
        $normalized = $item.Replace('\', '/')
        if ($normalized -match '/' -or $normalized -match '[<>:"|?*]' -or $normalized -match '\.\.') {
            Stop-PackageManifest "RequiredMember must be a root-level filename: $item"
        }
        $required.Add($normalized) | Out-Null
    }
    foreach ($requiredName in $required) {
        if (-not $seen.Contains($requiredName)) {
            Stop-PackageManifest "Required package member is missing: $requiredName"
        }
    }

    # Stable ordinal ordering makes the same package bytes produce byte-identical JSON.
    $members.Sort([System.Comparison[object]]{
        param($left, $right)
        $comparison = [string]::Compare(
            [string]$left.path,
            [string]$right.path,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        if ($comparison -ne 0) { return $comparison }
        return [string]::CompareOrdinal([string]$left.path, [string]$right.path)
    })

    $manifest = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        members = @($members.ToArray())
    }
    $json = $manifest | ConvertTo-Json -Depth 8
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json + [Environment]::NewLine)
    $temporaryPath = $manifestFullPath + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    [System.IO.File]::WriteAllBytes($temporaryPath, $bytes)

    # Re-open and parse the staged bytes before publishing them.
    $stagedText = [System.Text.UTF8Encoding]::new($false, $true).GetString([System.IO.File]::ReadAllBytes($temporaryPath))
    $staged = $stagedText | ConvertFrom-Json
    if ($staged.schema -cne 'sharnou-runtime-package/1' -or @($staged.members).Count -ne $members.Count) {
        Stop-PackageManifest 'Staged package manifest failed its structural self-check.'
    }

    if (Test-Path -LiteralPath $manifestFullPath -PathType Leaf) {
        if (-not $Force) {
            Stop-PackageManifest "Manifest appeared during generation; refusing overwrite: $manifestFullPath"
        }
        $backupPath = $manifestFullPath + '.' + [Guid]::NewGuid().ToString('N') + '.bak'
        [System.IO.File]::Replace($temporaryPath, $manifestFullPath, $backupPath)
        if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
            Remove-Item -LiteralPath $backupPath -Force
        }
    }
    else {
        [System.IO.File]::Move($temporaryPath, $manifestFullPath)
    }
    $temporaryPath = ''

    $manifestHash = (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    [long]$totalBytes = 0
    foreach ($member in $members) { $totalBytes += [long]$member.size_bytes }

    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host 'PACKAGE_MANIFEST_SCHEMA=sharnou-runtime-package/1'
    Write-Host "PACKAGE_MANIFEST_PATH=$manifestFullPath"
    Write-Host "PACKAGE_MANIFEST_SHA256=$manifestHash"
    Write-Host "PACKAGE_MANIFEST_MEMBERS=$($members.Count)"
    Write-Host "PACKAGE_MANIFEST_TOTAL_BYTES=$totalBytes"
    Write-Output ($manifest | ConvertTo-Json -Depth 8 -Compress)
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
finally {
    if (-not [string]::IsNullOrWhiteSpace($temporaryPath) -and (Test-Path -LiteralPath $temporaryPath -PathType Leaf)) {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}
