[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $ManifestPath,
    [Parameter(Mandatory = $true)][string] $PackageRoot,
    [UInt64] $LimitBytes = 1GB,
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "SHARNOU_SIZE_GUARD: $Message"
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-SafePackagePath {
    param(
        [Parameter(Mandatory = $true)][string] $RelativePath,
        [Parameter(Mandatory = $true)][string] $Root
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath) -or $RelativePath -cne $RelativePath.Trim()) {
        Stop-SizeGuard 'A package member path is empty or contains leading/trailing whitespace.'
    }
    if ($RelativePath.IndexOf([char]0) -ge 0 -or $RelativePath.Contains(':') -or
        $RelativePath -match '^[\\/]' -or $RelativePath -match '^[A-Za-z]:' -or
        [System.IO.Path]::IsPathRooted($RelativePath)) {
        Stop-SizeGuard "Rooted, drive-qualified or alternate-stream member paths are forbidden: $RelativePath"
    }

    $segments = @($RelativePath -split '[\\/]')
    if ($segments.Count -eq 0) {
        Stop-SizeGuard "Invalid package member path: $RelativePath"
    }
    foreach ($segment in $segments) {
        if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..' -or
            $segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-SizeGuard "Non-canonical or traversing package member path: $RelativePath"
        }
        if ($segment.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
            Stop-SizeGuard "Invalid character in package member path: $RelativePath"
        }
    }

    $normalized = $segments -join [System.IO.Path]::DirectorySeparatorChar
    $fullPath = [System.IO.Path]::GetFullPath((Join-Path $Root $normalized))
    $rootPrefix = $Root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Package member resolves outside the package root: $RelativePath"
    }

    $current = $Root
    foreach ($segment in $segments) {
        $current = Join-Path $current $segment
        if (-not (Test-Path -LiteralPath $current)) {
            Stop-SizeGuard "Manifest-listed package member is missing: $RelativePath"
        }
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Reparse points and symbolic links are not allowed in package paths: $RelativePath"
        }
    }

    $finalItem = Get-Item -LiteralPath $fullPath -Force
    if ($finalItem.PSIsContainer) {
        Stop-SizeGuard "A package member resolves to a directory, not a file: $RelativePath"
    }
    return $fullPath
}

function Get-PackageFileSet {
    param([Parameter(Mandatory = $true)][string] $Root)

    $files = New-Object 'System.Collections.Generic.List[string]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-SizeGuard "Package contains a reparse point or symbolic link: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
            } else {
                $files.Add($item.FullName)
            }
        }
    }
    return $files.ToArray()
}

if ($LimitBytes -eq 0) {
    Stop-SizeGuard 'LimitBytes must be greater than zero.'
}
if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
    Stop-SizeGuard "Package root does not exist: $PackageRoot"
}
$root = [System.IO.Path]::GetFullPath($PackageRoot)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-SizeGuard 'The package root cannot itself be a reparse point or symbolic link.'
}
$rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar

if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    Stop-SizeGuard "Package manifest is missing: $ManifestPath"
}
$manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath)
if ($manifestFullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Stop-SizeGuard 'The manifest must be outside the package root and must not be counted as a shipped package member.'
}
$manifestItem = Get-Item -LiteralPath $manifestFullPath -Force
if (($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-SizeGuard 'The package manifest cannot be a reparse point or symbolic link.'
}
if ($manifestItem.PSIsContainer) {
    Stop-SizeGuard 'The package manifest path must identify a regular file.'
}
$manifestBytes = [System.IO.File]::ReadAllBytes($manifestFullPath)
if ($manifestBytes.Length -eq 0 -or $manifestBytes.Length -gt 1048576) {
    Stop-SizeGuard 'Manifest must contain between 1 byte and 1 MiB.'
}
if ($manifestBytes.Length -ge 3 -and $manifestBytes[0] -eq 0xEF -and $manifestBytes[1] -eq 0xBB -and $manifestBytes[2] -eq 0xBF) {
    Stop-SizeGuard 'Manifest must be UTF-8 without a byte-order mark.'
}
try {
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $manifestText = $utf8.GetString($manifestBytes)
    $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
} catch {
    Stop-SizeGuard "Manifest is not valid UTF-8 JSON: $($_.Exception.Message)"
}

if ($null -eq $manifest -or $manifest -isnot [pscustomobject]) {
    Stop-SizeGuard 'Manifest root must be a JSON object.'
}
if ([string]$manifest.schema -cne 'sharnou-runtime-package/1') {
    Stop-SizeGuard 'Unsupported package manifest schema; expected sharnou-runtime-package/1.'
}
if ([string]::IsNullOrWhiteSpace([string]$manifest.primaryExecutable)) {
    Stop-SizeGuard 'Manifest must identify primaryExecutable.'
}
$primaryPath = [string]$manifest.primaryExecutable
if ([System.IO.Path]::GetExtension($primaryPath) -ine '.exe') {
    Stop-SizeGuard 'primaryExecutable must identify an .exe file.'
}

$members = @($manifest.members)
if ($members.Count -eq 0) {
    Stop-SizeGuard 'Manifest must list at least the primary executable.'
}

$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$verifiedMembers = New-Object 'System.Collections.Generic.List[object]'
$binaryBytes = [UInt64]0
$dataBytes = [UInt64]0
$packageBytes = [UInt64]0
$primaryFound = $false

foreach ($member in $members) {
    if ($null -eq $member -or $member -isnot [pscustomobject]) {
        Stop-SizeGuard 'Every manifest member must be a JSON object.'
    }

    $relativePath = [string]$member.path
    if ([System.IO.Path]::GetExtension($relativePath) -ieq '.gltfz') {
        Stop-SizeGuard "Transport-only .gltfz files are not permitted in runtime packages: $relativePath"
    }
    $fullPath = Get-SafePackagePath -RelativePath $relativePath -Root $root
    $canonicalPath = ($relativePath -replace '\\', '/')
    if (-not $seen.Add($canonicalPath)) {
        Stop-SizeGuard "Duplicate package member path (case-insensitive): $relativePath"
    }

    if ($member.bytes -isnot [int] -and $member.bytes -isnot [long] -and $member.bytes -isnot [UInt64]) {
        Stop-SizeGuard "Member byte count must be a non-negative integer: $relativePath"
    }
    if ([Int64]$member.bytes -lt 0) {
        Stop-SizeGuard "Member byte count cannot be negative: $relativePath"
    }
    $expectedBytes = [UInt64]$member.bytes

    $expectedHash = [string]$member.sha256
    if ($expectedHash -notmatch '^[0-9A-Fa-f]{64}$') {
        Stop-SizeGuard "Member SHA-256 must contain exactly 64 hexadecimal characters: $relativePath"
    }

    $role = [string]$member.role
    if ($role -notin @('primary-executable', 'runtime-dll', 'runtime-data')) {
        Stop-SizeGuard "Unsupported package member role '$role': $relativePath"
    }

    $memberExtension = [System.IO.Path]::GetExtension($relativePath).ToLowerInvariant()
    $primaryRelative = ($primaryPath -replace '\\', '/')
    switch ($role) {
        'primary-executable' {
            if ($memberExtension -cne '.exe' -or
                -not $canonicalPath.Equals($primaryRelative, [System.StringComparison]::OrdinalIgnoreCase)) {
                Stop-SizeGuard "Only primaryExecutable may have role primary-executable, and it must be an .exe: $relativePath"
            }
        }
        'runtime-dll' {
            if ($memberExtension -cne '.dll') {
                Stop-SizeGuard "A runtime-dll member must use the .dll extension: $relativePath"
            }
        }
        'runtime-data' {
            if ($memberExtension -in @('.exe', '.dll')) {
                Stop-SizeGuard "Executable and DLL files cannot be mislabeled as runtime-data: $relativePath"
            }
        }
    }

    $file = Get-Item -LiteralPath $fullPath -Force
    $actualBytes = [UInt64]$file.Length
    if ($actualBytes -ne $expectedBytes) {
        Stop-SizeGuard "Byte-count mismatch for $relativePath; manifest=$expectedBytes actual=$actualBytes."
    }
    $actualHash = Get-Sha256 -Path $fullPath
    if ($actualHash -cne $expectedHash.ToLowerInvariant()) {
        Stop-SizeGuard "SHA-256 mismatch for package member: $relativePath"
    }

    if ($canonicalPath.Equals(($primaryPath -replace '\\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
        if ($role -cne 'primary-executable' -or [System.IO.Path]::GetExtension($relativePath) -ine '.exe') {
            Stop-SizeGuard 'The primaryExecutable member must have role primary-executable and an .exe extension.'
        }
        $primaryFound = $true
    } elseif ($role -ceq 'primary-executable') {
        Stop-SizeGuard "Only primaryExecutable may have role primary-executable: $relativePath"
    }

    if ([UInt64]::MaxValue - $packageBytes -lt $actualBytes) {
        Stop-SizeGuard 'Total package byte count overflowed UInt64.'
    }
    $packageBytes += $actualBytes
    if ($role -ceq 'runtime-data') {
        if ([UInt64]::MaxValue - $dataBytes -lt $actualBytes) {
            Stop-SizeGuard 'Runtime-data byte count overflowed UInt64.'
        }
        $dataBytes += $actualBytes
    } else {
        if ([UInt64]::MaxValue - $binaryBytes -lt $actualBytes) {
            Stop-SizeGuard 'Runtime binary byte count overflowed UInt64.'
        }
        $binaryBytes += $actualBytes
    }
    $verifiedMembers.Add([pscustomobject]@{
        path = $canonicalPath
        role = $role
        bytes = $actualBytes
        sha256 = $actualHash
    })
}

if (-not $primaryFound) {
    Stop-SizeGuard "The primary executable '$primaryPath' is not present as a verified primary-executable member."
}

# Enforce closed package membership: no unlisted file can silently ship.
$actualFiles = @(Get-PackageFileSet -Root $root)
if ($actualFiles.Count -ne $seen.Count) {
    Stop-SizeGuard "Package file-set closure failed: manifest lists $($seen.Count) members but package contains $($actualFiles.Count) files."
}
foreach ($actualFile in $actualFiles) {
    $relative = $actualFile.Substring($rootPrefix.Length) -replace '\\', '/'
    if (-not $seen.Contains($relative)) {
        Stop-SizeGuard "Unlisted file exists in package root: $relative"
    }
}

if ($binaryBytes -gt $LimitBytes) {
    Stop-SizeGuard "Verified runtime binaries are too large: $binaryBytes bytes exceeds limit $LimitBytes bytes. Runtime-data bytes are reported separately and are not included in the executable/DLL budget."
}

$report = [pscustomobject]@{
    schema = 'sharnou-size-guard-report/2'
    outcome = 'PASS'
    manifest_sha256 = Get-Sha256 -Path $manifestFullPath
    package_root = $root
    primary_executable = ($primaryPath -replace '\\', '/')
    member_count = $verifiedMembers.Count
    binary_member_count = @($verifiedMembers | Where-Object { $_.role -ne 'runtime-data' }).Count
    runtime_data_member_count = @($verifiedMembers | Where-Object { $_.role -eq 'runtime-data' }).Count
    binary_total_bytes = $binaryBytes
    runtime_data_total_bytes = $dataBytes
    package_total_bytes = $packageBytes
    limit_scope = 'primary-executable-and-runtime-dll'
    limit_bytes = $LimitBytes
    members = @($verifiedMembers.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard 'ReportPath must be outside the package root.'
    }
    if ($reportFullPath.Equals($manifestFullPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard 'ReportPath must not overwrite the package manifest.'
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            Stop-SizeGuard 'ReportPath must identify a regular file, not a directory or reparse point.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

Write-Output $json
