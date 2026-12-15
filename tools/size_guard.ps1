[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $ManifestPath,

    [Parameter(Mandatory = $true)]
    [string] $PackageRoot,

    [long] $LimitBytes = 1073741824,

    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Sharnou runtime size guard: $Message"
}

function Test-HasProperty {
    param([object] $Value, [string] $Name)
    return ($null -ne $Value -and $null -ne $Value.PSObject.Properties[$Name])
}

function ConvertTo-CanonicalMemberPath {
    param([object] $Value)

    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) {
        Stop-SizeGuard 'Every manifest member must have a non-empty string path.'
    }

    $path = [string]$Value
    if ($path.Contains('\') -or $path.Contains(':') -or $path.StartsWith('/') -or
        $path -match '^[A-Za-z]:' -or $path -match '^[\\/]{2}') {
        Stop-SizeGuard "Member path is rooted or uses a non-canonical separator: $path"
    }

    $segments = $path.Split('/')
    foreach ($segment in $segments) {
        if ([string]::IsNullOrWhiteSpace($segment) -or $segment -eq '.' -or $segment -eq '..') {
            Stop-SizeGuard "Member path contains an empty, current-directory or traversal segment: $path"
        }
        if ($segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-SizeGuard "Member path contains a Windows-ambiguous segment: $path"
        }
    }

    $extension = [System.IO.Path]::GetExtension($path).ToLowerInvariant()
    if ($extension -notin @('.exe', '.dll')) {
        Stop-SizeGuard "Only shipped .exe and .dll members are counted; rejected: $path"
    }

    return ($segments -join '/')
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string] $Path)

    $attributes = [System.IO.File]::GetAttributes($Path)
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard "Reparse-point members are not accepted: $Path"
    }
}

function Write-GuardReport {
    param(
        [string] $Path,
        [object] $Report
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return }

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $parent = [System.IO.Path]::GetDirectoryName($fullPath)
    if (-not [string]::IsNullOrWhiteSpace($parent)) {
        [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    }

    $json = $Report | ConvertTo-Json -Depth 20
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($fullPath, ($json + [Environment]::NewLine), $utf8)
}

if ($LimitBytes -le 0) {
    Stop-SizeGuard 'LimitBytes must be greater than zero.'
}

$root = [System.IO.Path]::GetFullPath($PackageRoot)
if (-not [System.IO.Directory]::Exists($root)) {
    Stop-SizeGuard "Package root does not exist: $root"
}
Assert-NoReparsePoint -Path $root

$manifest = [System.IO.Path]::GetFullPath($ManifestPath)
if (-not [System.IO.File]::Exists($manifest)) {
    Stop-SizeGuard "Package manifest does not exist: $manifest"
}
Assert-NoReparsePoint -Path $manifest

try {
    $manifestText = [System.IO.File]::ReadAllText($manifest, [System.Text.Encoding]::UTF8)
    $document = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
} catch {
    Stop-SizeGuard ("Package manifest is not valid JSON: {0}" -f $_.Exception.Message)
}

if ($document -is [System.Array] -or $null -eq $document -or
    -not (Test-HasProperty -Value $document -Name 'schema')) {
    Stop-SizeGuard 'Package manifest root must be a JSON object with a schema field.'
}
if ([string]$document.schema -cne 'sharnou-runtime-binary-package/1') {
    Stop-SizeGuard "Unsupported package manifest schema: $($document.schema)"
}
if (-not (Test-HasProperty -Value $document -Name 'members')) {
    Stop-SizeGuard 'Package manifest is missing its members array.'
}

$members = @($document.members)
if ($members.Count -eq 0) {
    Stop-SizeGuard 'Package manifest members array must not be empty.'
}

$seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$verifiedMembers = [System.Collections.Generic.List[object]]::new()
$totalBytes = [long]0
$engineExecutableCount = 0

foreach ($member in $members) {
    if ($null -eq $member -or $member -is [System.Array] -or
        -not (Test-HasProperty -Value $member -Name 'path') -or
        -not (Test-HasProperty -Value $member -Name 'size_bytes') -or
        -not (Test-HasProperty -Value $member -Name 'sha256')) {
        Stop-SizeGuard 'Each member must be an object containing path, size_bytes and sha256.'
    }

    $relativePath = ConvertTo-CanonicalMemberPath -Value $member.path
    if (-not $seenPaths.Add($relativePath)) {
        Stop-SizeGuard "Duplicate package member path: $relativePath"
    }

    $sizeText = [string]$member.size_bytes
    $declaredSize = [long]0
    if ($member.size_bytes -is [bool] -or $member.size_bytes -is [double] -or
        $member.size_bytes -is [decimal] -or $member.size_bytes -is [string] -or
        $sizeText -notmatch '^[0-9]+$' -or
        -not ([long]::TryParse($sizeText, [ref]$declaredSize)) -or $declaredSize -lt 0) {
    }

    $expectedHash = [string]$member.sha256
    if ($expectedHash -notmatch '^[0-9A-Fa-f]{64}$') {
        Stop-SizeGuard "Invalid SHA-256 value for member: $relativePath"
    }

    $target = [System.IO.Path]::GetFullPath((Join-Path $root ($relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))))
    $rootPrefix = $root.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $target.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Member resolves outside the package root: $relativePath"
    }

    $segments = $relativePath.Split('/')
    $currentPath = $root
    for ($index = 0; $index -lt $segments.Length; $index++) {
        $currentPath = Join-Path $currentPath $segments[$index]
        if (-not (Test-Path -LiteralPath $currentPath)) {
            Stop-SizeGuard "Package member is missing: $relativePath"
        }
        Assert-NoReparsePoint -Path $currentPath
        if ($index -lt ($segments.Length - 1) -and
            -not [System.IO.Directory]::Exists($currentPath)) {
            Stop-SizeGuard "A parent path segment is not a directory: $relativePath"
        }
    }

    if (-not [System.IO.File]::Exists($target)) {
        Stop-SizeGuard "Package member is not a regular file: $relativePath"
    }

    $actualFile = [System.IO.FileInfo]::new($target)
    $actualSize = [long]$actualFile.Length
    if ($actualSize -ne $declaredSize) {
        Stop-SizeGuard "Byte-count mismatch for $relativePath: manifest=$declaredSize actual=$actualSize"
    }

    $actualHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $expectedHash.ToLowerInvariant()) {
        Stop-SizeGuard "SHA-256 mismatch for package member: $relativePath"
    }

    if ($totalBytes -gt ([long]::MaxValue - $actualSize)) {
        Stop-SizeGuard 'Total package byte count overflows Int64.'
    }
    $totalBytes += $actualSize

    if ([System.IO.Path]::GetFileName($relativePath) -ieq 'SharnouEngine.exe') {
        $engineExecutableCount++
    }

    $verifiedMembers.Add([pscustomobject]@{
        path = $relativePath
        size_bytes = $actualSize
        sha256 = $actualHash
    })
}

if ($engineExecutableCount -ne 1) {
    Stop-SizeGuard "Package must contain exactly one SharnouEngine.exe; found $engineExecutableCount."
}

$manifestHash = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
$report = [pscustomobject]@{
    schema = 'sharnou-size-guard-report/1'
    outcome = 'PASS'
    manifest_sha256 = $manifestHash
    member_count = $verifiedMembers.Count
    members = $verifiedMembers.ToArray()
    total_bytes = $totalBytes
    limit_bytes = $LimitBytes
    limit_policy = 'total_bytes <= limit_bytes'
}

if ($totalBytes -gt $LimitBytes) {
    Stop-SizeGuard "Verified runtime binaries total $totalBytes bytes, exceeding the $LimitBytes-byte limit."
}

Write-GuardReport -Path $ReportPath -Report $report
Write-Host ('Verified runtime binaries: {0} member(s)' -f $verifiedMembers.Count)
Write-Host ('Runtime binary size: {0:N2} MiB ({1} bytes)' -f ($totalBytes / 1MB), $totalBytes)
Write-Host ('Package limit: {0:N2} MiB ({1} bytes)' -f ($LimitBytes / 1MB), $LimitBytes)
Write-Host ('Manifest SHA-256: {0}' -f $manifestHash)
Write-Host 'PASS: Sharnou runtime binary package size and member integrity verified.'
 -or
        -not [long]::TryParse($sizeText, [ref]$declaredSize) -or $declaredSize -lt 0) {
        Stop-SizeGuard "Invalid non-negative integer size_bytes for member: $relativePath"
    }

    $expectedHash = [string]$member.sha256
    if ($expectedHash -notmatch '^[0-9A-Fa-f]{64}$') {
        Stop-SizeGuard "Invalid SHA-256 value for member: $relativePath"
    }

    $target = [System.IO.Path]::GetFullPath((Join-Path $root ($relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))))
    $rootPrefix = $root.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $target.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Member resolves outside the package root: $relativePath"
    }

    $segments = $relativePath.Split('/')
    $currentPath = $root
    for ($index = 0; $index -lt $segments.Length; $index++) {
        $currentPath = Join-Path $currentPath $segments[$index]
        if (-not (Test-Path -LiteralPath $currentPath)) {
            Stop-SizeGuard "Package member is missing: $relativePath"
        }
        Assert-NoReparsePoint -Path $currentPath
        if ($index -lt ($segments.Length - 1) -and
            -not [System.IO.Directory]::Exists($currentPath)) {
            Stop-SizeGuard "A parent path segment is not a directory: $relativePath"
        }
    }

    if (-not [System.IO.File]::Exists($target)) {
        Stop-SizeGuard "Package member is not a regular file: $relativePath"
    }

    $actualFile = [System.IO.FileInfo]::new($target)
    $actualSize = [long]$actualFile.Length
    if ($actualSize -ne $declaredSize) {
        Stop-SizeGuard "Byte-count mismatch for $relativePath: manifest=$declaredSize actual=$actualSize"
    }

    $actualHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne $expectedHash.ToLowerInvariant()) {
        Stop-SizeGuard "SHA-256 mismatch for package member: $relativePath"
    }

    if ($totalBytes -gt ([long]::MaxValue - $actualSize)) {
        Stop-SizeGuard 'Total package byte count overflows Int64.'
    }
    $totalBytes += $actualSize

    if ([System.IO.Path]::GetFileName($relativePath) -ieq 'SharnouEngine.exe') {
        $engineExecutableCount++
    }

    $verifiedMembers.Add([pscustomobject]@{
        path = $relativePath
        size_bytes = $actualSize
        sha256 = $actualHash
    })
}

if ($engineExecutableCount -ne 1) {
    Stop-SizeGuard "Package must contain exactly one SharnouEngine.exe; found $engineExecutableCount."
}

$manifestHash = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
$report = [pscustomobject]@{
    schema = 'sharnou-size-guard-report/1'
    outcome = 'PASS'
    manifest_sha256 = $manifestHash
    member_count = $verifiedMembers.Count
    members = $verifiedMembers.ToArray()
    total_bytes = $totalBytes
    limit_bytes = $LimitBytes
    limit_policy = 'total_bytes <= limit_bytes'
}

if ($totalBytes -gt $LimitBytes) {
    Stop-SizeGuard "Verified runtime binaries total $totalBytes bytes, exceeding the $LimitBytes-byte limit."
}

Write-GuardReport -Path $ReportPath -Report $report
Write-Host ('Verified runtime binaries: {0} member(s)' -f $verifiedMembers.Count)
Write-Host ('Runtime binary size: {0:N2} MiB ({1} bytes)' -f ($totalBytes / 1MB), $totalBytes)
Write-Host ('Package limit: {0:N2} MiB ({1} bytes)' -f ($LimitBytes / 1MB), $LimitBytes)
Write-Host ('Manifest SHA-256: {0}' -f $manifestHash)
Write-Host 'PASS: Sharnou runtime binary package size and member integrity verified.'
