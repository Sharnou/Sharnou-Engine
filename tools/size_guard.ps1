[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $ManifestPath,
    [ValidateRange(1, 9223372036854775807)][long] $LimitBytes = 1GB
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "SIZE_GUARD_REJECTED: $Message"
}

function Assert-NoDuplicateJsonProperties {
    param([System.Text.Json.JsonElement] $Element, [string] $Location)
    if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $names.Add($property.Name)) { Stop-SizeGuard "Duplicate JSON member '$($property.Name)' at $Location." }
            Assert-NoDuplicateJsonProperties -Element $property.Value -Location "$Location.$($property.Name)"
        }
    } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
        $index = 0
        foreach ($item in $Element.EnumerateArray()) {
            Assert-NoDuplicateJsonProperties -Element $item -Location ($Location + '[' + $index + ']')
            $index++
        }
    }
}

function Assert-ExactKeys {
    param([System.Collections.IDictionary] $Object, [string[]] $Allowed, [string] $Context)
    foreach ($key in $Object.Keys) {
        if ($Allowed -cnotcontains [string]$key) { Stop-SizeGuard "Unknown property '$key' in $Context." }
    }
    foreach ($key in $Allowed) {
        if (-not $Object.Contains($key)) { Stop-SizeGuard "Required property '$key' is missing from $Context." }
    }
}

function Assert-SafeRelativeMemberPath {
    param([string] $RelativePath, [string] $PackageRoot)
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { Stop-SizeGuard 'A package member path is empty.' }
    if ($RelativePath.Contains('\') -or $RelativePath.StartsWith('/') -or $RelativePath.Contains(':')) {
        Stop-SizeGuard "Member path is rooted, drive-qualified or non-canonical: '$RelativePath'."
    }
    foreach ($segment in $RelativePath.Split('/')) {
        if ([string]::IsNullOrWhiteSpace($segment) -or $segment -in @('.', '..')) {
            Stop-SizeGuard "Member path contains an empty or traversal segment: '$RelativePath'."
        }
        if ($segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-SizeGuard "Member path contains a Windows-ambiguous segment: '$RelativePath'."
        }
        if ($segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$') {
            Stop-SizeGuard "Member path contains a reserved Windows device name: '$RelativePath'."
        }
    }
    $nativeRelative = $RelativePath.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar)
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $PackageRoot $nativeRelative))
    $prefix = $PackageRoot.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Member path escapes the package root: '$RelativePath'."
    }
    return $candidate
}

function Get-PackageBinaryInventory {
    param([string] $PackageRoot)
    $found = [System.Collections.Generic.List[string]]::new()
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push($PackageRoot)
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($entryPath in [System.IO.Directory]::EnumerateFileSystemEntries($directory)) {
            $entry = Get-Item -LiteralPath $entryPath -Force
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-SizeGuard "Reparse points and symbolic links are not permitted in a runtime package: '$entryPath'."
            }
            if ($entry.PSIsContainer) {
                $pending.Push($entry.FullName)
            } elseif ($entry.Extension -ieq '.exe' -or $entry.Extension -ieq '.dll') {
                $relative = $entry.FullName.Substring($PackageRoot.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
                $found.Add($relative)
            }
        }
    }
    return @($found | Sort-Object -Unique)
}

if ($LimitBytes -le 0) { Stop-SizeGuard 'The package size limit must be greater than zero.' }
try { $manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath) }
catch { Stop-SizeGuard "Manifest path cannot be resolved: $($_.Exception.Message)" }
if (-not (Test-Path -LiteralPath $manifestFullPath -PathType Leaf)) { Stop-SizeGuard "Package manifest is missing: $manifestFullPath" }

$manifestItem = Get-Item -LiteralPath $manifestFullPath -Force
if (($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-SizeGuard 'The package manifest must not be a symbolic link or reparse point.'
}
$packageRoot = [System.IO.Path]::GetDirectoryName($manifestFullPath)
$rootItem = Get-Item -LiteralPath $packageRoot -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-SizeGuard 'The package root must not be a symbolic link or reparse point.'
}
$manifestBytes = [System.IO.File]::ReadAllBytes($manifestFullPath)
if ($manifestBytes.Length -ge 3 -and
    $manifestBytes[0] -eq 0xEF -and
    $manifestBytes[1] -eq 0xBB -and
    $manifestBytes[2] -eq 0xBF) {
    Stop-SizeGuard 'UTF-8 BOM is not permitted in the package manifest.'
}
try {
    $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $rawJson = $strictUtf8.GetString($manifestBytes)
}
catch {
    Stop-SizeGuard "The package manifest is not valid UTF-8: $($_.Exception.Message)"
}
if ([string]::IsNullOrWhiteSpace($rawJson)) { Stop-SizeGuard 'The package manifest is empty.' }

$jsonDocument = $null
try {
    $jsonDocument = [System.Text.Json.JsonDocument]::Parse($rawJson)
    if ($jsonDocument.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        Stop-SizeGuard 'The package manifest root must be a JSON object.'
    }
    Assert-NoDuplicateJsonProperties -Element $jsonDocument.RootElement -Location '$'
} catch {
    if ($_.Exception.Message -like 'SIZE_GUARD_REJECTED:*') { throw }
    Stop-SizeGuard "The package manifest is not valid JSON: $($_.Exception.Message)"
} finally {
    if ($null -ne $jsonDocument) { $jsonDocument.Dispose() }
}

try { $manifest = ConvertFrom-Json -InputObject $rawJson -AsHashtable -ErrorAction Stop }
catch { Stop-SizeGuard "The package manifest could not be decoded: $($_.Exception.Message)" }
if ($manifest -isnot [System.Collections.IDictionary]) { Stop-SizeGuard 'The package manifest root must decode to an object.' }
Assert-ExactKeys -Object $manifest -Allowed @('schema', 'packageId', 'members') -Context 'package manifest'
if ($manifest.schema -cne 'sharnou-runtime-binary-package/1') {
    Stop-SizeGuard "Unsupported package manifest schema '$($manifest.schema)'."
}
if ($manifest.packageId -isnot [string] -or [string]::IsNullOrWhiteSpace($manifest.packageId)) {
    Stop-SizeGuard 'packageId must be a non-empty string.'
}
if ($manifest.members -isnot [System.Array] -and $manifest.members -isnot [System.Collections.IList]) {
    Stop-SizeGuard 'members must be a JSON array.'
}
$members = @($manifest.members)
if ($members.Count -eq 0) { Stop-SizeGuard 'The package manifest contains no executable or DLL members.' }

$memberPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$manifestBinaryPaths = [System.Collections.Generic.List[string]]::new()
$executablePaths = [System.Collections.Generic.List[string]]::new()
$verifiedMembers = [System.Collections.Generic.List[object]]::new()
$totalBytes = [long]0

foreach ($member in $members) {
    if ($member -isnot [System.Collections.IDictionary]) { Stop-SizeGuard 'Every package member must be a JSON object.' }
    Assert-ExactKeys -Object $member -Allowed @('path', 'kind', 'sizeBytes', 'sha256') -Context 'package member'
    if ($member.path -isnot [string]) { Stop-SizeGuard 'Every package member path must be a string.' }
    $relativePath = [string]$member.path
    if (-not $memberPaths.Add($relativePath)) { Stop-SizeGuard "Duplicate package member path: '$relativePath'." }
    $fullPath = Assert-SafeRelativeMemberPath -RelativePath $relativePath -PackageRoot $packageRoot
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { Stop-SizeGuard "A manifest-listed package member is missing: '$relativePath'." }

    $file = Get-Item -LiteralPath $fullPath -Force
    if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard "A manifest-listed member is a symbolic link or reparse point: '$relativePath'."
    }
    $extension = [System.IO.Path]::GetExtension($relativePath)
    if ($member.kind -cne 'exe' -and $member.kind -cne 'dll') {
        Stop-SizeGuard "Unsupported member kind '$($member.kind)' for '$relativePath'."
    }
    if (($member.kind -ceq 'exe' -and $extension -ine '.exe') -or ($member.kind -ceq 'dll' -and $extension -ine '.dll')) {
        Stop-SizeGuard "Member kind and filename extension disagree for '$relativePath'."
    }
    if ($member.sizeBytes -isnot [int] -and $member.sizeBytes -isnot [long]) {
        Stop-SizeGuard "sizeBytes must be an integer for '$relativePath'."
    }
    $declaredSize = [long]$member.sizeBytes
    if ($declaredSize -le 0) { Stop-SizeGuard "Package member size must be positive for '$relativePath'." }
    if ($file.Length -ne $declaredSize) {
        Stop-SizeGuard "Byte length mismatch for '$relativePath': manifest=$declaredSize actual=$($file.Length)."
    }
    if ($member.sha256 -isnot [string] -or [string]$member.sha256 -notmatch '^(?i:[0-9a-f]{64})$') {
        Stop-SizeGuard "sha256 must contain exactly 64 hexadecimal characters for '$relativePath'."
    }
    $actualHash = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -cne ([string]$member.sha256).ToLowerInvariant()) { Stop-SizeGuard "SHA-256 mismatch for '$relativePath'." }
    if ($declaredSize -gt ([long]::MaxValue - $totalBytes)) { Stop-SizeGuard 'Package size total overflowed Int64.' }
    $totalBytes += $declaredSize
    $manifestBinaryPaths.Add($relativePath)
    if ($member.kind -ceq 'exe') { $executablePaths.Add($relativePath) }
    $verifiedMembers.Add([pscustomobject]@{ path = $relativePath; kind = [string]$member.kind; sizeBytes = $declaredSize; sha256 = $actualHash })
}

if ($executablePaths.Count -ne 1 -or $executablePaths[0] -cne 'SharnouEngine.exe') {
    Stop-SizeGuard "The package must contain exactly one canonical executable named 'SharnouEngine.exe' at its root."
}
$actualBinaryPaths = @(Get-PackageBinaryInventory -PackageRoot $packageRoot)
$expectedBinaryPaths = @($manifestBinaryPaths | Sort-Object -Unique)
$lineBreak = [Environment]::NewLine
if (($actualBinaryPaths -join $lineBreak) -cne ($expectedBinaryPaths -join $lineBreak)) {
    $unlisted = @($actualBinaryPaths | Where-Object { $expectedBinaryPaths -notcontains $_ })
    $absent = @($expectedBinaryPaths | Where-Object { $actualBinaryPaths -notcontains $_ })
    Stop-SizeGuard ("Manifest/package binary closure mismatch. Unlisted binaries: [{0}]. Missing inventory entries: [{1}]." -f ($unlisted -join ', '), ($absent -join ', '))
}
if ($totalBytes -ge $LimitBytes) {
    Stop-SizeGuard ("Verified runtime binaries total {0} bytes; the exclusive package limit is {1} bytes." -f $totalBytes, $LimitBytes)
}

[pscustomobject]@{
    schema = 'sharnou-runtime-binary-size-report/1'
    outcome = 'PASS'
    packageId = [string]$manifest.packageId
    manifest = $manifestFullPath
    manifestSha256 = (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    limitBytes = $LimitBytes
    totalBytes = $totalBytes
    memberCount = $verifiedMembers.Count
    members = @($verifiedMembers)
} | ConvertTo-Json -Depth 8
