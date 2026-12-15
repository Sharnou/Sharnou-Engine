# Verifies the exact members of a staged Sharnou runtime package.
# The manifest and package contents are validated before the package-size limit is evaluated.
[CmdletBinding()]
param(
    [string] $ManifestPath = (Join-Path $PSScriptRoot '..\Build\Package\package.manifest.json'),
    [long] $MaximumBytes = 1GB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw $Message
}

function Get-RequiredProperty {
    param(
        [Parameter(Mandatory = $true)][object] $Object,
        [Parameter(Mandatory = $true)][string] $Name
    )
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        Stop-SizeGuard "Manifest property '$Name' is required."
    }
    if ($property.Value -is [System.Array]) {
        return ,$property.Value
    }
    return $property.Value
}

function Resolve-PackageMemberPath {
    param(
        [Parameter(Mandatory = $true)][string] $Root,
        [Parameter(Mandatory = $true)][string] $RelativePath
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        Stop-SizeGuard 'Package member path is empty.'
    }

    $normalized = $RelativePath.Replace('\', '/')
    if ($normalized.StartsWith('/') -or
        $normalized -match '^[A-Za-z]:' -or
        $normalized -match '[<>:"|?*]' -or
        $normalized -match '[\x00-\x1F]') {
        Stop-SizeGuard "Package member path is rooted or contains a prohibited character: '$RelativePath'."
    }

    $segments = $normalized.Split('/')
    foreach ($segment in $segments) {
        if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..') {
            Stop-SizeGuard "Package member path contains an empty, current-directory or traversal segment: '$RelativePath'."
        }
        if ($segment.EndsWith(' ') -or $segment.EndsWith('.')) {
            Stop-SizeGuard "Package member path contains a Windows-ambiguous trailing space or period: '$RelativePath'."
        }
        $deviceBase = ($segment.Split('.')[0]).TrimEnd(' ', '.')
        if ($deviceBase -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            Stop-SizeGuard "Package member path contains a reserved Windows device name: '$RelativePath'."
        }
    }

    $relativeWindows = $normalized.Replace('/', [System.IO.Path]::DirectorySeparatorChar)
    $fullPath = [System.IO.Path]::GetFullPath((Join-Path $Root $relativeWindows))
    $rootPrefix = $Root.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Package member resolves outside the package root: '$RelativePath'."
    }

    $cursor = $Root
    foreach ($segment in $segments) {
        $cursor = Join-Path $cursor $segment
        if (Test-Path -LiteralPath $cursor) {
            $entry = Get-Item -LiteralPath $cursor -Force
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-SizeGuard "Package member traverses a reparse point or symbolic link: '$RelativePath'."
            }
        }
    }

    return $fullPath
}

try {
    if ($MaximumBytes -le 0) {
        Stop-SizeGuard 'MaximumBytes must be greater than zero.'
    }

    $resolvedManifest = [System.IO.Path]::GetFullPath($ManifestPath)
    if (-not (Test-Path -LiteralPath $resolvedManifest -PathType Leaf)) {
        Stop-SizeGuard "Package manifest is missing: $resolvedManifest"
    }

    $manifestItem = Get-Item -LiteralPath $resolvedManifest -Force
    if (($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard 'Package manifest must not be a symbolic link or reparse point.'
    }

    $packageRoot = [System.IO.Path]::GetFullPath($manifestItem.DirectoryName)
    $rootItem = Get-Item -LiteralPath $packageRoot -Force
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard 'Package root must not be a symbolic link or reparse point.'
    }

    $manifestText = [System.IO.File]::ReadAllText($resolvedManifest, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($manifestText)) {
        Stop-SizeGuard 'Package manifest is empty.'
    }

    try {
        $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
    } catch {
        Stop-SizeGuard ("Package manifest is not valid JSON: " + $_.Exception.Message)
    }

    if ($null -eq $manifest -or $manifest -isnot [System.Management.Automation.PSCustomObject]) {
        Stop-SizeGuard 'Package manifest root must be a JSON object.'
    }

    $schema = [string](Get-RequiredProperty -Object $manifest -Name 'schema')
    if ($schema -cne 'sharnou-runtime-package-manifest/1') {
        Stop-SizeGuard "Unsupported package manifest schema: '$schema'."
    }

    $requiredMembersValue = Get-RequiredProperty -Object $manifest -Name 'required_runtime_members'
    if ($requiredMembersValue -isnot [System.Array] -or $requiredMembersValue.Count -eq 0) {
        Stop-SizeGuard 'required_runtime_members must be a non-empty JSON array.'
    }

    $filesValue = Get-RequiredProperty -Object $manifest -Name 'files'
    if ($filesValue -isnot [System.Array] -or $filesValue.Count -eq 0) {
        Stop-SizeGuard 'files must be a non-empty JSON array.'
    }

    $declared = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $totalBytes = [long]0
    $verifiedFiles = [System.Collections.Generic.List[object]]::new()

    foreach ($fileRecord in $filesValue) {
        if ($null -eq $fileRecord -or $fileRecord -isnot [System.Management.Automation.PSCustomObject]) {
            Stop-SizeGuard 'Every files entry must be a JSON object.'
        }

        $relativePath = [string](Get-RequiredProperty -Object $fileRecord -Name 'path')
        $declaredSizeValue = Get-RequiredProperty -Object $fileRecord -Name 'size_bytes'
        $declaredHash = [string](Get-RequiredProperty -Object $fileRecord -Name 'sha256')

        if ($declaredSizeValue -is [bool] -or [string]$declaredSizeValue -notmatch '^(0|[1-9][0-9]*)$') {
            Stop-SizeGuard "Invalid non-negative integer size_bytes for '$relativePath'."
        }
        try {
            $declaredSize = [long]::Parse([string]$declaredSizeValue, [Globalization.CultureInfo]::InvariantCulture)
        } catch {
            Stop-SizeGuard "size_bytes is outside the supported integer range for '$relativePath'."
        }
        if ($declaredHash -notmatch '^[0-9A-Fa-f]{64}$') {
            Stop-SizeGuard "Invalid SHA-256 value for '$relativePath'."
        }

        $memberPath = Resolve-PackageMemberPath -Root $packageRoot -RelativePath $relativePath
        $normalizedKey = $relativePath.Replace('\', '/')
        if ($declared.ContainsKey($normalizedKey)) {
            Stop-SizeGuard "Duplicate package member path: '$relativePath'."
        }
        if (-not (Test-Path -LiteralPath $memberPath -PathType Leaf)) {
            Stop-SizeGuard "Manifest-listed package member is missing: '$relativePath'."
        }

        $actualItem = Get-Item -LiteralPath $memberPath -Force
        if ($actualItem.Length -ne $declaredSize) {
            Stop-SizeGuard "Byte-count mismatch for '$relativePath': manifest=$declaredSize actual=$($actualItem.Length)."
        }

        $actualHash = (Get-FileHash -LiteralPath $memberPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relativePath'."
        }

        if ($declaredSize -gt ([long]::MaxValue - $totalBytes)) {
            Stop-SizeGuard 'Package member size total exceeds the supported integer range.'
        }
        $totalBytes += $declaredSize
        $declared.Add($normalizedKey, [pscustomobject]@{
            path = $normalizedKey
            size_bytes = $declaredSize
            sha256 = $actualHash
        })
        $verifiedFiles.Add([pscustomobject]@{
            path = $normalizedKey
            size_bytes = $declaredSize
            sha256 = $actualHash
        })
    }

    $requiredNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($requiredValue in $requiredMembersValue) {
        if ($requiredValue -isnot [string] -or [string]::IsNullOrWhiteSpace($requiredValue)) {
            Stop-SizeGuard 'Every required runtime member must be a non-empty string.'
        }
        $requiredPath = [string]$requiredValue
        $null = Resolve-PackageMemberPath -Root $packageRoot -RelativePath $requiredPath
        if (-not $requiredNames.Add($requiredPath.Replace('\', '/'))) {
            Stop-SizeGuard "Duplicate required runtime member: '$requiredPath'."
        }
    }

    if (-not $requiredNames.Contains('SharnouEngine.exe')) {
        Stop-SizeGuard "required_runtime_members must include 'SharnouEngine.exe'."
    }


    # Enforce package closure: every file below the staging root, other than this
    # manifest, must appear exactly once in the manifest.
    $manifestRelative = $resolvedManifest.Substring($packageRoot.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
    $enumerated = @(Get-ChildItem -LiteralPath $packageRoot -Force -Recurse -ErrorAction Stop)
    $actualPackageFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $enumerated) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package contains a reparse point or symbolic link: '$($entry.FullName)'."
        }
        if ($entry.PSIsContainer) {
            continue
        }
        $entryRelative = $entry.FullName.Substring($packageRoot.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
        if ($entryRelative -eq $manifestRelative) {
            continue
        }
        if (-not $actualPackageFiles.Add($entryRelative)) {
            Stop-SizeGuard "Package contains a duplicate/case-colliding path: '$entryRelative'."
        }
        if (-not $declared.ContainsKey($entryRelative)) {
            Stop-SizeGuard "Package contains an unmanifested file: '$entryRelative'."
        }
    }

    foreach ($declaredPath in $declared.Keys) {
        if (-not $actualPackageFiles.Contains($declaredPath)) {
            Stop-SizeGuard "Manifest member is not present in the package file set: '$declaredPath'."
        }
    }

    foreach ($requiredPath in $requiredNames) {
        if (-not $declared.ContainsKey($requiredPath)) {
            Stop-SizeGuard "Required runtime member is not listed in files: '$requiredPath'."
        }
    }

    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = if ($totalBytes -le $MaximumBytes) { 'PASS' } else { 'FAIL' }
        manifest = $manifestItem.Name
        manifest_sha256 = (Get-FileHash -LiteralPath $resolvedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
        package_root = $packageRoot
        total_bytes = $totalBytes
        maximum_bytes = $MaximumBytes
        member_count = $verifiedFiles.Count
        files = @($verifiedFiles.ToArray())
    }

    if ($totalBytes -gt $MaximumBytes) {
        [Console]::Out.WriteLine(($report | ConvertTo-Json -Depth 8 -Compress))
        Stop-SizeGuard "Package size $totalBytes bytes exceeds the configured limit $MaximumBytes bytes."
    }

    [Console]::Out.WriteLine(($report | ConvertTo-Json -Depth 8 -Compress))
    exit 0
} catch {
    [Console]::Error.WriteLine("SIZE_GUARD_FAIL: $($_.Exception.Message)")
    exit 1
}
