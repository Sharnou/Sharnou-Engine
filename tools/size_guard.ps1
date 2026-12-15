[CmdletBinding()]
param(
    [string] $ManifestPath = (Join-Path $PSScriptRoot '..\Build\Package\runtime-package-manifest.json'),
    [string] $PackageRoot = (Join-Path $PSScriptRoot '..'),
    [long] $LimitBytes = 1GB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CanonicalPath {
    param([Parameter(Mandatory = $true)][string] $Path)
    return [System.IO.Path]::GetFullPath($Path)
}

function Assert-NoReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Root
    )

    $relative = $Path.Substring($Root.Length).TrimStart([char[]]@('\', '/'))
    $current = $Root
    foreach ($segment in ($relative -split '[\\/]')) {
        if ([string]::IsNullOrWhiteSpace($segment)) { continue }
        $current = Join-Path $current $segment
        if (Test-Path -LiteralPath $current) {
            $attributes = [System.IO.File]::GetAttributes($current)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Package member traverses a reparse point: $current"
            }
        }
    }
}

function Invoke-SharnouSizeGuard {
    param(
        [Parameter(Mandatory = $true)][string] $ManifestPath,
        [Parameter(Mandatory = $true)][string] $PackageRoot,
        [Parameter(Mandatory = $true)][long] $LimitBytes
    )

    if ($LimitBytes -le 0) { throw 'Package size limit must be greater than zero.' }
    $root = Get-CanonicalPath -Path $PackageRoot
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw "Package root does not exist or is not a directory: $root"
    }

    $rootAttributes = [System.IO.File]::GetAttributes($root)
    if (($rootAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Package root cannot be a symbolic link or reparse point: $root"
    }

    $manifest = if ([System.IO.Path]::IsPathRooted($ManifestPath)) {
        Get-CanonicalPath -Path $ManifestPath
    } else {
        Get-CanonicalPath -Path (Join-Path $root $ManifestPath)
    }
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
        throw "Runtime package manifest is missing: $manifest"
    }

    $rootPrefixForManifest = $root.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $manifest.StartsWith($rootPrefixForManifest, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Runtime package manifest must be located inside the package root.'
    }
    Assert-NoReparsePoint -Path $manifest -Root $root
    $manifestAttributes = [System.IO.File]::GetAttributes($manifest)
    if (($manifestAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Runtime package manifest cannot be a reparse point.'
    }

    $manifestBytes = [System.IO.File]::ReadAllBytes($manifest)
    if ($manifestBytes.Length -eq 0) { throw 'Runtime package manifest is empty.' }
    try {
        $manifestText = [System.Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)
        $document = $manifestText | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Runtime package manifest is not valid UTF-8 JSON: $($_.Exception.Message)"
    }

    if ($null -eq $document -or $document -is [System.Array]) {
        throw 'Runtime package manifest root must be a JSON object.'
    }
    if ([string]$document.schema -cne 'sharnou-runtime-package/1') {
        throw 'Unsupported runtime package manifest schema.'
    }
    if ([string]::IsNullOrWhiteSpace([string]$document.packageId)) {
        throw 'Runtime package manifest must declare packageId.'
    }
    if ($null -eq $document.files -or $document.files -isnot [System.Array] -or $document.files.Count -eq 0) {
        throw 'Runtime package manifest must contain a non-empty files array.'
    }
    if ($null -eq $document.requiredRuntimeBinaries -or
        $document.requiredRuntimeBinaries -isnot [System.Array] -or
        $document.requiredRuntimeBinaries.Count -eq 0) {
        throw 'Runtime package manifest must declare requiredRuntimeBinaries.'
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $records = [System.Collections.Generic.List[object]]::new()
    $binaryRecords = [System.Collections.Generic.List[object]]::new()
    [long]$binaryTotal = 0

    foreach ($entry in $document.files) {
        if ($null -eq $entry) { throw 'Runtime package manifest contains a null file record.' }
        $relative = [string]$entry.path
        $kind = [string]$entry.kind
        $digest = [string]$entry.sha256
        if ([string]::IsNullOrWhiteSpace($relative)) { throw 'Package member path is missing.' }
        if ([string]::IsNullOrWhiteSpace($kind)) { throw "Package member '$relative' has no kind." }
        if ($kind -cnotin @('executable', 'dynamic-library', 'asset')) {
            throw "Package member '$relative' has unsupported kind '$kind'."
        }
        if ([System.IO.Path]::IsPathRooted($relative) -or $relative -match '^[A-Za-z]:' -or
            $relative -match '(^|[\\/])\.\.([\\/]|$)' -or $relative -match '^[\\/]{2}' -or
            $relative -match '^[A-Za-z][A-Za-z0-9+.-]*:') {
            throw "Package member path is rooted, URI-qualified or traverses outside the package: $relative"
        }

        $normalized = $relative.Replace('\', '/')
        $normalized = $normalized.TrimStart('/')
        if ([string]::IsNullOrWhiteSpace($normalized) -or $normalized -match '(^|/)\.(?:/|$)' -or $normalized.Contains('//')) {
            throw "Package member path is not canonical: $relative"
        }
        $key = $normalized.ToLowerInvariant()
        if (-not $seen.Add($key)) { throw "Duplicate package member path: $normalized" }

        if ($null -eq $entry.bytes -or $null -eq $entry.sha256) {
            throw "Package member '$normalized' must declare bytes and sha256."
        }
        [long]$declaredBytes = 0
        if (-not [long]::TryParse([string]$entry.bytes, [ref]$declaredBytes) -or $declaredBytes -lt 0) {
            throw "Package member '$normalized' has an invalid byte count."
        }
        if ($digest -cnotmatch '^[0-9a-fA-F]{64}$') {
            throw "Package member '$normalized' has an invalid SHA-256 digest."
        }

        $extension = [System.IO.Path]::GetExtension($normalized).ToLowerInvariant()
        if ($kind -eq 'executable' -and $extension -ne '.exe') {
            throw "Executable member '$normalized' must have an .exe extension."
        }
        if ($kind -eq 'dynamic-library' -and $extension -ne '.dll') {
            throw "Dynamic-library member '$normalized' must have a .dll extension."
        }
        if ($kind -eq 'asset' -and $extension -in @('.exe', '.dll')) {
            throw "Binary member '$normalized' cannot be classified as an asset."
        }

        $memberPath = Get-CanonicalPath -Path (Join-Path $root ($normalized.Replace('/', [System.IO.Path]::DirectorySeparatorChar)))
        $rootPrefix = $root.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
        if (-not $memberPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Package member resolves outside package root: $normalized"
        }
        if (-not (Test-Path -LiteralPath $memberPath -PathType Leaf)) {
            throw "Package member is missing: $normalized"
        }
        Assert-NoReparsePoint -Path $memberPath -Root $root

        $item = Get-Item -LiteralPath $memberPath -Force
        if ($item.Length -ne $declaredBytes) {
            throw "Package member byte-count mismatch for '$normalized': manifest=$declaredBytes actual=$($item.Length)."
        }
        $actualHash = (Get-FileHash -LiteralPath $memberPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -cne $digest.ToLowerInvariant()) {
            throw "Package member SHA-256 mismatch for '$normalized'."
        }

        $record = [pscustomobject]@{
            path = $normalized
            kind = $kind
            bytes = [long]$item.Length
            sha256 = $actualHash
        }
        $records.Add($record)
        if ($kind -in @('executable', 'dynamic-library')) {
            if ([long]$item.Length -gt ([long]::MaxValue - $binaryTotal)) {
                throw 'Runtime binary size total exceeds the supported 64-bit range.'
            }
            $binaryTotal += [long]$item.Length
            $binaryRecords.Add($record)
        }
    }

    # The manifest must be closed over every executable and DLL physically present
    # inside the package root. Otherwise an unlisted DLL could evade the 1 GiB total.
    $manifestRuntimePaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($binaryRecord in $binaryRecords) {
        $null = $manifestRuntimePaths.Add([string]$binaryRecord.path)
    }

    $actualRuntimeBinaries = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction Stop |
        Where-Object { $_.Extension -in @('.exe', '.dll') })
    foreach ($actualBinary in $actualRuntimeBinaries) {
        $relativeBinaryPath = $actualBinary.FullName.Substring($root.Length).TrimStart([char[]]@('\\', '/')).Replace('\\', '/')
        Assert-NoReparsePoint -Path $actualBinary.FullName -Root $root
        if (-not $manifestRuntimePaths.Contains($relativeBinaryPath)) {
            throw "Unmanifested runtime binary is present in the package: $relativeBinaryPath"
        }
    }

    $required = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($requiredPath in $document.requiredRuntimeBinaries) {
        $requiredValue = [string]$requiredPath
        if ([string]::IsNullOrWhiteSpace($requiredValue) -or
            [System.IO.Path]::IsPathRooted($requiredValue) -or
            $requiredValue -match '(^|[\\/])\.\.([\\/]|$)') {
            throw "Required runtime binary path is invalid: $requiredValue"
        }
        $requiredNormalized = $requiredValue.Replace('\', '/')
        if (-not $required.Add($requiredNormalized)) {
            throw "Duplicate required runtime binary declaration: $requiredNormalized"
        }
        $requiredRecord = @($binaryRecords | Where-Object { $_.path -ieq $requiredNormalized })
        if ($requiredRecord.Count -ne 1) {
            throw "Required runtime binary is missing or ambiguous: $requiredNormalized"
        }
    }

    $engine = @($binaryRecords | Where-Object {
        $_.kind -eq 'executable' -and [System.IO.Path]::GetFileName($_.path) -ieq 'SharnouEngine.exe'
    })
    if ($engine.Count -ne 1) {
        throw 'The package must contain exactly one executable named SharnouEngine.exe.'
    }
    if (-not $required.Contains($engine[0].path)) {
        throw 'requiredRuntimeBinaries must include SharnouEngine.exe.'
    }

    if ($binaryTotal -gt $LimitBytes) {
        throw "Runtime binaries exceed the package limit: total=$binaryTotal limit=$LimitBytes bytes."
    }

    $manifestHash = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    return [pscustomobject]@{
        schema = 'sharnou-size-guard-report/1'
        outcome = 'PASS'
        packageId = [string]$document.packageId
        manifestPath = $manifest
        manifestSha256 = $manifestHash
        packageRoot = $root
        verifiedFileCount = $records.Count
        runtimeBinaryCount = $binaryRecords.Count
        runtimeBinaries = @($binaryRecords.ToArray())
        runtimeBinaryTotalBytes = $binaryTotal
        limitBytes = $LimitBytes
        remainingBytes = $LimitBytes - $binaryTotal
        equalityAtLimitIsAllowed = $true
    }
}

$result = Invoke-SharnouSizeGuard -ManifestPath $ManifestPath -PackageRoot $PackageRoot -LimitBytes $LimitBytes
$result | ConvertTo-Json -Depth 8 -Compress
