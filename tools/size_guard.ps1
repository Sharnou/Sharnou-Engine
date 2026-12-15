[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..\Build\Package'),
    [string] $ManifestPath = '',
    [long] $LimitBytes = 1073741824,
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Package size guard failed: $Message"
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-RelativePathFromRoot {
    param(
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][string] $FullPath
    )
    $prefix = $RootPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar) +
        [System.IO.Path]::DirectorySeparatorChar
    if (-not $FullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Path escapes the package root: $FullPath"
    }
    return $FullPath.Substring($prefix.Length).Replace([System.IO.Path]::DirectorySeparatorChar, '/')
}

function Assert-NoReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][string] $FullPath
    )
    $relative = Get-RelativePathFromRoot -RootPath $RootPath -FullPath $FullPath
    $currentPath = $RootPath
    $rootItem = Get-Item -LiteralPath $RootPath -Force
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard 'The package root must not be a reparse point.'
    }
    foreach ($segment in ($relative -split '/')) {
        $currentPath = Join-Path $currentPath $segment
        $item = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Reparse points are not permitted in package paths: $relative"
        }
    }
}

try {
    if ($LimitBytes -le 0) {
        Stop-SizeGuard 'LimitBytes must be a positive integer.'
    }

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        Stop-SizeGuard "Package root does not exist: $Root"
    }
    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar
    )
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath = Join-Path $rootFull 'package.manifest.json'
    }
    $manifestFull = [System.IO.Path]::GetFullPath($ManifestPath)
    $manifestRelative = Get-RelativePathFromRoot -RootPath $rootFull -FullPath $manifestFull
    if (-not (Test-Path -LiteralPath $manifestFull -PathType Leaf)) {
        Stop-SizeGuard "Required package manifest is missing: $manifestFull"
    }
    Assert-NoReparsePoint -RootPath $rootFull -FullPath $manifestFull

    $manifestText = [System.IO.File]::ReadAllText($manifestFull, [System.Text.Encoding]::UTF8)
    try {
        $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
    }
    catch {
        Stop-SizeGuard "Package manifest is not valid JSON: $($_.Exception.Message)"
    }
    if ($null -eq $manifest -or $manifest -isnot [pscustomobject]) {
        Stop-SizeGuard 'Package manifest root must be a JSON object.'
    }
    if ([string]$manifest.schema -cne 'sharnou-runtime-package-manifest/1') {
        Stop-SizeGuard 'Unsupported or missing manifest schema; expected sharnou-runtime-package-manifest/1.'
    }
    if ($null -eq $manifest.members -or @($manifest.members).Count -eq 0) {
        Stop-SizeGuard 'Manifest must contain at least one runtime member.'
    }

    $memberMap = @{}
    $manifestMembers = New-Object System.Collections.Generic.List[object]
    $engineExecutableCount = 0
    [long]$totalBytes = 0

    foreach ($member in @($manifest.members)) {
        if ($null -eq $member -or $member -isnot [pscustomobject]) {
            Stop-SizeGuard 'Every manifest member must be a JSON object.'
        }
        foreach ($requiredProperty in @('path', 'bytes', 'sha256', 'role')) {
            if ($null -eq $member.PSObject.Properties[$requiredProperty]) {
                Stop-SizeGuard "Manifest member is missing required property '$requiredProperty'."
            }
        }

        $relative = [string]$member.path
        if ([string]::IsNullOrWhiteSpace($relative) -or
            $relative.Contains('\') -or
            $relative.StartsWith('/') -or
            $relative -match '^[A-Za-z]:' -or
            $relative -match '^[A-Za-z][A-Za-z0-9+\.-]*:' -or
            $relative -match '(^|/)\.\.?(/|$)' -or
            $relative -match '//') {
            Stop-SizeGuard "Unsafe or non-canonical package-relative path: '$relative'."
        }
        $extension = [System.IO.Path]::GetExtension($relative).ToLowerInvariant()
        if ($extension -notin @('.exe', '.dll')) {
            Stop-SizeGuard "Only shipped EXE and DLL members are accepted by this guard: '$relative'."
        }

        $key = $relative.ToLowerInvariant()
        if ($memberMap.ContainsKey($key)) {
            Stop-SizeGuard "Duplicate package member path: '$relative'."
        }

        $fullPath = [System.IO.Path]::GetFullPath(
            [System.IO.Path]::Combine($rootFull, $relative.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        )
        $null = Get-RelativePathFromRoot -RootPath $rootFull -FullPath $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Manifest member is missing: '$relative'."
        }
        Assert-NoReparsePoint -RootPath $rootFull -FullPath $fullPath

        $actualFile = Get-Item -LiteralPath $fullPath -Force
        if ($null -eq $member.bytes -or
            ($member.bytes -isnot [int] -and $member.bytes -isnot [long])) {
            Stop-SizeGuard "Byte count for '$relative' must be a JSON integer."
        }
        [long]$declaredBytes = $member.bytes
        if ($declaredBytes -lt 0 -or $actualFile.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for '$relative': manifest=$declaredBytes actual=$($actualFile.Length)."
        }

        $declaredHash = [string]$member.sha256
        if ($declaredHash -notmatch '^[0-9A-Fa-f]{64}$') {
            Stop-SizeGuard "Invalid SHA-256 value for '$relative'."
        }
        $actualHash = Get-Sha256 -Path $fullPath
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relative'."
        }

        $role = [string]$member.role
        if ($extension -eq '.exe') {
            if ($role -cne 'engine-executable' -or
                [System.IO.Path]::GetFileName($relative) -cne 'SharnouEngine.exe') {
                Stop-SizeGuard "The only accepted executable is SharnouEngine.exe with role engine-executable; rejected '$relative'."
            }
            $engineExecutableCount++
        }
        elseif ($role -cne 'runtime-library') {
            Stop-SizeGuard "DLL member '$relative' must have role runtime-library."
        }

        if ($totalBytes -gt ([long]::MaxValue - $declaredBytes)) {
            Stop-SizeGuard 'Package byte total exceeds the supported integer range.'
        }
        $totalBytes += $declaredBytes
        $memberMap[$key] = $true
        $manifestMembers.Add([pscustomobject]@{
            path = $relative
            role = $role
            bytes = $declaredBytes
            sha256 = $actualHash
        })
    }

    if ($engineExecutableCount -ne 1) {
        Stop-SizeGuard "Manifest must contain exactly one SharnouEngine.exe; found $engineExecutableCount."
    }

    # Prove manifest closure for every executable and DLL found under the package root.
    # This prevents an omitted runtime library from escaping the size calculation.
    $inventory = @(Get-ChildItem -LiteralPath $rootFull -Recurse -Force)
    foreach ($item in $inventory) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Reparse point found in package inventory: $($item.FullName)"
        }
        if ($item.PSIsContainer) { continue }
        $extension = $item.Extension.ToLowerInvariant()
        if ($extension -notin @('.exe', '.dll')) { continue }
        $relative = Get-RelativePathFromRoot -RootPath $rootFull -FullPath $item.FullName
        $key = $relative.ToLowerInvariant()
        if (-not $memberMap.ContainsKey($key)) {
            Stop-SizeGuard "Unmanifested runtime binary found: '$relative'."
        }
    }

    foreach ($entry in $manifestMembers) {
        $fullPath = Join-Path $rootFull ($entry.path.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Manifest closure changed during verification: '$($entry.path)'."
        }
    }

    # A 1 GiB package ceiling is strict: exactly 1 GiB is not below the limit.
    if ($totalBytes -ge $LimitBytes) {
        Stop-SizeGuard ("Runtime binary package is at or above the configured limit: {0} bytes >= {1} bytes." -f $totalBytes, $LimitBytes)
    }

    $manifestHash = Get-Sha256 -Path $manifestFull
    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = 'PASS'
        package_root = $rootFull
        manifest_path = $manifestRelative
        manifest_sha256 = $manifestHash
        limit_bytes = $LimitBytes
        total_runtime_binary_bytes = $totalBytes
        member_count = $manifestMembers.Count
        members = @($manifestMembers.ToArray())
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        if ([System.IO.Path]::GetExtension($ReportPath).ToLowerInvariant() -in @('.exe', '.dll')) {
            Stop-SizeGuard 'The evidence report cannot use an executable or library extension.'
        }
        $reportFull = [System.IO.Path]::GetFullPath($ReportPath)
        $reportDirectory = Split-Path -Parent $reportFull
        if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $reportDirectory -Force
        }
        $json = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText(
            $reportFull,
            $json + [Environment]::NewLine,
            (New-Object System.Text.UTF8Encoding($false))
        )
    }

    Write-Host 'PASS: package manifest and runtime-binary closure verified.'
    Write-Host ("Runtime binary size: {0:N2} MiB ({1} bytes)." -f ($totalBytes / 1MB), $totalBytes)
    Write-Host ("Package limit: {0} bytes; exact-limit packages are rejected." -f $LimitBytes)
    Write-Host ("Manifest SHA-256: {0}" -f $manifestHash)
    Write-Host ("Verified EXE/DLL members: {0}" -f $manifestMembers.Count)
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
