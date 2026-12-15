[CmdletBinding()]
param(
    [string] $PackageRoot = '',
    [string] $ManifestPath = '',
    [long] $LimitBytes = 1073741824,
    [ValidateRange(1, 100000)]
    [int] $MaximumMembers = 100000,
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SizeGuardMaximumManifestBytes = 16MB
$script:SizeGuardMaximumMembers = $MaximumMembers
$script:SizeGuardMaximumJsonDepth = 64
$script:SizeGuardMaximumPathLength = 1024
$script:SizeGuardMaximumPathSegments = 64
$script:SizeGuardMaximumPathSegmentLength = 255

function Stop-SizeGuard {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Package size guard failed: $Message"
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-PackageRelativePath {
    param(
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][string] $FullPath
    )
    $prefix = $RootPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar) +
        [System.IO.Path]::DirectorySeparatorChar
    if (-not $FullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard "Package path escapes the package root: $FullPath"
    }
    return $FullPath.Substring($prefix.Length).Replace([System.IO.Path]::DirectorySeparatorChar, '/')
}

function Assert-NoReparsePoint {
    param(
        [Parameter(Mandatory = $true)][string] $RootPath,
        [Parameter(Mandatory = $true)][string] $FullPath
    )
    $relative = Get-PackageRelativePath -RootPath $RootPath -FullPath $FullPath
    $rootItem = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard 'Package root must not be a reparse point.'
    }

    $currentPath = $RootPath
    foreach ($segment in ($relative -split '/')) {
        $currentPath = Join-Path $currentPath $segment
        $item = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package path contains a reparse point: $relative"
        }
    }
}

function Assert-SafeRelativePath {
    param([Parameter(Mandatory = $true)][string] $RelativePath)

    if ($RelativePath.Length -gt $script:SizeGuardMaximumPathLength) {
        Stop-SizeGuard "Package path exceeds maximum path length $($script:SizeGuardMaximumPathLength)."
    }
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or
        $RelativePath.Contains('\') -or
        $RelativePath.StartsWith('/') -or
        $RelativePath -match '^[A-Za-z]:' -or
        $RelativePath -match '^[A-Za-z][A-Za-z0-9+\.-]*:' -or
        $RelativePath -match '(^|/)\.\.?(/|$)' -or
        $RelativePath -match '//' -or
        $RelativePath -match '[<>:"|?*\x00-\x1F]') {
        Stop-SizeGuard "Unsafe package path traversal or invalid relative path: '$RelativePath'."
    }

    $segments = @($RelativePath -split '/')
    if ($segments.Count -gt $script:SizeGuardMaximumPathSegments) {
        Stop-SizeGuard "Package path exceeds maximum segment depth $($script:SizeGuardMaximumPathSegments)."
    }
    foreach ($segment in $segments) {
        if ($segment.Length -gt $script:SizeGuardMaximumPathSegmentLength) {
            Stop-SizeGuard "Package path segment exceeds $($script:SizeGuardMaximumPathSegmentLength) characters."
        }
        if ($segment.Length -eq 0 -or $segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-SizeGuard "Unsafe package path segment in '$RelativePath'."
        }
        $deviceStem = ($segment -split '\.')[0]
        if ($deviceStem -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            Stop-SizeGuard "Reserved Windows device name in package path '$RelativePath'."
        }
    }
}


# ConvertFrom-Json in Windows PowerShell 5.1 does not provide a reliable
# duplicate-object-member rejection contract. This bounded lexical walk checks
# duplicate keys at every object depth; ConvertFrom-Json remains the syntax parser.
$script:SizeGuardJsonText = ''
$script:SizeGuardJsonIndex = 0

function Skip-SizeGuardJsonWhitespace {
    while ($script:SizeGuardJsonIndex -lt $script:SizeGuardJsonText.Length) {
        $c = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
        if ($c -ne ' ' -and $c -ne [char]9 -and $c -ne [char]13 -and $c -ne [char]10) { break }
        $script:SizeGuardJsonIndex++
    }
}

function Read-SizeGuardJsonString {
    $start = $script:SizeGuardJsonIndex
    if ($start -ge $script:SizeGuardJsonText.Length -or $script:SizeGuardJsonText[$start] -ne '"') {
        Stop-SizeGuard 'Malformed JSON string while checking duplicate object members.'
    }
    $script:SizeGuardJsonIndex++
    while ($script:SizeGuardJsonIndex -lt $script:SizeGuardJsonText.Length) {
        $c = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
        if ($c -eq '"') {
            $script:SizeGuardJsonIndex++
            $tokenLength = $script:SizeGuardJsonIndex - $start
            $token = $script:SizeGuardJsonText.Substring($start, $tokenLength)
            try {
                return [string](ConvertFrom-Json -InputObject $token -ErrorAction Stop)
            }
            catch {
                Stop-SizeGuard "Malformed JSON string while checking object member names: $($_.Exception.Message)"
            }
        }
        if ($c -eq '\') {
            $script:SizeGuardJsonIndex += 2
        }
        else {
            $script:SizeGuardJsonIndex++
        }
    }
    Stop-SizeGuard 'Unterminated JSON string while checking duplicate object members.'
}

function Read-SizeGuardJsonValue {
    param([int] $Depth = 0)

    if ($Depth -gt $script:SizeGuardMaximumJsonDepth) {
        Stop-SizeGuard "Package manifest JSON nesting exceeds maximum depth $($script:SizeGuardMaximumJsonDepth)."
    }
    Skip-SizeGuardJsonWhitespace
    if ($script:SizeGuardJsonIndex -ge $script:SizeGuardJsonText.Length) {
        Stop-SizeGuard 'Unexpected end of JSON while checking duplicate object members.'
    }

    $c = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
    if ($c -eq '"') {
        $null = Read-SizeGuardJsonString
        return
    }

    if ($c -eq '{') {
        $script:SizeGuardJsonIndex++
        Skip-SizeGuardJsonWhitespace
        $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        if ($script:SizeGuardJsonIndex -lt $script:SizeGuardJsonText.Length -and
            $script:SizeGuardJsonText[$script:SizeGuardJsonIndex] -eq '}') {
            $script:SizeGuardJsonIndex++
            return
        }
        while ($true) {
            Skip-SizeGuardJsonWhitespace
            $key = Read-SizeGuardJsonString
            if (-not $keys.Add($key)) {
                Stop-SizeGuard "Duplicate JSON object member name: '$key'."
            }
            Skip-SizeGuardJsonWhitespace
            if ($script:SizeGuardJsonIndex -ge $script:SizeGuardJsonText.Length -or
                $script:SizeGuardJsonText[$script:SizeGuardJsonIndex] -ne ':') {
                Stop-SizeGuard 'Malformed JSON object while checking duplicate member names.'
            }
            $script:SizeGuardJsonIndex++
            Read-SizeGuardJsonValue -Depth ($Depth + 1)
            Skip-SizeGuardJsonWhitespace
            if ($script:SizeGuardJsonIndex -ge $script:SizeGuardJsonText.Length) {
                Stop-SizeGuard 'Unterminated JSON object while checking duplicate member names.'
            }
            $separator = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
            if ($separator -eq ',') {
                $script:SizeGuardJsonIndex++
                continue
            }
            if ($separator -eq '}') {
                $script:SizeGuardJsonIndex++
                break
            }
            Stop-SizeGuard 'Malformed JSON object separator.'
        }
        return
    }

    if ($c -eq '[') {
        $script:SizeGuardJsonIndex++
        Skip-SizeGuardJsonWhitespace
        if ($script:SizeGuardJsonIndex -lt $script:SizeGuardJsonText.Length -and
            $script:SizeGuardJsonText[$script:SizeGuardJsonIndex] -eq ']') {
            $script:SizeGuardJsonIndex++
            return
        }
        while ($true) {
            Read-SizeGuardJsonValue -Depth ($Depth + 1)
            Skip-SizeGuardJsonWhitespace
            if ($script:SizeGuardJsonIndex -ge $script:SizeGuardJsonText.Length) {
                Stop-SizeGuard 'Unterminated JSON array while checking duplicate member names.'
            }
            $separator = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
            if ($separator -eq ',') {
                $script:SizeGuardJsonIndex++
                continue
            }
            if ($separator -eq ']') {
                $script:SizeGuardJsonIndex++
                break
            }
            Stop-SizeGuard 'Malformed JSON array separator.'
        }
        return
    }

    # Scalars are delimited by JSON structural characters or whitespace.
    $scalarStart = $script:SizeGuardJsonIndex
    while ($script:SizeGuardJsonIndex -lt $script:SizeGuardJsonText.Length) {
        $c = $script:SizeGuardJsonText[$script:SizeGuardJsonIndex]
        if ($c -eq ',' -or $c -eq ']' -or $c -eq '}' -or
            $c -eq ' ' -or $c -eq [char]9 -or $c -eq [char]13 -or $c -eq [char]10) {
            break
        }
        $script:SizeGuardJsonIndex++
    }
    if ($script:SizeGuardJsonIndex -eq $scalarStart) {
        Stop-SizeGuard 'Invalid JSON scalar while checking duplicate member names.'
    }
}

function Assert-NoDuplicateJsonObjectMembers {
    param([Parameter(Mandatory = $true)][string] $JsonText)
    $script:SizeGuardJsonText = $JsonText
    $script:SizeGuardJsonIndex = 0
    Read-SizeGuardJsonValue -Depth 0
    Skip-SizeGuardJsonWhitespace
    if ($script:SizeGuardJsonIndex -ne $script:SizeGuardJsonText.Length) {
        Stop-SizeGuard 'Trailing data after JSON root value.'
    }
    $script:SizeGuardJsonText = ''
    $script:SizeGuardJsonIndex = 0
}

try {
    $scriptRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
    $repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $scriptRoot '..'))
    if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
        $PackageRoot = Join-Path $repositoryRoot 'Build\Package'
    }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath = Join-Path $repositoryRoot 'Build\PackageManifest.json'
    }
    if ([string]::IsNullOrWhiteSpace($ReportPath)) {
        $ReportPath = Join-Path $repositoryRoot 'Build\Evidence\SizeGuardReport.json'
    }

    if ($LimitBytes -le 0) {
        Stop-SizeGuard 'LimitBytes must be a positive integer.'
    }

    if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
        Stop-SizeGuard "Package root is missing: $PackageRoot"
    }
    $rootPath = [System.IO.Path]::GetFullPath($PackageRoot).TrimEnd(
        [System.IO.Path]::DirectorySeparatorChar
    )
    $manifestFullPath = [System.IO.Path]::GetFullPath($ManifestPath)
    $manifestLeaf = $rootPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar) +
        [System.IO.Path]::DirectorySeparatorChar
    if ($manifestFullPath.StartsWith($manifestLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-SizeGuard 'Package manifest must be stored outside the package root.'
    }
    if (-not (Test-Path -LiteralPath $manifestFullPath -PathType Leaf)) {
        Stop-SizeGuard "Package manifest is missing: $manifestFullPath"
    }

    $manifestInfo = Get-Item -LiteralPath $manifestFullPath -Force
    if (($manifestInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-SizeGuard 'Package manifest must not be a reparse point.'
    }
    if ($manifestInfo.Length -eq 0) {
        Stop-SizeGuard 'Package manifest is empty.'
    }
    if ($manifestInfo.Length -gt $script:SizeGuardMaximumManifestBytes) {
        Stop-SizeGuard "Package manifest exceeds maximum size $($script:SizeGuardMaximumManifestBytes) bytes."
    }

    $manifestBytes = [System.IO.File]::ReadAllBytes($manifestFullPath)
    if ($manifestBytes.Length -ge 3 -and
        $manifestBytes[0] -eq 0xEF -and $manifestBytes[1] -eq 0xBB -and $manifestBytes[2] -eq 0xBF) {
        Stop-SizeGuard 'Package manifest must be UTF-8 without a byte-order mark (BOM).'
    }
    try {
        $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
        $manifestText = $strictUtf8.GetString($manifestBytes)
    }
    catch {
        Stop-SizeGuard "Package manifest is not valid UTF-8: $($_.Exception.Message)"
    }

    Assert-NoDuplicateJsonObjectMembers -JsonText $manifestText
    try {
        $manifest = ConvertFrom-Json -InputObject $manifestText -ErrorAction Stop
    }
    catch {
        Stop-SizeGuard "Package manifest is malformed JSON: $($_.Exception.Message)"
    }
    if ($null -eq $manifest -or $manifest -isnot [pscustomobject]) {
        Stop-SizeGuard 'Package manifest root must be a JSON object.'
    }
    $topLevelNames = @($manifest.PSObject.Properties | ForEach-Object { $_.Name })
    if (($topLevelNames -cnotcontains 'schema') -or ($topLevelNames -cnotcontains 'members')) {
        Stop-SizeGuard 'Package manifest must contain exact-case schema and members properties.'
    }
    $unexpectedTopLevel = @($topLevelNames | Where-Object { $_ -cnotin @('schema', 'members') })
    if ($unexpectedTopLevel.Count -gt 0) {
        Stop-SizeGuard 'Package manifest contains unsupported top-level properties.'
    }

    $schemaProperty = @($manifest.PSObject.Properties | Where-Object { $_.Name -ceq 'schema' })[0]
    if ($schemaProperty.Value -isnot [string] -or
        $schemaProperty.Value -cne 'sharnou-runtime-package/1') {
        Stop-SizeGuard 'Unsupported package manifest schema; expected sharnou-runtime-package/1.'
    }

    $membersProperty = @($manifest.PSObject.Properties | Where-Object { $_.Name -ceq 'members' })[0]
    $manifestMembers = $membersProperty.Value
    if ($manifestMembers -isnot [System.Array]) {
        Stop-SizeGuard 'Package manifest members property must be a JSON array.'
    }
    if ($manifestMembers.Count -eq 0) {
        Stop-SizeGuard 'Package manifest has no members.'
    }
    if ($manifestMembers.Count -gt $script:SizeGuardMaximumMembers) {
        Stop-SizeGuard "Package manifest exceeds maximum member count $($script:SizeGuardMaximumMembers)."
    }

    $memberMap = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $verifiedMembers = New-Object System.Collections.Generic.List[object]
    [long]$totalBytes = 0
    $engineExecutableCount = 0

    foreach ($member in $manifestMembers) {
        if ($null -eq $member -or $member -isnot [pscustomobject]) {
            Stop-SizeGuard 'Each package member must be a JSON object.'
        }
        $propertyNames = @($member.PSObject.Properties | ForEach-Object { $_.Name })
        foreach ($requiredName in @('path', 'size_bytes', 'sha256')) {
            if ($propertyNames -cnotcontains $requiredName) {
                Stop-SizeGuard "Package member is missing exact-case '$requiredName'."
            }
        }
        $unexpectedMemberProperties = @($propertyNames | Where-Object { $_ -cnotin @('path', 'size_bytes', 'sha256') })
        if ($unexpectedMemberProperties.Count -gt 0) {
            Stop-SizeGuard 'Package member contains unsupported properties.'
        }

        $pathProperty = @($member.PSObject.Properties | Where-Object { $_.Name -ceq 'path' })[0]
        if ($pathProperty.Value -isnot [string]) {
            Stop-SizeGuard 'Package member path must be a JSON string.'
        }
        $relativePath = $pathProperty.Value
        Assert-SafeRelativePath -RelativePath $relativePath
        if ($memberMap.ContainsKey($relativePath)) {
            Stop-SizeGuard "Duplicate package member path: '$relativePath'."
        }

        $sizeProperty = @($member.PSObject.Properties | Where-Object { $_.Name -ceq 'size_bytes' })[0]
        if ($null -eq $sizeProperty.Value -or
            ($sizeProperty.Value -isnot [int] -and $sizeProperty.Value -isnot [long])) {
            Stop-SizeGuard "Byte count for '$relativePath' must be a JSON integer."
        }
        [long]$declaredBytes = $sizeProperty.Value
        if ($declaredBytes -lt 0) {
            Stop-SizeGuard "Byte count for '$relativePath' cannot be negative."
        }
        $hashProperty = @($member.PSObject.Properties | Where-Object { $_.Name -ceq 'sha256' })[0]
        if ($hashProperty.Value -isnot [string]) {
            Stop-SizeGuard "SHA-256 value for '$relativePath' must be a JSON string."
        }
        $declaredHash = $hashProperty.Value
        if ($declaredHash -notmatch '^[0-9A-Fa-f]{64} [System.IO.Path]::GetFullPath(
            [System.IO.Path]::Combine($rootPath, $relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        )
        $null = Get-PackageRelativePath -RootPath $rootPath -FullPath $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Package member is missing: '$relativePath'."
        }
        Assert-NoReparsePoint -RootPath $rootPath -FullPath $fullPath

        $fileInfo = Get-Item -LiteralPath $fullPath -Force
        if ($fileInfo.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for '$relativePath': manifest=$declaredBytes actual=$($fileInfo.Length)."
        }
        $actualHash = Get-Sha256 -Path $fullPath
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relativePath'."
        }

        if ([System.IO.Path]::GetFileName($relativePath) -ceq 'SharnouEngine.exe') {
            $engineExecutableCount++
        }
        if ($totalBytes -gt ([long]::MaxValue - $declaredBytes)) {
            Stop-SizeGuard 'Runtime package size exceeds the supported integer range.'
        }
        $totalBytes += $declaredBytes
        $memberMap.Add($relativePath, [pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
        $verifiedMembers.Add([pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
    }

    if ($engineExecutableCount -ne 1) {
        Stop-SizeGuard "Required SharnouEngine.exe member is missing or duplicated; count=$engineExecutableCount."
    }

    # The manifest must describe the complete package file set, not just native binaries.
    # Bound inventory memory before retaining file metadata for closure reconciliation.
    $inventory = New-Object System.Collections.Generic.List[object]
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force | ForEach-Object {
        if ($inventory.Count -ge $script:SizeGuardMaximumMembers) {
            Stop-SizeGuard "Package inventory exceeds maximum member count $($script:SizeGuardMaximumMembers)."
        }
        $inventory.Add($_)
    }
    foreach ($item in $inventory) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package contains a reparse point: $($item.FullName)"
        }
        if ($item.PSIsContainer) { continue }
        $relativePath = Get-PackageRelativePath -RootPath $rootPath -FullPath $item.FullName
        if (-not $memberMap.ContainsKey($relativePath)) {
            Stop-SizeGuard "Unmanifested package file: '$relativePath'."
        }
    }
    $inventoryFiles = @($inventory | Where-Object { -not $_.PSIsContainer })
    if ($inventoryFiles.Count -ne $memberMap.Count) {
        Stop-SizeGuard "Package manifest closure mismatch: manifest=$($memberMap.Count) inventory=$($inventoryFiles.Count)."
    }

    # The configured size limit is inclusive: exactly the limit is accepted.
    if ($totalBytes -gt $LimitBytes) {
        Stop-SizeGuard ("Runtime package size {0} bytes exceeds limit {1} bytes." -f $totalBytes, $LimitBytes)
    }

    $manifestHash = Get-Sha256 -Path $manifestFullPath
    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = 'PASS'
        package_root = $rootPath
        manifest_path = $manifestFullPath
        manifest_sha256 = $manifestHash
        limit_bytes = $LimitBytes
        total_bytes = $totalBytes
        member_count = $verifiedMembers.Count
        members = @($verifiedMembers.ToArray())
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
        if ([System.StringComparer]::OrdinalIgnoreCase.Equals($reportFullPath, $manifestFullPath)) {
            Stop-SizeGuard 'The size report path must not overwrite the package manifest.'
        }
        if ($reportFullPath.StartsWith($manifestLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-SizeGuard 'The size report must be written outside the package root.'
        }
        $reportParent = Split-Path -Parent $reportFullPath
        if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $reportParent -Force
        }
        $reportJson = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText(
            $reportFullPath,
            $reportJson + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    Write-Host 'SIZE_GUARD_RESULT=PASS'
    Write-Host ("PACKAGE_SIZE_BYTES={0}" -f $totalBytes)
    Write-Host ("PACKAGE_LIMIT_BYTES={0}" -f $LimitBytes)
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $verifiedMembers.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f $manifestHash)
    exit 0
}
catch {
    # Emit one unwrapped diagnostic line so CI and callers can match stable reason text.
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("SIZE_GUARD_ERROR=$message")
    exit 1
}
) {
            Stop-SizeGuard "Invalid SHA-256 value for '$relativePath'."
        }

        $fullPath = [System.IO.Path]::GetFullPath(
            [System.IO.Path]::Combine($rootPath, $relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        )
        $null = Get-PackageRelativePath -RootPath $rootPath -FullPath $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Package member is missing: '$relativePath'."
        }
        Assert-NoReparsePoint -RootPath $rootPath -FullPath $fullPath

        $fileInfo = Get-Item -LiteralPath $fullPath -Force
        if ($fileInfo.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for '$relativePath': manifest=$declaredBytes actual=$($fileInfo.Length)."
        }
        $actualHash = Get-Sha256 -Path $fullPath
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relativePath'."
        }

        if ([System.IO.Path]::GetFileName($relativePath) -ceq 'SharnouEngine.exe') {
            $engineExecutableCount++
        }
        if ($totalBytes -gt ([long]::MaxValue - $declaredBytes)) {
            Stop-SizeGuard 'Runtime package size exceeds the supported integer range.'
        }
        $totalBytes += $declaredBytes
        $memberMap.Add($relativePath, [pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
        $verifiedMembers.Add([pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
    }

    if ($engineExecutableCount -ne 1) {
        Stop-SizeGuard "Required SharnouEngine.exe member is missing or duplicated; count=$engineExecutableCount."
    }

    # The manifest must describe the complete package file set, not just native binaries.
    # Bound inventory memory before retaining file metadata for closure reconciliation.
    $inventory = New-Object System.Collections.Generic.List[object]
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force | ForEach-Object {
        if ($inventory.Count -ge $script:SizeGuardMaximumMembers) {
            Stop-SizeGuard "Package inventory exceeds maximum member count $($script:SizeGuardMaximumMembers)."
        }
        $inventory.Add($_)
    }
    foreach ($item in $inventory) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package contains a reparse point: $($item.FullName)"
        }
        if ($item.PSIsContainer) { continue }
        $relativePath = Get-PackageRelativePath -RootPath $rootPath -FullPath $item.FullName
        if (-not $memberMap.ContainsKey($relativePath)) {
            Stop-SizeGuard "Unmanifested package file: '$relativePath'."
        }
    }
    $inventoryFiles = @($inventory | Where-Object { -not $_.PSIsContainer })
    if ($inventoryFiles.Count -ne $memberMap.Count) {
        Stop-SizeGuard "Package manifest closure mismatch: manifest=$($memberMap.Count) inventory=$($inventoryFiles.Count)."
    }

    # The configured size limit is inclusive: exactly the limit is accepted.
    if ($totalBytes -gt $LimitBytes) {
        Stop-SizeGuard ("Runtime package size {0} bytes exceeds limit {1} bytes." -f $totalBytes, $LimitBytes)
    }

    $manifestHash = Get-Sha256 -Path $manifestFullPath
    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = 'PASS'
        package_root = $rootPath
        manifest_path = $manifestFullPath
        manifest_sha256 = $manifestHash
        limit_bytes = $LimitBytes
        total_bytes = $totalBytes
        member_count = $verifiedMembers.Count
        members = @($verifiedMembers.ToArray())
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
        if ($reportFullPath.StartsWith($manifestLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-SizeGuard 'The size report must be written outside the package root.'
        }
        $reportParent = Split-Path -Parent $reportFullPath
        if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $reportParent -Force
        }
        $reportJson = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText(
            $reportFullPath,
            $reportJson + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    Write-Host 'SIZE_GUARD_RESULT=PASS'
    Write-Host ("PACKAGE_SIZE_BYTES={0}" -f $totalBytes)
    Write-Host ("PACKAGE_LIMIT_BYTES={0}" -f $LimitBytes)
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $verifiedMembers.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f $manifestHash)
    exit 0
}
catch {
    # Emit one unwrapped diagnostic line so CI and callers can match stable reason text.
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("SIZE_GUARD_ERROR=$message")
    exit 1
}
) {
            Stop-SizeGuard "Invalid SHA-256 value for '$relativePath'."
        }

        $fullPath = [System.IO.Path]::GetFullPath(
            [System.IO.Path]::Combine($rootPath, $relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        )
        $null = Get-PackageRelativePath -RootPath $rootPath -FullPath $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Package member is missing: '$relativePath'."
        }
        Assert-NoReparsePoint -RootPath $rootPath -FullPath $fullPath

        $fileInfo = Get-Item -LiteralPath $fullPath -Force
        if ($fileInfo.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for '$relativePath': manifest=$declaredBytes actual=$($fileInfo.Length)."
        }
        $actualHash = Get-Sha256 -Path $fullPath
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relativePath'."
        }

        if ([System.IO.Path]::GetFileName($relativePath) -ceq 'SharnouEngine.exe') {
            $engineExecutableCount++
        }
        if ($totalBytes -gt ([long]::MaxValue - $declaredBytes)) {
            Stop-SizeGuard 'Runtime package size exceeds the supported integer range.'
        }
        $totalBytes += $declaredBytes
        $memberMap.Add($relativePath, [pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
        $verifiedMembers.Add([pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
    }

    if ($engineExecutableCount -ne 1) {
        Stop-SizeGuard "Required SharnouEngine.exe member is missing or duplicated; count=$engineExecutableCount."
    }

    # The manifest must describe the complete package file set, not just native binaries.
    # Bound inventory memory before retaining file metadata for closure reconciliation.
    $inventory = New-Object System.Collections.Generic.List[object]
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force | ForEach-Object {
        if ($inventory.Count -ge $script:SizeGuardMaximumMembers) {
            Stop-SizeGuard "Package inventory exceeds maximum member count $($script:SizeGuardMaximumMembers)."
        }
        $inventory.Add($_)
    }
    foreach ($item in $inventory) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package contains a reparse point: $($item.FullName)"
        }
        if ($item.PSIsContainer) { continue }
        $relativePath = Get-PackageRelativePath -RootPath $rootPath -FullPath $item.FullName
        if (-not $memberMap.ContainsKey($relativePath)) {
            Stop-SizeGuard "Unmanifested package file: '$relativePath'."
        }
    }
    $inventoryFiles = @($inventory | Where-Object { -not $_.PSIsContainer })
    if ($inventoryFiles.Count -ne $memberMap.Count) {
        Stop-SizeGuard "Package manifest closure mismatch: manifest=$($memberMap.Count) inventory=$($inventoryFiles.Count)."
    }

    # The configured size limit is inclusive: exactly the limit is accepted.
    if ($totalBytes -gt $LimitBytes) {
        Stop-SizeGuard ("Runtime package size {0} bytes exceeds limit {1} bytes." -f $totalBytes, $LimitBytes)
    }

    $manifestHash = Get-Sha256 -Path $manifestFullPath
    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = 'PASS'
        package_root = $rootPath
        manifest_path = $manifestFullPath
        manifest_sha256 = $manifestHash
        limit_bytes = $LimitBytes
        total_bytes = $totalBytes
        member_count = $verifiedMembers.Count
        members = @($verifiedMembers.ToArray())
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
        if ([System.StringComparer]::OrdinalIgnoreCase.Equals($reportFullPath, $manifestFullPath)) {
            Stop-SizeGuard 'The size report path must not overwrite the package manifest.'
        }
        if ($reportFullPath.StartsWith($manifestLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-SizeGuard 'The size report must be written outside the package root.'
        }
        $reportParent = Split-Path -Parent $reportFullPath
        if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $reportParent -Force
        }
        $reportJson = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText(
            $reportFullPath,
            $reportJson + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    Write-Host 'SIZE_GUARD_RESULT=PASS'
    Write-Host ("PACKAGE_SIZE_BYTES={0}" -f $totalBytes)
    Write-Host ("PACKAGE_LIMIT_BYTES={0}" -f $LimitBytes)
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $verifiedMembers.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f $manifestHash)
    exit 0
}
catch {
    # Emit one unwrapped diagnostic line so CI and callers can match stable reason text.
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("SIZE_GUARD_ERROR=$message")
    exit 1
}
) {
            Stop-SizeGuard "Invalid SHA-256 value for '$relativePath'."
        }

        $fullPath = [System.IO.Path]::GetFullPath(
            [System.IO.Path]::Combine($rootPath, $relativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
        )
        $null = Get-PackageRelativePath -RootPath $rootPath -FullPath $fullPath
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            Stop-SizeGuard "Package member is missing: '$relativePath'."
        }
        Assert-NoReparsePoint -RootPath $rootPath -FullPath $fullPath

        $fileInfo = Get-Item -LiteralPath $fullPath -Force
        if ($fileInfo.Length -ne $declaredBytes) {
            Stop-SizeGuard "Byte-count mismatch for '$relativePath': manifest=$declaredBytes actual=$($fileInfo.Length)."
        }
        $actualHash = Get-Sha256 -Path $fullPath
        if ($actualHash -cne $declaredHash.ToLowerInvariant()) {
            Stop-SizeGuard "SHA-256 mismatch for '$relativePath'."
        }

        if ([System.IO.Path]::GetFileName($relativePath) -ceq 'SharnouEngine.exe') {
            $engineExecutableCount++
        }
        if ($totalBytes -gt ([long]::MaxValue - $declaredBytes)) {
            Stop-SizeGuard 'Runtime package size exceeds the supported integer range.'
        }
        $totalBytes += $declaredBytes
        $memberMap.Add($relativePath, [pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
        $verifiedMembers.Add([pscustomobject]@{
            path = $relativePath
            size_bytes = $declaredBytes
            sha256 = $actualHash
        })
    }

    if ($engineExecutableCount -ne 1) {
        Stop-SizeGuard "Required SharnouEngine.exe member is missing or duplicated; count=$engineExecutableCount."
    }

    # The manifest must describe the complete package file set, not just native binaries.
    # Bound inventory memory before retaining file metadata for closure reconciliation.
    $inventory = New-Object System.Collections.Generic.List[object]
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force | ForEach-Object {
        if ($inventory.Count -ge $script:SizeGuardMaximumMembers) {
            Stop-SizeGuard "Package inventory exceeds maximum member count $($script:SizeGuardMaximumMembers)."
        }
        $inventory.Add($_)
    }
    foreach ($item in $inventory) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-SizeGuard "Package contains a reparse point: $($item.FullName)"
        }
        if ($item.PSIsContainer) { continue }
        $relativePath = Get-PackageRelativePath -RootPath $rootPath -FullPath $item.FullName
        if (-not $memberMap.ContainsKey($relativePath)) {
            Stop-SizeGuard "Unmanifested package file: '$relativePath'."
        }
    }
    $inventoryFiles = @($inventory | Where-Object { -not $_.PSIsContainer })
    if ($inventoryFiles.Count -ne $memberMap.Count) {
        Stop-SizeGuard "Package manifest closure mismatch: manifest=$($memberMap.Count) inventory=$($inventoryFiles.Count)."
    }

    # The configured size limit is inclusive: exactly the limit is accepted.
    if ($totalBytes -gt $LimitBytes) {
        Stop-SizeGuard ("Runtime package size {0} bytes exceeds limit {1} bytes." -f $totalBytes, $LimitBytes)
    }

    $manifestHash = Get-Sha256 -Path $manifestFullPath
    $report = [pscustomobject]@{
        schema = 'sharnou-package-size-report/1'
        outcome = 'PASS'
        package_root = $rootPath
        manifest_path = $manifestFullPath
        manifest_sha256 = $manifestHash
        limit_bytes = $LimitBytes
        total_bytes = $totalBytes
        member_count = $verifiedMembers.Count
        members = @($verifiedMembers.ToArray())
    }

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
        if ($reportFullPath.StartsWith($manifestLeaf, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-SizeGuard 'The size report must be written outside the package root.'
        }
        $reportParent = Split-Path -Parent $reportFullPath
        if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $reportParent -Force
        }
        $reportJson = $report | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText(
            $reportFullPath,
            $reportJson + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    Write-Host 'SIZE_GUARD_RESULT=PASS'
    Write-Host ("PACKAGE_SIZE_BYTES={0}" -f $totalBytes)
    Write-Host ("PACKAGE_LIMIT_BYTES={0}" -f $LimitBytes)
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $verifiedMembers.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f $manifestHash)
    exit 0
}
catch {
    # Emit one unwrapped diagnostic line so CI and callers can match stable reason text.
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("SIZE_GUARD_ERROR=$message")
    exit 1
}
