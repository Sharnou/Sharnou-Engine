[CmdletBinding()]
param(
    [string] $PackageRoot = '',
    [string] $ManifestPath = '',
    [long] $LimitBytes = 1073741824,
    [ValidateRange(1, 100000)][int] $MaximumMembers = 100000,
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PackageManifestWriter {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Runtime package manifest writer failed: $Message"
}

function Test-PathWithinRoot {
    param([string] $RootPath, [string] $CandidatePath)
    $prefix = $RootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    return $CandidatePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-NoReparsePath {
    param([Parameter(Mandatory = $true)][string] $FullPath)
    $full = [IO.Path]::GetFullPath($FullPath)
    $pathRoot = [IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($pathRoot)) {
        Stop-PackageManifestWriter "Path has no filesystem root: $full"
    }

    $relative = $full.Substring($pathRoot.Length)
    $segments = @($relative -split '[\\/]+')
    $current = $pathRoot
    foreach ($segment in $segments) {
        if ([string]::IsNullOrEmpty($segment)) { continue }
        $current = Join-Path $current $segment
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifestWriter "Path contains a reparse point: $current"
            }
        }
    }
}

function Assert-SafePackageRelativePath {
    param([Parameter(Mandatory = $true)][string] $RelativePath)

    if ($RelativePath.Length -gt 1024 -or
        [string]::IsNullOrWhiteSpace($RelativePath) -or
        $RelativePath.Contains('\') -or
        $RelativePath.StartsWith('/') -or
        $RelativePath -match '^[A-Za-z]:' -or
        $RelativePath -match '^[A-Za-z][A-Za-z0-9+\.-]*:' -or
        $RelativePath -match '(^|/)\.\.?(/|$)' -or
        $RelativePath -match '//' -or
        $RelativePath -match '[<>:"|?*\x00-\x1F]') {
        Stop-PackageManifestWriter "Unsafe or unsupported package-relative path: '$RelativePath'."
    }

    $segments = @($RelativePath -split '/')
    if ($segments.Count -gt 64) {
        Stop-PackageManifestWriter "Package path exceeds maximum segment depth 64: '$RelativePath'."
    }
    foreach ($segment in $segments) {
        if ($segment.Length -gt 255 -or $segment.Length -eq 0 -or $segment.EndsWith('.') -or $segment.EndsWith(' ')) {
            Stop-PackageManifestWriter "Unsafe package path segment: '$RelativePath'."
        }
        $deviceStem = ($segment -split '\.')[0]
        if ($deviceStem -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])    param([string] $RootPath, [string] $FilePath)

    $prefix = $RootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $fullPath = [IO.Path]::GetFullPath($FilePath)
    if (-not $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifestWriter "Discovered file escapes the package root: $fullPath"
    }

    $relative = $fullPath.Substring($prefix.Length).Replace([IO.Path]::DirectorySeparatorChar, '/')
    if ([string]::IsNullOrWhiteSpace($relative)) {
        Stop-PackageManifestWriter 'A package member resolved to an empty relative path.'
    }

    $stream = $null
    $algorithm = $null
    try {
        # Share-read denies new write/delete handles while the file is being hashed.
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        [long]$lengthBefore = $stream.Length
        $algorithm = [Security.Cryptography.SHA256]::Create()
        $digestBytes = $algorithm.ComputeHash($stream)
        if ($stream.Position -ne $lengthBefore -or $stream.Length -ne $lengthBefore) {
            Stop-PackageManifestWriter "File changed while being hashed: $relative"
        }
        $digest = ([BitConverter]::ToString($digestBytes)).Replace('-', '').ToLowerInvariant()
        return [pscustomobject]@{
            path = $relative
            size_bytes = $lengthBefore
            sha256 = $digest
        }
    }
    finally {
        if ($null -ne $algorithm) { $algorithm.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Invoke-SizeGuard {
    param(
        [string] $GuardPath,
        [string] $ManifestFile,
        [string] $RootPath,
        [string] $ReportFile,
        [long] $MaximumBytes,
        [int] $MemberLimit
    )

    $hostPath = (Get-Process -Id $PID -ErrorAction Stop).Path
    if ([string]::IsNullOrWhiteSpace($hostPath) -or -not (Test-Path -LiteralPath $hostPath -PathType Leaf)) {
        Stop-PackageManifestWriter 'Could not identify the current PowerShell executable for the package verifier child process.'
    }

    $arguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $GuardPath,
        '-PackageRoot', $RootPath,
        '-ManifestPath', $ManifestFile,
        '-ReportPath', $ReportFile,
        '-LimitBytes', [string]$MaximumBytes,
        '-MaxManifestMembers', [string]$MemberLimit
    )
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $hostPath @arguments 2>&1 | Out-String
        $exitCode = [int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }

    if ($exitCode -ne 0) {
        Stop-PackageManifestWriter ("Independent size-guard validation failed with exit code {0}: {1}" -f $exitCode, $output.Trim())
    }
    return $output
}

$tempManifest = $null
$tempReport = $null
$backupManifest = $null
$publishedManifest = $false
$manifestFullPath = ''
try {
    $repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
        $PackageRoot = Join-Path $repositoryRoot 'Build\Package'
    }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath = Join-Path $repositoryRoot 'Build\PackageManifest.json'
    }
    if ($LimitBytes -le 0) {
        Stop-PackageManifestWriter 'LimitBytes must be a positive integer.'
    }

    if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
        Stop-PackageManifestWriter "Package root is missing: $PackageRoot"
    }
    $rootItem = Get-Item -LiteralPath $PackageRoot -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-PackageManifestWriter 'Package root must not be a reparse point.'
    }
    $rootPath = [IO.Path]::GetFullPath($rootItem.FullName)
    $volumeRoot = [IO.Path]::GetPathRoot($rootPath)
    if ([StringComparer]::OrdinalIgnoreCase.Equals($rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar), $volumeRoot.TrimEnd([IO.Path]::DirectorySeparatorChar))) {
        Stop-PackageManifestWriter 'Package root cannot be a filesystem volume root.'
    }
    Assert-NoReparsePath -FullPath $rootPath
    $rootPath = $rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar)

    $manifestFullPath = [IO.Path]::GetFullPath($ManifestPath)
    if (Test-PathWithinRoot -RootPath $rootPath -CandidatePath $manifestFullPath) {
        Stop-PackageManifestWriter 'Manifest output must be stored outside the package root.'
    }

    $manifestParent = Split-Path -Parent $manifestFullPath
    if (-not (Test-Path -LiteralPath $manifestParent -PathType Container)) {
        Stop-PackageManifestWriter "Manifest output directory does not exist: $manifestParent"
    }
    Assert-NoReparsePath -FullPath $manifestParent

    if (Test-Path -LiteralPath $manifestFullPath) {
        $existingManifest = Get-Item -LiteralPath $manifestFullPath -Force -ErrorAction Stop
        if ($existingManifest.PSIsContainer) {
            Stop-PackageManifestWriter 'Manifest output path is a directory.'
        }
        if (($existingManifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifestWriter 'Manifest output must not be a reparse point.'
        }
        if (-not $Force) {
            Stop-PackageManifestWriter "Manifest output already exists; specify -Force to replace it: $manifestFullPath"
        }
    }

    $guardPath = Join-Path $PSScriptRoot 'size_guard.ps1'
    if (-not (Test-Path -LiteralPath $guardPath -PathType Leaf)) {
        Stop-PackageManifestWriter "Required independent size guard is missing: $guardPath"
    }

    $inventory = New-Object 'System.Collections.Generic.List[object]'
    $nodeCount = 0
    $rootPrefix = $rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force -ErrorAction Stop | ForEach-Object {
        $nodeCount++
        if ($nodeCount -gt $MaximumMembers) {
            Stop-PackageManifestWriter "Package filesystem inventory exceeds maximum entry count $MaximumMembers."
        }
        $node = $_
        if (($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifestWriter "Package contains a reparse point: $($node.FullName)"
        }
        if ($node.PSIsContainer) { return }
        $full = [IO.Path]::GetFullPath($node.FullName)
        if (-not $full.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            Stop-PackageManifestWriter "Package member escaped its staging root: $full"
        }
        $relative = $full.Substring($rootPrefix.Length).Replace([IO.Path]::DirectorySeparatorChar, '/')
        Assert-SafePackageRelativePath -RelativePath $relative
        $inventory.Add([pscustomobject]@{ path = $relative; full_path = $full })
    }

    if ($inventory.Count -eq 0) {
        Stop-PackageManifestWriter 'Package staging root contains no files.'
    }

    $pathSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $engineRootCount = 0
    foreach ($entry in $inventory) {
        if (-not $pathSet.Add([string]$entry.path)) {
            Stop-PackageManifestWriter "Duplicate package member path under Windows comparison: $($entry.path)"
        }
        if ([StringComparer]::OrdinalIgnoreCase.Equals([string]$entry.path, 'SharnouEngine.exe')) {
            $engineRootCount++
        }
    }
    if ($engineRootCount -ne 1) {
        Stop-PackageManifestWriter "Package root must contain exactly one SharnouEngine.exe; count=$engineRootCount."
    }

    $paths = [string[]]@($inventory | ForEach-Object { [string]$_.path })
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    $inventoryByPath = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach ($entry in $inventory) {
        $inventoryByPath.Add([string]$entry.path, [string]$entry.full_path)
    }

    $members = New-Object 'System.Collections.Generic.List[object]'
    foreach ($relative in $paths) {
        $members.Add((Get-FileRecord -RootPath $rootPath -FilePath $inventoryByPath[$relative]))
    }

    $manifestObject = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        members = @($members.ToArray())
    }
    $manifestJson = $manifestObject | ConvertTo-Json -Depth 8
    $manifestBytes = [Text.UTF8Encoding]::new($false).GetBytes($manifestJson + [Environment]::NewLine)

    $nonce = [Guid]::NewGuid().ToString('N')
    $tempManifest = $manifestFullPath + '.' + $nonce + '.tmp'
    $tempReport = $manifestFullPath + '.' + $nonce + '.validation.json'
    [IO.File]::WriteAllBytes($tempManifest, $manifestBytes)
    Assert-NoReparsePath -FullPath $tempManifest

    $validationOutput = Invoke-SizeGuard -GuardPath $guardPath -ManifestFile $tempManifest -RootPath $rootPath -ReportFile $tempReport -MaximumBytes $LimitBytes -MemberLimit $MaximumMembers

    if (Test-Path -LiteralPath $manifestFullPath -PathType Leaf) {
        $backupManifest = $manifestFullPath + '.' + $nonce + '.bak'
        [IO.File]::Replace($tempManifest, $manifestFullPath, $backupManifest, $true)
        $publishedManifest = $true
    }
    else {
        [IO.File]::Move($tempManifest, $manifestFullPath)
        $publishedManifest = $true
    }
    $tempManifest = $null

    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host "PACKAGE_MANIFEST_PATH=$manifestFullPath"
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $members.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant())
    Write-Host 'PACKAGE_MANIFEST_VERIFICATION=PASS'
    if (-not [string]::IsNullOrWhiteSpace($validationOutput)) {
        Write-Host 'PACKAGE_SIZE_GUARD=PASS'
    }

    if ($null -ne $backupManifest -and (Test-Path -LiteralPath $backupManifest -PathType Leaf)) {
        Remove-Item -LiteralPath $backupManifest -Force
        $backupManifest = $null
    }
    exit 0
}
catch {
    if ($publishedManifest -and (Test-Path -LiteralPath $manifestFullPath -PathType Leaf)) {
        if ($null -ne $backupManifest -and (Test-Path -LiteralPath $backupManifest -PathType Leaf)) {
            try {
                [IO.File]::Replace($backupManifest, $manifestFullPath, $null, $true)
                $backupManifest = $null
            }
            catch {
                [Console]::Error.WriteLine("PACKAGE_MANIFEST_ROLLBACK_FAILED=$($_.Exception.Message)")
            }
        }
        else {
            Remove-Item -LiteralPath $manifestFullPath -Force -ErrorAction SilentlyContinue
        }
    }
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("PACKAGE_MANIFEST_ERROR=$message")
    exit 1
}
finally {
    foreach ($temporaryPath in @($tempManifest, $tempReport)) {
        if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath -PathType Leaf)) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
    }
}
) {
            Stop-PackageManifestWriter "Reserved Windows device name in package path: '$RelativePath'."
        }
    }
}

function Get-FileRecord {
    param([string] $RootPath, [string] $FilePath)

    $prefix = $RootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $fullPath = [IO.Path]::GetFullPath($FilePath)
    if (-not $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifestWriter "Discovered file escapes the package root: $fullPath"
    }

    $relative = $fullPath.Substring($prefix.Length).Replace([IO.Path]::DirectorySeparatorChar, '/')
    if ([string]::IsNullOrWhiteSpace($relative)) {
        Stop-PackageManifestWriter 'A package member resolved to an empty relative path.'
    }

    $stream = $null
    $algorithm = $null
    try {
        # Share-read denies new write/delete handles while the file is being hashed.
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        [long]$lengthBefore = $stream.Length
        $algorithm = [Security.Cryptography.SHA256]::Create()
        $digestBytes = $algorithm.ComputeHash($stream)
        if ($stream.Position -ne $lengthBefore -or $stream.Length -ne $lengthBefore) {
            Stop-PackageManifestWriter "File changed while being hashed: $relative"
        }
        $digest = ([BitConverter]::ToString($digestBytes)).Replace('-', '').ToLowerInvariant()
        return [pscustomobject]@{
            path = $relative
            size_bytes = $lengthBefore
            sha256 = $digest
        }
    }
    finally {
        if ($null -ne $algorithm) { $algorithm.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Invoke-SizeGuard {
    param(
        [string] $GuardPath,
        [string] $ManifestFile,
        [string] $RootPath,
        [string] $ReportFile,
        [long] $MaximumBytes,
        [int] $MemberLimit
    )

    $hostPath = (Get-Process -Id $PID -ErrorAction Stop).Path
    if ([string]::IsNullOrWhiteSpace($hostPath) -or -not (Test-Path -LiteralPath $hostPath -PathType Leaf)) {
        Stop-PackageManifestWriter 'Could not identify the current PowerShell executable for the package verifier child process.'
    }

    $arguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $GuardPath,
        '-PackageRoot', $RootPath,
        '-ManifestPath', $ManifestFile,
        '-ReportPath', $ReportFile,
        '-LimitBytes', [string]$MaximumBytes,
        '-MaxManifestMembers', [string]$MemberLimit
    )
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $hostPath @arguments 2>&1 | Out-String
        $exitCode = [int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }

    if ($exitCode -ne 0) {
        Stop-PackageManifestWriter ("Independent size-guard validation failed with exit code {0}: {1}" -f $exitCode, $output.Trim())
    }
    return $output
}

$tempManifest = $null
$tempReport = $null
$backupManifest = $null
$publishedManifest = $false
$manifestFullPath = ''
try {
    $repositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
        $PackageRoot = Join-Path $repositoryRoot 'Build\Package'
    }
    if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
        $ManifestPath = Join-Path $repositoryRoot 'Build\PackageManifest.json'
    }
    if ($LimitBytes -le 0) {
        Stop-PackageManifestWriter 'LimitBytes must be a positive integer.'
    }

    if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
        Stop-PackageManifestWriter "Package root is missing: $PackageRoot"
    }
    $rootItem = Get-Item -LiteralPath $PackageRoot -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-PackageManifestWriter 'Package root must not be a reparse point.'
    }
    $rootPath = [IO.Path]::GetFullPath($rootItem.FullName)
    $volumeRoot = [IO.Path]::GetPathRoot($rootPath)
    if ([StringComparer]::OrdinalIgnoreCase.Equals($rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar), $volumeRoot.TrimEnd([IO.Path]::DirectorySeparatorChar))) {
        Stop-PackageManifestWriter 'Package root cannot be a filesystem volume root.'
    }
    Assert-NoReparsePath -FullPath $rootPath
    $rootPath = $rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar)

    $manifestFullPath = [IO.Path]::GetFullPath($ManifestPath)
    if (Test-PathWithinRoot -RootPath $rootPath -CandidatePath $manifestFullPath) {
        Stop-PackageManifestWriter 'Manifest output must be stored outside the package root.'
    }

    $manifestParent = Split-Path -Parent $manifestFullPath
    if (-not (Test-Path -LiteralPath $manifestParent -PathType Container)) {
        Stop-PackageManifestWriter "Manifest output directory does not exist: $manifestParent"
    }
    Assert-NoReparsePath -FullPath $manifestParent

    if (Test-Path -LiteralPath $manifestFullPath) {
        $existingManifest = Get-Item -LiteralPath $manifestFullPath -Force -ErrorAction Stop
        if ($existingManifest.PSIsContainer) {
            Stop-PackageManifestWriter 'Manifest output path is a directory.'
        }
        if (($existingManifest.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifestWriter 'Manifest output must not be a reparse point.'
        }
        if (-not $Force) {
            Stop-PackageManifestWriter "Manifest output already exists; specify -Force to replace it: $manifestFullPath"
        }
    }

    $guardPath = Join-Path $PSScriptRoot 'size_guard.ps1'
    if (-not (Test-Path -LiteralPath $guardPath -PathType Leaf)) {
        Stop-PackageManifestWriter "Required independent size guard is missing: $guardPath"
    }

    $inventory = New-Object 'System.Collections.Generic.List[object]'
    $rootPrefix = $rootPath.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    Get-ChildItem -LiteralPath $rootPath -Recurse -Force -ErrorAction Stop | ForEach-Object {
        if ($inventory.Count -ge $MaximumMembers) {
            Stop-PackageManifestWriter "Package inventory exceeds maximum member count $MaximumMembers."
        }
        $node = $_
        if (($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifestWriter "Package contains a reparse point: $($node.FullName)"
        }
        if ($node.PSIsContainer) { return }
        $full = [IO.Path]::GetFullPath($node.FullName)
        if (-not $full.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            Stop-PackageManifestWriter "Package member escaped its staging root: $full"
        }
        $relative = $full.Substring($rootPrefix.Length).Replace([IO.Path]::DirectorySeparatorChar, '/')
        $inventory.Add([pscustomobject]@{ path = $relative; full_path = $full })
    }

    if ($inventory.Count -eq 0) {
        Stop-PackageManifestWriter 'Package staging root contains no files.'
    }

    $pathSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $engineRootCount = 0
    foreach ($entry in $inventory) {
        if (-not $pathSet.Add([string]$entry.path)) {
            Stop-PackageManifestWriter "Duplicate package member path under Windows comparison: $($entry.path)"
        }
        if ([StringComparer]::OrdinalIgnoreCase.Equals([string]$entry.path, 'SharnouEngine.exe')) {
            $engineRootCount++
        }
    }
    if ($engineRootCount -ne 1) {
        Stop-PackageManifestWriter "Package root must contain exactly one SharnouEngine.exe; count=$engineRootCount."
    }

    $paths = [string[]]@($inventory | ForEach-Object { [string]$_.path })
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    $inventoryByPath = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach ($entry in $inventory) {
        $inventoryByPath.Add([string]$entry.path, [string]$entry.full_path)
    }

    $members = New-Object 'System.Collections.Generic.List[object]'
    foreach ($relative in $paths) {
        $members.Add((Get-FileRecord -RootPath $rootPath -FilePath $inventoryByPath[$relative]))
    }

    $manifestObject = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        members = @($members.ToArray())
    }
    $manifestJson = $manifestObject | ConvertTo-Json -Depth 8
    $manifestBytes = [Text.UTF8Encoding]::new($false).GetBytes($manifestJson + [Environment]::NewLine)

    $nonce = [Guid]::NewGuid().ToString('N')
    $tempManifest = $manifestFullPath + '.' + $nonce + '.tmp'
    $tempReport = $manifestFullPath + '.' + $nonce + '.validation.json'
    [IO.File]::WriteAllBytes($tempManifest, $manifestBytes)
    Assert-NoReparsePath -FullPath $tempManifest

    $validationOutput = Invoke-SizeGuard -GuardPath $guardPath -ManifestFile $tempManifest -RootPath $rootPath -ReportFile $tempReport -MaximumBytes $LimitBytes -MemberLimit $MaximumMembers

    if (Test-Path -LiteralPath $manifestFullPath -PathType Leaf) {
        $backupManifest = $manifestFullPath + '.' + $nonce + '.bak'
        [IO.File]::Replace($tempManifest, $manifestFullPath, $backupManifest, $true)
        $publishedManifest = $true
    }
    else {
        [IO.File]::Move($tempManifest, $manifestFullPath)
        $publishedManifest = $true
    }
    $tempManifest = $null

    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host "PACKAGE_MANIFEST_PATH=$manifestFullPath"
    Write-Host ("PACKAGE_MEMBER_COUNT={0}" -f $members.Count)
    Write-Host ("PACKAGE_MANIFEST_SHA256={0}" -f (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant())
    Write-Host 'PACKAGE_MANIFEST_VERIFICATION=PASS'
    if (-not [string]::IsNullOrWhiteSpace($validationOutput)) {
        Write-Host 'PACKAGE_SIZE_GUARD=PASS'
    }

    if ($null -ne $backupManifest -and (Test-Path -LiteralPath $backupManifest -PathType Leaf)) {
        Remove-Item -LiteralPath $backupManifest -Force
        $backupManifest = $null
    }
    exit 0
}
catch {
    if ($publishedManifest -and (Test-Path -LiteralPath $manifestFullPath -PathType Leaf)) {
        if ($null -ne $backupManifest -and (Test-Path -LiteralPath $backupManifest -PathType Leaf)) {
            try {
                [IO.File]::Replace($backupManifest, $manifestFullPath, $null, $true)
                $backupManifest = $null
            }
            catch {
                [Console]::Error.WriteLine("PACKAGE_MANIFEST_ROLLBACK_FAILED=$($_.Exception.Message)")
            }
        }
        else {
            Remove-Item -LiteralPath $manifestFullPath -Force -ErrorAction SilentlyContinue
        }
    }
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("PACKAGE_MANIFEST_ERROR=$message")
    exit 1
}
finally {
    foreach ($temporaryPath in @($tempManifest, $tempReport)) {
        if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath -PathType Leaf)) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
    }
}
