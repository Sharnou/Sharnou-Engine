# Generate a deterministic, hash-closed manifest for a finalized staged runtime package.
# This script does not build the Engine, validate PE imports, or qualify the package for release.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $PackageRoot,

    [string] $ManifestName = 'package.manifest.json',

    [string[]] $RequiredRuntimeMember = @('SharnouEngine.exe'),

    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PackageManifest {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw $Message
}

function Get-SafeRelativePackagePath {
    param(
        [Parameter(Mandatory = $true)][string] $Root,
        [Parameter(Mandatory = $true)][string] $FullPath
    )

    $rootPrefix = $Root.TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    if (-not $FullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        Stop-PackageManifest "Package file is outside the package root: $FullPath"
    }

    $relative = $FullPath.Substring($rootPrefix.Length).Replace('\', '/')
    if ([string]::IsNullOrWhiteSpace($relative)) {
        Stop-PackageManifest 'Package member path is empty.'
    }

    if ($relative.StartsWith('/') -or
        $relative -match '^[A-Za-z]:' -or
        $relative -match '[<>:"|?*]' -or
        $relative -match '[\x00-\x1F]') {
        Stop-PackageManifest "Package member path is rooted or contains a prohibited character: '$relative'."
    }

    foreach ($segment in $relative.Split('/')) {
        if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..') {
            Stop-PackageManifest "Package member path contains an empty or traversal segment: '$relative'."
        }
        if ($segment.EndsWith(' ') -or $segment.EndsWith('.')) {
            Stop-PackageManifest "Package member path contains a Windows-ambiguous trailing space or period: '$relative'."
        }
        $deviceBase = ($segment.Split('.')[0]).TrimEnd(' ', '.')
        if ($deviceBase -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
            Stop-PackageManifest "Package member path contains a reserved Windows device name: '$relative'."
        }
    }

    return $relative
}

function Get-FileIdentity {
    param([Parameter(Mandatory = $true)][string] $Path)

    $stream = $null
    $sha = $null
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        $length = [long]$stream.Length
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha.ComputeHash($stream)
        $hash = ([BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
        return [pscustomobject]@{
            size_bytes = $length
            sha256 = $hash
        }
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Publish-Manifest {
    param(
        [Parameter(Mandatory = $true)][string] $TemporaryPath,
        [Parameter(Mandatory = $true)][string] $ManifestPath,
        [bool] $AllowOverwrite
    )

    if (Test-Path -LiteralPath $ManifestPath) {
        if (-not $AllowOverwrite) {
            Stop-PackageManifest "Package manifest already exists; pass -Force to replace it: $ManifestPath"
        }
        $existing = Get-Item -LiteralPath $ManifestPath -Force
        if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest 'Existing package manifest is a reparse point or symbolic link.'
        }

        $backupPath = $ManifestPath + '.backup.' + [Guid]::NewGuid().ToString('N')
        try {
            [System.IO.File]::Replace($TemporaryPath, $ManifestPath, $backupPath)
        } finally {
            if (Test-Path -LiteralPath $backupPath) {
                Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        [System.IO.File]::Move($TemporaryPath, $ManifestPath)
    }
}

$temporaryPath = $null
try {
    if ([string]::IsNullOrWhiteSpace($ManifestName) -or
        [System.IO.Path]::GetFileName($ManifestName) -cne $ManifestName -or
        $ManifestName -cne 'package.manifest.json') {
        Stop-PackageManifest "ManifestName must be exactly 'package.manifest.json'."
    }

    if ($null -eq $RequiredRuntimeMember -or $RequiredRuntimeMember.Count -eq 0) {
        Stop-PackageManifest 'At least one required runtime member must be specified.'
    }

    $root = [System.IO.Path]::GetFullPath($PackageRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        Stop-PackageManifest "Package root directory does not exist: $root"
    }

    $rootItem = Get-Item -LiteralPath $root -Force
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-PackageManifest 'Package root must not be a reparse point or symbolic link.'
    }

    $manifestPath = Join-Path $root $ManifestName
    $manifestRelative = $ManifestName.Replace('\', '/')
    $requiredSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($required in $RequiredRuntimeMember) {
        if ([string]::IsNullOrWhiteSpace($required)) {
            Stop-PackageManifest 'Required runtime member paths must be non-empty.'
        }
        $normalizedRequired = $required.Replace('\', '/')
        if ($normalizedRequired.StartsWith('/') -or
            $normalizedRequired -match '^[A-Za-z]:' -or
            $normalizedRequired -match '[<>:"|?*]' -or
            $normalizedRequired -match '[\x00-\x1F]') {
            Stop-PackageManifest "Required runtime member path is invalid: '$required'."
        }
        foreach ($segment in $normalizedRequired.Split('/')) {
            if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..' -or
                $segment.EndsWith(' ') -or $segment.EndsWith('.')) {
                Stop-PackageManifest "Required runtime member path contains an empty, traversal or Windows-ambiguous segment: '$required'."
            }
            $deviceBase = ($segment.Split('.')[0]).TrimEnd(' ', '.')
            if ($deviceBase -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$') {
                Stop-PackageManifest "Required runtime member path contains a reserved Windows device name: '$required'."
            }
        }
        if (-not $requiredSet.Add($normalizedRequired)) {
            Stop-PackageManifest "Duplicate required runtime member: '$required'."
        }
    }

    if (-not $requiredSet.Contains('SharnouEngine.exe')) {
        Stop-PackageManifest "Required runtime members must include 'SharnouEngine.exe'."
    }

    $entries = @(Get-ChildItem -LiteralPath $root -Force -Recurse -ErrorAction Stop)
    $files = [System.Collections.Generic.List[object]]::new()
    $seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest "Package contains a reparse point or symbolic link: $($entry.FullName)"
        }
        if ($entry.PSIsContainer) {
            continue
        }

        $relative = Get-SafeRelativePackagePath -Root $root -FullPath $entry.FullName
        if ($relative -eq $manifestRelative) {
            continue
        }
        if (-not $seenPaths.Add($relative)) {
            Stop-PackageManifest "Package contains a duplicate/case-colliding path: '$relative'."
        }

        $identity = Get-FileIdentity -Path $entry.FullName
        $files.Add([pscustomobject]@{
            path = $relative
            size_bytes = [long]$identity.size_bytes
            sha256 = [string]$identity.sha256
        })
    }

    if ($files.Count -eq 0) {
        Stop-PackageManifest 'Package contains no payload files.'
    }

    foreach ($required in $requiredSet) {
        if (-not $seenPaths.Contains($required)) {
            Stop-PackageManifest "Required runtime member is missing from package: '$required'."
        }
    }

    $sortedFiles = @($files.ToArray() | Sort-Object -Property path)
    $document = [ordered]@{
        schema = 'sharnou-runtime-package-manifest/1'
        required_runtime_members = @($requiredSet | Sort-Object)
        files = $sortedFiles
    }

    $json = ConvertTo-Json -InputObject $document -Depth 12
    $json = $json.Replace(([string][char]13 + [string][char]10), [string][char]10)
    $json = $json.TrimEnd([char]13, [char]10) + [string][char]10
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $temporaryPath = $manifestPath + '.tmp.' + [Guid]::NewGuid().ToString('N')
    [System.IO.File]::WriteAllText($temporaryPath, $json, $utf8NoBom)

    Publish-Manifest -TemporaryPath $temporaryPath -ManifestPath $manifestPath -AllowOverwrite ([bool]$Force)
    $temporaryPath = $null

    $manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host "MANIFEST=$manifestPath"
    Write-Host "MANIFEST_SHA256=$manifestHash"
    Write-Host "MEMBER_COUNT=$($files.Count)"
    Write-Host 'SCOPE=MANIFEST_GENERATED_ONLY; this does not qualify build, PE imports, runtime dependencies or release.'
    exit 0
} catch {
    [Console]::Error.WriteLine("PACKAGE_MANIFEST_FAIL: $($_.Exception.Message)")
    exit 1
} finally {
    if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath)) {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}
) {
                Stop-PackageManifest "Required runtime member path contains a reserved Windows device name: '$required'."
            }
        }
        if (-not $requiredSet.Add($normalizedRequired)) {
            Stop-PackageManifest "Duplicate required runtime member: '$required'."
        }
    }
    if (-not $requiredSet.Contains('SharnouEngine.exe')) {
        Stop-PackageManifest "Required runtime members must include 'SharnouEngine.exe'."
    }

    $entries = @(Get-ChildItem -LiteralPath $root -Force -Recurse -ErrorAction Stop)
    $files = [System.Collections.Generic.List[object]]::new()
    $seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in $entries) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest "Package contains a reparse point or symbolic link: $($entry.FullName)"
        }
        if ($entry.PSIsContainer) {
            continue
        }

        $relative = Get-SafeRelativePackagePath -Root $root -FullPath $entry.FullName
        if ($relative -eq $manifestRelative) {
            continue
        }
        if (-not $seenPaths.Add($relative)) {
            Stop-PackageManifest "Package contains a duplicate/case-colliding path: '$relative'."
        }

        $identity = Get-FileIdentity -Path $entry.FullName
        $files.Add([pscustomobject]@{
            path = $relative
            size_bytes = [long]$identity.size_bytes
            sha256 = [string]$identity.sha256
        })
    }

    if ($files.Count -eq 0) {
        Stop-PackageManifest 'Package contains no payload files.'
    }

    foreach ($required in $requiredSet) {
        if (-not $seenPaths.Contains($required)) {
            Stop-PackageManifest "Required runtime member is missing from package: '$required'."
        }
    }

    $sortedFiles = @($files.ToArray() | Sort-Object -Property path)
    $document = [ordered]@{
        schema = 'sharnou-runtime-package-manifest/1'
        required_runtime_members = @($requiredSet | Sort-Object)
        files = $sortedFiles
    }

    $json = ConvertTo-Json -InputObject $document -Depth 12
    $json = $json.TrimEnd([char]13, [char]10) + [string][char]10
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $temporaryPath = $manifestPath + '.tmp.' + [Guid]::NewGuid().ToString('N')
    [System.IO.File]::WriteAllText($temporaryPath, $json, $utf8NoBom)

    Publish-Manifest -TemporaryPath $temporaryPath -ManifestPath $manifestPath -AllowOverwrite ([bool]$Force)
    $temporaryPath = $null

    $manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host 'PACKAGE_MANIFEST_RESULT=PASS'
    Write-Host "MANIFEST=$manifestPath"
    Write-Host "MANIFEST_SHA256=$manifestHash"
    Write-Host "MEMBER_COUNT=$($files.Count)"
    Write-Host 'SCOPE=MANIFEST_GENERATED_ONLY; this does not qualify build, PE imports, runtime dependencies or release.'
    exit 0
} catch {
    [Console]::Error.WriteLine("PACKAGE_MANIFEST_FAIL: $($_.Exception.Message)")
    exit 1
} finally {
    if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath)) {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}
