[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string] $PackageRoot,
    [Parameter(Mandatory = $true)][string] $OutputPath,
    [string] $PrimaryExecutable = 'SharnouEngine.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PackageManifest {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "SHARNOU_PACKAGE_MANIFEST: $Message"
}

function Get-ManifestSafeRelativePath {
    param([Parameter(Mandatory = $true)][string] $Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -cne $Path.Trim() -or
        $Path.Contains(':') -or [System.IO.Path]::IsPathRooted($Path) -or $Path -match '^[\\/]') {
        Stop-PackageManifest "Primary executable path must be relative and canonical: $Path"
    }
    $segments = @($Path -split '[\\/]')
    foreach ($segment in $segments) {
        if ([string]::IsNullOrEmpty($segment) -or $segment -eq '.' -or $segment -eq '..' -or
            $segment.EndsWith('.') -or $segment.EndsWith(' ') -or
            $segment.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
            Stop-PackageManifest "Primary executable path contains an unsafe segment: $Path"
        }
    }
    if ([System.IO.Path]::GetExtension($Path) -ine '.exe') {
        Stop-PackageManifest 'PrimaryExecutable must have an .exe extension.'
    }
    return ($segments -join '/')
}

function Get-PackageFiles {
    param([Parameter(Mandatory = $true)][string] $Root)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-PackageManifest "Package contains a reparse point or symbolic link: $($item.FullName)"
            }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
            } else {
                $files.Add($item.FullName)
            }
        }
    }
    $files.Sort([System.StringComparer]::OrdinalIgnoreCase)
    return $files.ToArray()
}

if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) {
    Stop-PackageManifest "Package root does not exist: $PackageRoot"
}
$root = [System.IO.Path]::GetFullPath($PackageRoot)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-PackageManifest 'Package root cannot be a reparse point or symbolic link.'
}
$rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$primary = Get-ManifestSafeRelativePath -Path $PrimaryExecutable

$outputFullPath = [System.IO.Path]::GetFullPath($OutputPath)
if ($outputFullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Stop-PackageManifest 'OutputPath must be outside PackageRoot.'
}
$outputDirectory = Split-Path -Parent $outputFullPath
if ([string]::IsNullOrWhiteSpace($outputDirectory)) {
    Stop-PackageManifest 'OutputPath must identify a file in an existing directory.'
}
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
if (Test-Path -LiteralPath $outputFullPath) {
    $existingOutput = Get-Item -LiteralPath $outputFullPath -Force
    if ($existingOutput.PSIsContainer -or
        (($existingOutput.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        Stop-PackageManifest 'Existing OutputPath must be a regular file, not a directory or reparse point.'
    }
}

$packageFiles = @(Get-PackageFiles -Root $root)
if ($packageFiles.Count -eq 0) {
    Stop-PackageManifest 'Package root contains no files.'
}

$members = New-Object 'System.Collections.Generic.List[object]'
$primaryFound = $false
$totalBytes = [UInt64]0
foreach ($filePath in $packageFiles) {
    $relative = $filePath.Substring($rootPrefix.Length) -replace '\\', '/'
    if ($relative -match '(^|/)\.\.?(?:/|$)') {
        Stop-PackageManifest "Package contains a non-canonical file path: $relative"
    }
    $extension = [System.IO.Path]::GetExtension($relative)
    if ($extension -ieq '.gltfz') {
        Stop-PackageManifest "Transport-only .gltfz files are not permitted in runtime packages: $relative"
    }
    if ($extension -ieq '.exe') {
        if (-not $relative.Equals($primary, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-PackageManifest "Unexpected additional executable in runtime package: $relative"
        }
        $role = 'primary-executable'
        $primaryFound = $true
    } elseif ($extension -ieq '.dll') {
        $role = 'runtime-dll'
    } else {
        $role = 'runtime-data'
    }

    $file = Get-Item -LiteralPath $filePath -Force
    $bytes = [UInt64]$file.Length
    if ([UInt64]::MaxValue - $totalBytes -lt $bytes) {
        Stop-PackageManifest 'Package byte count overflowed UInt64.'
    }
    $totalBytes += $bytes
    $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $members.Add([pscustomobject]@{
        path = $relative
        role = $role
        bytes = $bytes
        sha256 = $hash
    })
}

if (-not $primaryFound) {
    Stop-PackageManifest "Required primary executable was not found: $primary"
}

$manifest = [pscustomobject]@{
    schema = 'sharnou-runtime-package/1'
    primaryExecutable = $primary
    members = @($members.ToArray())
}
$json = $manifest | ConvertTo-Json -Depth 8
$tempPath = $outputFullPath + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
$backupPath = $outputFullPath + '.' + [Guid]::NewGuid().ToString('N') + '.bak'
try {
    [System.IO.File]::WriteAllText($tempPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $outputFullPath -PathType Leaf) {
        [System.IO.File]::Replace($tempPath, $outputFullPath, $backupPath)
        if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
            Remove-Item -LiteralPath $backupPath -Force
        }
    } else {
        [System.IO.File]::Move($tempPath, $outputFullPath)
    }
} finally {
    if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
        Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
    }
}

$manifestHash = (Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output ([pscustomobject]@{
    schema = 'sharnou-package-manifest-generation-report/1'
    outcome = 'PASS'
    manifest_path = $outputFullPath
    manifest_sha256 = $manifestHash
    primary_executable = $primary
    member_count = $members.Count
    total_bytes = $totalBytes
})
