[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $PackageRoot,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $PackageId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PackageManifest {
    param([string] $Message)
    throw "PACKAGE_MANIFEST_REJECTED: $Message"
}

if ([string]::IsNullOrWhiteSpace($PackageId)) {
    Stop-PackageManifest 'PackageId must contain at least one non-whitespace character.'
}

try {
    $root = [System.IO.Path]::GetFullPath($PackageRoot)
}
catch {
    Stop-PackageManifest "Package root cannot be resolved: $($_.Exception.Message)"
}
if (-not [System.IO.Directory]::Exists($root)) {
    Stop-PackageManifest "Package root does not exist: $root"
}

$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-PackageManifest 'The package root cannot be a symbolic link or reparse point.'
}

$manifestPath = Join-Path $root 'runtime-package.json'
if ([System.IO.File]::Exists($manifestPath)) {
    Stop-PackageManifest "Refusing to overwrite an existing runtime manifest: $manifestPath"
}

$binaryMembers = [System.Collections.Generic.List[object]]::new()
$executablePaths = [System.Collections.Generic.List[string]]::new()
$pendingDirectories = [System.Collections.Generic.Stack[string]]::new()
$pendingDirectories.Push($root)

while ($pendingDirectories.Count -gt 0) {
    $directory = $pendingDirectories.Pop()
    foreach ($entryPath in [System.IO.Directory]::EnumerateFileSystemEntries($directory)) {
        $entry = Get-Item -LiteralPath $entryPath -Force
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-PackageManifest "Symbolic links and reparse points are not permitted in a runtime package: '$entryPath'."
        }

        if ($entry.PSIsContainer) {
            $pendingDirectories.Push($entry.FullName)
            continue
        }

        $extension = $entry.Extension.ToLowerInvariant()
        if ($extension -notin @('.exe', '.dll')) {
            continue
        }

        $relativePath = [System.IO.Path]::GetRelativePath($root, $entry.FullName).Replace('\', '/')
        if ($relativePath.StartsWith('/') -or $relativePath.Contains('../') -or $relativePath -match '^[A-Za-z]:') {
            Stop-PackageManifest "Enumerated package member resolved to a non-relative path: '$relativePath'."
        }

        $stream = $null
        $sha = $null
        try {
            $stream = [System.IO.File]::Open(
                $entry.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::Read
            )
            if ($stream.Length -le 0) {
                Stop-PackageManifest "Runtime binary is empty: '$relativePath'."
            }

            $memberSize = [long]$stream.Length
            $sha = [System.Security.Cryptography.SHA256]::Create()
            $digest = [System.BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        }
        catch {
            if ($_.Exception.Message -like 'PACKAGE_MANIFEST_REJECTED:*') { throw }
            Stop-PackageManifest "Could not read and hash package member '$relativePath': $($_.Exception.Message)"
        }
        finally {
            if ($null -ne $sha) { $sha.Dispose() }
            if ($null -ne $stream) { $stream.Dispose() }
        }

        $kind = if ($extension -eq '.exe') { 'exe' } else { 'dll' }
        if ($kind -eq 'exe') { $executablePaths.Add($relativePath) }
        $binaryMembers.Add([ordered]@{
            path = $relativePath
            kind = $kind
            sizeBytes = $memberSize
            sha256 = $digest
        })
    }
}

if ($binaryMembers.Count -eq 0) {
    Stop-PackageManifest 'The package contains no EXE or DLL runtime binaries.'
}
if ($executablePaths.Count -ne 1 -or $executablePaths[0] -cne 'SharnouEngine.exe') {
    Stop-PackageManifest "The package must contain exactly one executable at the package root named 'SharnouEngine.exe'."
}

$members = @($binaryMembers | Sort-Object -Property path)
$manifest = [ordered]@{
    schema = 'sharnou-runtime-binary-package/1'
    packageId = $PackageId
    members = $members
}
$json = $manifest | ConvertTo-Json -Depth 8
$tempPath = Join-Path $root ('.runtime-package-' + [guid]::NewGuid().ToString('N') + '.tmp')

try {
    [System.IO.File]::WriteAllText($tempPath, $json, [System.Text.UTF8Encoding]::new($false))
    # File.Move without overwrite gives atomic publication and rejects a concurrent destination.
    [System.IO.File]::Move($tempPath, $manifestPath)
}
catch {
    if ([System.IO.File]::Exists($tempPath)) {
        try { [System.IO.File]::Delete($tempPath) } catch {}
    }
    Stop-PackageManifest "Could not atomically publish the runtime package manifest: $($_.Exception.Message)"
}

[pscustomobject]@{
    schema = 'sharnou-runtime-binary-package-manifest-result/1'
    outcome = 'PASS'
    packageId = $PackageId
    manifestPath = $manifestPath
    manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    memberCount = $members.Count
    members = $members
} | ConvertTo-Json -Depth 8
