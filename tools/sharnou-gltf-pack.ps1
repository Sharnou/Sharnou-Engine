[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,

    [Parameter(Mandatory = $true)]
    [string] $Path,

    [long] $MaxOutputBytes = 1GB,

    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($MaxOutputBytes -le 0) { throw 'MaxOutputBytes must be greater than zero.' }
$inputPath = [System.IO.Path]::GetFullPath($Path)
if (-not [System.IO.File]::Exists($inputPath)) { throw "Input file does not exist: $inputPath" }

$inputExtension = [System.IO.Path]::GetExtension($inputPath).ToLowerInvariant()
if ($Mode -eq 'compress' -and $inputExtension -ne '.gltf') {
    throw 'Compression input must use the .gltf extension.'
}
if ($Mode -eq 'decompress' -and $inputExtension -ne '.gltfz') {
    throw 'Decompression input must use the .gltfz extension.'
}

$outputPath = if ($Mode -eq 'compress') {
    $inputPath + 'z'
} else {
    $inputPath.Substring(0, $inputPath.Length - 1)
}
$outputDirectory = [System.IO.Path]::GetDirectoryName($outputPath)
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    throw "Output directory does not exist: $outputDirectory"
}
if ([System.IO.File]::Exists($outputPath) -and -not $Force) {
    throw "Output already exists; pass -Force to replace it: $outputPath"
}

$tempPath = Join-Path $outputDirectory ('.' + [System.IO.Path]::GetFileName($outputPath) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
$sourceStream = $null
$destinationStream = $null
$codec = $null

try {
    $sourceStream = [System.IO.File]::OpenRead($inputPath)
    $destinationStream = [System.IO.File]::Open(
        $tempPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )

    [byte[]]$buffer = New-Object byte[] 65536
    [long]$transferred = 0

    if ($Mode -eq 'compress') {
        $codec = [System.IO.Compression.GZipStream]::new(
            $destinationStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        while (($read = $sourceStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ([long]$read -gt ($MaxOutputBytes - $transferred)) {
                throw "glTF source exceeds the configured $MaxOutputBytes byte processing limit."
            }
            $transferred += [long]$read
            $codec.Write($buffer, 0, $read)
        }
        $codec.Dispose()
        $codec = $null
        $destinationStream.Flush()
        if ($destinationStream.Length -gt $MaxOutputBytes) {
            throw "Compressed transport output exceeds the configured $MaxOutputBytes byte limit."
        }
    } else {
        $codec = [System.IO.Compression.GZipStream]::new(
            $sourceStream,
            [System.IO.Compression.CompressionMode]::Decompress,
            $true
        )
        while (($read = $codec.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ([long]$read -gt ($MaxOutputBytes - $transferred)) {
                throw "Decompressed output exceeds the configured $MaxOutputBytes byte limit."
            }
            $transferred += [long]$read
            $destinationStream.Write($buffer, 0, $read)
        }
        $codec.Dispose()
        $codec = $null
        $destinationStream.Flush()
    }
} catch {
    if ($null -ne $codec) { $codec.Dispose(); $codec = $null }
    if ($null -ne $destinationStream) { $destinationStream.Dispose(); $destinationStream = $null }
    if ($null -ne $sourceStream) { $sourceStream.Dispose(); $sourceStream = $null }
    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
    throw
} finally {
    if ($null -ne $codec) { $codec.Dispose() }
    if ($null -ne $sourceStream) { $sourceStream.Dispose() }
    if ($null -ne $destinationStream) { $destinationStream.Dispose() }
}

try {
    if ([System.IO.File]::Exists($outputPath)) {
        if (-not $Force) { throw "Output appeared during processing; refusing to overwrite: $outputPath" }
        $backupPath = Join-Path $outputDirectory ('.' + [System.IO.Path]::GetFileName($outputPath) + '.' + [guid]::NewGuid().ToString('N') + '.bak')
        [System.IO.File]::Replace($tempPath, $outputPath, $backupPath)
        if ([System.IO.File]::Exists($backupPath)) {
            [System.IO.File]::Delete($backupPath)
        }
    } else {
        [System.IO.File]::Move($tempPath, $outputPath)
    }
} catch {
    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
    throw
}

$outputInfo = Get-Item -LiteralPath $outputPath
$report = [pscustomobject]@{
    schema = 'sharnou-gltf-gzip-transport/1'
    outcome = 'PASS'
    mode = $Mode
    sourcePath = $inputPath
    outputPath = $outputPath
    outputBytes = [long]$outputInfo.Length
    outputSha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
    transportOnly = $true
    approvedRuntimeAsset = $false
    outputFormat = if ($Mode -eq 'compress') { '.gltfz' } else { '.gltf' }
}
$report | ConvertTo-Json -Depth 5 -Compress
