[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,
    [Parameter(Mandatory = $true)]
    [string] $Path,
    [long] $MaxOutputBytes = 536870912,
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$inputPath = [System.IO.Path]::GetFullPath($Path)
if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) { throw "File not found: $inputPath" }
$inputItem = Get-Item -LiteralPath $inputPath -Force
if (($inputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse-point input files are not supported.' }

if ($Mode -eq 'compress') {
    if ([System.IO.Path]::GetExtension($inputPath).ToLowerInvariant() -ne '.gltf') { throw 'Compression input must be .gltf.' }
    $outputPath = $inputPath + 'z'
} else {
    if ([System.IO.Path]::GetExtension($inputPath).ToLowerInvariant() -ne '.gltfz') { throw 'Decompression input must be .gltfz.' }
    if ($MaxOutputBytes -le 0) { throw 'MaxOutputBytes must be greater than zero.' }
    $outputPath = $inputPath.Substring(0, $inputPath.Length - 1)
}

if ([System.StringComparer]::OrdinalIgnoreCase.Equals($inputPath, $outputPath)) { throw 'Input and output paths must differ.' }
if ((Test-Path -LiteralPath $outputPath -PathType Leaf) -and -not $Force) {
    throw "Output already exists; specify -Force to replace it: $outputPath"
}
if ((Test-Path -LiteralPath $outputPath) -and (Test-Path -LiteralPath $outputPath -PathType Container)) {
    throw "Output path is a directory: $outputPath"
}

$tempPath = $outputPath + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
$sourceStream = $null
$destinationStream = $null
$codec = $null
[long] $outputBytes = 0

try {
    $sourceStream = [System.IO.File]::Open($inputPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    $destinationStream = [System.IO.File]::Create($tempPath)
    $buffer = New-Object byte[] 65536

    if ($Mode -eq 'compress') {
        $codec = [System.IO.Compression.GZipStream]::new(
            $destinationStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        while (($read = $sourceStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $codec.Write($buffer, 0, $read)
            $outputBytes += $read
        }
    } else {
        $codec = [System.IO.Compression.GZipStream]::new(
            $sourceStream,
            [System.IO.Compression.CompressionMode]::Decompress,
            $true
        )
        while (($read = $codec.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($outputBytes -gt ($MaxOutputBytes - $read)) {
                throw "Decompressed output exceeds MaxOutputBytes=$MaxOutputBytes."
            }
            $destinationStream.Write($buffer, 0, $read)
            $outputBytes += $read
        }
    }

    $codec.Dispose()
    $codec = $null
    $destinationStream.Flush($true)
    $destinationStream.Dispose()
    $destinationStream = $null
    $sourceStream.Dispose()
    $sourceStream = $null

    if (Test-Path -LiteralPath $outputPath -PathType Leaf) {
        if (-not $Force) { throw "Output appeared during conversion; refusing to overwrite: $outputPath" }
        $backupPath = $outputPath + '.' + [Guid]::NewGuid().ToString('N') + '.bak'
        [System.IO.File]::Replace($tempPath, $outputPath, $backupPath)
        if (Test-Path -LiteralPath $backupPath -PathType Leaf) {
            Remove-Item -LiteralPath $backupPath -Force
        }
    } else {
        [System.IO.File]::Move($tempPath, $outputPath)
    }

    $outputHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "ASSET_PACK_RESULT=PASS"
    Write-Host "ASSET_PACK_MODE=$Mode"
    Write-Host 'ASSET_PACK_ROLE=TRANSPORT_ONLY_NOT_RUNTIME'
    Write-Host "ASSET_PACK_OUTPUT=$outputPath"
    Write-Host "ASSET_PACK_BYTES=$((Get-Item -LiteralPath $outputPath).Length)"
    Write-Host "ASSET_PACK_SHA256=$outputHash"
}
catch {
    if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
    throw
}
finally {
    if ($null -ne $codec) { $codec.Dispose() }
    if ($null -ne $sourceStream) { $sourceStream.Dispose() }
    if ($null -ne $destinationStream) { $destinationStream.Dispose() }
    if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
}
