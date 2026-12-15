[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,

    [Parameter(Mandatory = $true)]
    [string] $Path,

    [long] $MaxInputBytes = 536870912,

    [long] $MaxOutputBytes = 536870912
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-GltfTransport {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "Sharnou glTF transport: $Message"
}

function Assert-TransportInputFile {
    param([string] $InputPath)

    if (-not [System.IO.File]::Exists($InputPath)) {
        Stop-GltfTransport "Input file does not exist: $InputPath"
    }

    $attributes = [System.IO.File]::GetAttributes($InputPath)
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-GltfTransport "Input reparse points are not accepted: $InputPath"
    }

    $info = [System.IO.FileInfo]::new($InputPath)
    if ($info.Length -le 0) {
        Stop-GltfTransport 'Empty transport inputs are not accepted.'
    }
    return $info
}

if ($MaxInputBytes -le 0) {
    Stop-GltfTransport 'MaxInputBytes must be greater than zero.'
}
if ($MaxOutputBytes -le 0) {
    Stop-GltfTransport 'MaxOutputBytes must be greater than zero.'
}

$inputPath = [System.IO.Path]::GetFullPath($Path)
$inputInfo = Assert-TransportInputFile -InputPath $inputPath

if ($inputInfo.Length -gt $MaxInputBytes) {
    Stop-GltfTransport "Input length $($inputInfo.Length) exceeds MaxInputBytes $MaxInputBytes."
}

if ($Mode -eq 'compress') {
    if ([System.IO.Path]::GetExtension($inputPath).ToLowerInvariant() -cne '.gltf') {
        Stop-GltfTransport 'Compression input must have the .gltf extension.'
    }
    $outputPath = $inputPath + 'z'
} else {
    if ([System.IO.Path]::GetExtension($inputPath).ToLowerInvariant() -cne '.gltfz') {
        Stop-GltfTransport 'Decompression input must have the .gltfz extension.'
    }
    $outputPath = $inputPath.Substring(0, $inputPath.Length - 1)
}

if ([System.IO.File]::Exists($outputPath) -or [System.IO.Directory]::Exists($outputPath)) {
    Stop-GltfTransport "Output already exists; refusing to overwrite: $outputPath"
}

$outputDirectory = [System.IO.Path]::GetDirectoryName($outputPath)
if ([string]::IsNullOrWhiteSpace($outputDirectory) -or
    -not [System.IO.Directory]::Exists($outputDirectory)) {
    Stop-GltfTransport "Output directory does not exist: $outputDirectory"
}

$tempPath = Join-Path $outputDirectory ('.sharnou-gltf-transport-' + [guid]::NewGuid().ToString('N') + '.tmp')
$sourceStream = $null
$destinationStream = $null
$codec = $null
$totalInputBytes = [long]0
$totalOutputBytes = [long]0
$expectedGzipSize = [uint32]0
$buffer = New-Object byte[] 8192
$committed = $false

try {
    $sourceStream = [System.IO.File]::Open(
        $inputPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read
    )

    if ($Mode -eq 'decompress') {
        if ($sourceStream.Length -lt 18) {
            Stop-GltfTransport 'GZip input is shorter than its minimum header and trailer length.'
        }

        $header = New-Object byte[] 10
        $headerRead = $sourceStream.Read($header, 0, $header.Length)
        if ($headerRead -ne 10 -or $header[0] -ne 0x1F -or $header[1] -ne 0x8B -or
            $header[2] -ne 0x08 -or (($header[3] -band 0xE0) -ne 0)) {
            Stop-GltfTransport 'Input does not have a supported GZip header.'
        }
        $trailer = New-Object byte[] 8
        $sourceStream.Position = $sourceStream.Length - 8
        $trailerRead = $sourceStream.Read($trailer, 0, $trailer.Length)
        if ($trailerRead -ne 8) {
            Stop-GltfTransport 'GZip trailer is truncated.'
        }
        # GZipStream validates the CRC32 when the member is fully consumed.
        # The ISIZE check independently catches truncated/missing footer bytes,
        # which some GZipStream implementations otherwise treat as clean EOF.
        $expectedGzipSize = [System.BitConverter]::ToUInt32($trailer, 4)
        $sourceStream.Position = 0
    }

    $destinationStream = [System.IO.File]::Open(
        $tempPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )

    if ($Mode -eq 'compress') {
        $codec = [System.IO.Compression.GZipStream]::new(
            $destinationStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )

        while (($read = $sourceStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $totalInputBytes += $read
            if ($totalInputBytes -gt $MaxInputBytes) {
                Stop-GltfTransport "Input grew beyond MaxInputBytes $MaxInputBytes while being read."
            }

            $codec.Write($buffer, 0, $read)
            $totalOutputBytes = $destinationStream.Length
            if ($totalOutputBytes -gt $MaxOutputBytes) {
                Stop-GltfTransport "Compressed output exceeded MaxOutputBytes $MaxOutputBytes."
            }
        }

    } else {
        $codec = [System.IO.Compression.GZipStream]::new(
            $sourceStream,
            [System.IO.Compression.CompressionMode]::Decompress,
            $true
        )

        while (($read = $codec.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $totalOutputBytes += $read
            if ($totalOutputBytes -gt $MaxOutputBytes) {
                Stop-GltfTransport "Decompressed output exceeded MaxOutputBytes $MaxOutputBytes."
            }

            $destinationStream.Write($buffer, 0, $read)
        }

        if ($totalOutputBytes -eq 0) {
            Stop-GltfTransport 'GZip stream produced no decompressed data.'
        }
        $destinationStream.Flush()
    }

    if ($Mode -eq 'decompress') {
        $totalInputBytes = $sourceStream.Length
    }
    $codec.Dispose()
    $codec = $null

    if ($Mode -eq 'decompress') {
        $actualGzipSize = [uint32]($totalOutputBytes -band 0xFFFFFFFFL)
        if ($actualGzipSize -ne $expectedGzipSize) {
            Stop-GltfTransport "GZip ISIZE mismatch: trailer=$expectedGzipSize decompressed=$actualGzipSize."
        }
    }

    $destinationStream.Flush()
    $totalOutputBytes = $destinationStream.Length
    if ($totalOutputBytes -gt $MaxOutputBytes) {
        Stop-GltfTransport "Transport output exceeded MaxOutputBytes $MaxOutputBytes."
    }
    $destinationStream.Dispose()
    $destinationStream = $null
    $sourceStream.Dispose()
    $sourceStream = $null

    # File.Move without overwrite is an atomic same-volume commit. Any failure
    # leaves the previous destination untouched and the temporary file removable.
    [System.IO.File]::Move($tempPath, $outputPath)
    $committed = $true

    $outputInfo = [System.IO.FileInfo]::new($outputPath)
    Write-Host "PASS: $Mode transport completed."
    Write-Host "Input bytes: $totalInputBytes"
    Write-Host "Output bytes: $($outputInfo.Length)"
    Write-Host "Output path: $outputPath"
    Write-Host 'NOTICE: .gltfz is a bounded transport derivative, not an approved Sharnou runtime asset format.'
} finally {
    if ($null -ne $codec) { $codec.Dispose() }
    if ($null -ne $destinationStream) { $destinationStream.Dispose() }
    if ($null -ne $sourceStream) { $sourceStream.Dispose() }

    if (-not $committed -and [System.IO.File]::Exists($tempPath)) {
        Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
}
