[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,

    [Parameter(Mandatory = $true)]
    [string] $Path,

    [long] $MaxOutputBytes = 256MB,

    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-GzipCrc32 {
    param([Parameter(Mandatory = $true)][string] $Path)

    [long[]]$table = New-Object 'System.Int64[]' 256
    [long]$polynomial = 3988292384
    for ($i = 0; $i -lt 256; $i++) {
        [long]$value = [long]$i
        for ($bit = 0; $bit -lt 8; $bit++) {
            if (($value -band 1) -ne 0) {
                $value = (($value -shr 1) -bxor $polynomial)
            } else {
                $value = ($value -shr 1)
            }
        }
        $table[$i] = $value
    }

    [long]$crc = 4294967295
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        [byte[]]$buffer = New-Object byte[] 65536
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            for ($offset = 0; $offset -lt $read; $offset++) {
                $index = [int](($crc -bxor [long]$buffer[$offset]) -band 255)
                $crc = (($crc -shr 8) -bxor $table[$index])
            }
        }
    } finally {
        $stream.Dispose()
    }
    return [uint32]($crc -bxor 4294967295)
}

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
        if ($sourceStream.Length -lt 18) {
            throw 'Gzip transport is truncated: minimum header and trailer length is 18 bytes.'
        }
        [byte[]]$gzipHeader = New-Object byte[] 10
        if ($sourceStream.Read($gzipHeader, 0, $gzipHeader.Length) -ne $gzipHeader.Length) {
            throw 'Gzip transport header is truncated.'
        }
        if ($gzipHeader[0] -ne 0x1f -or $gzipHeader[1] -ne 0x8b -or $gzipHeader[2] -ne 8 -or $gzipHeader[3] -ne 0) {
            throw 'Gzip transport header is invalid or uses unsupported optional header fields.'
        }
        [byte[]]$gzipTrailer = New-Object byte[] 8
        $sourceStream.Seek(-8, [System.IO.SeekOrigin]::End) | Out-Null
        if ($sourceStream.Read($gzipTrailer, 0, $gzipTrailer.Length) -ne $gzipTrailer.Length) {
            throw 'Gzip transport trailer is truncated.'
        }
        [uint32]$expectedCrc32 = [System.BitConverter]::ToUInt32($gzipTrailer, 0)
        [uint32]$expectedUncompressedBytes = [System.BitConverter]::ToUInt32($gzipTrailer, 4)
        $sourceStream.Seek(0, [System.IO.SeekOrigin]::Begin) | Out-Null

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
        $destinationStream.Dispose()
        $destinationStream = $null
        if ([uint32]$transferred -ne $expectedUncompressedBytes) {
            throw "Gzip trailer size mismatch: expected=$expectedUncompressedBytes actual=$transferred. The stream is truncated or malformed."
        }
        $actualCrc32 = Get-GzipCrc32 -Path $tempPath
        Write-Host ('GZIP_CRC32 expected=0x{0:X8} actual=0x{1:X8} bytes={2}' -f $expectedCrc32, $actualCrc32, $transferred)
        if ([uint32]$actualCrc32 -ne [uint32]$expectedCrc32) {
            throw ('Gzip CRC32 mismatch: expected=0x{0:X8} actual=0x{1:X8}.' -f $expectedCrc32, $actualCrc32)
        }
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
