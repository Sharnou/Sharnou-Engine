[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('compress', 'decompress')][string] $Mode,
    [Parameter(Mandatory = $true)][string] $Path,
    [string] $OutputPath = '',
    [UInt64] $MaxExpandedBytes = 536870912,
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-GltfTransport {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "SHARNOU_GLTF_TRANSPORT: $Message"
}

function Read-GzipTrailerSize {
    param([Parameter(Mandatory = $true)][System.IO.Stream] $Stream)

    if (-not $Stream.CanSeek -or $Stream.Length -lt 18) {
        Stop-GltfTransport 'GZIP input is too short to contain a complete header and trailer.'
    }

    $Stream.Position = 0
    $header = New-Object byte[] 10
    $read = $Stream.Read($header, 0, $header.Length)
    if ($read -ne $header.Length) {
        Stop-GltfTransport 'GZIP fixed header is truncated.'
    }
    if ($header[0] -ne 0x1F -or $header[1] -ne 0x8B -or $header[2] -ne 8) {
        Stop-GltfTransport 'Input does not have a valid GZIP signature and DEFLATE method.'
    }

    $flags = [int]$header[3]
    if (($flags -band 0xE0) -ne 0) {
        Stop-GltfTransport 'GZIP header uses reserved flag bits.'
    }
    $trailerStart = [Int64]($Stream.Length - 8)

    if (($flags -band 0x04) -ne 0) {
        $xlenBytes = New-Object byte[] 2
        if ($Stream.Read($xlenBytes, 0, 2) -ne 2) {
            Stop-GltfTransport 'GZIP extra-field length is truncated.'
        }
        $extraLength = [int][System.BitConverter]::ToUInt16($xlenBytes, 0)
        if (($Stream.Position + $extraLength) -gt $trailerStart) {
            Stop-GltfTransport 'GZIP extra field overlaps or exceeds the trailer.'
        }
        $Stream.Position += $extraLength
    }

    foreach ($flag in @(0x08, 0x10)) {
        if (($flags -band $flag) -ne 0) {
            $terminated = $false
            while ($Stream.Position -lt $trailerStart) {
                if ($Stream.ReadByte() -eq 0) {
                    $terminated = $true
                    break
                }
            }
            if (-not $terminated) {
                Stop-GltfTransport 'GZIP optional name/comment field is not terminated before the trailer.'
            }
        }
    }

    if (($flags -band 0x02) -ne 0) {
        if (($Stream.Position + 2) -gt $trailerStart) {
            Stop-GltfTransport 'GZIP header checksum field is truncated.'
        }
        $Stream.Position += 2
    }
    if ($Stream.Position -gt $trailerStart) {
        Stop-GltfTransport 'GZIP header fields overlap the trailer.'
    }

    $Stream.Position = $Stream.Length - 4
    $sizeBytes = New-Object byte[] 4
    if ($Stream.Read($sizeBytes, 0, 4) -ne 4) {
        Stop-GltfTransport 'GZIP uncompressed-size trailer is truncated.'
    }
    return [UInt32][System.BitConverter]::ToUInt32($sizeBytes, 0)
}

function Copy-GzipBounded {
    param(
        [Parameter(Mandatory = $true)][string] $Source,
        [Parameter(Mandatory = $true)][string] $Destination,
        [Parameter(Mandatory = $true)][bool] $Compress,
        [Parameter(Mandatory = $true)][UInt64] $MaximumBytes
    )

    $sourceStream = $null
    $destinationStream = $null
    $codec = $null
    $buffer = New-Object byte[] 65536
    $totalBytes = [UInt64]0

    try {
        $sourceStream = [System.IO.File]::Open(
            $Source,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read
        )
        if ($sourceStream.Length -eq 0) {
            Stop-GltfTransport 'Empty input files are not valid transport payloads.'
        }

        $expectedGzipSize = $null
        if (-not $Compress) {
            $expectedGzipSize = Read-GzipTrailerSize -Stream $sourceStream
            $sourceStream.Position = 0
        }

        $destinationStream = [System.IO.File]::Open(
            $Destination,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )

        if ($Compress) {
            $codec = [System.IO.Compression.GZipStream]::new(
                $destinationStream,
                [System.IO.Compression.CompressionLevel]::Optimal,
                $true
            )
        } else {
            $codec = [System.IO.Compression.GZipStream]::new(
                $sourceStream,
                [System.IO.Compression.CompressionMode]::Decompress,
                $true
            )
        }

        while ($true) {
            if ($Compress) {
                $read = $sourceStream.Read($buffer, 0, $buffer.Length)
            } else {
                $read = $codec.Read($buffer, 0, $buffer.Length)
            }
            if ($read -le 0) { break }

            if ([UInt64]::MaxValue - $totalBytes -lt [UInt64]$read) {
                Stop-GltfTransport 'Transport byte count overflowed UInt64.'
            }
            $totalBytes += [UInt64]$read
            if ($totalBytes -gt $MaximumBytes) {
                Stop-GltfTransport "Expanded/source payload exceeds configured limit $MaximumBytes bytes."
            }

            if ($Compress) {
                $codec.Write($buffer, 0, $read)
            } else {
                $destinationStream.Write($buffer, 0, $read)
            }
        }

        if ($totalBytes -eq 0) {
            Stop-GltfTransport 'Decoded transport payload is empty.'
        }
        $codec.Dispose()
        $codec = $null

        if (-not $Compress) {
            $actualGzipSize = [UInt32]($totalBytes % [UInt64]4294967296)
            if ($actualGzipSize -ne $expectedGzipSize) {
                Stop-GltfTransport "GZIP uncompressed-size trailer mismatch; trailer=$expectedGzipSize actual=$actualGzipSize. Input may be truncated or corrupt."
            }
        }

        $destinationStream.Flush()
        return $totalBytes
    } finally {
        if ($null -ne $codec) {
            try { $codec.Dispose() } catch {}
        }
        if ($null -ne $sourceStream) {
            $sourceStream.Dispose()
        }
        if ($null -ne $destinationStream) {
            $destinationStream.Dispose()
        }
    }
}

if ($MaxExpandedBytes -eq 0) {
    Stop-GltfTransport 'MaxExpandedBytes must be greater than zero.'
}
$inputPath = [System.IO.Path]::GetFullPath($Path)
if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) {
    Stop-GltfTransport "Input file does not exist: $inputPath"
}
$inputItem = Get-Item -LiteralPath $inputPath -Force
if (($inputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-GltfTransport 'Input file cannot be a symbolic link or reparse point.'
}
if ($inputItem.Length -eq 0) {
    Stop-GltfTransport 'Input file is empty.'
}

$inputExtension = [System.IO.Path]::GetExtension($inputPath).ToLowerInvariant()
if ($Mode -eq 'compress') {
    if ($inputExtension -cne '.gltf') {
        Stop-GltfTransport 'Compression input must use the .gltf extension.'
    }
    $expectedOutputExtension = '.gltfz'
    $defaultOutput = $inputPath + 'z'
} else {
    if ($inputExtension -cne '.gltfz') {
        Stop-GltfTransport 'Decompression input must use the .gltfz extension.'
    }
    $expectedOutputExtension = '.gltf'
    $defaultOutput = $inputPath.Substring(0, $inputPath.Length - 1)
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $outputFullPath = [System.IO.Path]::GetFullPath($defaultOutput)
} else {
    $outputFullPath = [System.IO.Path]::GetFullPath($OutputPath)
}
if ([System.IO.Path]::GetExtension($outputFullPath) -cne $expectedOutputExtension) {
    Stop-GltfTransport "Output extension must be $expectedOutputExtension for mode '$Mode'."
}
if ($outputFullPath.Equals($inputPath, [System.StringComparison]::OrdinalIgnoreCase)) {
    Stop-GltfTransport 'Input and output paths must be different.'
}

$outputDirectory = Split-Path -Parent $outputFullPath
if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
if (Test-Path -LiteralPath $outputFullPath) {
    $existingOutput = Get-Item -LiteralPath $outputFullPath -Force
    if ($existingOutput.PSIsContainer -or (($existingOutput.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        Stop-GltfTransport 'Existing output must be a regular file, not a directory or reparse point.'
    }
    if (-not $Force) {
        Stop-GltfTransport "Output already exists; specify -Force to replace it: $outputFullPath"
    }
}

$tempPath = Join-Path $outputDirectory ([System.IO.Path]::GetFileName($outputFullPath) + '.' + [Guid]::NewGuid().ToString('N') + '.tmp')
$backupPath = Join-Path $outputDirectory ([System.IO.Path]::GetFileName($outputFullPath) + '.' + [Guid]::NewGuid().ToString('N') + '.bak')
$inputBytes = [UInt64]$inputItem.Length
try {
    $processedBytes = Copy-GzipBounded -Source $inputPath -Destination $tempPath -Compress ($Mode -eq 'compress') -MaximumBytes $MaxExpandedBytes

    if (Test-Path -LiteralPath $outputFullPath) {
        if (-not $Force) {
            Stop-GltfTransport "Output appeared during processing and -Force was not set: $outputFullPath"
        }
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

$outputItem = Get-Item -LiteralPath $outputFullPath
$report = [pscustomobject]@{
    schema = 'sharnou-gltf-transport-report/1'
    outcome = 'PASS'
    mode = $Mode
    transport_only = $true
    runtime_asset = $false
    input_path = $inputPath
    input_bytes = $inputBytes
    output_path = $outputFullPath
    output_bytes = [UInt64]$outputItem.Length
    processed_payload_bytes = $processedBytes
    gzip_isize_verified = ($Mode -eq 'decompress')
    gzip_crc32_verified = $false
    integrity_scope = if ($Mode -eq 'decompress') { 'gzip-header-and-isize; crc32-not-verified' } else { 'output-sha256-only' }
    output_sha256 = (Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
}
Write-Output $report
