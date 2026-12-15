# Bounded gzip transport helper for authored .gltf text.
# .gltfz is an intermediate transport artifact, never a Sharnou runtime asset format.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,

    [Parameter(Mandatory = $true)]
    [string] $Path,

    [long] $MaximumOutputBytes = 1GB,

    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Copy-StreamWithLimit {
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream] $Source,
        [Parameter(Mandatory = $true)][System.IO.Stream] $Destination,
        [Parameter(Mandatory = $true)][long] $MaximumBytes
    )

    $buffer = New-Object byte[] 65536
    [long]$total = 0
    while (($read = $Source.Read($buffer, 0, $buffer.Length)) -gt 0) {
        if ([long]$read -gt ($MaximumBytes - $total)) {
            throw "Payload exceeds the configured maximum output size of $MaximumBytes bytes."
        }
        $Destination.Write($buffer, 0, $read)
        $total += $read
    }
    return $total
}

function Publish-TemporaryOutput {
    param(
        [string] $TemporaryPath,
        [string] $OutputPath,
        [bool] $AllowOverwrite
    )

    if (Test-Path -LiteralPath $OutputPath) {
        if (-not $AllowOverwrite) {
            throw "Output already exists; pass -Force to replace it: $OutputPath"
        }

        # .NET Framework's File.Replace requires a valid backup path.
        # Keep the backup beside the destination so replacement stays on one volume.
        $backupPath = $OutputPath + '.backup.' + [Guid]::NewGuid().ToString('N')
        try {
            [System.IO.File]::Replace($TemporaryPath, $OutputPath, $backupPath)
        } finally {
            if (Test-Path -LiteralPath $backupPath) {
                Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        [System.IO.File]::Move($TemporaryPath, $OutputPath)
    }
}

$inputStream = $null
$outputStream = $null
$codecStream = $null
$temporaryPath = $null
$outputPath = $null

try {
    if ($MaximumOutputBytes -le 0) {
        throw 'MaximumOutputBytes must be greater than zero.'
    }

    $inputPath = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $inputPath -PathType Leaf)) {
        throw "Input file not found: $inputPath"
    }

    $inputExtension = [System.IO.Path]::GetExtension($inputPath).ToLowerInvariant()
    if ($Mode -eq 'compress') {
        if ($inputExtension -ne '.gltf') {
            throw 'Compression input must use the .gltf extension.'
        }
        $outputPath = $inputPath + 'z'
    } else {
        if ($inputExtension -ne '.gltfz') {
            throw 'Decompression input must use the .gltfz transport extension.'
        }
        $outputPath = $inputPath.Substring(0, $inputPath.Length - 1)
    }

    $inputItem = Get-Item -LiteralPath $inputPath
    if ($Mode -eq 'compress' -and [long]$inputItem.Length -gt $MaximumOutputBytes) {
        throw "Input glTF exceeds the configured maximum output size of $MaximumOutputBytes bytes."
    }
    if ((Test-Path -LiteralPath $outputPath) -and -not $Force) {
        throw "Output already exists; pass -Force to replace it: $outputPath"
    }

    $temporaryPath = $outputPath + '.tmp.' + [Guid]::NewGuid().ToString('N')
    $inputStream = [System.IO.File]::Open(
        $inputPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read
    )
    $outputStream = [System.IO.File]::Open(
        $temporaryPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )

    [long]$payloadBytes = 0
    if ($Mode -eq 'compress') {
        $codecStream = [System.IO.Compression.GZipStream]::new(
            $outputStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        $payloadBytes = Copy-StreamWithLimit -Source $inputStream -Destination $codecStream -MaximumBytes $MaximumOutputBytes
        $codecStream.Dispose()
        $codecStream = $null
    } else {
        $codecStream = [System.IO.Compression.GZipStream]::new(
            $inputStream,
            [System.IO.Compression.CompressionMode]::Decompress,
            $true
        )
        $payloadBytes = Copy-StreamWithLimit -Source $codecStream -Destination $outputStream -MaximumBytes $MaximumOutputBytes
        $codecStream.Dispose()
        $codecStream = $null
    }

    $outputStream.Flush()
    $outputStream.Dispose()
    $outputStream = $null
    $inputStream.Dispose()
    $inputStream = $null

    Publish-TemporaryOutput -TemporaryPath $temporaryPath -OutputPath $outputPath -AllowOverwrite ([bool]$Force)
    $temporaryPath = $null

    Write-Host 'TRANSPORT_RESULT=PASS'
    Write-Host "MODE=$Mode"
    Write-Host "OUTPUT=$outputPath"
    Write-Host "UNCOMPRESSED_BYTES=$payloadBytes"
    Write-Host 'RUNTIME_ASSET=NO (.gltfz is transport-only; Engine runtime formats are governed separately.)'
    exit 0
} catch {
    [Console]::Error.WriteLine("GLTF_TRANSPORT_FAIL: $($_.Exception.Message)")
    exit 1
} finally {
    if ($null -ne $codecStream) { $codecStream.Dispose() }
    if ($null -ne $outputStream) { $outputStream.Dispose() }
    if ($null -ne $inputStream) { $inputStream.Dispose() }
    if ($null -ne $temporaryPath -and (Test-Path -LiteralPath $temporaryPath)) {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
    }
}
