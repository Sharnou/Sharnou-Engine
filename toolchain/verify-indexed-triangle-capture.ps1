[CmdletBinding()]
param(
    [string] $CapturePath = '',
    [string] $ReportPath = '',
    [switch] $WriteReport,
    [switch] $VerifyReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([bool]$WriteReport -eq [bool]$VerifyReport) {
    throw 'Select exactly one mode: -WriteReport or -VerifyReport.'
}
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::IsNullOrWhiteSpace($CapturePath)) {
    $CapturePath = Join-Path $repo 'SharnouEngineFrameCapture.rgba'
} elseif (-not [System.IO.Path]::IsPathRooted($CapturePath)) {
    $CapturePath = [System.IO.Path]::GetFullPath((Join-Path $repo $CapturePath))
}
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $repo 'Build\Evidence\IndexedTrianglePixelVerification.json'
} elseif (-not [System.IO.Path]::IsPathRooted($ReportPath)) {
    $ReportPath = [System.IO.Path]::GetFullPath((Join-Path $repo $ReportPath))
}
function Fail-Capture {
    param([string] $Message)
    throw "Indexed-triangle captured-frame verification failed: $Message"
}
if (-not (Test-Path -LiteralPath $CapturePath -PathType Leaf)) { Fail-Capture "GPU capture file is missing: $CapturePath" }

$bytes = [System.IO.File]::ReadAllBytes($CapturePath)
if ($bytes.Length -lt 24) { Fail-Capture 'Capture is shorter than the 24-byte SNRGBA01 header.' }
$magic = [System.Text.Encoding]::ASCII.GetString($bytes, 0, 8)
if ($magic -cne 'SNRGBA01') { Fail-Capture "Unexpected capture signature '$magic'." }
$width = [BitConverter]::ToUInt32($bytes, 8)
$height = [BitConverter]::ToUInt32($bytes, 12)
$rowPitch = [BitConverter]::ToUInt32($bytes, 16)
$payloadBytes = [BitConverter]::ToUInt32($bytes, 20)
if ($width -ne 960 -or $height -ne 540) { Fail-Capture "Unexpected image dimensions $width x $height; expected 960 x 540." }
if ($rowPitch -lt ($width * 4) -or $rowPitch -gt 32768 -or ($rowPitch % 4) -ne 0) { Fail-Capture "Invalid mapped row pitch: $rowPitch." }
$expectedPayload = [UInt64]$rowPitch * [UInt64]$height
if ($expectedPayload -ne [UInt64]$payloadBytes) { Fail-Capture 'Header payload length does not equal rowPitch * height.' }
if ([UInt64]$bytes.Length -ne (24 + $expectedPayload)) { Fail-Capture "Capture file size mismatch: expected $([UInt64](24 + $expectedPayload)) bytes, found $($bytes.Length)." }

function Get-Pixel {
    param([int] $X, [int] $Y)
    if ($X -lt 0 -or $X -ge $width -or $Y -lt 0 -or $Y -ge $height) { Fail-Capture "Pixel coordinate ($X,$Y) is outside the capture." }
    $p = 24 + ($Y * [int]$rowPitch) + ($X * 4)
    return [pscustomobject]@{ r = [int]$bytes[$p]; g = [int]$bytes[$p + 1]; b = [int]$bytes[$p + 2]; a = [int]$bytes[$p + 3] }
}
function Test-TrianglePixel {
    param([object] $Pixel)
    return ($Pixel.r -ge 240 -and $Pixel.g -ge 45 -and $Pixel.g -le 80 -and $Pixel.b -le 40 -and $Pixel.a -ge 240)
}
function Test-BackgroundPixel {
    param([object] $Pixel)
    return ([Math]::Abs($Pixel.r - 15) -le 8 -and [Math]::Abs($Pixel.g - 31) -le 8 -and [Math]::Abs($Pixel.b - 61) -le 8 -and $Pixel.a -ge 240)
}

$interiorResults = @()
foreach ($sample in @(
    [pscustomobject]@{ x = 480; y = 270 },
    [pscustomobject]@{ x = 440; y = 270 },
    [pscustomobject]@{ x = 520; y = 270 },
    [pscustomobject]@{ x = 480; y = 320 }
)) {
    $pixel = Get-Pixel -X $sample.x -Y $sample.y
    if (-not (Test-TrianglePixel -Pixel $pixel)) {
        Fail-Capture "Expected triangle color at ($($sample.x),$($sample.y)); received RGBA $($pixel.r),$($pixel.g),$($pixel.b),$($pixel.a)."
    }
    $interiorResults += [pscustomobject]@{ x = $sample.x; y = $sample.y; rgba = @($pixel.r,$pixel.g,$pixel.b,$pixel.a); result = 'PASS' }
}
$backgroundResults = @()
foreach ($sample in @(
    [pscustomobject]@{ x = 40; y = 40 },
    [pscustomobject]@{ x = 900; y = 500 },
    [pscustomobject]@{ x = 900; y = 40 },
    [pscustomobject]@{ x = 40; y = 500 }
)) {
    $pixel = Get-Pixel -X $sample.x -Y $sample.y
    if (-not (Test-BackgroundPixel -Pixel $pixel)) {
        Fail-Capture "Expected clear-color background at ($($sample.x),$($sample.y)); received RGBA $($pixel.r),$($pixel.g),$($pixel.b),$($pixel.a)."
    }
    $backgroundResults += [pscustomobject]@{ x = $sample.x; y = $sample.y; rgba = @($pixel.r,$pixel.g,$pixel.b,$pixel.a); result = 'PASS' }
}

# Scan every visible pixel, independently of the renderer's own success marker.
$trianglePixelCount = [int]0
$minX = [int]$width; $maxX = [int]-1; $minY = [int]$height; $maxY = [int]-1
for ($y = 0; $y -lt [int]$height; $y++) {
    $row = 24 + ($y * [int]$rowPitch)
    for ($x = 0; $x -lt [int]$width; $x++) {
        $p = $row + ($x * 4)
        $red = [int]$bytes[$p]
        if ($red -lt 240) { continue }
        $green = [int]$bytes[$p + 1]
        if ($green -lt 45 -or $green -gt 80) { continue }
        $blue = [int]$bytes[$p + 2]
        if ($blue -gt 40 -or $bytes[$p + 3] -lt 240) { continue }
        $trianglePixelCount++
        if ($x -lt $minX) { $minX = $x }; if ($x -gt $maxX) { $maxX = $x }
        if ($y -lt $minY) { $minY = $y }; if ($y -gt $maxY) { $maxY = $y }
    }
}
if ($trianglePixelCount -lt 75000 -or $trianglePixelCount -gt 130000) {
    Fail-Capture "Triangle-colored coverage is outside 75,000..130,000 pixels: $trianglePixelCount."
}
if ($minX -lt 150 -or $minX -gt 185 -or $maxX -lt 775 -or $maxX -gt 810 -or
    $minY -lt 75 -or $minY -gt 115 -or $maxY -lt 405 -or $maxY -gt 440) {
    Fail-Capture "Triangle bounding box is inconsistent with the locked geometry: [$minX,$minY]-[$maxX,$maxY]."
}

$hash = (Get-FileHash -LiteralPath $CapturePath -Algorithm SHA256).Hash.ToLowerInvariant()
$facts = [ordered]@{
    capture_path = [System.IO.Path]::GetFileName($CapturePath)
    capture_sha256 = $hash
    capture_size_bytes = $bytes.Length
    signature = $magic
    width = [int]$width
    height = [int]$height
    pixel_format = 'R8G8B8A8_UNORM'
    channel_order = 'RGBA'
    row_pitch_bytes = [int]$rowPitch
    payload_bytes = [int]$payloadBytes
    source = 'D3D11 staging texture copied from the rendered swap-chain back buffer and mapped with D3D11_MAP_READ'
    triangle = [ordered]@{
        topology = 'D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST'
        index_format = 'DXGI_FORMAT_R32_UINT'
        index_count = 3
        expected_pixel_rgba = @(255,64,16,255)
        colored_pixel_count = $trianglePixelCount
        bounding_box = [ordered]@{ min_x = $minX; min_y = $minY; max_x = $maxX; max_y = $maxY }
        interior_samples = $interiorResults
    }
    background_samples = $backgroundResults
}
$report = [ordered]@{
    schema = 'sharnou-indexed-triangle-pixel-verification/1'
    outcome = 'PASS_FOR_DECLARED_PIXEL_SCOPE_ONLY'
    verifier = 'independent PowerShell raw-RGBA parser and full-frame pixel scan'
    facts = $facts
}
if ($WriteReport) {
    $directory = Split-Path -Parent $ReportPath
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    [System.IO.File]::WriteAllText($ReportPath, ($report | ConvertTo-Json -Depth 12) + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    Write-Host 'INDEXED_TRIANGLE_PIXEL_VERIFICATION=PASS' -ForegroundColor Green
    Write-Host ("CAPTURE_SHA256={0}" -f $hash)
    Write-Host ("TRIANGLE_PIXELS={0}" -f $trianglePixelCount)
    Write-Host ("ROW_PITCH={0}" -f $rowPitch)
    return
}

if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf)) { Fail-Capture 'Independent pixel-verification report is missing.' }
$existing = Get-Content -LiteralPath $ReportPath -Raw | ConvertFrom-Json
if ($existing.schema -cne $report.schema -or $existing.outcome -cne $report.outcome) { Fail-Capture 'Pixel-verification report schema or outcome does not match.' }
$existingFacts = $existing.facts | ConvertTo-Json -Depth 12 -Compress
$currentFacts = $facts | ConvertTo-Json -Depth 12 -Compress
if ($existingFacts -cne $currentFacts) { Fail-Capture 'Recomputed capture facts do not match the saved pixel-verification report.' }
Write-Host 'PASS: independent frame pixels and saved verification report match.' -ForegroundColor Green
Write-Host ("CAPTURE_SHA256={0}" -f $hash)
Write-Host ("TRIANGLE_PIXELS={0}" -f $trianglePixelCount)
