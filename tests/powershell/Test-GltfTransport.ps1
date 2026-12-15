[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$packerPath = Join-Path $repositoryRoot 'tools/sharnou-gltf-pack.ps1'
if (-not (Test-Path -LiteralPath $packerPath -PathType Leaf)) { throw "glTF transport utility is missing: $packerPath" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-gltf-transport-tests-" + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$caseResults = [System.Collections.Generic.List[object]]::new()
$caseCount = 0
$passedCount = 0

function Write-Utf8NoBom {
    param([string] $Path, [string] $Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function New-ValidGltfText {
    param([int] $TrailingSpaces = 0)
    $suffix = if ($TrailingSpaces -gt 0) { ' ' * $TrailingSpaces } else { '' }
    return '{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[]}]}' + $suffix
}

function Invoke-ExpectedFailure {
    param([string] $Name, [scriptblock] $Action)
    $script:caseCount++
    $rejected = $false
    $failure = ''
    try { & $Action }
    catch {
        $rejected = $true
        $failure = $_.Exception.Message
    }
    if (-not $rejected) { throw "CASE FAILED [$Name]: malformed/unsafe input was accepted." }
    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = $Name
        expected = 'REJECT'
        observed = 'REJECT'
        detail = 'Observed expected fail-closed rejection.'
    })
}

function Assert-NoTransportTemporaryFiles {
    param([string] $Root, [string] $Name)
    $temporaryFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter '*.tmp' -ErrorAction SilentlyContinue)
    if ($temporaryFiles.Count -ne 0) {
        throw "CASE FAILED [$Name]: transport temporary files were not cleaned up: $($temporaryFiles.FullName -join ', ')"
    }
}

try {
    # Positive bounded round-trip. The output is explicitly transport-only and is never a runtime asset.
    $root = Join-Path $temporaryRoot 'roundtrip'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'scene.gltf'
    $originalText = New-ValidGltfText
    Write-Utf8NoBom -Path $source -Text $originalText
    $originalBytes = [System.IO.File]::ReadAllBytes($source)
    $compressedOutput = @(& $packerPath -Mode compress -Path $source -MaxBytes 4096)
    $compressionReport = ConvertFrom-Json -InputObject ($compressedOutput -join [Environment]::NewLine)
    if ($compressionReport.outcome -cne 'PASS' -or
        $compressionReport.purpose -cne 'NON_RUNTIME_TRANSPORT_ONLY' -or
        $compressionReport.outputPath -cne ($source + 'z') -or
        -not (Test-Path -LiteralPath ($source + 'z') -PathType Leaf)) {
        throw 'CASE FAILED [valid bounded compression]: unexpected transport result.'
    }
    [System.IO.File]::Delete($source)
    $decompressedOutput = @(& $packerPath -Mode decompress -Path ($source + 'z') -MaxBytes 4096)
    $decompressionReport = ConvertFrom-Json -InputObject ($decompressedOutput -join [Environment]::NewLine)
    $restoredBytes = [System.IO.File]::ReadAllBytes($source)
    if ($decompressionReport.outcome -cne 'PASS' -or
        $decompressionReport.purpose -cne 'NON_RUNTIME_TRANSPORT_ONLY' -or
        $restoredBytes.Length -ne $originalBytes.Length -or
        [Convert]::ToBase64String($restoredBytes) -cne [Convert]::ToBase64String($originalBytes)) {
        throw 'CASE FAILED [valid bounded round-trip]: restored bytes differ from source bytes.'
    }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'valid bounded round-trip'
    $script:caseCount++
    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = 'valid bounded round-trip is byte-exact and transport-only'
        expected = 'PASS'
        observed = 'PASS'
        detail = 'Exact source bytes restored; .gltfz identified as NON_RUNTIME_TRANSPORT_ONLY.'
    })

    # Malformed JSON and unsupported glTF version must not publish a compressed file.
    $root = Join-Path $temporaryRoot 'malformed-json'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'broken.gltf'
    Write-Utf8NoBom -Path $source -Text '{ broken JSON'
    Invoke-ExpectedFailure -Name 'malformed glTF JSON' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }
    if (Test-Path -LiteralPath ($source + 'z')) { throw 'Malformed JSON unexpectedly produced a transport file.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'malformed glTF JSON'

    $root = Join-Path $temporaryRoot 'unsupported-version'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'old.gltf'
    Write-Utf8NoBom -Path $source -Text '{"asset":{"version":"1.0"}}'
    Invoke-ExpectedFailure -Name 'unsupported glTF version' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }

    $root = Join-Path $temporaryRoot 'duplicate-json'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'duplicate.gltf'
    Write-Utf8NoBom -Path $source -Text '{"asset":{"version":"2.0"},"asset":{"version":"2.0"}}'
    Invoke-ExpectedFailure -Name 'duplicate JSON object member' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }

    $root = Join-Path $temporaryRoot 'invalid-utf8'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'invalid.gltf'
    [System.IO.File]::WriteAllBytes($source, [byte[]]@(0x7B, 0x22, 0xFF, 0x7D))
    Invoke-ExpectedFailure -Name 'invalid UTF-8 source' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }

    $root = Join-Path $temporaryRoot 'missing-input'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Invoke-ExpectedFailure -Name 'missing source path' -Action {
        & $packerPath -Mode compress -Path (Join-Path $root 'missing.gltf') -MaxBytes 4096 | Out-Null
    }

    $root = Join-Path $temporaryRoot 'wrong-compress-extension'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'scene.glb'
    [System.IO.File]::WriteAllBytes($source, [byte[]]@(1, 2, 3, 4))
    Invoke-ExpectedFailure -Name 'compression rejects non-gltf extension' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }

    $root = Join-Path $temporaryRoot 'wrong-decompress-extension'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'scene.gzip'
    [System.IO.File]::WriteAllBytes($source, [byte[]]@(1, 2, 3, 4))
    Invoke-ExpectedFailure -Name 'decompression rejects non-gltfz extension' -Action {
        & $packerPath -Mode decompress -Path $source -MaxBytes 4096 | Out-Null
    }

    # Existing destinations are never truncated or overwritten.
    $root = Join-Path $temporaryRoot 'overwrite-compress'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'scene.gltf'
    $destination = $source + 'z'
    Write-Utf8NoBom -Path $source -Text (New-ValidGltfText)
    [System.IO.File]::WriteAllText($destination, 'preserve-existing-output')
    Invoke-ExpectedFailure -Name 'compression refuses to overwrite destination' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    }
    if ([System.IO.File]::ReadAllText($destination) -cne 'preserve-existing-output') {
        throw 'CASE FAILED [compression refuses overwrite]: existing destination changed.'
    }

    $root = Join-Path $temporaryRoot 'overwrite-decompress'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'scene.gltf'
    Write-Utf8NoBom -Path $source -Text (New-ValidGltfText)
    & $packerPath -Mode compress -Path $source -MaxBytes 4096 | Out-Null
    Invoke-ExpectedFailure -Name 'decompression refuses to overwrite destination' -Action {
        & $packerPath -Mode decompress -Path ($source + 'z') -MaxBytes 4096 | Out-Null
    }

    # Corrupt and truncated gzip streams must not leave a partial restored glTF.
    $root = Join-Path $temporaryRoot 'corrupt-gzip'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'bad.gltfz'
    [System.IO.File]::WriteAllBytes($source, [byte[]]@(0, 1, 2, 3, 4, 5))
    Invoke-ExpectedFailure -Name 'invalid gzip header' -Action {
        & $packerPath -Mode decompress -Path $source -MaxBytes 4096 | Out-Null
    }
    if (Test-Path -LiteralPath (Join-Path $root 'bad.gltf')) { throw 'Corrupt gzip unexpectedly published an output.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'invalid gzip header'

    $root = Join-Path $temporaryRoot 'truncated-gzip'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $validSource = Join-Path $root 'scene.gltf'
    Write-Utf8NoBom -Path $validSource -Text (New-ValidGltfText)
    & $packerPath -Mode compress -Path $validSource -MaxBytes 4096 | Out-Null
    $gzipPath = $validSource + 'z'
    $gzipBytes = [System.IO.File]::ReadAllBytes($gzipPath)
    [System.IO.File]::WriteAllBytes($gzipPath, [byte[]]$gzipBytes[0..($gzipBytes.Length - 5)])
    [System.IO.File]::Delete($validSource)
    Invoke-ExpectedFailure -Name 'truncated gzip stream' -Action {
        & $packerPath -Mode decompress -Path $gzipPath -MaxBytes 4096 | Out-Null
    }
    if (Test-Path -LiteralPath $validSource) { throw 'Truncated gzip unexpectedly published an output.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'truncated gzip stream'

    $root = Join-Path $temporaryRoot 'corrupt-gzip-crc'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $validSource = Join-Path $root 'crc.gltf'
    Write-Utf8NoBom -Path $validSource -Text (New-ValidGltfText)
    & $packerPath -Mode compress -Path $validSource -MaxBytes 4096 | Out-Null
    $gzipPath = $validSource + 'z'
    $gzipBytes = [System.IO.File]::ReadAllBytes($gzipPath)
    $crcOffset = $gzipBytes.Length - 8
    $gzipBytes[$crcOffset] = [byte]($gzipBytes[$crcOffset] -bxor 0x01)
    [System.IO.File]::WriteAllBytes($gzipPath, $gzipBytes)
    [System.IO.File]::Delete($validSource)
    Invoke-ExpectedFailure -Name 'GZIP CRC32 trailer corruption' -Action {
        & $packerPath -Mode decompress -Path $gzipPath -MaxBytes 4096 | Out-Null
    }
    if (Test-Path -LiteralPath $validSource) { throw 'Corrupt GZIP CRC32 unexpectedly published an output.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'GZIP CRC32 trailer corruption'

    $root = Join-Path $temporaryRoot 'corrupt-gzip-isize'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $validSource = Join-Path $root 'size.gltf'
    Write-Utf8NoBom -Path $validSource -Text (New-ValidGltfText)
    & $packerPath -Mode compress -Path $validSource -MaxBytes 4096 | Out-Null
    $gzipPath = $validSource + 'z'
    $gzipBytes = [System.IO.File]::ReadAllBytes($gzipPath)
    $sizeOffset = $gzipBytes.Length - 1
    $gzipBytes[$sizeOffset] = [byte]($gzipBytes[$sizeOffset] -bxor 0x01)
    [System.IO.File]::WriteAllBytes($gzipPath, $gzipBytes)
    [System.IO.File]::Delete($validSource)
    Invoke-ExpectedFailure -Name 'GZIP ISIZE trailer corruption' -Action {
        & $packerPath -Mode decompress -Path $gzipPath -MaxBytes 4096 | Out-Null
    }
    if (Test-Path -LiteralPath $validSource) { throw 'Corrupt GZIP ISIZE unexpectedly published an output.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'GZIP ISIZE trailer corruption'

    # A compressed text bomb is bounded during decompression, before publication.
    $root = Join-Path $temporaryRoot 'decompression-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'large-whitespace.gltf'
    Write-Utf8NoBom -Path $source -Text (New-ValidGltfText -TrailingSpaces 4096)
    & $packerPath -Mode compress -Path $source -MaxBytes 8192 | Out-Null
    [System.IO.File]::Delete($source)
    Invoke-ExpectedFailure -Name 'decompression output limit' -Action {
        & $packerPath -Mode decompress -Path ($source + 'z') -MaxBytes 128 | Out-Null
    }
    if (Test-Path -LiteralPath $source) { throw 'Oversized decompression unexpectedly published an output.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'decompression output limit'

    # Input-size limit is enforced before allocating/reading the full glTF payload.
    $root = Join-Path $temporaryRoot 'input-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $source = Join-Path $root 'large.gltf'
    Write-Utf8NoBom -Path $source -Text (New-ValidGltfText -TrailingSpaces 256)
    Invoke-ExpectedFailure -Name 'compression input limit' -Action {
        & $packerPath -Mode compress -Path $source -MaxBytes 32 | Out-Null
    }
    if (Test-Path -LiteralPath ($source + 'z')) { throw 'Oversized source unexpectedly produced a transport file.' }
    Assert-NoTransportTemporaryFiles -Root $root -Name 'compression input limit'
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}

if ($passedCount -ne $caseCount -or $caseCount -lt 14) {
    throw "glTF transport tests incomplete: $passedCount/$caseCount cases."
}
$reportRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($reportRoot) | Out-Null
$reportPath = Join-Path $reportRoot 'GltfTransportTests.json'
$report = [pscustomobject]@{
    schema = 'sharnou-gltf-transport-tests/1'
    outcome = 'PASS'
    testedScript = 'tools/sharnou-gltf-pack.ps1'
    testCount = $caseCount
    passed = $passedCount
    failed = 0
    cases = @($caseResults)
}
[System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Host 'GLTF_TRANSPORT_TESTS=PASS'
Write-Host "GLTF_TRANSPORT_CASES=$passedCount/$caseCount"
Write-Host "GLTF_TRANSPORT_REPORT=$reportPath"
