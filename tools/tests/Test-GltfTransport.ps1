[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$transport = Join-Path $repo 'tools\sharnou-gltf-pack.ps1'
if (-not (Test-Path -LiteralPath $transport -PathType Leaf)) {
    throw "glTF transport helper not found: $transport"
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-gltf-transport-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null

$script:passed = 0
$script:failed = 0
$script:cases = New-Object 'System.Collections.Generic.List[object]'
$script:failures = New-Object 'System.Collections.Generic.List[string]'

function Add-TransportCase {
    param([string]$Name, [bool]$ExpectedPass, [scriptblock]$Action)
    $actualPass = $false
    $errorText = ''
    try {
        & $Action
        $actualPass = $true
    } catch {
        $errorText = $_.Exception.Message
        $actualPass = $false
    }

    if ($actualPass -eq $ExpectedPass) {
        $script:passed++
    } else {
        $script:failed++
        $script:failures.Add("$Name expected pass=$ExpectedPass actual pass=$actualPass error=$errorText")
    }
    $script:cases.Add([pscustomobject]@{
        name = $Name
        expected = if ($ExpectedPass) { 'PASS' } else { 'REJECT' }
        actual = if ($actualPass) { 'PASS' } else { 'REJECT' }
        error = $errorText
    })
}

function Write-TestBytes {
    param([string]$Path, [byte[]]$Bytes)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
}

try {
    $payloadText = '{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[]}]}'
    $payload = [System.Text.Encoding]::UTF8.GetBytes($payloadText)
    $source = Join-Path $temp 'scene.gltf'
    $compressed = Join-Path $temp 'scene.gltfz'
    $restored = Join-Path $temp 'restored.gltf'
    Write-TestBytes -Path $source -Bytes $payload

    Add-TransportCase -Name 'valid-gltf-compress-decompress-byte-exact-roundtrip' -ExpectedPass $true -Action {
        $compressReport = & $transport -Mode compress -Path $source -OutputPath $compressed -MaxExpandedBytes 4096
        if ($compressReport.schema -cne 'sharnou-gltf-transport-report/1' -or
            $compressReport.outcome -cne 'PASS' -or
            $compressReport.transport_only -ne $true -or
            $compressReport.runtime_asset -ne $false -or
            $compressReport.gzip_crc32_verified -ne $false) {
            throw 'Compression report did not preserve the transport-only contract.'
        }
        $decompressReport = & $transport -Mode decompress -Path $compressed -OutputPath $restored -MaxExpandedBytes 4096
        if ($decompressReport.outcome -cne 'PASS' -or
            $decompressReport.gzip_isize_verified -ne $true -or
            $decompressReport.gzip_crc32_verified -ne $false -or
            $decompressReport.integrity_scope -cne 'gzip-header-and-isize; crc32-not-verified') {
            throw 'Decompression report did not expose the bounded GZIP integrity scope.'
        }
        $actual = [System.IO.File]::ReadAllBytes($restored)
        if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($payload)) {
            throw 'Round-trip output bytes differ from original glTF bytes.'
        }
    }

    $wrongCompress = Join-Path $temp 'wrong.obj'
    Write-TestBytes -Path $wrongCompress -Bytes ([System.Text.Encoding]::UTF8.GetBytes('not a gltf'))
    Add-TransportCase -Name 'compression-rejects-non-gltf-extension' -ExpectedPass $false -Action {
        & $transport -Mode compress -Path $wrongCompress -OutputPath (Join-Path $temp 'wrong.gltfz')
    }

    $wrongDecompress = Join-Path $temp 'wrong.gltf'
    Write-TestBytes -Path $wrongDecompress -Bytes $payload
    Add-TransportCase -Name 'decompression-rejects-non-gltfz-extension' -ExpectedPass $false -Action {
        & $transport -Mode decompress -Path $wrongDecompress -OutputPath (Join-Path $temp 'wrong-output.gltf')
    }

    $corrupt = Join-Path $temp 'corrupt.gltfz'
    Write-TestBytes -Path $corrupt -Bytes ([System.Text.Encoding]::UTF8.GetBytes('not a gzip stream'))
    $corruptOutput = Join-Path $temp 'corrupt-output.gltf'
    Add-TransportCase -Name 'corrupt-gzip-rejected-without-output' -ExpectedPass $false -Action {
        & $transport -Mode decompress -Path $corrupt -OutputPath $corruptOutput
        if (Test-Path -LiteralPath $corruptOutput) { throw 'Corrupt input produced an output file.' }
    }
    if (Test-Path -LiteralPath $corruptOutput) {
        throw 'Corrupt gzip failure left a partial output file.'
    }

    $validCompressedForTruncation = Join-Path $temp 'valid-for-truncation.gltfz'
    $null = & $transport -Mode compress -Path $source -OutputPath $validCompressedForTruncation -MaxExpandedBytes 4096
    $compressedBytes = [System.IO.File]::ReadAllBytes($validCompressedForTruncation)
    if ($compressedBytes.Length -le 12) { throw 'Valid compressed fixture was unexpectedly short.' }
    $truncatedBytes = New-Object byte[] ($compressedBytes.Length - 4)
    [Array]::Copy($compressedBytes, $truncatedBytes, $truncatedBytes.Length)
    $truncatedInput = Join-Path $temp 'truncated.gltfz'
    $truncatedOutput = Join-Path $temp 'truncated-output.gltf'
    Write-TestBytes -Path $truncatedInput -Bytes $truncatedBytes
    Add-TransportCase -Name 'truncated-gzip-trailer-rejected-without-output' -ExpectedPass $false -Action {
        & $transport -Mode decompress -Path $truncatedInput -OutputPath $truncatedOutput -MaxExpandedBytes 4096
        if (Test-Path -LiteralPath $truncatedOutput) { throw 'Truncated gzip produced an output file.' }
    }
    if (Test-Path -LiteralPath $truncatedOutput) {
        throw 'Truncated gzip failure left a partial output file.'
    }

    $largeSource = Join-Path $temp 'larger-than-limit.gltf'
    Write-TestBytes -Path $largeSource -Bytes ([System.Text.Encoding]::UTF8.GetBytes(('A' * 4096)))
    $largeCompressed = Join-Path $temp 'larger-than-limit.gltfz'
    $limitedOutput = Join-Path $temp 'limited-output.gltf'
    $null = & $transport -Mode compress -Path $largeSource -OutputPath $largeCompressed -MaxExpandedBytes 8192
    Add-TransportCase -Name 'decompression-bomb-bound-enforced' -ExpectedPass $false -Action {
        & $transport -Mode decompress -Path $largeCompressed -OutputPath $limitedOutput -MaxExpandedBytes 128
        if (Test-Path -LiteralPath $limitedOutput) { throw 'Over-limit decompression produced an output file.' }
    }
    if (Test-Path -LiteralPath $limitedOutput) {
        throw 'Over-limit decompression left a partial output file.'
    }

    Add-TransportCase -Name 'compression-source-byte-bound-enforced' -ExpectedPass $false -Action {
        & $transport -Mode compress -Path $largeSource -OutputPath (Join-Path $temp 'compression-over-limit.gltfz') -MaxExpandedBytes 128
    }

    $overwriteSource = Join-Path $temp 'overwrite.gltf'
    $overwriteOutput = Join-Path $temp 'overwrite.gltfz'
    Write-TestBytes -Path $overwriteSource -Bytes $payload
    $null = & $transport -Mode compress -Path $overwriteSource -OutputPath $overwriteOutput -MaxExpandedBytes 4096
    Add-TransportCase -Name 'existing-output-rejected-without-force' -ExpectedPass $false -Action {
        & $transport -Mode compress -Path $overwriteSource -OutputPath $overwriteOutput -MaxExpandedBytes 4096
    }
    Add-TransportCase -Name 'existing-output-replaced-with-force' -ExpectedPass $true -Action {
        $report = & $transport -Mode compress -Path $overwriteSource -OutputPath $overwriteOutput -MaxExpandedBytes 4096 -Force
        if ($report.outcome -cne 'PASS') { throw 'Forced replacement did not PASS.' }
    }

    $leftoverBackups = @(Get-ChildItem -LiteralPath $temp -File -Filter '*.bak' -ErrorAction SilentlyContinue)
    if ($leftoverBackups.Count -ne 0) {
        throw "Force replacement left $($leftoverBackups.Count) backup file(s)."
    }

    $empty = Join-Path $temp 'empty.gltf'
    Write-TestBytes -Path $empty -Bytes ([byte[]]@())
    Add-TransportCase -Name 'empty-input-rejected' -ExpectedPass $false -Action {
        & $transport -Mode compress -Path $empty -OutputPath (Join-Path $temp 'empty.gltfz')
    }

    Add-TransportCase -Name 'unsupported-output-extension-rejected' -ExpectedPass $false -Action {
        & $transport -Mode compress -Path $source -OutputPath (Join-Path $temp 'scene.zip')
    }

    $temporaryFiles = @(Get-ChildItem -LiteralPath $temp -File -Filter '*.tmp' -ErrorAction SilentlyContinue)
    if ($temporaryFiles.Count -ne 0) {
        throw "Transport failure left $($temporaryFiles.Count) temporary output file(s)."
    }
    $backupFiles = @(Get-ChildItem -LiteralPath $temp -File -Filter '*.bak' -ErrorAction SilentlyContinue)
    if ($backupFiles.Count -ne 0) {
        throw "Transport operation left $($backupFiles.Count) backup file(s)."
    }
    $script:passed++
    $script:cases.Add([pscustomobject]@{
        name = 'temporary-output-cleanup-verified'
        expected = 'PASS'
        actual = 'PASS'
        error = ''
    })

    $outcome = [pscustomobject]@{
        schema = 'sharnou-gltf-transport-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($script:cases.ToArray())
        failures = @($script:failures.ToArray())
    }
    Write-Output ($outcome | ConvertTo-Json -Depth 10)
    if ($script:failed -ne 0) {
        throw "glTF transport tests failed: $($script:failed) failure(s)."
    }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
