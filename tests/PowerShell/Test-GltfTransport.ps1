[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$packer = Join-Path $repo 'tools\sharnou-gltf-pack.ps1'
if (-not (Test-Path -LiteralPath $packer -PathType Leaf)) { throw "glTF transport helper is missing: $packer" }

$script:packer = $packer

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-gltf-transport-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function Assert-Pass {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
    } catch {
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail=$_.Exception.Message})
    }
}

function Assert-Fail {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail='Expected rejection but command succeeded.'})
    } catch {
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
    }
}

try {
    $sourcePath = Join-Path $temporaryRoot 'scene.gltf'
    $sourceText = '{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[]}],"note":"' + ('sharnou-transport-fixture-' * 80) + '"}'
    [System.IO.File]::WriteAllText($sourcePath, $sourceText, [System.Text.UTF8Encoding]::new($false))
    $compressedPath = $sourcePath + 'z'
    $restoredPath = Join-Path $temporaryRoot 'scene.gltf'

    Assert-Pass 'gzip compression emits transport output' {
        $null = & $script:packer -Mode compress -Path $sourcePath
        if (-not (Test-Path -LiteralPath $compressedPath -PathType Leaf)) { throw 'Compressed transport output was not created.' }
    }

    Assert-Fail 'existing output is not overwritten by default' {
        $null = & $script:packer -Mode compress -Path $sourcePath
    }

    Assert-Pass 'explicit Force replaces existing output' {
        $null = & $script:packer -Mode compress -Path $sourcePath -Force
        if (-not (Test-Path -LiteralPath $compressedPath -PathType Leaf)) { throw 'Compressed output disappeared after replacement.' }
    }

    Assert-Pass 'bounded decompression restores exact source bytes' {
        $null = & $script:packer -Mode decompress -Path $compressedPath -Force -MaxOutputBytes 65536
        $actual = [System.IO.File]::ReadAllBytes($restoredPath)
        $expected = [System.IO.File]::ReadAllBytes($sourcePath)
        if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($expected)) { throw 'Decompressed bytes differ from source bytes.' }
    }

    Assert-Fail 'decompression output limit is enforced' {
        $originalHash = (Get-FileHash -LiteralPath $restoredPath -Algorithm SHA256).Hash
        $null = & $script:packer -Mode decompress -Path $compressedPath -Force -MaxOutputBytes 32
        $currentHash = (Get-FileHash -LiteralPath $restoredPath -Algorithm SHA256).Hash
        if ($currentHash -cne $originalHash) { throw 'Existing destination changed after bounded decompression failure.' }
    }

    Assert-Pass 'invalid gzip data is rejected and temporary output is cleaned' {
        $badPath = Join-Path $temporaryRoot 'invalid.gltfz'
        $badOutput = Join-Path $temporaryRoot 'invalid.gltf'
        [System.IO.File]::WriteAllBytes($badPath, [byte[]](1,2,3,4,5,6,7,8))
        $rejected = $false
        try { $null = & $script:packer -Mode decompress -Path $badPath -MaxOutputBytes 1024 } catch { $rejected = $true }
        if (-not $rejected) { throw 'Invalid gzip input was accepted.' }
        if (Test-Path -LiteralPath $badOutput) { throw 'Invalid gzip failure left a destination file.' }
        $leftovers = @(Get-ChildItem -LiteralPath $temporaryRoot -File -Filter '.invalid.gltf.*.tmp' -ErrorAction SilentlyContinue)
        if ($leftovers.Count -ne 0) { throw 'Invalid gzip failure left temporary output files.' }
    }

    Assert-Pass 'truncated gzip footer is rejected and temporary output is cleaned' {
        $validBytes = [System.IO.File]::ReadAllBytes($compressedPath)
        if ($validBytes.Length -lt 22) { throw 'Valid gzip fixture unexpectedly short.' }
        $truncatedBytes = New-Object byte[] ($validBytes.Length - 4)
        [System.Array]::Copy($validBytes, 0, $truncatedBytes, 0, $truncatedBytes.Length)
        $truncatedPath = Join-Path $temporaryRoot 'truncated.gltfz'
        $truncatedOutput = Join-Path $temporaryRoot 'truncated.gltf'
        [System.IO.File]::WriteAllBytes($truncatedPath, $truncatedBytes)
        $rejected = $false
        try { $null = & $script:packer -Mode decompress -Path $truncatedPath -MaxOutputBytes 65536 } catch { $rejected = $true }
        if (-not $rejected) { throw 'Truncated gzip input was accepted.' }
        if (Test-Path -LiteralPath $truncatedOutput) { throw 'Truncated gzip failure left a destination file.' }
        $leftovers = @(Get-ChildItem -LiteralPath $temporaryRoot -File -Filter '.truncated.gltf.*.tmp' -ErrorAction SilentlyContinue)
        if ($leftovers.Count -ne 0) { throw 'Truncated gzip failure left temporary output files.' }
    }

    Assert-Fail 'gzip CRC corruption is rejected and temporary output is cleaned' {
        $validBytes = [System.IO.File]::ReadAllBytes($compressedPath)
        if ($validBytes.Length -lt 18) { throw 'Valid gzip fixture unexpectedly short.' }
        $corruptBytes = [byte[]]$validBytes.Clone()
        $crcOffset = $corruptBytes.Length - 8
        $originalCrc = [System.BitConverter]::ToUInt32($validBytes, $crcOffset)
        $corruptBytes[$crcOffset] = [byte]([int]$corruptBytes[$crcOffset] -bxor 1)
        $mutatedCrc = [System.BitConverter]::ToUInt32($corruptBytes, $crcOffset)
        if ($mutatedCrc -eq $originalCrc) { throw 'CRC corruption fixture did not alter the CRC32 field.' }
        Write-Host ('CRC_FIXTURE original=0x{0:X8} mutated=0x{1:X8} fileBytes={2} offset={3}' -f $originalCrc, $mutatedCrc, $corruptBytes.Length, $crcOffset)
        $crcPath = Join-Path $temporaryRoot 'crc-corrupt.gltfz'
        $crcOutput = Join-Path $temporaryRoot 'crc-corrupt.gltf'
        [System.IO.File]::WriteAllBytes($crcPath, $corruptBytes)
        $onDiskBytes = [System.IO.File]::ReadAllBytes($crcPath)
        $onDiskCrc = [System.BitConverter]::ToUInt32($onDiskBytes, $crcOffset)
        if ($onDiskCrc -ne $mutatedCrc) { throw 'CRC corruption fixture bytes changed before packer invocation.' }
        Write-Host ('CRC_FIXTURE_ON_DISK crc=0x{0:X8}' -f $onDiskCrc)
        $rejected = $false
        $failureMessage = ''
        try {
            $packerOutput = & $script:packer -Mode decompress -Path $crcPath -MaxOutputBytes 65536 *>&1 | Out-String
            Write-Host ('CRC_PACKER_RETURNED output=' + $packerOutput)
        } catch {
            $failureMessage = [string]$_.Exception.Message
            Write-Host ('CRC_PACKER_EXCEPTION ' + $failureMessage)
            if ($failureMessage -match 'Gzip CRC32 mismatch') { $rejected = $true }
        }
        if (-not $rejected) { throw 'Gzip stream with a corrupted CRC32 trailer was accepted or rejected for an unrelated reason.' }
        if (Test-Path -LiteralPath $crcOutput) { throw 'CRC mismatch failure left a destination file.' }
        $leftovers = @(Get-ChildItem -LiteralPath $temporaryRoot -File -Filter '.crc-corrupt.gltf.*.tmp' -ErrorAction SilentlyContinue)
        if ($leftovers.Count -ne 0) { throw 'CRC mismatch failure left temporary output files.' }
    }

    Assert-Fail 'unsupported compression extension is rejected' {
        $wrongPath = Join-Path $temporaryRoot 'not-scene.txt'
        [System.IO.File]::WriteAllText($wrongPath, 'x')
        $null = & $script:packer -Mode compress -Path $wrongPath
    }

    Assert-Fail 'missing input is rejected' {
        $null = & $script:packer -Mode decompress -Path (Join-Path $temporaryRoot 'missing.gltfz')
    }

    Assert-Fail 'non-positive processing limit is rejected' {
        $null = & $script:packer -Mode decompress -Path $compressedPath -MaxOutputBytes 0 -Force
    }

    $report = [pscustomobject]@{
        schema = 'sharnou-gltf-transport-tests/1'
        passed = $passed
        failed = $failed
        total = $passed + $failed
        tests = @($results.ToArray())
    }
    $report | ConvertTo-Json -Depth 8
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
