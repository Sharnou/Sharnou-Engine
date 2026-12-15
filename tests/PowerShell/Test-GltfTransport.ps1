[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$packer = Join-Path $repo 'tools\sharnou-gltf-pack.ps1'
if (-not (Test-Path -LiteralPath $packer -PathType Leaf)) { throw "glTF transport helper is missing: $packer" }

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

    Assert-Fail 'invalid gzip data is rejected without leaving output' {
        $badPath = Join-Path $temporaryRoot 'invalid.gltfz'
        [System.IO.File]::WriteAllBytes($badPath, [byte[]](1,2,3,4,5,6,7,8))
        $null = & $script:packer -Mode decompress -Path $badPath -MaxOutputBytes 1024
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
    foreach ($case in $results) { Write-Host ('FIXTURE_RESULT ' + $case.name + ' ' + $case.outcome + $(if ($case.detail) { ' ' + $case.detail } else { '' })) }
    if ($failed -ne 0) { throw "glTF transport helper fixtures failed: $failed of $($passed + $failed)." }
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
