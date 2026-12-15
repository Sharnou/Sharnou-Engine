# Windows PowerShell 5.1 regression tests for tools/sharnou-gltf-pack.ps1.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$packScript = Join-Path $repoRoot 'tools\sharnou-gltf-pack.ps1'
if (-not (Test-Path -LiteralPath $packScript -PathType Leaf)) {
    throw "Transport helper under test is missing: $packScript"
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('SharnouGltfTransportTests-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$total = 0

function New-TestDirectory {
    param([string] $Name)
    $directory = Join-Path $script:testRoot $Name
    $null = New-Item -ItemType Directory -Path $directory -Force
    return $directory
}

function Write-TestBytes {
    param([string] $Path, [byte[]] $Bytes)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
}

function Invoke-Pack {
    param(
        [string] $Mode,
        [string] $Path,
        [long] $MaximumOutputBytes = 1073741824,
        [switch] $Force
    )
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = 'powershell.exe'
    $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:packScript + '" -Mode ' + $Mode + ' -Path "' + $Path + '" -MaximumOutputBytes ' + $MaximumOutputBytes
    if ($Force) { $arguments += ' -Force' }
    $start.Arguments = $arguments
    $start.WorkingDirectory = $script:repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Could not start powershell.exe for transport-helper test.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Gzip transport helper exceeded the 30-second test watchdog.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.Result
            StdErr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Assert-PackCase {
    param(
        [string] $Name,
        [object] $Result,
        [int] $ExpectedExitCode,
        [string] $ExpectedDiagnostic = ''
    )
    $script:total++
    $combined = $Result.StdOut + $Result.StdErr
    $ok = $Result.ExitCode -eq $ExpectedExitCode
    if ($ok -and $ExpectedExitCode -eq 0) {
        $ok = $combined -match 'TRANSPORT_RESULT=PASS'
    }
    if ($ok -and $ExpectedExitCode -ne 0) {
        $ok = $combined -match 'GLTF_TRANSPORT_FAIL:'
    }
    if ($ok -and -not [string]::IsNullOrWhiteSpace($ExpectedDiagnostic)) {
        $ok = $combined.IndexOf($ExpectedDiagnostic, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    if (-not $ok) {
        Write-Host ("FAIL: {0} expected exit={1} actual exit={2}" -f $Name, $ExpectedExitCode, $Result.ExitCode) -ForegroundColor Red
        if ($Result.StdOut) { Write-Host ("stdout: " + $Result.StdOut) }
        if ($Result.StdErr) { Write-Host ("stderr: " + $Result.StdErr) }
        return
    }
    $script:passed++
    Write-Host ("PASS: " + $Name) -ForegroundColor Green
}

function Assert-NoTemporaryFiles {
    param([string] $Directory)
    $temporary = @(Get-ChildItem -LiteralPath $Directory -File -Filter '*.tmp.*' -ErrorAction SilentlyContinue)
    return ($temporary.Count -eq 0)
}

try {
    $roundTripDir = New-TestDirectory -Name 'round-trip'
    $source = Join-Path $roundTripDir 'scene.gltf'
    $transport = Join-Path $roundTripDir 'scene.gltfz'
    $originalText = '{"asset":{"version":"2.0"},"scene":0,"scenes":[{"nodes":[]}]}'
    $originalBytes = [System.Text.Encoding]::UTF8.GetBytes($originalText)
    Write-TestBytes -Path $source -Bytes $originalBytes

    $compress = Invoke-Pack -Mode compress -Path $source -MaximumOutputBytes 4096
    Assert-PackCase -Name 'glTF compression succeeds and marks output transport-only' -Result $compress -ExpectedExitCode 0
    if (-not (Test-Path -LiteralPath $transport -PathType Leaf)) { throw 'Compression reported success without producing the .gltfz output.' }
    if ($compress.StdOut -notmatch 'RUNTIME_ASSET=NO') { throw 'Transport helper did not disclose that .gltfz is not a runtime asset.' }

    # Remove the original file so normal decompression exercises the real restore path.
    Remove-Item -LiteralPath $source -Force
    $decompress = Invoke-Pack -Mode decompress -Path $transport -MaximumOutputBytes 4096
    Assert-PackCase -Name 'glTF transport decompression restores missing source' -Result $decompress -ExpectedExitCode 0
    $restored = [System.IO.File]::ReadAllBytes($source)
    if ([Convert]::ToBase64String($originalBytes) -cne [Convert]::ToBase64String($restored)) {
        throw 'Round-trip restored bytes differ from the original glTF bytes.'
    }

    # A second decompression must not overwrite a pre-existing source without Force.
    $sentinelBytes = [System.Text.Encoding]::ASCII.GetBytes('preserve-existing-source')
    Write-TestBytes -Path $source -Bytes $sentinelBytes
    $noOverwriteRestore = Invoke-Pack -Mode decompress -Path $transport -MaximumOutputBytes 4096
    Assert-PackCase -Name 'decompression does not overwrite existing source by default' -Result $noOverwriteRestore -ExpectedExitCode 1 -ExpectedDiagnostic 'Output already exists'
    if ([Convert]::ToBase64String($sentinelBytes) -cne [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($source))) {
        throw 'Rejected decompression changed the existing destination.'
    }
    $forceRestore = Invoke-Pack -Mode decompress -Path $transport -MaximumOutputBytes 4096 -Force
    Assert-PackCase -Name 'Force atomically restores over existing source' -Result $forceRestore -ExpectedExitCode 0
    if ([Convert]::ToBase64String($originalBytes) -cne [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($source))) {
        throw 'Forced decompression did not restore the original source bytes.'
    }

    $overwriteHash = (Get-FileHash -LiteralPath $transport -Algorithm SHA256).Hash
    $noOverwrite = Invoke-Pack -Mode compress -Path $source -MaximumOutputBytes 4096
    Assert-PackCase -Name 'existing transport output is protected without Force' -Result $noOverwrite -ExpectedExitCode 1 -ExpectedDiagnostic 'Output already exists'
    if ((Get-FileHash -LiteralPath $transport -Algorithm SHA256).Hash -cne $overwriteHash) {
        throw 'Rejected overwrite changed the previous transport output.'
    }

    $forceCompress = Invoke-Pack -Mode compress -Path $source -MaximumOutputBytes 4096 -Force
    Assert-PackCase -Name 'Force atomically replaces existing transport output' -Result $forceCompress -ExpectedExitCode 0
    if (-not (Assert-NoTemporaryFiles -Directory $roundTripDir)) {
        throw 'Temporary transport files remained after successful operations.'
    }

    $boundedDir = New-TestDirectory -Name 'decompression-bound'
    $largeSource = Join-Path $boundedDir 'large.gltf'
    $largeTransport = Join-Path $boundedDir 'large.gltfz'
    $largeBytes = [System.Text.Encoding]::ASCII.GetBytes(('A' * 4096))
    Write-TestBytes -Path $largeSource -Bytes $largeBytes
    $largeCompress = Invoke-Pack -Mode compress -Path $largeSource -MaximumOutputBytes 8192
    Assert-PackCase -Name 'bounded fixture compresses before decompression test' -Result $largeCompress -ExpectedExitCode 0
    Remove-Item -LiteralPath $largeSource -Force
    $bomb = Invoke-Pack -Mode decompress -Path $largeTransport -MaximumOutputBytes 512
    Assert-PackCase -Name 'decompression bomb output limit enforced' -Result $bomb -ExpectedExitCode 1 -ExpectedDiagnostic 'exceeds the configured maximum'
    if (Test-Path -LiteralPath $largeSource) { throw 'Bounded decompression left a partial destination file.' }
    if (-not (Assert-NoTemporaryFiles -Directory $boundedDir)) { throw 'Bounded decompression left a temporary file.' }

    $exactLimit = Invoke-Pack -Mode decompress -Path $largeTransport -MaximumOutputBytes 4096
    Assert-PackCase -Name 'decompression exactly at limit succeeds' -Result $exactLimit -ExpectedExitCode 0
    if ((Get-Item -LiteralPath $largeSource).Length -ne 4096) { throw 'Exact-limit decompression byte count is incorrect.' }

    $tooLargeSource = Join-Path $boundedDir 'too-large.gltf'
    Write-TestBytes -Path $tooLargeSource -Bytes ([System.Text.Encoding]::ASCII.GetBytes(('B' * 64)))
    $tooLargeCompress = Invoke-Pack -Mode compress -Path $tooLargeSource -MaximumOutputBytes 32
    Assert-PackCase -Name 'compression rejects source above configured byte ceiling' -Result $tooLargeCompress -ExpectedExitCode 1 -ExpectedDiagnostic 'exceeds the configured maximum'
    if (Test-Path -LiteralPath ($tooLargeSource + 'z')) { throw 'Oversized compression unexpectedly produced a transport file.' }

    $invalidDir = New-TestDirectory -Name 'invalid-inputs'
    $badGzip = Join-Path $invalidDir 'broken.gltfz'
    Write-TestBytes -Path $badGzip -Bytes ([System.Text.Encoding]::ASCII.GetBytes('not a gzip stream'))
    $badDecompress = Invoke-Pack -Mode decompress -Path $badGzip -MaximumOutputBytes 1024
    Assert-PackCase -Name 'invalid gzip stream rejected' -Result $badDecompress -ExpectedExitCode 1
    if (Test-Path -LiteralPath (Join-Path $invalidDir 'broken.gltf')) { throw 'Invalid gzip input produced an output file.' }
    if (-not (Assert-NoTemporaryFiles -Directory $invalidDir)) { throw 'Invalid gzip input left a temporary file.' }

    $wrongCompressExtension = Join-Path $invalidDir 'scene.txt'
    Write-TestBytes -Path $wrongCompressExtension -Bytes ([System.Text.Encoding]::ASCII.GetBytes('text'))
    $wrongCompress = Invoke-Pack -Mode compress -Path $wrongCompressExtension -MaximumOutputBytes 1024
    Assert-PackCase -Name 'compression rejects non-glTF extension' -Result $wrongCompress -ExpectedExitCode 1 -ExpectedDiagnostic 'Compression input must use'

    $wrongDecompress = Invoke-Pack -Mode decompress -Path $source -MaximumOutputBytes 1024
    Assert-PackCase -Name 'decompression rejects non-gltfz extension' -Result $wrongDecompress -ExpectedExitCode 1 -ExpectedDiagnostic 'Decompression input must use'

    $missingInput = Join-Path $invalidDir 'missing.gltf'
    $missing = Invoke-Pack -Mode compress -Path $missingInput -MaximumOutputBytes 1024
    Assert-PackCase -Name 'missing input rejected' -Result $missing -ExpectedExitCode 1 -ExpectedDiagnostic 'Input file not found'

    $invalidLimit = Invoke-Pack -Mode compress -Path $source -MaximumOutputBytes 0
    Assert-PackCase -Name 'non-positive byte ceiling rejected' -Result $invalidLimit -ExpectedExitCode 1 -ExpectedDiagnostic 'must be greater than zero'

    Write-Host ("GLTF_TRANSPORT_TESTS={0} passed={1} total={2}" -f $(if ($passed -eq $total) { 'PASS' } else { 'FAIL' }), $passed, $total)
    if ($passed -ne $total) {
        exit 1
    }
    exit 0
} finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
