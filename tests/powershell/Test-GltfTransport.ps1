[CmdletBinding()]
param(
    [string] $TransportPath = (Join-Path $PSScriptRoot '..\..\tools\sharnou-gltf-pack.ps1'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$transport = [System.IO.Path]::GetFullPath($TransportPath)
if (-not [System.IO.File]::Exists($transport)) { throw "glTF transport utility does not exist: $transport" }
$hostProcess = Get-Process -Id $PID
$hostExecutable = [string]$hostProcess.Path
if ([string]::IsNullOrWhiteSpace($hostExecutable) -or -not [System.IO.File]::Exists($hostExecutable)) {
    throw 'Unable to resolve the active PowerShell executable for isolated transport tests.'
}

function Quote-ProcessArgument {
    param([string] $Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function New-GzipBytes {
    param([byte[]] $Bytes)
    $memory = [System.IO.MemoryStream]::new()
    $gzip = $null
    try {
        $gzip = [System.IO.Compression.GZipStream]::new($memory, [System.IO.Compression.CompressionLevel]::Optimal, $true)
        $gzip.Write($Bytes, 0, $Bytes.Length)
        $gzip.Dispose()
        $gzip = $null
        return ,$memory.ToArray()
    } finally {
        if ($null -ne $gzip) { $gzip.Dispose() }
        $memory.Dispose()
    }
}

function Invoke-TransportProcess {
    param(
        [string] $Mode,
        [string] $InputPath,
        [long] $MaxInputBytes = 536870912,
        [long] $MaxOutputBytes = 536870912
    )
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $hostExecutable
    $start.Arguments = ('-NoLogo -NoProfile -NonInteractive -File {0} -Mode {1} -Path {2} -MaxInputBytes {3} -MaxOutputBytes {4}' -f
        (Quote-ProcessArgument $transport), $Mode, (Quote-ProcessArgument $InputPath), $MaxInputBytes, $MaxOutputBytes)
    $start.WorkingDirectory = [System.IO.Path]::GetDirectoryName($InputPath)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'Windows did not start the isolated glTF transport process.' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'glTF transport child process exceeded the 30-second test timeout.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exit_code = $process.ExitCode
            stdout = $stdoutTask.Result
            stderr = $stderrTask.Result
        }
    } finally { $process.Dispose() }
}

$caseResults = [System.Collections.Generic.List[object]]::new()
$passed = 0
$failed = 0

function Add-TransportResult {
    param(
        [string] $Name,
        [bool] $ExpectedPass,
        [bool] $ActualPass,
        [int] $ExitCode,
        [string] $Stdout,
        [string] $Stderr,
        [bool] $CasePassed
    )
    if ($CasePassed) {
        $script:passed++
        Write-Host "PASS: $Name"
    } else {
        $script:failed++
        Write-Host "FAIL: $Name (expected pass=$ExpectedPass; actual pass=$ActualPass; exit=$ExitCode)"
        if ($Stdout) { Write-Host $Stdout }
        if ($Stderr) { Write-Host $Stderr }
    }
    $caseResults.Add([pscustomobject]@{
        name = $Name
        expected_pass = $ExpectedPass
        actual_pass = $ActualPass
        exit_code = $ExitCode
        result = if ($CasePassed) { 'PASS' } else { 'FAIL' }
        stdout = $Stdout.Trim()
        stderr = $Stderr.Trim()
    })
}

function Invoke-TransportCase {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $Mode,
        [Parameter(Mandatory = $true)][string] $FileName,
        [byte[]] $InputBytes = [byte[]]@(),
        [long] $MaxInputBytes = 536870912,
        [long] $MaxOutputBytes = 536870912,
        [bool] $ExpectedPass = $false,
        [string] $ExistingOutputText = '',
        [switch] $OmitInput
    )
    $caseRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-gltf-transport-' + [guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($caseRoot) | Out-Null
    $inputPath = Join-Path $caseRoot $FileName
    $outputPath = if ($Mode -eq 'compress') { $inputPath + 'z' } else { $inputPath.Substring(0, $inputPath.Length - 1) }
    try {
        if (-not $OmitInput) { [System.IO.File]::WriteAllBytes($inputPath, $InputBytes) }
        if ($ExistingOutputText -ne '') {
            [System.IO.File]::WriteAllText($outputPath, $ExistingOutputText, [System.Text.UTF8Encoding]::new($false))
        }
        $processResult = Invoke-TransportProcess -Mode $Mode -InputPath $inputPath -MaxInputBytes $MaxInputBytes -MaxOutputBytes $MaxOutputBytes
        $actualPass = ($processResult.exit_code -eq 0)
        $casePassed = ($actualPass -eq $ExpectedPass)

        if ($ExistingOutputText -ne '') {
            if (-not [System.IO.File]::Exists($outputPath) -or [System.IO.File]::ReadAllText($outputPath) -cne $ExistingOutputText) {
                $casePassed = $false
            }
        } elseif (-not $ExpectedPass -and [System.IO.File]::Exists($outputPath)) {
            $casePassed = $false
        } elseif ($ExpectedPass -and -not [System.IO.File]::Exists($outputPath)) {
            $casePassed = $false
        }
        Add-TransportResult -Name $Name -ExpectedPass $ExpectedPass -ActualPass $actualPass -ExitCode $processResult.exit_code -Stdout $processResult.stdout -Stderr $processResult.stderr -CasePassed $casePassed
    } finally {
        if ([System.IO.Directory]::Exists($caseRoot)) { Remove-Item -LiteralPath $caseRoot -Recurse -Force }
    }
}

# Positive round-trip: the helper treats glTF bytes as opaque transport data.
$roundTripRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-gltf-roundtrip-' + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($roundTripRoot) | Out-Null
try {
    $originalPath = Join-Path $roundTripRoot 'fixture.gltf'
    $compressedPath = Join-Path $roundTripRoot 'fixture.gltfz'
    $originalBytes = [System.Text.Encoding]::UTF8.GetBytes('bounded gzip transport fixture: glTF bytes are opaque to this utility.')
    [System.IO.File]::WriteAllBytes($originalPath, $originalBytes)
    $originalHash = (Get-FileHash -LiteralPath $originalPath -Algorithm SHA256).Hash

    $compressResult = Invoke-TransportProcess -Mode compress -InputPath $originalPath
    $compressPass = ($compressResult.exit_code -eq 0 -and [System.IO.File]::Exists($compressedPath) -and
        (Get-FileHash -LiteralPath $originalPath -Algorithm SHA256).Hash -ceq $originalHash)

    $decompressResult = $null
    $roundTripPass = $false
    if ($compressPass) {
        [System.IO.File]::Delete($originalPath)
        $decompressResult = Invoke-TransportProcess -Mode decompress -InputPath $compressedPath
        $restored = Join-Path $roundTripRoot 'fixture.gltf'
        $roundTripPass = ($decompressResult.exit_code -eq 0 -and [System.IO.File]::Exists($restored) -and
            [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($restored)) -ceq [Convert]::ToBase64String($originalBytes))
    }

    $pass = ($compressPass -and $roundTripPass)
    $combinedOut = $compressResult.stdout
    $combinedErr = $compressResult.stderr
    if ($null -ne $decompressResult) {
        $combinedOut += [Environment]::NewLine + $decompressResult.stdout
        $combinedErr += [Environment]::NewLine + $decompressResult.stderr
    }
    Add-TransportResult -Name 'valid GZip transport round-trip preserves exact bytes' -ExpectedPass $true -ActualPass $pass -ExitCode $(if ($pass) { 0 } else { 1 }) -Stdout $combinedOut -Stderr $combinedErr -CasePassed $pass
} finally {
    if ([System.IO.Directory]::Exists($roundTripRoot)) { Remove-Item -LiteralPath $roundTripRoot -Recurse -Force }
}

$payload = [System.Text.Encoding]::UTF8.GetBytes('0123456789abcdef')
$gzipPayload = New-GzipBytes -Bytes $payload
$largePayload = New-Object byte[] 16384
for ($i = 0; $i -lt $largePayload.Length; $i++) { $largePayload[$i] = [byte]65 }
$largeGzip = New-GzipBytes -Bytes $largePayload
$corruptTrailer = [byte[]]$gzipPayload.Clone()
$corruptTrailer[$corruptTrailer.Length - 8] = [byte]($corruptTrailer[$corruptTrailer.Length - 8] -bxor 0xFF)

Invoke-TransportCase -Name 'compression rejects non-glTF extension' -Mode compress -FileName 'input.txt' -InputBytes $payload
Invoke-TransportCase -Name 'decompression rejects non-gltfz extension' -Mode decompress -FileName 'input.gz' -InputBytes $gzipPayload
Invoke-TransportCase -Name 'missing input fails without output' -Mode compress -FileName 'missing.gltf' -OmitInput
Invoke-TransportCase -Name 'empty input fails without output' -Mode compress -FileName 'empty.gltf' -InputBytes ([byte[]]@())
Invoke-TransportCase -Name 'compression input limit is enforced' -Mode compress -FileName 'too-large.gltf' -InputBytes $largePayload -MaxInputBytes 1024
Invoke-TransportCase -Name 'compression output limit is enforced' -Mode compress -FileName 'compress-limit.gltf' -InputBytes $largePayload -MaxOutputBytes 32
Invoke-TransportCase -Name 'decompression input limit is enforced' -Mode decompress -FileName 'input.gltfz' -InputBytes $gzipPayload -MaxInputBytes 8
Invoke-TransportCase -Name 'decompression output limit is enforced' -Mode decompress -FileName 'expanded.gltfz' -InputBytes $largeGzip -MaxOutputBytes 1024
Invoke-TransportCase -Name 'invalid GZip signature fails without output' -Mode decompress -FileName 'invalid.gltfz' -InputBytes ([byte[]](0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19))
Invoke-TransportCase -Name 'truncated GZip trailer fails without output' -Mode decompress -FileName 'truncated.gltfz' -InputBytes ([byte[]]$gzipPayload[0..($gzipPayload.Length - 9)])
Invoke-TransportCase -Name 'corrupt GZip checksum fails without output' -Mode decompress -FileName 'corrupt.gltfz' -InputBytes $corruptTrailer
Invoke-TransportCase -Name 'compression refuses to overwrite existing output' -Mode compress -FileName 'existing.gltf' -InputBytes $payload -ExistingOutputText 'preserve existing compressed data'
Invoke-TransportCase -Name 'decompression refuses to overwrite existing output' -Mode decompress -FileName 'existing.gltfz' -InputBytes $gzipPayload -ExistingOutputText 'preserve existing source data'

$report = [pscustomobject]@{
    schema = 'sharnou-gltf-transport-tests/1'
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = $PSVersionTable.PSEdition
    operating_system = [System.Environment]::OSVersion.VersionString
    transport_path = $transport
    total = $caseResults.Count
    passed = $passed
    failed = $failed
    outcome = if ($failed -eq 0) { 'PASS' } else { 'FAIL' }
    cases = $caseResults.ToArray()
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $fullReportPath = [System.IO.Path]::GetFullPath($ReportPath)
    $parent = [System.IO.Path]::GetDirectoryName($fullReportPath)
    if (-not [string]::IsNullOrWhiteSpace($parent)) { [System.IO.Directory]::CreateDirectory($parent) | Out-Null }
    [System.IO.File]::WriteAllText($fullReportPath, (($report | ConvertTo-Json -Depth 30) + [Environment]::NewLine), [System.Text.UTF8Encoding]::new($false))
}

Write-Host ("glTF transport regression tests: {0} passed, {1} failed, {2} total." -f $passed, $failed, $caseResults.Count)
if ($failed -ne 0) { exit 1 }
