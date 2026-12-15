[CmdletBinding()]
param(
    [string] $RootPath = (Join-Path $PSScriptRoot '..\..'),
    [string] $ReportPath = '',
    [switch] $SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][byte[]] $Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-PowerShellParserText {
    param([Parameter(Mandatory = $true)][string] $Text)
    $tokens = $null
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$parseErrors)
    $diagnostics = @($parseErrors | ForEach-Object {
        [pscustomobject]@{
            error_id = [string]$_.ErrorId
            message = [string]$_.Message
            line = [int]$_.Extent.StartLineNumber
            column = [int]$_.Extent.StartColumnNumber
            end_line = [int]$_.Extent.EndLineNumber
            end_column = [int]$_.Extent.EndColumnNumber
            text = [string]$_.Extent.Text
        }
    })
    return [pscustomobject]@{
        outcome = if ($diagnostics.Count -eq 0) { 'PASS' } else { 'FAIL' }
        error_count = $diagnostics.Count
        diagnostics = $diagnostics
    }
}

function Invoke-ParserSelfTest {
    $positive = '$Name = "Sharnou"; Write-Output $Name'
    $negative = 'if (' + [Environment]::NewLine + "Write-Output 'missing condition and closing delimiter'"
    $positiveResult = Test-PowerShellParserText -Text $positive
    $negativeResult = Test-PowerShellParserText -Text $negative
    $selfTestPassed = (
        $positiveResult.error_count -eq 0 -and
        $negativeResult.error_count -gt 0 -and
        $negativeResult.diagnostics[0].line -gt 0 -and
        $negativeResult.diagnostics[0].column -gt 0
    )
    $result = [pscustomobject]@{
        schema = 'sharnou-powershell-parser-selftest/1'
        outcome = if ($selfTestPassed) { 'PASS' } else { 'FAIL' }
        powershell_version = $PSVersionTable.PSVersion.ToString()
        edition = $PSVersionTable.PSEdition
        passed = if ($selfTestPassed) { 2 } else { 0 }
        failed = if ($selfTestPassed) { 0 } else { 2 }
        cases = @(
            [pscustomobject]@{ name='valid-script-has-zero-parser-errors'; expected='PASS'; actual=$positiveResult.outcome; error_count=$positiveResult.error_count },
            [pscustomobject]@{ name='malformed-script-produces-coordinate-diagnostics'; expected='FAIL'; actual=$negativeResult.outcome; error_count=$negativeResult.error_count; first_error_line=$negativeResult.diagnostics[0].line; first_error_column=$negativeResult.diagnostics[0].column }
        )
    }
    Write-Output ($result | ConvertTo-Json -Depth 8)
    if (-not $selfTestPassed) { throw 'SHARNOU_PARSER_SELFTEST: positive/negative parser behavior did not match.' }
}

if ($SelfTest) {
    Invoke-ParserSelfTest
    if ([string]::IsNullOrWhiteSpace($ReportPath)) { return }
}

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_PARSER: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_PARSER: repository root must not be a reparse point.'
}
$rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar

$gitOutput = @(& git -C $root ls-files --cached -- '*.ps1' '*.psm1' '*.psd1' 2>&1)
if ($LASTEXITCODE -ne 0) { throw "SHARNOU_PARSER: git ls-files failed: $($gitOutput -join ' ')" }
$relativePaths = @($gitOutput | ForEach-Object { ([string]$_).TrimEnd([char]13) } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$records = New-Object 'System.Collections.Generic.List[object]'
$failures = New-Object 'System.Collections.Generic.List[object]'
$excluded = New-Object 'System.Collections.Generic.List[object]'
$processed = 0

foreach ($relative in $relativePaths) {
    $normalized = $relative.Replace([char]92, [char]47)
    $segments = @($normalized.Split('/'))
    if ($segments -contains '..' -or [System.IO.Path]::IsPathRooted($relative)) {
        $failures.Add([pscustomobject]@{ path=$relative; code='UNSAFE_TRACKED_PATH'; message='Tracked PowerShell source path is rooted or contains parent traversal.' })
        continue
    }
    if ($segments.Count -gt 0 -and $segments[0] -ieq 'legacy') {
        $excluded.Add([pscustomobject]@{ path=$normalized; reason='Legacy source tree is explicitly excluded by inherited repository policy.' })
        continue
    }
    if (-not $seen.Add($normalized)) {
        $failures.Add([pscustomobject]@{ path=$normalized; code='DUPLICATE_TRACKED_PATH'; message='Paths collide under case-insensitive Windows path comparison.' })
        continue
    }
    $fullPath = [System.IO.Path]::GetFullPath((Join-Path $root ($normalized.Replace('/', [System.IO.Path]::DirectorySeparatorChar))))
    if (-not $fullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $failures.Add([pscustomobject]@{ path=$normalized; code='PATH_ESCAPES_ROOT'; message='Resolved script path escaped repository root.' })
        continue
    }
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        $failures.Add([pscustomobject]@{ path=$normalized; code='MISSING_TRACKED_FILE'; message='Git tracks this PowerShell file but checkout lacks a regular file.' })
        continue
    }
    try {
        $item = Get-Item -LiteralPath $fullPath -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Tracked PowerShell source is a reparse point; parser closure does not follow links.'
        }
        $bytes = [System.IO.File]::ReadAllBytes($fullPath)
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($fullPath, [ref]$tokens, [ref]$parseErrors)
        $diagnostics = @($parseErrors | ForEach-Object {
            [pscustomobject]@{
                error_id = [string]$_.ErrorId
                message = [string]$_.Message
                line = [int]$_.Extent.StartLineNumber
                column = [int]$_.Extent.StartColumnNumber
                end_line = [int]$_.Extent.EndLineNumber
                end_column = [int]$_.Extent.EndColumnNumber
                text = [string]$_.Extent.Text
            }
        })
        $record = [pscustomobject]@{
            path = $normalized
            bytes = [long]$bytes.Length
            sha256 = Get-Sha256Hex -Bytes $bytes
            parser_error_count = $diagnostics.Count
            diagnostics = $diagnostics
            outcome = if ($diagnostics.Count -eq 0) { 'PASS' } else { 'FAIL' }
        }
        $records.Add($record)
        $processed++
        if ($diagnostics.Count -gt 0) {
            $failures.Add([pscustomobject]@{ path=$normalized; code='POWERSHELL_PARSE_ERROR'; error_count=$diagnostics.Count; diagnostics=$diagnostics })
        }
    } catch {
        $failures.Add([pscustomobject]@{ path=$normalized; code='PARSER_INPUT_ERROR'; message=$_.Exception.Message })
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-powershell-parser-closure/1'
    outcome = if ($failures.Count -eq 0) { 'PASS' } else { 'FAIL' }
    source_sha = [string]$env:GITHUB_SHA
    source_ref = [string]$env:GITHUB_REF
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = $PSVersionTable.PSEdition
    os_version = [Environment]::OSVersion.Version.ToString()
    os_architecture = [string]$env:PROCESSOR_ARCHITECTURE
    root = $root
    discovery = 'git ls-files --cached -- *.ps1 *.psm1 *.psd1'
    tracked_path_count = $relativePaths.Count
    parsed_file_count = $processed
    excluded_count = $excluded.Count
    excluded = @($excluded.ToArray())
    failed_path_count = $failures.Count
    failures = @($failures.ToArray())
    files = @($records.ToArray())
}
$json = $report | ConvertTo-Json -Depth 12
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json
if ($failures.Count -gt 0) {
    throw "SHARNOU_PARSER: $($failures.Count) PowerShell source path(s) failed parser closure."
}
