[CmdletBinding()]
param(
    [string] $RootPath = (Join-Path $PSScriptRoot '..\..'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-ParserClosure {
    param([Parameter(Mandatory = $true)][string] $Message)
    throw "SHARNOU_PS_PARSE_CLOSURE: $Message"
}

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    Stop-ParserClosure "Repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-ParserClosure 'Repository root cannot be a symbolic link or reparse point.'
}
$rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar

$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-ParserClosure 'An in-repository parser report must be written under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            Stop-ParserClosure 'ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

$scriptFiles = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
$reparsePaths = New-Object 'System.Collections.Generic.List[string]'
$pending = New-Object 'System.Collections.Generic.Stack[string]'
$pending.Push($root)

while ($pending.Count -gt 0) {
    $directory = $pending.Pop()
    foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $reparsePaths.Add($item.FullName.Substring($rootPrefix.Length).Replace([string][char]92, '/'))
            continue
        }
        if ($item.PSIsContainer) {
            if ($item.Name -ieq '.git' -or $item.Name -ieq 'legacy') {
                continue
            }
            $pending.Push($item.FullName)
            continue
        }
        if ($null -ne $reportFullPath -and $item.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if ($item.Extension.ToLowerInvariant() -in @('.ps1', '.psm1', '.psd1')) {
            $scriptFiles.Add($item)
        }
    }
}

$parserErrors = New-Object 'System.Collections.Generic.List[object]'
$fileRecords = New-Object 'System.Collections.Generic.List[object]'
foreach ($file in @($scriptFiles.ToArray() | Sort-Object FullName)) {
    $relative = $file.FullName.Substring($rootPrefix.Length).Replace([string][char]92, '/')
    $tokens = $null
    $errors = $null
    $encodingOutcome = 'UTF8'
    try {
        $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            $encodingOutcome = 'UTF8_BOM_REJECTED'
            throw 'PowerShell source must be UTF-8 without a BOM for deterministic parsing.'
        }
        $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
        $sourceText = $utf8.GetString($bytes)
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($sourceText, [ref]$tokens, [ref]$errors, $file.FullName)
        $fileErrors = @($errors)
    } catch {
        $fileErrors = @([pscustomobject]@{
            Message = "Source decoding/parser invocation failed: $($_.Exception.Message)"
            ErrorId = 'SOURCE_DECODE_OR_PARSER_INVOCATION_FAILED'
            Extent = [pscustomobject]@{ StartLineNumber = 0; StartColumnNumber = 0; Text = '' }
        })
    }

    $fileRecords.Add([pscustomobject]@{
        path = $relative
        token_count = @($tokens).Count
        parser_error_count = $fileErrors.Count
        encoding = $encodingOutcome
    })

    foreach ($errorRecord in $fileErrors) {
        $parserErrors.Add([pscustomobject]@{
            path = $relative
            error_id = [string]$errorRecord.ErrorId
            message = [string]$errorRecord.Message
            line = [int]$errorRecord.Extent.StartLineNumber
            column = [int]$errorRecord.Extent.StartColumnNumber
            extent_text = [string]$errorRecord.Extent.Text
        })
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-powershell-parser-closure/1'
    outcome = if ($parserErrors.Count -eq 0 -and $reparsePaths.Count -eq 0) { 'PASS' } else { 'FAIL' }
    source_sha = $env:GITHUB_SHA
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = $PSVersionTable.PSEdition
    root = $root
    scanned_script_count = $scriptFiles.Count
    reparse_point_count = $reparsePaths.Count
    reparse_paths = @($reparsePaths.ToArray())
    parser_error_count = $parserErrors.Count
    parser_errors = @($parserErrors.ToArray())
    files = @($fileRecords.ToArray())
}
$json = $report | ConvertTo-Json -Depth 12
Write-Output $json

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
if ($parserErrors.Count -gt 0 -or $reparsePaths.Count -gt 0) {
    Stop-ParserClosure "Parser closure failed: $($parserErrors.Count) syntax error(s), $($reparsePaths.Count) reparse point(s)."
}
