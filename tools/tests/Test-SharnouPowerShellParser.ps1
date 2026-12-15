[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..\..'),
    [string] $ReportPath = (Join-Path $PSScriptRoot '..\..\Build\Evidence\PowerShellParserClosure.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RelativePath {
    param([string] $Base, [string] $Path)
    $prefix = $Base.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    return $Path.Substring($prefix.Length).Replace('\', '/')
}

$rootPath = [System.IO.Path]::GetFullPath($Root)
if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {
    throw "Parser closure root does not exist: $rootPath"
}

$extensions = @('.ps1', '.psm1', '.psd1')
$files = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop |
    Where-Object {
        $extensions -contains $_.Extension.ToLowerInvariant() -and
        $_.FullName -notmatch '[\\/]\.git[\\/]'
    } |
    Sort-Object -Property FullName)

$scriptFiles = [System.Collections.Generic.List[object]]::new()
$diagnostics = [System.Collections.Generic.List[object]]::new()
foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $file.FullName,
        [ref]$tokens,
        [ref]$parseErrors
    )
    $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $scriptFiles.Add([pscustomobject]@{
        path = $relative
        size_bytes = [long]$file.Length
        sha256 = $digest
        parser_error_count = @($parseErrors).Count
    })

    foreach ($parseError in @($parseErrors)) {
        $diagnostics.Add([pscustomobject]@{
            path = $relative
            error_id = [string]$parseError.ErrorId
            message = [string]$parseError.Message
            extent_text = [string]$parseError.Extent.Text
            start_line = [int]$parseError.Extent.StartLineNumber
            start_column = [int]$parseError.Extent.StartColumnNumber
            end_line = [int]$parseError.Extent.EndLineNumber
            end_column = [int]$parseError.Extent.EndColumnNumber
        })
    }
}

$outcome = if ($diagnostics.Count -eq 0) { 'PASS' } else { 'FAIL' }
$report = [pscustomobject]@{
    schema = 'sharnou-powershell-parser-closure/1'
    outcome = $outcome
    source_sha = if ($env:GITHUB_SHA) { [string]$env:GITHUB_SHA } else { 'UNSET' }
    source_ref = if ($env:GITHUB_REF) { [string]$env:GITHUB_REF } else { 'UNSET' }
    host = [pscustomobject]@{
        edition = [string]$PSVersionTable.PSEdition
        version = [string]$PSVersionTable.PSVersion
        executable = (Get-Process -Id $PID).Path
        os = [Environment]::OSVersion.VersionString
        architecture = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    }
    scanned_file_count = $scriptFiles.Count
    parser_error_count = $diagnostics.Count
    excluded_paths = @('.git directories only; no PowerShell source files are silently excluded.')
    files = @($scriptFiles.ToArray())
    diagnostics = @($diagnostics.ToArray())
}

$reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
$reportParent = Split-Path -Parent $reportFullPath
if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) {
    New-Item -ItemType Directory -Path $reportParent -Force | Out-Null
}
$json = $report | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))

Write-Host "PARSER_CLOSURE_RESULT=$outcome"
Write-Host "PARSER_CLOSURE_HOST=$($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
Write-Host "PARSER_CLOSURE_FILES=$($scriptFiles.Count)"
Write-Host "PARSER_CLOSURE_ERRORS=$($diagnostics.Count)"
Write-Host "PARSER_CLOSURE_REPORT=$reportFullPath"
if ($diagnostics.Count -gt 0) {
    foreach ($diagnostic in $diagnostics) {
        Write-Host ("PARSER_ERROR {0}:{1}:{2} [{3}] {4}" -f $diagnostic.path, $diagnostic.start_line, $diagnostic.start_column, $diagnostic.error_id, $diagnostic.message)
    }
    exit 1
}
exit 0
