[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),
    [string] $RulesPath = (Join-Path $PSScriptRoot 'sharnou-policy.rules.json'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-PolicyGuard {
    param([string] $Message)
    throw "POLICY_GUARD_INVALID: $Message"
}

function Assert-NoDuplicateJsonProperties {
    param([System.Text.Json.JsonElement] $Element, [string] $Location)
    if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $seen.Add($property.Name)) {
                Stop-PolicyGuard "Duplicate JSON property '$($property.Name)' at $Location."
            }
            Assert-NoDuplicateJsonProperties -Element $property.Value -Location "$Location.$($property.Name)"
        }
    } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
        $index = 0
        foreach ($item in $Element.EnumerateArray()) {
            Assert-NoDuplicateJsonProperties -Element $item -Location ($Location + '[' + $index + ']')
            $index++
        }
    }
}

function Test-ExcludedPath {
    param([string] $RelativePath, [string[]] $ExcludedSegments, [string[]] $ExcludedPaths)
    if ($ExcludedPaths -contains $RelativePath) { return $true }
    foreach ($segment in $RelativePath.Split('/')) {
        if ($ExcludedSegments -contains $segment) { return $true }
    }
    return $false
}

function Get-ActiveSourceLines {
    param([string] $Path, [string] $Extension)
    $lines = [System.IO.File]::ReadAllLines($Path)
    $result = [System.Collections.Generic.List[object]]::new()
    $insideBlockComment = $false
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        $trimmed = $line.TrimStart()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }

        if ($Extension -in @('.ps1', '.psm1', '.psd1', '.yml', '.yaml', '.sh')) {
            if ($trimmed.StartsWith('#')) { continue }
        }
        elseif ($Extension -in @('.cmd', '.bat')) {
            if ($trimmed -match '^(?i:REM)(?:\s|$)' -or $trimmed.StartsWith('::')) { continue }
        }
        elseif ($Extension -in @('.c', '.cc', '.cpp', '.cxx', '.h', '.hpp')) {
            $builder = [System.Text.StringBuilder]::new()
            $position = 0
            while ($position -lt $line.Length) {
                if ($insideBlockComment) {
                    $close = $line.IndexOf('*/', $position, [System.StringComparison]::Ordinal)
                    if ($close -lt 0) { $position = $line.Length; break }
                    $insideBlockComment = $false
                    $position = $close + 2
                    continue
                }
                $open = $line.IndexOf('/*', $position, [System.StringComparison]::Ordinal)
                $slash = $line.IndexOf('//', $position, [System.StringComparison]::Ordinal)
                if ($slash -ge 0 -and ($open -lt 0 -or $slash -lt $open)) {
                    $null = $builder.Append($line.Substring($position, $slash - $position))
                    $position = $line.Length
                    break
                }
                if ($open -ge 0) {
                    $null = $builder.Append($line.Substring($position, $open - $position))
                    $insideBlockComment = $true
                    $position = $open + 2
                    continue
                }
                $null = $builder.Append($line.Substring($position))
                $position = $line.Length
            }
            $line = $builder.ToString()
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
        }

        $result.Add([pscustomobject]@{ lineNumber = $i + 1; text = $line })
    }
    return @($result)
}

function Test-ForbiddenToolInvocation {
    param([string] $Line, [string] $Extension, [string] $ToolAlternation)

    $toolPrefix = '(?:[A-Za-z]:[^\x22\x27]*[\\/])?'
    $quotePrefix = '[\x22\x27]?'
    $direct = '^\s*(?:&\s*)?' + $quotePrefix + $toolPrefix + '(?:' + $ToolAlternation + ')(?:\.exe)?(?=[\x22\x27]?\s|$)'
    $startProcess = '(?i)^\s*(?:&\s*)?Start-Process(?:\s+-FilePath)?\s+' + $quotePrefix + $toolPrefix + '(?:' + $ToolAlternation + ')(?:\.exe)?(?=[\x22\x27]?\s|$)'
    $nativeProcess = '(?i)\b(?:system|_popen|popen)\s*\(\s*[\x22\x27]\s*' + $toolPrefix + '(?:' + $ToolAlternation + ')(?:\.exe)?(?=[\x22\x27\s])'

    $candidate = $Line
    if ($Extension -in @('.yml', '.yaml') -and $candidate -match '^\s*(?:-\s*)?run\s*:\s*(.*)$') {
        $candidate = $Matches[1]
    }
    if ($candidate -match $direct) { return $true }
    if ($Extension -in @('.ps1', '.psm1', '.psd1') -and $candidate -match $startProcess) { return $true }
    if ($Extension -in @('.c', '.cc', '.cpp', '.cxx', '.h', '.hpp') -and $candidate -match $nativeProcess) { return $true }

    if ($Extension -in @('.cmd', '.bat', '.sh')) {
        $shellLine = $candidate -replace '^\s*@?\s*(?i:call|start)\s+', ''
        if ($shellLine -match $direct) { return $true }
    }
    return $false
}

$repositoryRoot = [System.IO.Path]::GetFullPath($Root)
$rulesFullPath = [System.IO.Path]::GetFullPath($RulesPath)
if (-not (Test-Path -LiteralPath $repositoryRoot -PathType Container)) {
    Stop-PolicyGuard "Repository root does not exist: $repositoryRoot"
}
if (-not (Test-Path -LiteralPath $rulesFullPath -PathType Leaf)) {
    Stop-PolicyGuard "Versioned policy rules are missing: $rulesFullPath"
}

$rulesText = [System.IO.File]::ReadAllText($rulesFullPath, [System.Text.Encoding]::UTF8)
try {
    $rulesDocument = [System.Text.Json.JsonDocument]::Parse($rulesText)
    if ($rulesDocument.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
        Stop-PolicyGuard 'Policy rules root must be a JSON object.'
    }
    Assert-NoDuplicateJsonProperties -Element $rulesDocument.RootElement -Location '$'
    $rulesDocument.Dispose()
    $rules = ConvertFrom-Json -InputObject $rulesText -AsHashtable -ErrorAction Stop
}
catch {
    Stop-PolicyGuard "Policy rules cannot be parsed: $($_.Exception.Message)"
}
if ($rules.schema -cne 'sharnou-engine-source-policy/1') {
    Stop-PolicyGuard "Unsupported policy rules schema '$($rules.schema)'."
}

$requiredTopLevel = @('schema', 'forbiddenFiles', 'legacyExcludedPathSegments', 'scannerExcludedPaths', 'activeExtensions', 'forbiddenCommands', 'assetPolicies')
foreach ($required in $requiredTopLevel) {
    if (-not $rules.Contains($required)) { Stop-PolicyGuard "Policy rules are missing '$required'." }
}
$violations = [System.Collections.Generic.List[object]]::new()
$scannedFiles = 0
$forbiddenFiles = @($rules.forbiddenFiles)
$legacySegments = @($rules.legacyExcludedPathSegments)
$excludedPaths = @($rules.scannerExcludedPaths)
$activeExtensions = @($rules.activeExtensions | ForEach-Object { ([string]$_).ToLowerInvariant() })
$toolAlternation = (@($rules.forbiddenCommands | ForEach-Object { [System.Text.RegularExpressions.Regex]::Escape([string]$_) }) -join '|')

$allFiles = @(Get-ChildItem -LiteralPath $repositoryRoot -Recurse -File -Force -ErrorAction Stop)
foreach ($file in $allFiles) {
    $relativePath = [System.IO.Path]::GetRelativePath($repositoryRoot, $file.FullName).Replace('\', '/')
    if (Test-ExcludedPath -RelativePath $relativePath -ExcludedSegments $legacySegments -ExcludedPaths $excludedPaths) { continue }

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like [string]$pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relativePath
                line = $null
                detail = "Filename matches prohibited build-file pattern '$pattern'."
            })
            break
        }
    }

    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }
    $scannedFiles++
    $activeLines = Get-ActiveSourceLines -Path $file.FullName -Extension $extension
    foreach ($sourceLine in $activeLines) {
        if (Test-ForbiddenToolInvocation -Line ([string]$sourceLine.text) -Extension $extension -ToolAlternation $toolAlternation) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relativePath
                line = [int]$sourceLine.lineNumber
                detail = 'Executable/build command invokes a prohibited external tool.'
            })
        }
    }
}

foreach ($assetPolicy in @($rules.assetPolicies)) {
    $assetRoot = Join-Path $repositoryRoot ([string]$assetPolicy.directory)
    if (-not (Test-Path -LiteralPath $assetRoot -PathType Container)) { continue }
    foreach ($asset in Get-ChildItem -LiteralPath $assetRoot -Recurse -File -Force -ErrorAction Stop) {
        if ($assetPolicy.readmeAllowed -and $asset.Name -ieq 'README.md') { continue }
        $extension = $asset.Extension.ToLowerInvariant()
        if (@($assetPolicy.allowedExtensions | ForEach-Object { ([string]$_).ToLowerInvariant() }) -notcontains $extension) {
            $relativePath = [System.IO.Path]::GetRelativePath($repositoryRoot, $asset.FullName).Replace('\', '/')
            $violations.Add([pscustomobject]@{
                code = [string]$assetPolicy.violationCode
                path = $relativePath
                line = $null
                detail = "Asset extension '$extension' is not allowed in '$($assetPolicy.directory)'."
            })
        }
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-engine-policy-report/1'
    outcome = if ($violations.Count -eq 0) { 'PASS' } else { 'REJECT' }
    repositoryRoot = $repositoryRoot
    rulesSha256 = (Get-FileHash -LiteralPath $rulesFullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    scannedActiveFileCount = $scannedFiles
    violationCount = $violations.Count
    violations = @($violations)
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    $reportDirectory = [System.IO.Path]::GetDirectoryName($reportFullPath)
    [System.IO.Directory]::CreateDirectory($reportDirectory) | Out-Null
    [System.IO.File]::WriteAllText($reportFullPath, ($report | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
}

if ($violations.Count -gt 0) {
    $report.violations | ForEach-Object {
        Write-Host ("{0}: {1} (line {2}) — {3}" -f $_.code, $_.path, $_.line, $_.detail)
    }
    Write-Output ($report | ConvertTo-Json -Depth 8)
    throw ("POLICY_GUARD_REJECTED: {0} violation(s)." -f $violations.Count)
}

Write-Host 'POLICY_GUARD=PASS'
Write-Host 'POLICY_RULES_SCHEMA=sharnou-engine-source-policy/1'
Write-Host ("POLICY_SCANNED_ACTIVE_FILES={0}" -f $scannedFiles)
Write-Output ($report | ConvertTo-Json -Depth 8)
