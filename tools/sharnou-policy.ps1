[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),
    [string] $RuleSetPath = (Join-Path $PSScriptRoot 'sharnou-policy.rules.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RelativePath {
    param([string]$Base, [string]$Path)
    $prefix = $Base.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
    if ($Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $Path.Substring($prefix.Length).Replace('\', '/')
    }
    return $Path
}

function Test-ExcludedPath {
    param([string]$RelativePath, [string[]]$ExcludedDirectories)
    $segments = $RelativePath -split '[\\/]'
    foreach ($segment in $segments) {
        if ($ExcludedDirectories -contains $segment) { return $true }
    }
    return $false
}

function Remove-CommentOnlyLine {
    param([string]$Line, [string]$Extension)
    $trimmed = $Line.TrimStart()
    if ($Extension -in @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml') -and $trimmed.StartsWith('#')) {
        return ''
    }
    if ($Extension -in @('.cpp', '.c', '.cc', '.h', '.hpp') -and
        ($trimmed.StartsWith('//') -or $trimmed.StartsWith('/*') -or $trimmed.StartsWith('*'))) {
        return ''
    }
    return $Line
}

function Get-ForbiddenToolInvocation {
    param([string]$Line, [string[]]$Tools)

    foreach ($toolValue in $Tools) {
        $tool = [string]$toolValue
        if ([string]::IsNullOrWhiteSpace($tool)) { continue }
        $escaped = [regex]::Escape($tool)
        $tokenPattern = '(?i)(?<![A-Za-z0-9_])' + $escaped + '(?:\.exe)?(?![A-Za-z0-9_])'
        if (-not [System.Text.RegularExpressions.Regex]::IsMatch($Line, $tokenPattern)) { continue }

        $directPattern = '^\s*(?:&\s*)?(?:"[^"]*[\\/])?' + $escaped + '(?:\.exe)?(?=\s|$|["''])'
        $directInvocation = [System.Text.RegularExpressions.Regex]::IsMatch(
            $Line, $directPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        $processInvocation = [System.Text.RegularExpressions.Regex]::IsMatch(
            $Line, '\b(?:Start-Process|ProcessStartInfo)\b|\bProcess\]::Start\s*\(',
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        $cmdWrapper = [System.Text.RegularExpressions.Regex]::IsMatch(
            $Line, '\bcmd(?:\.exe)?\b[^\r\n]*/(?:c|k)\s+',
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        $powershellWrapper = [System.Text.RegularExpressions.Regex]::IsMatch(
            $Line, '\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*-(?:command|c)\s+',
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )

        if ($directInvocation -or $processInvocation -or $cmdWrapper -or $powershellWrapper) {
            return $tool
        }
    }
    return $null
}

function Invoke-SharnouPolicy {
    param([string]$Root, [string]$RuleSetPath)

    $canonicalRoot = [System.IO.Path]::GetFullPath($Root)
    if (-not (Test-Path -LiteralPath $canonicalRoot -PathType Container)) {
        throw "Repository root does not exist: $canonicalRoot"
    }
    if (-not (Test-Path -LiteralPath $RuleSetPath -PathType Leaf)) {
        throw "Policy rule set does not exist: $RuleSetPath"
    }

    try {
        $ruleText = [System.IO.File]::ReadAllText($RuleSetPath, [System.Text.UTF8Encoding]::new($false, $true))
        $rules = $ruleText | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Policy rule set is not valid UTF-8 JSON: $($_.Exception.Message)"
    }
    if ([string]$rules.schema -cne 'sharnou-source-policy/1') {
        throw 'Unsupported Sharnou source-policy rule-set schema.'
    }
    foreach ($property in @('forbiddenFiles', 'excludedDirectories', 'activeExtensions', 'forbiddenTools', 'assetDirectories')) {
        if (-not $rules.PSObject.Properties[$property]) { throw "Policy rule set is missing '$property'." }
    }

    $violations = [System.Collections.Generic.List[string]]::new()
    $files = @(Get-ChildItem -LiteralPath $canonicalRoot -Recurse -File -Force -ErrorAction Stop)
    foreach ($file in $files) {
        $relative = Get-RelativePath -Base $canonicalRoot -Path $file.FullName
        if (Test-ExcludedPath -RelativePath $relative -ExcludedDirectories @($rules.excludedDirectories)) { continue }

        foreach ($pattern in @($rules.forbiddenFiles)) {
            if ($file.Name -like [string]$pattern) {
                $violations.Add("FORBIDDEN_BUILD_FILE|$relative|pattern=$pattern")
                break
            }
        }
    }

    $activeExtensions = @($rules.activeExtensions | ForEach-Object { ([string]$_).ToLowerInvariant() })
    foreach ($file in $files) {
        $relative = Get-RelativePath -Base $canonicalRoot -Path $file.FullName
        if (Test-ExcludedPath -RelativePath $relative -ExcludedDirectories @($rules.excludedDirectories)) { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($activeExtensions -notcontains $extension) { continue }
        if ($relative -ieq 'tools/sharnou-policy.ps1') { continue }

        $lineNumber = 0
        foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
            $lineNumber++
            $candidate = Remove-CommentOnlyLine -Line $line -Extension $extension
            if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
            $matchedTool = Get-ForbiddenToolInvocation -Line $candidate -Tools @($rules.forbiddenTools)
            if ($null -ne $matchedTool) {
                $violations.Add("FORBIDDEN_TOOL_INVOCATION|$relative|line=$lineNumber|tool=$matchedTool")
            }
        }
    }

    foreach ($assetGroup in @(
        [pscustomobject]@{name='textures'; allowed=@($rules.assetDirectories.textures)},
        [pscustomobject]@{name='models'; allowed=@($rules.assetDirectories.models)}
    )) {
        $directory = Join-Path $canonicalRoot ('assets\' + $assetGroup.name)
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        $assetFiles = @(Get-ChildItem -LiteralPath $directory -Recurse -File -Force -ErrorAction Stop)
        foreach ($asset in $assetFiles) {
            $relative = Get-RelativePath -Base $canonicalRoot -Path $asset.FullName
            if ($asset.Name -ieq 'README.md') { continue }
            $extension = $asset.Extension.ToLowerInvariant()
            if (@($assetGroup.allowed) -notcontains $extension) {
                $violations.Add("REJECTED_ASSET_FORMAT|$relative|extension=$extension|category=$($assetGroup.name)")
            }
        }
    }

    return [pscustomobject]@{
        schema = 'sharnou-policy-report/1'
        outcome = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
        repositoryRoot = $canonicalRoot
        ruleSetSchema = [string]$rules.schema
        scannedFiles = $files.Count
        violations = @($violations.ToArray())
        violationCount = $violations.Count
    }
}

$result = Invoke-SharnouPolicy -Root $Root -RuleSetPath $RuleSetPath
$result | ConvertTo-Json -Depth 8 -Compress
if ($result.violationCount -gt 0) {
    throw "Sharnou policy rejected the repository: $($result.violationCount) violation(s)."
}
