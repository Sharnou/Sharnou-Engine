[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),
    [string] $RulesPath = (Join-Path $PSScriptRoot 'sharnou-policy.rules.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Add-Violation {
    param([System.Collections.Generic.List[string]] $List, [string] $Message)
    $List.Add($Message)
}

try {
    $rootPath = [System.IO.Path]::GetFullPath($Root)
    $rulesFullPath = [System.IO.Path]::GetFullPath($RulesPath)
    if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) { throw "Policy root does not exist: $rootPath" }
    if (-not (Test-Path -LiteralPath $rulesFullPath -PathType Leaf)) { throw "Policy rules file does not exist: $rulesFullPath" }

    $rules = Get-Content -LiteralPath $rulesFullPath -Raw | ConvertFrom-Json
    if ($rules.schema -cne 'sharnou-policy-rules/1') { throw 'Unsupported Sharnou policy rules schema.' }
    $violations = New-Object 'System.Collections.Generic.List[string]'
    $excluded = @($rules.excluded_directory_segments | ForEach-Object { [string]$_ })
    $activeExtensions = @($rules.active_extensions | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $allFiles = Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop

    foreach ($file in $allFiles) {
        $relative = $file.FullName.Substring($rootPath.TrimEnd([char[]]@('\', '/')).Length).TrimStart([char[]]@('\', '/'))
        $segments = $relative -split '[\\/]'
        $isExcluded = $false
        if ($segments.Count -gt 1) {
            foreach ($segment in $segments[0..($segments.Count - 2)]) {
                if ($excluded -contains $segment) { $isExcluded = $true; break }
            }
        }
        if ($isExcluded) { continue }
        foreach ($pattern in @($rules.forbidden_file_names)) {
            if ($file.Name -like [string]$pattern) { Add-Violation -List $violations -Message "FORBIDDEN_BUILD_FILE: $relative" }
        }
    }

    $commentOnlyLine = '(?i)^\s*(?:#|//|/\*|\*|REM(?:\s|$)|::)'
    foreach ($file in $allFiles) {
        $relative = $file.FullName.Substring($rootPath.TrimEnd([char[]]@('\', '/')).Length).TrimStart([char[]]@('\', '/'))
        $segments = $relative -split '[\\/]'
        $isExcluded = $false
        if ($segments.Count -gt 1) {
            foreach ($segment in $segments[0..($segments.Count - 2)]) {
                if ($excluded -contains $segment) { $isExcluded = $true; break }
            }
        }
        if ($isExcluded -or $activeExtensions -notcontains $file.Extension.ToLowerInvariant()) { continue }

        $lineNumber = 0
        foreach ($line in (Get-Content -LiteralPath $file.FullName -ErrorAction Stop)) {
            $lineNumber++
            if ($line -match $commentOnlyLine) { continue }
            foreach ($rule in @($rules.forbidden_invocations)) {
                if ($rule.id -eq 'native-process-launch' -and $file.Extension.ToLowerInvariant() -notin @('.cpp', '.c', '.cc', '.h', '.hpp')) {
                    continue
                }
                if ($line -match [string]$rule.pattern) {
                    Add-Violation -List $violations -Message ("FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: {2}" -f $relative, $lineNumber, $rule.id)
                }
            }
        }
    }

    foreach ($folderSpec in @(
        [pscustomobject]@{ path = 'assets\textures'; allowed = @($rules.texture_extensions); label = 'REJECTED_TEXTURE_FORMAT' },
        [pscustomobject]@{ path = 'assets\models'; allowed = @($rules.model_extensions); label = 'REJECTED_RUNTIME_MODEL_FORMAT' }
    )) {
        $folder = Join-Path $rootPath $folderSpec.path
        if (Test-Path -LiteralPath $folder -PathType Container) {
            foreach ($asset in (Get-ChildItem -LiteralPath $folder -Recurse -File -Force)) {
                if ($asset.Name -eq 'README.md') { continue }
                if ($folderSpec.allowed -notcontains $asset.Extension.ToLowerInvariant()) {
                    $relative = $asset.FullName.Substring($rootPath.TrimEnd([char[]]@('\', '/')).Length).TrimStart([char[]]@('\', '/'))
                    Add-Violation -List $violations -Message ("{0}: {1}" -f $folderSpec.label, $relative)
                }
            }
        }
    }

    if ($violations.Count -gt 0) {
        $violations | ForEach-Object { Write-Host $_ }
        Write-Host 'SHARNOU_POLICY_RESULT=FAIL'
        exit 1
    }
    Write-Host 'SHARNOU_POLICY_RESULT=PASS'
    Write-Host 'PASS: prohibited build files and active tool invocations were not found.'
    Write-Host 'PASS: documentary full-line comments are excluded from invocation matching.'
    Write-Host 'PASS: runtime texture and model extension policies are satisfied.'
    exit 0
}
catch {
    Write-Error $_
    exit 2
}
