[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),
    [string] $RulesPath = (Join-Path $PSScriptRoot 'sharnou-policy.rules.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Add-Violation {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $List,
        [Parameter(Mandatory = $true)][string] $Message
    )
    $List.Add($Message)
}

try {
    $rootPath = [System.IO.Path]::GetFullPath($Root)
    $rulesFullPath = [System.IO.Path]::GetFullPath($RulesPath)
    if (-not (Test-Path -LiteralPath $rootPath -PathType Container)) {
        throw "Policy root does not exist: $rootPath"
    }
    if (-not (Test-Path -LiteralPath $rulesFullPath -PathType Leaf)) {
        throw "Policy rules file does not exist: $rulesFullPath"
    }

    $rootItem = Get-Item -LiteralPath $rootPath -Force
    if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Policy root must not be a reparse point.'
    }
    $rulesItem = Get-Item -LiteralPath $rulesFullPath -Force
    if (($rulesItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Policy rules file must not be a reparse point.'
    }

    $rules = Get-Content -LiteralPath $rulesFullPath -Raw | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $rules -or $rules.schema -cne 'sharnou-policy-rules/2') {
        throw 'Unsupported Sharnou policy rules schema.'
    }
    $chainedToolPattern = [string]$rules.chained_invocation_pattern
    if ([string]::IsNullOrWhiteSpace($chainedToolPattern)) {
        throw 'Missing chained-invocation pattern in Sharnou policy rules.'
    }
    try {
        $null = [regex]::new($chainedToolPattern)
    }
    catch {
        throw "Invalid chained-invocation regex in Sharnou policy rules: $($_.Exception.Message)"
    }

    $violations = New-Object 'System.Collections.Generic.List[string]'
    $excluded = @($rules.excluded_directory_segments | ForEach-Object { [string]$_ })
    $activeExtensions = @($rules.active_extensions | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $rootPrefix = $rootPath
    if (-not $rootPrefix.EndsWith([System.IO.Path]::DirectorySeparatorChar.ToString())) {
        $rootPrefix += [System.IO.Path]::DirectorySeparatorChar
    }

    # Do not follow or silently skip repository links. A reparse point creates
    # an unreviewed trust-boundary escape for the source and asset policy scan.
    $allItems = @(Get-ChildItem -LiteralPath $rootPath -Recurse -Force -ErrorAction Stop)
    foreach ($item in $allItems) {
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $relative = $item.FullName.Substring($rootPrefix.Length)
            Add-Violation -List $violations -Message "REPARSE_POINT_IN_POLICY_ROOT: $relative"
        }
    }
    $allFiles = @($allItems | Where-Object { -not $_.PSIsContainer })

    foreach ($file in $allFiles) {
        $relative = $file.FullName.Substring($rootPrefix.Length).Replace([System.IO.Path]::AltDirectorySeparatorChar, '/')
        $segments = $relative -split '[\\/]'
        $isExcluded = $false
        if ($segments.Count -gt 1) {
            for ($i = 0; $i -lt ($segments.Count - 1); $i++) {
                if ($excluded -contains $segments[$i]) {
                    $isExcluded = $true
                    break
                }
            }
        }
        if ($isExcluded) { continue }
        foreach ($pattern in @($rules.forbidden_file_names)) {
            if ($file.Name -like [string]$pattern) {
                Add-Violation -List $violations -Message "FORBIDDEN_BUILD_FILE: $relative"
            }
        }
    }

    $commentOnlyLine = '(?i)^\s*(?:#|//|/\*|\*|REM(?:\s|$)|::)'
    $blockedExecutablePattern = '(?i)(?:^|[\\/])(?:msbuild|devenv|vcpkg|cmake|unity|UnrealBuildTool)(?:\.exe)?$'
    foreach ($file in $allFiles) {
        $relative = $file.FullName.Substring($rootPrefix.Length).Replace([System.IO.Path]::AltDirectorySeparatorChar, '/')
        $segments = $relative -split '[\\/]'
        $isExcluded = $false
        if ($segments.Count -gt 1) {
            for ($i = 0; $i -lt ($segments.Count - 1); $i++) {
                if ($excluded -contains $segments[$i]) {
                    $isExcluded = $true
                    break
                }
            }
        }
        $extension = $file.Extension.ToLowerInvariant()
        if ($isExcluded -or $activeExtensions -notcontains $extension) { continue }

        if ($extension -in @('.ps1', '.psm1', '.psd1')) {
            # Use the PowerShell AST so ordinary string literals and comments
            # are not confused with executable command invocations.
            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                $file.FullName, [ref]$tokens, [ref]$parseErrors
            )
            if ($parseErrors.Count -gt 0) {
                Add-Violation -List $violations -Message (
                    "POWERSHELL_PARSE_ERROR: {0}:{1}: {2} [{3}]" -f
                    $relative, $parseErrors[0].Extent.StartLineNumber,
                    $parseErrors[0].Extent.Text, $parseErrors[0].Message
                )
                continue
            }

            $commands = @($ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst]
            }, $true))

            foreach ($command in $commands) {
                $commandName = [string]$command.GetCommandName()
                if ($commandName -match $blockedExecutablePattern) {
                    Add-Violation -List $violations -Message (
                        "FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: direct-command:{2}" -f
                        $relative, $command.Extent.StartLineNumber, $commandName
                    )
                    continue
                }

                if ($commandName -ieq 'Start-Process') {
                    $elements = @($command.CommandElements)
                    $filePathExpression = $null
                    for ($i = 1; $i -lt $elements.Count; $i++) {
                        $element = $elements[$i]
                        if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and
                            $element.ParameterName -ieq 'FilePath') {
                            if ($null -ne $element.Argument) {
                                $filePathExpression = $element.Argument
                            }
                            elseif (($i + 1) -lt $elements.Count -and
                                $elements[$i + 1] -isnot [System.Management.Automation.Language.CommandParameterAst]) {
                                $filePathExpression = $elements[$i + 1]
                            }
                            break
                        }
                    }
                    if ($null -eq $filePathExpression -and $elements.Count -gt 1 -and
                        $elements[1] -isnot [System.Management.Automation.Language.CommandParameterAst]) {
                        $filePathExpression = $elements[1]
                    }
                    if ($null -ne $filePathExpression) {
                        if ($filePathExpression -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                            $filePathExpression -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                            $filePathValue = [string]$filePathExpression.Value
                        }
                        else {
                            $filePathValue = [string]$filePathExpression.Extent.Text
                        }
                        $filePathValue = $filePathValue.Trim('"', "'")
                        if ($filePathValue -match $blockedExecutablePattern) {
                            Add-Violation -List $violations -Message (
                                "FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: Start-Process-FilePath" -f
                                $relative, $command.Extent.StartLineNumber
                            )
                        }
                    }
                }
            }
            continue
        }

        $lineNumber = 0
        foreach ($line in (Get-Content -LiteralPath $file.FullName -ErrorAction Stop)) {
            $lineNumber++
            if ($line -match $commentOnlyLine) { continue }
            foreach ($rule in @($rules.forbidden_invocations)) {
                if ($rule.id -eq 'native-process-launch' -and
                    $extension -notin @('.cpp', '.c', '.cc', '.h', '.hpp')) {
                    continue
                }
                if ($line -match [string]$rule.pattern) {
                    Add-Violation -List $violations -Message (
                        "FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: {2}" -f
                        $relative, $lineNumber, $rule.id
                    )
                }
            }

            if ($extension -in @('.cmd', '.bat', '.sh', '.yml', '.yaml') -and
                $line -match $chainedToolPattern) {
                Add-Violation -List $violations -Message (
                    "FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: chained-command" -f
                    $relative, $lineNumber
                )
            }
        }
    }

    foreach ($folderSpec in @(
        [pscustomobject]@{
            path = 'assets\textures'
            allowed = @($rules.texture_extensions)
            label = 'REJECTED_TEXTURE_FORMAT'
        },
        [pscustomobject]@{
            path = 'assets\models'
            allowed = @($rules.model_extensions)
            label = 'REJECTED_RUNTIME_MODEL_FORMAT'
        }
    )) {
        $folder = Join-Path $rootPath $folderSpec.path
        if (Test-Path -LiteralPath $folder -PathType Container) {
            foreach ($asset in (Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction Stop)) {
                if ($asset.Name -eq 'README.md') { continue }
                if ($folderSpec.allowed -notcontains $asset.Extension.ToLowerInvariant()) {
                    $relative = $asset.FullName.Substring($rootPrefix.Length).Replace([System.IO.Path]::AltDirectorySeparatorChar, '/')
                    Add-Violation -List $violations -Message (
                        "{0}: {1}" -f $folderSpec.label, $relative
                    )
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
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("SHARNOU_POLICY_ERROR=$message")
    exit 2
}
