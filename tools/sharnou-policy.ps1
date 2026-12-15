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
    if ($rules.schema -cne 'sharnou-policy-rules/2') { throw 'Unsupported Sharnou policy rules schema.' }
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
    $blockedExecutablePattern = '(?i)(?:^|[\\/])(?:msbuild|devenv|vcpkg|cmake|unity|UnrealBuildTool)(?:\.exe)?
        $relative = $file.FullName.Substring($rootPath.TrimEnd([char[]]@('\', '/')).Length).TrimStart([char[]]@('\', '/'))
        $segments = $relative -split '[\\/]'
        $isExcluded = $false
        if ($segments.Count -gt 1) {
            foreach ($segment in $segments[0..($segments.Count - 2)]) {
                if ($excluded -contains $segment) { $isExcluded = $true; break }
            }
        }
        if ($isExcluded -or $activeExtensions -notcontains $file.Extension.ToLowerInvariant()) { continue }

        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -in @('.ps1', '.psm1', '.psd1')) {
            # Parse PowerShell syntax instead of searching string literals/comments for command names.
            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                $file.FullName, [ref]$tokens, [ref]$parseErrors
            )
            if ($parseErrors.Count -gt 0) {
                Add-Violation -List $violations -Message ("POWERSHELL_PARSE_ERROR: {0}: {1}" -f $relative, $parseErrors[0].Message)
                continue
            }

            $commands = $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst]
            }, $true)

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
                        $filePathText = [string]$filePathExpression.Extent.Text
                        $filePathValue = if ($filePathExpression -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                            $filePathExpression -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                            [string]$filePathExpression.Value
                        } else {
                            $filePathText.Trim('"', "'")
                        }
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
                if ($rule.id -eq 'native-process-launch' -and $extension -notin @('.cpp', '.c', '.cc', '.h', '.hpp')) {
                    continue
                }
                if ($line -match [string]$rule.pattern) {
                    Add-Violation -List $violations -Message ("FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: {2}" -f $relative, $lineNumber, $rule.id)
                }
            }

            # Recognize shell/workflow command chaining that the anchored start-of-line
            # patterns cannot see (for example: echo ready && cmake.exe --build .).
            if ($extension -in @('.cmd', '.bat', '.sh', '.yml', '.yaml')) {
                if ($line -match $chainedToolPattern) {
                    Add-Violation -List $violations -Message ("FORBIDDEN_ACTIVE_INVOCATION: {0}:{1}: chained-command" -f $relative, $lineNumber)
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
