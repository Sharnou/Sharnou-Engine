[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RelativePath {
    param([string] $Base, [string] $Path)
    $prefix = $Base.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    return $Path.Substring($prefix.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
}

function Test-IsIgnoredRepositoryPath {
    param([string] $RelativePath)
    return (($RelativePath -match '(^|/)\.git(/|$)') -or (($RelativePath -split '/') -contains 'legacy'))
}

function Test-IsForbiddenToolText {
    param([string] $Text)
    return ($Text -match '(?i)\b(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?\b')
}

function Test-PowerShellLaunchExpression {
    param(
        [System.Management.Automation.Language.ExpressionAst] $Expression,
        [System.Collections.Generic.HashSet[string]] $AssignedToolVariables
    )

    if ($null -eq $Expression) { return $false }
    if ($Expression -is [System.Management.Automation.Language.VariableExpressionAst]) {
        return $AssignedToolVariables.Contains($Expression.VariablePath.UserPath)
    }
    return (Test-IsForbiddenToolText -Text $Expression.Extent.Text)
}

function Get-PowerShellPolicyViolations {
    param(
        [string] $Path,
        [string] $RelativePath
    )

    $result = [System.Collections.Generic.List[object]]::new()
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $Path,
        [ref] $tokens,
        [ref] $parseErrors
    )

    foreach ($parseError in $parseErrors) {
        $result.Add([pscustomobject]@{
            code = 'POWERSHELL_PARSE_ERROR'
            path = $RelativePath
            line = $parseError.Extent.StartLineNumber
            rule = 'PowerShellAstSyntax/1'
            message = "PowerShell parse error: $($parseError.Message)"
        })
    }
    if ($parseErrors.Count -gt 0) {
        return $result.ToArray()
    }

    $assignedToolVariables = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $assignments = $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst]
    }, $true)

    foreach ($assignment in $assignments) {
        if ($assignment.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            (Test-IsForbiddenToolText -Text $assignment.Right.Extent.Text)) {
            $null = $assignedToolVariables.Add($assignment.Left.VariablePath.UserPath)
        }
    }

    $commands = $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst]
    }, $true)

    foreach ($command in $commands) {
        $commandName = $command.GetCommandName()
        $isViolation = $false
        $reason = ''

        if (-not [string]::IsNullOrWhiteSpace($commandName) -and
            (Test-IsForbiddenToolText -Text $commandName)) {
            $isViolation = $true
            $reason = "direct command invocation '$commandName'"
        } elseif ($command.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Ampersand) {
            if ($command.CommandElements.Count -gt 0 -and
                (Test-PowerShellLaunchExpression -Expression $command.CommandElements[0] -AssignedToolVariables $assignedToolVariables)) {
                $isViolation = $true
                $reason = 'call-operator invocation of a prohibited or prohibited-tool-bound target'
            }
        } elseif ($commandName -match '^(?i:Start-Process|Start-Job)$') {
            $elements = @($command.CommandElements)
            for ($index = 1; $index -lt $elements.Count; $index++) {
                $element = $elements[$index]
                if ($element -is [System.Management.Automation.Language.CommandParameterAst]) {
                    if ($element.ParameterName -match '^(?i:FilePath|Path|Command)$' -and
                        ($index + 1) -lt $elements.Count -and
                        (Test-PowerShellLaunchExpression -Expression $elements[$index + 1] -AssignedToolVariables $assignedToolVariables)) {
                        $isViolation = $true
                        $reason = "$commandName launches a prohibited or prohibited-tool-bound target"
                        break
                    }
                    continue
                }

                if (Test-PowerShellLaunchExpression -Expression $element -AssignedToolVariables $assignedToolVariables) {
                    $isViolation = $true
                    $reason = "$commandName launches a prohibited target"
                }
                break
            }
        } elseif ($commandName -match '^(?i:Invoke-Expression|iex)$') {
            if ($command.CommandElements.Count -gt 1 -and
                (Test-PowerShellLaunchExpression -Expression $command.CommandElements[1] -AssignedToolVariables $assignedToolVariables)) {
                $isViolation = $true
                $reason = "$commandName evaluates prohibited tool text"
            }
        }

        if ($isViolation) {
            $result.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $RelativePath
                line = $command.Extent.StartLineNumber
                rule = 'Sharnou-only-build-policy/2'
                message = "Forbidden PowerShell tool execution at line $($command.Extent.StartLineNumber): $reason."
            })
        }
    }

    foreach ($assignment in $assignments) {
        if ($assignment.Left.Extent.Text -match '(?i)(?:^|\.)FileName$' -and
            (Test-PowerShellLaunchExpression -Expression $assignment.Right -AssignedToolVariables $assignedToolVariables)) {
            $result.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $RelativePath
                line = $assignment.Extent.StartLineNumber
                rule = 'Sharnou-only-build-policy/2'
                message = "ProcessStartInfo.FileName at line $($assignment.Extent.StartLineNumber) targets a prohibited tool."
            })
        }
    }

    return $result.ToArray()
}

function Test-ActiveCommandLine {
    param(
        [string] $Line,
        [string] $Extension
    )

    $trimmed = $Line.TrimStart()
    if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith('#')) { return $false }

    if ($Extension -in @('.cmd', '.bat')) {
        if ($trimmed -match '^(?i:REM)(?:\s|$)' -or $trimmed.StartsWith('::')) { return $false }
    }
    if ($Extension -in @('.cpp', '.c', '.cc', '.cxx', '.h', '.hpp', '.hxx')) {
        if ($trimmed.StartsWith('//') -or $trimmed.StartsWith('/*') -or $trimmed.StartsWith('*')) { return $false }
    }

    $tool = '(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?'
    $doubleQuoted = '"[^"]*' + $tool + '"'
    $singleQuoted = "'" + "[^']*" + $tool + "'"
    $unquoted = '\S*' + $tool
    $directCommand = '(?i)^\s*(?:&\s*)?(?:' + $doubleQuoted + '|' + $singleQuoted + '|' + $unquoted + ')(?:\s|$)'
    $processLaunch = '(?i)^\s*(?:\$[A-Za-z_]\w*\s*=\s*)?(?:Start-Process|Start-Job)\b[^\r\n]*\b' + $tool + '\b'
    $cmdShell = '(?i)^\s*(?:cmd(?:\.exe)?\s+/c|start(?:\.exe)?\s+)\b[^\r\n]*\b' + $tool + '\b'
    $nestedPowerShell = '(?i)^\s*(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*\s+-command(?:\s+|=)[^\r\n]*\b' + $tool + '\b'
    $nativeProcess = '(?i)^\s*(?:(?:int|auto|bool|DWORD|void)\s+\w+\s*=\s*|(?:int|void)\s+main\s*\([^)]*\)\s*\{\s*(?:return\s+)?|return\s+)?(?:std::)?(?:system|_wsystem|CreateProcessA|CreateProcessW|ShellExecuteA|ShellExecuteW)\s*\([^\r\n]*\b' + $tool + '\b'

    $candidate = $Line -replace '^\s*run:\s*', ''
    return (
        $candidate -match $directCommand -or
        $candidate -match $processLaunch -or
        $candidate -match $cmdShell -or
        $candidate -match $nestedPowerShell -or
        $candidate -match $nativeProcess
    )
}

function Write-PolicyReport {
    param([string] $Path, [object] $Report)

    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $parent = [System.IO.Path]::GetDirectoryName($fullPath)
    if (-not [string]::IsNullOrWhiteSpace($parent)) {
        [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    }
    [System.IO.File]::WriteAllText(
        $fullPath,
        (($Report | ConvertTo-Json -Depth 30) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false)
    )
}

$rootPath = [System.IO.Path]::GetFullPath($Root)
if (-not [System.IO.Directory]::Exists($rootPath)) {
    throw "Sharnou policy root does not exist: $rootPath"
}
$scriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)

$forbiddenFiles = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.sh', '.yml', '.yaml', '.cpp', '.c', '.cc', '.cxx', '.h', '.hpp', '.hxx')
$violations = [System.Collections.Generic.List[object]]::new()
$filesScanned = 0
$contentFilesScanned = 0

$rootAttributes = [System.IO.File]::GetAttributes($rootPath)
if (($rootAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Sharnou policy root must not be a reparse point.'
}

$fileList = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$directoryStack = [System.Collections.Generic.Stack[string]]::new()
$directoryStack.Push($rootPath)
while ($directoryStack.Count -gt 0) {
    $currentDirectory = $directoryStack.Pop()
    foreach ($entry in Get-ChildItem -LiteralPath $currentDirectory -Force -ErrorAction Stop) {
        $attributes = [System.IO.File]::GetAttributes($entry.FullName)
        $relativePath = Get-RelativePath -Base $rootPath -Path $entry.FullName
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $violations.Add([pscustomobject]@{
                code = 'REPARSE_POINT'
                path = $relativePath
                line = 0
                rule = 'RepositoryPathSafety/1'
                message = "Repository scan rejected a reparse point: $relativePath"
            })
            continue
        }
        if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
            $directoryStack.Push($entry.FullName)
        } else {
            $fileList.Add([System.IO.FileInfo]$entry)
        }
    }
}
$files = $fileList.ToArray()

foreach ($file in $files) {
    $relativePath = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relativePath) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relativePath
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relativePath"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relativePath = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relativePath) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }

    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }
    $contentFilesScanned++

    if ($extension -in @('.ps1', '.psm1', '.psd1')) {
        foreach ($issue in Get-PowerShellPolicyViolations -Path $file.FullName -RelativePath $relativePath) {
            $violations.Add($issue)
        }
        continue
    }

    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relativePath
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relativePath at line $lineNumber."
            })
        }
    }
}

foreach ($file in $files) {
    $relativePath = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relativePath) { continue }
    $extension = $file.Extension.ToLowerInvariant()

    if ($relativePath.StartsWith('assets/textures/', [System.StringComparison]::OrdinalIgnoreCase) -and
        $file.Name -ine 'README.md' -and $extension -notin @('.avif', '.ktx2')) {
        $violations.Add([pscustomobject]@{
            code = 'REJECTED_TEXTURE_FORMAT'
            path = $relativePath
            line = 0
            rule = 'RuntimeTextureFormats/1'
            message = "Rejected runtime texture format: $relativePath"
        })
    }

    if ($relativePath.StartsWith('assets/models/', [System.StringComparison]::OrdinalIgnoreCase) -and
        $file.Name -ine 'README.md' -and $extension -notin @('.gltf', '.glb')) {
        $violations.Add([pscustomobject]@{
            code = 'REJECTED_RUNTIME_MODEL_FORMAT'
            path = $relativePath
            line = 0
            rule = 'RuntimeModelFormats/1'
            message = "Rejected runtime model format: $relativePath"
        })
    }
}

$outcome = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
$report = [pscustomobject]@{
    schema = 'sharnou-policy-report/1'
    outcome = $outcome
    root = '.'
    files_scanned = $filesScanned
    content_files_scanned = $contentFilesScanned
    violation_count = $violations.Count
    violations = $violations.ToArray()
}

Write-PolicyReport -Path $ReportPath -Report $report
if ($violations.Count -gt 0) {
    foreach ($violation in $violations) {
        Write-Host ("{0}: {1}" -f $violation.code, $violation.message)
    }
    Write-Host ("FAIL: Sharnou policy found {0} violation(s)." -f $violations.Count)
    exit 1
}

Write-Host 'PASS: Sharnou Engine is using the Sharnou-only authoring/runtime policy.'
Write-Host 'PASS: no prohibited build-system files or active tool invocations were found.'
Write-Host 'PASS: 3D textures use KTX2; 2D raster visuals use AVIF.'
Write-Host 'PASS: glTF/GLB are the approved runtime 3D containers.'
Write-Host 'PASS: documentary and declarative policy references are not treated as execution.'
