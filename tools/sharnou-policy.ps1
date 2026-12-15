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

function Test-IsLegacyPath {
    param([string] $RelativePath)
    return (($RelativePath -split '/') -contains 'legacy')
}

function Test-IsIgnoredRepositoryPath {
    param([string] $RelativePath)
    return ($RelativePath -match '(^|/)\.git(/|$)' -or (Test-IsLegacyPath -RelativePath $RelativePath))
}

function Test-ActiveCommandLine {
    param(
        [string] $Line,
        [string] $Extension
    )

    $candidate = $Line
    $trimmed = $candidate.TrimStart()

    if ([string]::IsNullOrWhiteSpace($trimmed)) { return $false }
    if ($trimmed.StartsWith('#')) { return $false }

    if ($Extension -in @('.cmd', '.bat')) {
        if ($trimmed -match '^(?i:REM)(?:\s|$)' -or $trimmed.StartsWith('::')) {
            return $false
        }
    }

    if ($Extension -in @('.cpp', '.c', '.cc', '.cxx', '.h', '.hpp', '.hxx')) {
        if ($trimmed.StartsWith('//') -or $trimmed.StartsWith('/*') -or $trimmed.StartsWith('*')) {
            return $false
        }
    }

    # The rule set intentionally mirrors the repository's existing prohibition.
    # A token is a violation only when used in a command/process-execution position.
    $tool = '(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?'
    $doubleQuoted = '"[^"]*' + $tool + '"'
    $singleQuoted = "'" + "[^']*" + $tool + "'"
    $unquoted = '\S*' + $tool
    $directCommand = '(?i)^\s*(?:&\s*)?(?:' + $doubleQuoted + '|' + $singleQuoted + '|' + $unquoted + ')(?:\s|$)'
    $processLaunch = '(?i)^\s*(?:\$[A-Za-z_]\w*\s*=\s*)?(?:Start-Process|Start-Job)\b[^\r\n]*\b' + $tool + '\b'
    $cmdShell = '(?i)^\s*(?:cmd(?:\.exe)?\s+/c|start(?:\.exe)?\s+)\b[^\r\n]*\b' + $tool + '\b'
    $nestedPowerShell = '(?i)^\s*(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*\s+-command(?:\s+|=)[^\r\n]*\b' + $tool + '\b'
    $nativeProcess = '(?i)^\s*(?:(?:int|auto|bool|DWORD|void)\s+\w+\s*=\s*|(?:int|void)\s+main\s*\([^)]*\)\s*\{\s*(?:return\s+)?|return\s+)?(?:std::)?(?:system|_wsystem|CreateProcessA|CreateProcessW|ShellExecuteA|ShellExecuteW)\s*\([^\r\n]*\b' + $tool + '\b'

    # YAML run entries may place a command on the same line as the run key.
    $candidate = $candidate -replace '^\s*run:\s*', ''
    return (
        $candidate -match $directCommand -or
        $candidate -match $processLaunch -or
        $candidate -match $cmdShell -or
        $candidate -match $nestedPowerShell -or
        $candidate -match $nativeProcess
    )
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

    $violations = [System.Collections.Generic.List[object]]::new()
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $Path,
        [ref] $tokens,
        [ref] $parseErrors
    )

    foreach ($parseError in $parseErrors) {
        $violations.Add([pscustomobject]@{
            code = 'POWERSHELL_PARSE_ERROR'
            path = $RelativePath
            line = $parseError.Extent.StartLineNumber
            rule = 'PowerShellAstSyntax/1'
            message = "PowerShell parse error at line $($parseError.Extent.StartLineNumber): $($parseError.Message)"
        })
    }
    if ($parseErrors.Count -gt 0) {
        return $violations.ToArray()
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
        } elseif ($commandName -match '^(?i:Start-Process|Start-Job)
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

# Enumerate explicitly rather than relying on recursive provider traversal.
# Reparse-point directories are reported and never followed.
$fileList = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$directoryStack = [System.Collections.Generic.Stack[string]]::new()
$directoryStack.Push($rootPath)
while ($directoryStack.Count -gt 0) {
    $currentDirectory = $directoryStack.Pop()
    foreach ($entry in Get-ChildItem -LiteralPath $currentDirectory -Force -ErrorAction Stop) {
        $attributes = [System.IO.File]::GetAttributes($entry.FullName)
        $relative = Get-RelativePath -Base $rootPath -Path $entry.FullName
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $violations.Add([pscustomobject]@{
                code = 'REPARSE_POINT'
                path = $relative
                line = 0
                rule = 'RepositoryPathSafety/1'
                message = "Repository scan rejected a reparse point: $relative"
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
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relative
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relative"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }

    $contentFilesScanned++
    if ($extension -in @('.ps1', '.psm1', '.psd1')) {
        foreach ($astViolation in Get-PowerShellPolicyViolations -Path $file.FullName -RelativePath $relative) {
            $violations.Add($astViolation)
        }
        continue
    }

    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relative
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relative at line $lineNumber."
            })
        }
    }
}

# Runtime texture policy:
# KTX2 is the approved 3D texture container; AVIF is the approved 2D/raster visual format.
$textureDirectory = Join-Path $rootPath 'assets/textures'
if ([System.IO.Directory]::Exists($textureDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $textureDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_TEXTURE_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeTextureFormats/1'
                message = "Rejected runtime texture format: $($file.FullName)"
            })
        }
    }
}

# Runtime model policy:
# glTF/GLB are the approved runtime scene containers; FBX/OBJ are source/interchange inputs.
$modelDirectory = Join-Path $rootPath 'assets/models'
if ([System.IO.Directory]::Exists($modelDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $modelDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_RUNTIME_MODEL_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeModelFormats/1'
                message = "Rejected runtime model format: $($file.FullName)"
            })
        }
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
) {
            $elements = @($command.CommandElements)
            for ($index = 1; $index -lt $elements.Count; $index++) {
                $element = $elements[$index]
                if ($element -is [System.Management.Automation.Language.CommandParameterAst]) {
                    if ($element.ParameterName -match '^(?i:FilePath|Path|Command)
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

$files = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop)
foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relative
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relative"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }

    $contentFilesScanned++
    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relative
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relative at line $lineNumber."
            })
        }
    }
}

# Runtime texture policy:
# KTX2 is the approved 3D texture container; AVIF is the approved 2D/raster visual format.
$textureDirectory = Join-Path $rootPath 'assets/textures'
if ([System.IO.Directory]::Exists($textureDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $textureDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_TEXTURE_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeTextureFormats/1'
                message = "Rejected runtime texture format: $($file.FullName)"
            })
        }
    }
}

# Runtime model policy:
# glTF/GLB are the approved runtime scene containers; FBX/OBJ are source/interchange inputs.
$modelDirectory = Join-Path $rootPath 'assets/models'
if ([System.IO.Directory]::Exists($modelDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $modelDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_RUNTIME_MODEL_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeModelFormats/1'
                message = "Rejected runtime model format: $($file.FullName)"
            })
        }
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
 -and
                        ($index + 1) -lt $elements.Count) {
                        if (Test-PowerShellLaunchExpression -Expression $elements[$index + 1] -AssignedToolVariables $assignedToolVariables) {
                            $isViolation = $true
                            $reason = "$commandName launches a prohibited or prohibited-tool-bound target"
                            break
                        }
                    }
                    continue
                }

                if (Test-PowerShellLaunchExpression -Expression $element -AssignedToolVariables $assignedToolVariables) {
                    $isViolation = $true
                    $reason = "$commandName launches a prohibited target"
                    break
                }
                break
            }
        } elseif ($commandName -match '^(?i:Invoke-Expression|iex)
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

$files = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop)
foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relative
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relative"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }

    $contentFilesScanned++
    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relative
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relative at line $lineNumber."
            })
        }
    }
}

# Runtime texture policy:
# KTX2 is the approved 3D texture container; AVIF is the approved 2D/raster visual format.
$textureDirectory = Join-Path $rootPath 'assets/textures'
if ([System.IO.Directory]::Exists($textureDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $textureDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_TEXTURE_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeTextureFormats/1'
                message = "Rejected runtime texture format: $($file.FullName)"
            })
        }
    }
}

# Runtime model policy:
# glTF/GLB are the approved runtime scene containers; FBX/OBJ are source/interchange inputs.
$modelDirectory = Join-Path $rootPath 'assets/models'
if ([System.IO.Directory]::Exists($modelDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $modelDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_RUNTIME_MODEL_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeModelFormats/1'
                message = "Rejected runtime model format: $($file.FullName)"
            })
        }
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
) {
            if ($command.CommandElements.Count -gt 1) {
                $expression = $command.CommandElements[1]
                if (Test-PowerShellLaunchExpression -Expression $expression -AssignedToolVariables $assignedToolVariables) {
                    $isViolation = $true
                    $reason = "$commandName evaluates prohibited tool text"
                }
            }
        }

        if ($isViolation) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $RelativePath
                line = $command.Extent.StartLineNumber
                rule = 'Sharnou-only-build-policy/2'
                message = "Forbidden PowerShell tool execution at line $($command.Extent.StartLineNumber): $reason."
            })
        }
    }

    # Detect explicit ProcessStartInfo.FileName assignments, including a
    # simple variable whose assigned literal names a prohibited tool.
    foreach ($assignment in $assignments) {
        $leftText = $assignment.Left.Extent.Text
        if ($leftText -match '(?i)(?:^|\.)FileName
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

$files = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop)
foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relative
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relative"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }

    $contentFilesScanned++
    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relative
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relative at line $lineNumber."
            })
        }
    }
}

# Runtime texture policy:
# KTX2 is the approved 3D texture container; AVIF is the approved 2D/raster visual format.
$textureDirectory = Join-Path $rootPath 'assets/textures'
if ([System.IO.Directory]::Exists($textureDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $textureDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_TEXTURE_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeTextureFormats/1'
                message = "Rejected runtime texture format: $($file.FullName)"
            })
        }
    }
}

# Runtime model policy:
# glTF/GLB are the approved runtime scene containers; FBX/OBJ are source/interchange inputs.
$modelDirectory = Join-Path $rootPath 'assets/models'
if ([System.IO.Directory]::Exists($modelDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $modelDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_RUNTIME_MODEL_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeModelFormats/1'
                message = "Rejected runtime model format: $($file.FullName)"
            })
        }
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
 -and
            (Test-PowerShellLaunchExpression -Expression $assignment.Right -AssignedToolVariables $assignedToolVariables)) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $RelativePath
                line = $assignment.Extent.StartLineNumber
                rule = 'Sharnou-only-build-policy/2'
                message = "ProcessStartInfo.FileName at line $($assignment.Extent.StartLineNumber) targets a prohibited tool."
            })
        }
    }

    return $violations.ToArray()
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

$files = @(Get-ChildItem -LiteralPath $rootPath -Recurse -File -Force -ErrorAction Stop)
foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    $filesScanned++

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_BUILD_FILE'
                path = $relative
                line = 0
                rule = $pattern
                message = "Forbidden build-system file: $relative"
            })
            break
        }
    }
}

foreach ($file in $files) {
    $relative = Get-RelativePath -Base $rootPath -Path $file.FullName
    if (Test-IsIgnoredRepositoryPath -RelativePath $relative) { continue }
    if ($file.FullName -ieq $scriptPath) { continue }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) { continue }

    $contentFilesScanned++
    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        $lineNumber++
        if (Test-ActiveCommandLine -Line $line -Extension $extension) {
            $violations.Add([pscustomobject]@{
                code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                path = $relative
                line = $lineNumber
                rule = 'Sharnou-only-build-policy/1'
                message = "Forbidden build tool invoked from $relative at line $lineNumber."
            })
        }
    }
}

# Runtime texture policy:
# KTX2 is the approved 3D texture container; AVIF is the approved 2D/raster visual format.
$textureDirectory = Join-Path $rootPath 'assets/textures'
if ([System.IO.Directory]::Exists($textureDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $textureDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_TEXTURE_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeTextureFormats/1'
                message = "Rejected runtime texture format: $($file.FullName)"
            })
        }
    }
}

# Runtime model policy:
# glTF/GLB are the approved runtime scene containers; FBX/OBJ are source/interchange inputs.
$modelDirectory = Join-Path $rootPath 'assets/models'
if ([System.IO.Directory]::Exists($modelDirectory)) {
    foreach ($file in Get-ChildItem -LiteralPath $modelDirectory -Recurse -File -Force -ErrorAction Stop) {
        if ($file.Name -ieq 'README.md') { continue }
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            $violations.Add([pscustomobject]@{
                code = 'REJECTED_RUNTIME_MODEL_FORMAT'
                path = Get-RelativePath -Base $rootPath -Path $file.FullName
                line = 0
                rule = 'RuntimeModelFormats/1'
                message = "Rejected runtime model format: $($file.FullName)"
            })
        }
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
