[CmdletBinding()]
param(
    [string] $Root = (Join-Path $PSScriptRoot '..')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($Root)
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    [Console]::Error.WriteLine("POLICY_FAIL: Repository root does not exist: $root")
    exit 1
}

$forbiddenFiles = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$executableTokenPattern = '(?i)^(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?$'
$violations = [System.Collections.Generic.List[string]]::new()

function Get-RelativeRepositoryPath {
    param([string] $Path)
    return $Path.Substring($script:root.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
}

function Test-ForbiddenExecutable {
    param([string] $Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $trimmed = $Value.Trim().Trim([char[]]@('"', "'"))
    $leaf = [System.IO.Path]::GetFileName($trimmed)
    return ($leaf -match $script:executableTokenPattern)
}

function Add-PolicyViolation {
    param([string] $Message)
    $script:violations.Add($Message)
}

$allFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction Stop | Where-Object {
    $_.FullName -notmatch '[\\/]\.git[\\/]' -and
    $_.FullName -notmatch '[\\/]legacy[\\/]'
})

foreach ($file in $allFiles) {
    $relativePath = Get-RelativeRepositoryPath -Path $file.FullName
    if ($relativePath -ieq 'tools/sharnou-policy.ps1') { continue }

    foreach ($pattern in $forbiddenFiles) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation "FORBIDDEN BUILD FILE: $relativePath"
            break
        }
    }
}

foreach ($file in $allFiles) {
    $relativePath = Get-RelativeRepositoryPath -Path $file.FullName
    if ($relativePath -ieq 'tools/sharnou-policy.ps1') { continue }
    if ($activeExtensions -notcontains $file.Extension.ToLowerInvariant()) { continue }

    $extension = $file.Extension.ToLowerInvariant()
    $source = [System.IO.File]::ReadAllText($file.FullName)

    if ($extension -in @('.ps1', '.psm1', '.psd1')) {
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors.Count -gt 0) {
            Add-PolicyViolation "UNPARSEABLE POWERSHELL: $relativePath"
            continue
        }

        $commands = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst]
        }, $true)

        foreach ($commandAst in $commands) {
            $commandName = $commandAst.GetCommandName()
            if (Test-ForbiddenExecutable -Value $commandName) {
                Add-PolicyViolation "FORBIDDEN ACTIVE TOOL COMMAND: $relativePath -> $commandName"
                continue
            }

            $firstElement = $commandAst.CommandElements[0]
            if ($firstElement -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                (Test-ForbiddenExecutable -Value ([string]$firstElement.Value))) {
                Add-PolicyViolation "FORBIDDEN ACTIVE TOOL INVOCATION: $relativePath -> $($firstElement.Value)"
                continue
            }

            if ($commandName -ieq 'Start-Process' -or $commandName -ieq 'Invoke-Expression' -or $commandName -ieq 'cmd') {
                foreach ($element in $commandAst.CommandElements) {
                    if ($element -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                        (Test-ForbiddenExecutable -Value ([string]$element.Value))) {
                        Add-PolicyViolation "FORBIDDEN ACTIVE TOOL PROCESS ARGUMENT: $relativePath -> $($element.Value)"
                        break
                    }
                }
            }
        }
        continue
    }

    if ($extension -in @('.cmd', '.bat')) {
        $lineNumber = 0
        foreach ($line in ($source -split '\r?\n')) {
            $lineNumber++
            $candidate = $line -replace '^\s*(?:rem\b|::).*$', ''
            $candidate = $candidate -replace '\s+rem\b.*$', ''
            if ($candidate -match ('(?i)^\s*@?(?:(?:call|start)\s+(?:/[\w]+\s+)*?)?' + '(msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?(?=$|\s)')) {
                Add-PolicyViolation "FORBIDDEN ACTIVE TOOL COMMAND: $relativePath line $lineNumber"
            }
        }
        continue
    }

    if ($extension -in @('.yml', '.yaml')) {
        $lines = $source -split '\r?\n'
        $runIndent = -1
        $lineNumber = 0
        foreach ($line in $lines) {
            $lineNumber++
            if ($line -match '^(\s*)(?:-\s*)?run\s*:\s*(.*)$') {
                $runIndent = $Matches[1].Length
                $inlineRun = ($Matches[2] -replace '\s+#.*$', '').Trim()
                if (-not [string]::IsNullOrWhiteSpace($inlineRun) -and
                    $inlineRun -notin @('|', '>', '|-', '|+', '>-', '>+')) {
                    if ($inlineRun -match '(?i)(^|[\s;&|])(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?(?=$|[\s;&|])') {
                        Add-PolicyViolation "FORBIDDEN ACTIVE WORKFLOW TOOL: $relativePath line $lineNumber"
                    }
                }
                continue
            }

            if ($line -match '^\s*(?:-\s*)?uses\s*:\s*([^#\s]+)' -and
                $Matches[1] -match '(?i)(?:setup-msbuild|setup-cmake|msvc-dev-cmd|unreal-build-tool)') {
                Add-PolicyViolation "FORBIDDEN WORKFLOW TOOL ACTION: $relativePath line $lineNumber"
            }

            if ($runIndent -ge 0) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $indent = ($line -replace '^(\s*).*$','$1').Length
                if ($indent -le $runIndent) {
                    $runIndent = -1
                    continue
                }
                $candidate = $line -replace '\s+#.*$', ''
                if ($candidate -match '(?i)(^|[\s;&|])(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?(?=$|[\s;&|])') {
                    Add-PolicyViolation "FORBIDDEN ACTIVE WORKFLOW TOOL: $relativePath line $lineNumber"
                }
            }
        }
        continue
    }

    if ($extension -in @('.cpp', '.c', '.cc', '.h', '.hpp')) {
        # Native-source policy checks are limited to process-launch/system execution
        # expressions. Ordinary comments and descriptive string literals are not commands.
        $withoutBlockComments = [regex]::Replace($source, '(?s)/\*.*?\*/', '')
        $withoutComments = [regex]::Replace($withoutBlockComments, '(?m)^\s*//.*$', '')
        $launchPattern = '(?is)\b(?:system|_wsystem|CreateProcessA|CreateProcessW|ShellExecuteA|ShellExecuteW)\s*\([^;]*(?:\bmsbuild(?:\.exe)?\b|\bdevenv(?:\.exe)?\b|\bvcpkg(?:\.exe)?\b|\bcmake(?:\.exe)?\b|\bUnity(?:\.exe)?\b|\bUnrealBuildTool(?:\.exe)?\b)'
        if ($withoutComments -match $launchPattern) {
            Add-PolicyViolation "FORBIDDEN ACTIVE NATIVE TOOL LAUNCH: $relativePath"
        }
    }
}

# Runtime texture policy:
# - KTX2 is required for shipped 3D material textures.
# - AVIF is required for shipped 2D/UI raster imagery.
$textureDir = Join-Path $root 'assets/textures'
if (Test-Path -LiteralPath $textureDir -PathType Container) {
    Get-ChildItem -LiteralPath $textureDir -Recurse -File -Force | ForEach-Object {
        if ($_.Name -ieq 'README.md') { return }
        $extension = $_.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            Add-PolicyViolation ("REJECTED TEXTURE FORMAT: " + (Get-RelativeRepositoryPath -Path $_.FullName))
        }
    }
}

# FBX/OBJ remain source/interchange input formats, never shipped runtime model containers.
$modelDir = Join-Path $root 'assets/models'
if (Test-Path -LiteralPath $modelDir -PathType Container) {
    Get-ChildItem -LiteralPath $modelDir -Recurse -File -Force | ForEach-Object {
        if ($_.Name -ieq 'README.md') { return }
        $extension = $_.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            Add-PolicyViolation ("REJECTED RUNTIME MODEL FORMAT: " + (Get-RelativeRepositoryPath -Path $_.FullName))
        }
    }
}

if ($violations.Count -gt 0) {
    foreach ($violation in $violations) {
        [Console]::Error.WriteLine($violation)
    }
    [Console]::Error.WriteLine("POLICY_RESULT=FAIL violations=$($violations.Count)")
    exit 1
}

Write-Host 'PASS: Sharnou Engine is using the Sharnou-only authoring/runtime policy.'
Write-Host 'PASS: No Visual Studio/MSBuild/Windows SDK/CMake/vcpkg build path is active.'
Write-Host 'PASS: 3D textures use KTX2; 2D raster visuals use AVIF.'
Write-Host 'PASS: glTF/GLB are the approved runtime 3D containers.'
Write-Host 'PASS: declarative contracts and source comments are not treated as executable tool commands.'
Write-Host 'POLICY_RESULT=PASS violations=0'
exit 0
) {
                $runIndent = $Matches[1].Length
                $inlineRun = ($Matches[2] -replace '\s+#.*$', '').Trim()
                if (-not [string]::IsNullOrWhiteSpace($inlineRun) -and
                    $inlineRun -notin @('|', '>', '|-', '|+', '>-', '>+')) {
                    if ($inlineRun -match '(?i)(^|[\s;&|])(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?(?=$|[\s;&|])') {
                        Add-PolicyViolation "FORBIDDEN ACTIVE WORKFLOW TOOL: $relativePath line $lineNumber"
                    }
                }
                continue
            }

            if ($line -match '^\s*uses\s*:\s*([^#\s]+)' -and
                $Matches[1] -match '(?i)(?:setup-msbuild|setup-cmake|msvc-dev-cmd|unreal-build-tool)') {
                Add-PolicyViolation "FORBIDDEN WORKFLOW TOOL ACTION: $relativePath line $lineNumber"
            }

            if ($runIndent -ge 0) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                $indent = ($line -replace '^(\s*).*$','$1').Length
                if ($indent -le $runIndent) {
                    $runIndent = -1
                    continue
                }
                $candidate = $line -replace '\s+#.*$', ''
                if ($candidate -match '(?i)(^|[\s;&|])(?:msbuild|devenv|vcpkg|cmake|unity|unrealbuildtool)(?:\.exe)?(?=$|[\s;&|])') {
                    Add-PolicyViolation "FORBIDDEN ACTIVE WORKFLOW TOOL: $relativePath line $lineNumber"
                }
            }
        }
        continue
    }

    if ($extension -in @('.cpp', '.c', '.cc', '.h', '.hpp')) {
        # Native-source policy checks are limited to process-launch/system execution
        # expressions. Ordinary comments and descriptive string literals are not commands.
        $withoutBlockComments = [regex]::Replace($source, '(?s)/\*.*?\*/', '')
        $withoutComments = [regex]::Replace($withoutBlockComments, '(?m)^\s*//.*$', '')
        $launchPattern = '(?is)\b(?:system|_wsystem|CreateProcessA|CreateProcessW|ShellExecuteA|ShellExecuteW)\s*\([^;]*(?:\bmsbuild(?:\.exe)?\b|\bdevenv(?:\.exe)?\b|\bvcpkg(?:\.exe)?\b|\bcmake(?:\.exe)?\b|\bUnity(?:\.exe)?\b|\bUnrealBuildTool(?:\.exe)?\b)'
        if ($withoutComments -match $launchPattern) {
            Add-PolicyViolation "FORBIDDEN ACTIVE NATIVE TOOL LAUNCH: $relativePath"
        }
    }
}

# Runtime texture policy:
# - KTX2 is required for shipped 3D material textures.
# - AVIF is required for shipped 2D/UI raster imagery.
$textureDir = Join-Path $root 'assets/textures'
if (Test-Path -LiteralPath $textureDir -PathType Container) {
    Get-ChildItem -LiteralPath $textureDir -Recurse -File -Force | ForEach-Object {
        if ($_.Name -ieq 'README.md') { return }
        $extension = $_.Extension.ToLowerInvariant()
        if ($extension -notin @('.avif', '.ktx2')) {
            Add-PolicyViolation ("REJECTED TEXTURE FORMAT: " + (Get-RelativeRepositoryPath -Path $_.FullName))
        }
    }
}

# FBX/OBJ remain source/interchange input formats, never shipped runtime model containers.
$modelDir = Join-Path $root 'assets/models'
if (Test-Path -LiteralPath $modelDir -PathType Container) {
    Get-ChildItem -LiteralPath $modelDir -Recurse -File -Force | ForEach-Object {
        if ($_.Name -ieq 'README.md') { return }
        $extension = $_.Extension.ToLowerInvariant()
        if ($extension -notin @('.gltf', '.glb')) {
            Add-PolicyViolation ("REJECTED RUNTIME MODEL FORMAT: " + (Get-RelativeRepositoryPath -Path $_.FullName))
        }
    }
}

if ($violations.Count -gt 0) {
    foreach ($violation in $violations) {
        [Console]::Error.WriteLine($violation)
    }
    [Console]::Error.WriteLine("POLICY_RESULT=FAIL violations=$($violations.Count)")
    exit 1
}

Write-Host 'PASS: Sharnou Engine is using the Sharnou-only authoring/runtime policy.'
Write-Host 'PASS: No Visual Studio/MSBuild/Windows SDK/CMake/vcpkg build path is active.'
Write-Host 'PASS: 3D textures use KTX2; 2D raster visuals use AVIF.'
Write-Host 'PASS: glTF/GLB are the approved runtime 3D containers.'
Write-Host 'PASS: declarative contracts and source comments are not treated as executable tool commands.'
Write-Host 'POLICY_RESULT=PASS violations=0'
exit 0
