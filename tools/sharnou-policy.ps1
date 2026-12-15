[CmdletBinding()]
param(
    [string] $RootPath = (Join-Path $PSScriptRoot '..'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Add-PolicyViolation {
    param([Parameter(Mandatory = $true)][string] $Code, [Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $Detail)
    $script:violations.Add([pscustomobject]@{
        code = $Code
        path = $Path
        detail = $Detail
    })
}

function Get-PolicyFiles {
    param([Parameter(Mandatory = $true)][string] $Root)

    $files = New-Object 'System.Collections.Generic.List[System.IO.FileInfo]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)

    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $relative = $item.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')
                Add-PolicyViolation -Code 'REPARSE_POINT' -Path $relative -Detail 'Repository policy scanning does not follow links or reparse points.'
                continue
            }
            if ($item.PSIsContainer) {
                if ($item.Name -ieq '.git' -or $item.Name -ieq 'legacy') {
                    continue
                }
                $pending.Push($item.FullName)
            } else {
                $files.Add($item)
            }
        }
    }
    return $files.ToArray()
}

function Remove-PolicyComments {
    param([Parameter(Mandatory = $true)][string] $Text, [Parameter(Mandatory = $true)][string] $Extension)

    switch ($Extension.ToLowerInvariant()) {
        { $_ -in @('.ps1', '.psm1', '.psd1') } {
            $Text = [regex]::Replace($Text, '(?s)<#.*?#>', '')
            $Text = [regex]::Replace($Text, '(?m)^\s*#.*

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($extension -in @('.ps1', '.psm1', '.psd1')) {
        $powerShellResult = Test-PowerShellToolInvocation -Text $content
        if ($powerShellResult.violation) {
            Add-PolicyViolation -Code $powerShellResult.code -Path $relative -Detail $powerShellResult.detail
        }
    } elseif ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}
, '')
            break
        }
        { $_ -in @('.cpp', '.c', '.cc', '.h', '.hpp') } {
            $Text = [regex]::Replace($Text, '(?s)/\*.*?\*/', '')
            $Text = [regex]::Replace($Text, '(?m)^\s*//.*

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}
, '')
            break
        }
        { $_ -in @('.cmd', '.bat') } {
            $Text = [regex]::Replace($Text, '(?im)^\s*(?:REM\b|::).*

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}
,'')
            break
        }
        { $_ -in @('.yml', '.yaml') } {
            $Text = [regex]::Replace($Text, '(?m)^\s*#.*

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}
, '')
            break
        }
    }
    return $Text
}

function Test-PowerShellToolInvocation {
    param([Parameter(Mandatory = $true)][string] $Text)

    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$parseErrors)
    if (@($parseErrors).Count -gt 0) {
        return [pscustomobject]@{
            violation = $true
            code = 'UNPARSEABLE_ACTIVE_POWERSHELL'
            detail = 'Active PowerShell source contains parser errors and cannot be safely policy-inspected.'
        }
    }

    $commands = $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst]
    }, $true)

    $forbiddenLeafPattern = '^(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}

    $wrapperNames = @('powershell', 'powershell.exe', 'pwsh', 'pwsh.exe', 'cmd', 'cmd.exe')

    foreach ($command in $commands) {
        $commandName = $command.GetCommandName()
        if ([string]::IsNullOrWhiteSpace($commandName) -and $command.CommandElements.Count -gt 0) {
            $head = $command.CommandElements[0]
            if ($head -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $commandName = $head.Value
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($commandName)) {
            $leaf = [System.IO.Path]::GetFileName($commandName.Trim([char[]]@([char]34, [char]39)))
            if ($leaf -match $forbiddenLeafPattern) {
                return [pscustomobject]@{
                    violation = $true
                    code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                    detail = "PowerShell command invokes prohibited tool '$leaf'."
                }
            }

            $extent = $command.Extent.Text
            if ($leaf -ieq 'Start-Process' -and
                $extent -match '(?i)(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?') {
                return [pscustomobject]@{
                    violation = $true
                    code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                    detail = 'Start-Process targets a prohibited build or game-development tool.'
                }
            }
            if ($wrapperNames -contains $leaf.ToLowerInvariant() -and
                $extent -match '(?i)(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?') {
                return [pscustomobject]@{
                    violation = $true
                    code = 'FORBIDDEN_ACTIVE_TOOL_INVOCATION'
                    detail = 'A command-shell wrapper invokes a prohibited build or game-development tool.'
                }
            }
        }
    }

    return [pscustomobject]@{
        violation = $false
        code = ''
        detail = ''
    }
}

if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
    throw "SHARNOU_POLICY: repository root does not exist: $RootPath"
}
$root = [System.IO.Path]::GetFullPath($RootPath)
$rootItem = Get-Item -LiteralPath $root -Force
if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'SHARNOU_POLICY: repository root cannot be a reparse point or symbolic link.'
}
$script:rootPrefix = $root.TrimEnd([char[]]@([char]92, [char]47)) + [System.IO.Path]::DirectorySeparatorChar
$script:violations = New-Object 'System.Collections.Generic.List[object]'
$policyScriptPath = [System.IO.Path]::GetFullPath($MyInvocation.MyCommand.Path)
$reportFullPath = $null
if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
    if ($reportFullPath.StartsWith($script:rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $relativeReport = $reportFullPath.Substring($script:rootPrefix.Length).Replace([string][char]92, '/')
        if (-not $relativeReport.StartsWith('Build/Evidence/', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw 'SHARNOU_POLICY: an in-repository report must be under Build/Evidence/.'
        }
    }
    $reportDirectory = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
    }
    if (Test-Path -LiteralPath $reportFullPath) {
        $reportItem = Get-Item -LiteralPath $reportFullPath -Force
        if ($reportItem.PSIsContainer -or (($reportItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
            throw 'SHARNOU_POLICY: ReportPath must be a regular file, not a directory or reparse point.'
        }
    }
}

# These file rules are inherited from the repository's existing Sharnou-only policy.
$forbiddenFilePatterns = @(
    'CMakeLists.txt',
    'CMakePresets.json',
    'vcpkg.json',
    '*.sln',
    '*.slnx',
    '*.vcxproj',
    '*.vcxproj.filters'
)

# Scan only executable/build-capable source surfaces. Declarative JSON contracts and Markdown
# documentation are intentionally not treated as commands.
$activeExtensions = @('.ps1', '.psm1', '.psd1', '.cmd', '.bat', '.yml', '.yaml', '.cpp', '.c', '.cc', '.h', '.hpp')
$directInvocationPattern = '(?im)^\s*(?:-\s*)?(?:run:\s*)?(?:&\s*)?(?:(?:[^\s\\/]+)[\\/])*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?(?=\s|$)'
$quotedInvocationPattern = '(?im)^\s*(?:(?:-\s*)?run:\s*)?(?:&\s*)?(?:"[^"\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?"|''[^''\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'')(?=\s|$)'
$processInvocationPattern = '(?i)\bStart-Process\b[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$wrapperInvocationPattern = '(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\r\n]*(?:-Command|-c\b|/c\b)[^\r\n]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)(?:\.exe)?'
$nativeProcessPattern = '(?i)\b(?:system|_wsystem|CreateProcess(?:A|W)?|ShellExecute(?:A|W)?)\s*\(\s*["][^"]*(?:MSBuild|devenv|cmake|vcpkg|Unity|UnrealBuildTool)'

$files = @(Get-PolicyFiles -Root $root)
if ($null -ne $reportFullPath) {
    $files = @($files | Where-Object { -not $_.FullName.Equals($reportFullPath, [System.StringComparison]::OrdinalIgnoreCase) })
}
$scanned = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($script:rootPrefix.Length).Replace('\', '/')

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            Add-PolicyViolation -Code 'FORBIDDEN_BUILD_FILE' -Path $relative -Detail "Repository policy forbids file pattern '$pattern'."
            break
        }
    }

    if ($file.FullName.Equals($policyScriptPath, [System.StringComparison]::OrdinalIgnoreCase)) {
        continue
    }
    $extension = $file.Extension.ToLowerInvariant()
    if ($activeExtensions -notcontains $extension) {
        continue
    }

    $scanned++
    try {
        $content = [System.IO.File]::ReadAllText($file.FullName)
    } catch {
        Add-PolicyViolation -Code 'UNREADABLE_ACTIVE_FILE' -Path $relative -Detail "Could not read active source file: $($_.Exception.Message)"
        continue
    }
    $content = Remove-PolicyComments -Text $content -Extension $extension

    if ($content -match $directInvocationPattern -or
        $content -match $quotedInvocationPattern -or
        $content -match $processInvocationPattern -or
        $content -match $wrapperInvocationPattern -or
        $content -match $nativeProcessPattern) {
        Add-PolicyViolation -Code 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Path $relative -Detail 'Active source contains an invocation matching the inherited prohibited-tool policy.'
    }
}

$report = [pscustomobject]@{
    schema = 'sharnou-source-policy-report/1'
    outcome = if ($script:violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    root = $root
    scanned_active_files = $scanned
    inventoried_files = $files.Count
    violation_count = $script:violations.Count
    violations = @($script:violations.ToArray())
}
$json = $report | ConvertTo-Json -Depth 8

if ($null -ne $reportFullPath) {
    [System.IO.File]::WriteAllText($reportFullPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($script:violations.Count -gt 0) {
    throw "SHARNOU_POLICY: found $($script:violations.Count) repository policy violation(s)."
}
