[CmdletBinding()]
param(
    [string] $PolicyPath = (Join-Path $PSScriptRoot '..\..\tools\sharnou-policy.ps1'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$policy = [System.IO.Path]::GetFullPath($PolicyPath)
if (-not [System.IO.File]::Exists($policy)) {
    throw "Policy validator does not exist: $policy"
}

$hostProcess = Get-Process -Id $PID
$hostExecutable = [string]$hostProcess.Path
if ([string]::IsNullOrWhiteSpace($hostExecutable) -or
    -not [System.IO.File]::Exists($hostExecutable)) {
    throw 'Unable to resolve the active PowerShell executable for isolated policy tests.'
}

function Quote-ProcessArgument {
    param([string] $Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Invoke-PolicyProcess {
    param([string] $Root, [string] $OutputReport)

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $hostExecutable
    $start.Arguments = (
        '-NoLogo -NoProfile -NonInteractive -File {0} -Root {1} -ReportPath {2}' -f
        (Quote-ProcessArgument $policy),
        (Quote-ProcessArgument $Root),
        (Quote-ProcessArgument $OutputReport)
    )
    $start.WorkingDirectory = $Root
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Windows did not start the isolated policy-validator process.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Policy-validator child process exceeded the 30-second test timeout.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exit_code = $process.ExitCode
            stdout = $stdoutTask.Result
            stderr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

$caseResults = [System.Collections.Generic.List[object]]::new()
$passed = 0
$failed = 0

function Invoke-PolicyCase {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [object[]] $Files = @(),
        [bool] $ExpectedPass = $true,
        [switch] $CreateReparseJunction
    )

    $caseRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-policy-' + [guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($caseRoot) | Out-Null
    $reportPath = Join-Path $caseRoot 'policy-report.json'
    $junctionPath = $null

    try {
        foreach ($file in $Files) {
            $relative = [string]$file.path
            $destination = Join-Path $caseRoot ($relative.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
            $parent = [System.IO.Path]::GetDirectoryName($destination)
            if (-not [string]::IsNullOrWhiteSpace($parent)) {
                [System.IO.Directory]::CreateDirectory($parent) | Out-Null
            }
            [System.IO.File]::WriteAllText(
                $destination,
                [string]$file.content,
                [System.Text.UTF8Encoding]::new($false)
            )
        }

        if ($CreateReparseJunction) {
            $outsideTarget = Join-Path $caseRoot 'outside-target'
            [System.IO.Directory]::CreateDirectory($outsideTarget) | Out-Null
            $junctionPath = Join-Path $caseRoot 'linked-source'
            New-Item -ItemType Junction -Path $junctionPath -Target $outsideTarget -ErrorAction Stop | Out-Null
        }

        $processResult = Invoke-PolicyProcess -Root $caseRoot -OutputReport $reportPath
        $actualPass = ($processResult.exit_code -eq 0)
        $casePassed = ($actualPass -eq $ExpectedPass)

        if ([System.IO.File]::Exists($reportPath)) {
            $policyReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            if ($policyReport.schema -cne 'sharnou-policy-report/1') {
                $casePassed = $false
            }
            if ($ExpectedPass -and ($policyReport.outcome -cne 'PASS' -or $policyReport.violation_count -ne 0)) {
                $casePassed = $false
            }
            if (-not $ExpectedPass -and ($policyReport.outcome -cne 'FAIL' -or $policyReport.violation_count -le 0)) {
                $casePassed = $false
            }
        } else {
            $casePassed = $false
        }

        if ($casePassed) {
            $script:passed++
            Write-Host "PASS: $Name"
        } else {
            $script:failed++
            Write-Host "FAIL: $Name (expected pass=$ExpectedPass; exit=$($processResult.exit_code))"
            if ($processResult.stdout) { Write-Host $processResult.stdout }
            if ($processResult.stderr) { Write-Host $processResult.stderr }
        }

        $caseResults.Add([pscustomobject]@{
            name = $Name
            expected_pass = $ExpectedPass
            actual_pass = $actualPass
            exit_code = $processResult.exit_code
            result = if ($casePassed) { 'PASS' } else { 'FAIL' }
            stdout = $processResult.stdout.Trim()
            stderr = $processResult.stderr.Trim()
        })
    } finally {
        if ($null -ne $junctionPath -and [System.IO.Directory]::Exists($junctionPath)) {
            [System.IO.Directory]::Delete($junctionPath, $false)
        }
        if ([System.IO.Directory]::Exists($caseRoot)) {
            Remove-Item -LiteralPath $caseRoot -Recurse -Force
        }
    }
}

Invoke-PolicyCase -Name 'clean repository fixture passes' -Files @(
    @{ path = 'README.md'; content = 'This is documentation.' },
    @{ path = 'src/main.cpp'; content = 'int main() { return 0; }' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'root CMakeLists file is rejected' -Files @(
    @{ path = 'CMakeLists.txt'; content = 'project(Rejected)' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'nested Visual C++ project file is rejected' -Files @(
    @{ path = 'native/plugin.vcxproj'; content = '<Project />' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'legacy forbidden build file is excluded' -Files @(
    @{ path = 'legacy/CMakeLists.txt'; content = 'historical fixture only' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'direct PowerShell CMake invocation is rejected' -Files @(
    @{ path = 'build.ps1'; content = 'cmake --build .' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'quoted absolute CMake invocation is rejected' -Files @(
    @{ path = 'build.ps1'; content = "& 'C:\Tools\cmake.exe' --build ." }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'Start-Process MSBuild invocation is rejected' -Files @(
    @{ path = 'build.ps1'; content = "Start-Process -FilePath 'MSBuild.exe'" }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'batch vcpkg invocation is rejected' -Files @(
    @{ path = 'build.cmd'; content = 'vcpkg install package' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'native system CMake invocation is rejected' -Files @(
    @{ path = 'src/build.cpp'; content = 'int main() { return system("cmake --build ."); }' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'workflow run CMake invocation is rejected' -Files @(
    @{ path = '.github/workflows/build.yml'; content = 'run: cmake --version' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'comments and output strings are not invocations' -Files @(
    @{ path = 'build.ps1'; content = '# cmake --build . is prohibited' },
    @{ path = 'output.ps1'; content = "Write-Host 'Do not execute MSBuild.exe or CMake.'" },
    @{ path = 'build.cmd'; content = 'REM vcpkg install is prohibited' },
    @{ path = 'src/note.cpp'; content = '// system("cmake --build .")' },
    @{ path = 'src/description.cpp'; content = 'const char* text = "MSBuild.exe is documentation only";' },
    @{ path = '.github/workflows/note.yml'; content = '# run: cmake --version' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'declarative JSON tool-policy references are ignored' -Files @(
    @{ path = 'toolchain.contract.json'; content = '{"forbidden":["MSBuild","CMake","vcpkg"]}' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'approved AVIF and KTX2 textures pass' -Files @(
    @{ path = 'assets/textures/ui.avif'; content = 'fixture' },
    @{ path = 'assets/textures/hero.ktx2'; content = 'fixture' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'unapproved PNG runtime texture fails' -Files @(
    @{ path = 'assets/textures/hero.png'; content = 'fixture' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'approved glTF and GLB runtime models pass' -Files @(
    @{ path = 'assets/models/hero.gltf'; content = '{}' },
    @{ path = 'assets/models/world.glb'; content = 'fixture' }
) -ExpectedPass $true

Invoke-PolicyCase -Name 'FBX runtime model fails' -Files @(
    @{ path = 'assets/models/hero.fbx'; content = 'fixture' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'case-insensitive nested solution file is rejected' -Files @(
    @{ path = 'native/legacy-copy/BUILD.SLN'; content = 'solution fixture' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'CMake presets file is rejected' -Files @(
    @{ path = 'CMakePresets.json'; content = '{}' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'vcpkg manifest file is rejected' -Files @(
    @{ path = 'vcpkg.json'; content = '{}' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'legacy forbidden source and invocation are excluded' -Files @(
    @{ path = 'legacy/old-build.ps1'; content = 'cmake --build .' },
    @{ path = 'legacy/old-project.vcxproj'; content = '<Project />' }
) -ExpectedPass $true


Invoke-PolicyCase -Name 'PowerShell module invocation is rejected' -Files @(
    @{ path = 'modules/build.psm1'; content = 'cmake --build .' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'shell script invocation is rejected' -Files @(
    @{ path = 'build.sh'; content = 'cmake --build .' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'Cxx source process invocation is rejected' -Files @(
    @{ path = 'src/build.cxx'; content = 'int main() { return system("vcpkg install"); }' }
) -ExpectedPass $false


Invoke-PolicyCase -Name 'nested PowerShell command AST invocation is rejected' -Files @(
    @{ path = 'build.ps1'; content = 'if ($true) { cmake --build . }' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'variable call operator bound to CMake is rejected' -Files @(
    @{ path = 'build.ps1'; content = '$toolPath = ''C:\Tools\cmake.exe''; & $toolPath --build .' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'Start-Process variable bound to MSBuild is rejected' -Files @(
    @{ path = 'build.ps1'; content = '$exe = ''C:\Tools\MSBuild.exe''; Start-Process -FilePath $exe' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'Invoke-Expression prohibited tool command is rejected' -Files @(
    @{ path = 'build.ps1'; content = 'Invoke-Expression ''cmake --version''' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'ProcessStartInfo FileName prohibited assignment is rejected' -Files @(
    @{ path = 'build.ps1'; content = '$info = [System.Diagnostics.ProcessStartInfo]::new(); $info.FileName = ''C:\Tools\vcpkg.exe''' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'PowerShell parse error fails closed' -Files @(
    @{ path = 'broken.ps1'; content = 'if ($true) {' }
) -ExpectedPass $false

Invoke-PolicyCase -Name 'reparse-point directory is rejected without traversal' -CreateReparseJunction -ExpectedPass $false

Invoke-PolicyCase -Name 'assigned documentation string is not treated as execution' -Files @(
    @{ path = 'docs.ps1'; content = '$message = ''Do not execute MSBuild.exe''; Write-Host $message' }
) -ExpectedPass $true


Invoke-PolicyCase -Name 'computed call-operator path containing CMake is rejected' -Files @(
    @{ path = 'build.ps1'; content = '& (Join-Path $env:ProgramFiles ''CMake/bin/cmake.exe'') --version' }
) -ExpectedPass $false

$report = [pscustomobject]@{
    schema = 'sharnou-policy-tests/1'
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = $PSVersionTable.PSEdition
    operating_system = [System.Environment]::OSVersion.VersionString
    policy_path = $policy
    total = $caseResults.Count
    passed = $passed
    failed = $failed
    outcome = if ($failed -eq 0) { 'PASS' } else { 'FAIL' }
    cases = $caseResults.ToArray()
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $fullReportPath = [System.IO.Path]::GetFullPath($ReportPath)
    $parent = [System.IO.Path]::GetDirectoryName($fullReportPath)
    if (-not [string]::IsNullOrWhiteSpace($parent)) {
        [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    }
    [System.IO.File]::WriteAllText(
        $fullReportPath,
        (($report | ConvertTo-Json -Depth 30) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false)
    )
}

Write-Host ("Policy-validator regression tests: {0} passed, {1} failed, {2} total." -f $passed, $failed, $caseResults.Count)
if ($failed -ne 0) {
    exit 1
}
