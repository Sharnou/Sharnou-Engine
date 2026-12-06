[CmdletBinding()]
param(
    [switch] $WriteEvidence,
    [switch] $VerifyEvidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([bool]$WriteEvidence -eq [bool]$VerifyEvidence) {
    throw 'Select exactly one mode: -WriteEvidence or -VerifyEvidence.'
}
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$lockPath = Join-Path $PSScriptRoot 'compiler.lock.json'
$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json
$exePath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
$sourcePath = Join-Path $repo ([string]$lock.source.entry)
$interactiveSourcePath = Join-Path $repo ([string]$lock.source.interactive_entry)
$verificationExePath = Join-Path $repo 'Build\Runtime\SharnouEngine.Verify.exe'
$vendorRoot = Join-Path $repo 'toolchain\vendor'
$peVerifier = Join-Path $vendorRoot 'Tools\SharnouPEVerify.ps1'
$testLog = Join-Path $repo 'Build\Evidence\compiler-stage7a.log'
$buildLog = Join-Path $repo 'Build\Evidence\compiler-build.log'
$runtimeLog = Join-Path $repo 'Build\Evidence\runtime.log'
$runtimeExitFile = Join-Path $repo 'Build\Evidence\runtime-exit-code.txt'
$interactiveRuntimeLog = Join-Path $repo 'Build\Evidence\interactive-runtime.log'
$manifestPath = Join-Path $repo 'Build\Evidence\EngineBuildEvidence.json'

function Fail-Evidence {
    param([string] $Message)
    throw "Sharnou Engine evidence verification failed: $Message"
}
function Read-U16 {
    param([byte[]] $Bytes, [int] $Offset)
    if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) { Fail-Evidence 'PE 16-bit read is outside file bounds.' }
    return [System.BitConverter]::ToUInt16($Bytes, $Offset)
}
function Read-U32 {
    param([byte[]] $Bytes, [int] $Offset)
    if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) { Fail-Evidence 'PE 32-bit read is outside file bounds.' }
    return [System.BitConverter]::ToUInt32($Bytes, $Offset)
}
function Read-U64 {
    param([byte[]] $Bytes, [int] $Offset)
    if ($Offset -lt 0 -or ($Offset + 8) -gt $Bytes.Length) { Fail-Evidence 'PE 64-bit read is outside file bounds.' }
    return [System.BitConverter]::ToUInt64($Bytes, $Offset)
}
function Get-FileSha256 {
    param([string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Fail-Evidence "Required evidence file is missing: $Path" }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Get-GitBlobSha1 {
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $RelativePath)
    $output = & git -C $repo hash-object ("--path={0}" -f $RelativePath) -- $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Git could not compute the canonical blob identity for $RelativePath : $output" }
    $hash = ([string]($output | Select-Object -Last 1)).Trim().ToLowerInvariant()
    if ($hash -notmatch '^[0-9a-f]{40}$') { throw "Git returned an invalid blob identity for $RelativePath : $hash" }
    return $hash
}
function Convert-RvaToOffset {
    param([UInt64] $Rva, [UInt64] $Size, [object[]] $Sections, [int] $FileSize)
    foreach ($section in $Sections) {
        $start = [UInt64]$section.Rva
        $span = [UInt64]$section.RawSize
        if ($Rva -ge $start -and ($Rva + $Size) -le ($start + $span)) {
            $offset = [UInt64]$section.RawPointer + ($Rva - $start)
            if (($offset + $Size) -gt [UInt64]$FileSize) { Fail-Evidence 'PE RVA resolves beyond end of file.' }
            return [int]$offset
        }
    }
    Fail-Evidence ('PE RVA 0x{0:X8} size {1} is not backed by raw section data.' -f $Rva, $Size)
}
function Read-AsciiZAtRva {
    param([UInt64] $Rva, [object[]] $Sections, [byte[]] $Bytes)
    $offset = Convert-RvaToOffset -Rva $Rva -Size 1 -Sections $Sections -FileSize $Bytes.Length
    $end = $Bytes.Length
    foreach ($section in $Sections) {
        if ($Rva -ge [UInt64]$section.Rva -and $Rva -lt ([UInt64]$section.Rva + [UInt64]$section.RawSize)) {
            $end = [int]([UInt64]$section.RawPointer + [UInt64]$section.RawSize)
            break
        }
    }
    $builder = [System.Text.StringBuilder]::new()
    for ($i = $offset; $i -lt $end -and $i -lt ($offset + 512); $i++) {
        if ($Bytes[$i] -eq 0) { return $builder.ToString() }
        if ($Bytes[$i] -gt 127) { Fail-Evidence 'PE import string is not ASCII.' }
        $null = $builder.Append([char]$Bytes[$i])
    }
    Fail-Evidence 'PE import string is unterminated or exceeds 512 bytes.'
}
function Get-ActualPeProfile {
    param([string] $Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x400 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { Fail-Evidence 'Output is not a valid MZ PE image.' }
    $pe = [int](Read-U32 -Bytes $bytes -Offset 0x3C)
    if ($pe -lt 0 -or ($pe + 24) -gt $bytes.Length) { Fail-Evidence 'PE header offset is invalid.' }
    if ($bytes[$pe] -ne 0x50 -or $bytes[$pe + 1] -ne 0x45 -or $bytes[$pe + 2] -ne 0 -or $bytes[$pe + 3] -ne 0) { Fail-Evidence 'PE signature is invalid.' }
    $machine = Read-U16 -Bytes $bytes -Offset ($pe + 4)
    $sectionCount = Read-U16 -Bytes $bytes -Offset ($pe + 6)
    $optionalSize = Read-U16 -Bytes $bytes -Offset ($pe + 20)
    $optional = $pe + 24
    if (($optional + $optionalSize) -gt $bytes.Length -or $optionalSize -lt 240) { Fail-Evidence 'PE optional header is truncated.' }
    $magic = Read-U16 -Bytes $bytes -Offset $optional
    $subsystem = Read-U16 -Bytes $bytes -Offset ($optional + 68)
    if ($machine -ne 0x8664) { Fail-Evidence ('Expected AMD64 PE, found machine 0x{0:X4}.' -f $machine) }
    if ($magic -ne 0x020B) { Fail-Evidence ('Expected PE32+ optional header, found 0x{0:X4}.' -f $magic) }
    if ($subsystem -ne 3) { Fail-Evidence ('Expected Windows CUI subsystem 3, found {0}.' -f $subsystem) }

    $sections = [System.Collections.Generic.List[object]]::new()
    $sectionTable = $optional + $optionalSize
    if (($sectionTable + ([int]$sectionCount * 40)) -gt $bytes.Length) { Fail-Evidence 'PE section table is outside the file.' }
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $h = $sectionTable + ($i * 40)
        $name = [System.Text.Encoding]::ASCII.GetString($bytes, $h, 8).Trim([char[]]@(0))
        $sections.Add([pscustomobject]@{
            Name = $name
            VirtualSize = [UInt64](Read-U32 -Bytes $bytes -Offset ($h + 8))
            Rva = [UInt64](Read-U32 -Bytes $bytes -Offset ($h + 12))
            RawSize = [UInt64](Read-U32 -Bytes $bytes -Offset ($h + 16))
            RawPointer = [UInt64](Read-U32 -Bytes $bytes -Offset ($h + 20))
        })
    }
    $expectedSections = @('.text', '.rdata', '.idata', '.reloc')
    $actualSections = @($sections | ForEach-Object { [string]$_.Name })
    if (($actualSections -join '|') -cne ($expectedSections -join '|')) {
        Fail-Evidence ('Unexpected PE section order: {0}' -f ($actualSections -join ', '))
    }
    $importRva = [UInt64](Read-U32 -Bytes $bytes -Offset ($optional + 120))
    $importSize = [UInt64](Read-U32 -Bytes $bytes -Offset ($optional + 124))
    if ($importRva -eq 0 -or $importSize -lt 40) { Fail-Evidence 'PE import directory is missing or truncated.' }

    $modules = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $symbols = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $descriptorCount = 0
    $terminated = $false
    while ($descriptorCount -lt 32) {
        $descriptorRva = $importRva + ([UInt64]$descriptorCount * 20)
        if (([UInt64]($descriptorCount + 1) * 20) -gt $importSize) { Fail-Evidence 'PE import descriptor table has no in-range null terminator.' }
        $d = Convert-RvaToOffset -Rva $descriptorRva -Size 20 -Sections $sections.ToArray() -FileSize $bytes.Length
        $oft = [UInt64](Read-U32 -Bytes $bytes -Offset $d)
        $nameRva = [UInt64](Read-U32 -Bytes $bytes -Offset ($d + 12))
        $firstThunk = [UInt64](Read-U32 -Bytes $bytes -Offset ($d + 16))
        if ($oft -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
            if ((Read-U32 -Bytes $bytes -Offset ($d + 4)) -ne 0 -or (Read-U32 -Bytes $bytes -Offset ($d + 8)) -ne 0) {
                Fail-Evidence 'PE null import descriptor is not fully zeroed.'
            }
            $terminated = $true
            break
        }
        if ($nameRva -eq 0 -or $firstThunk -eq 0) { Fail-Evidence 'PE import descriptor has a missing name or first thunk.' }
        $dll = Read-AsciiZAtRva -Rva $nameRva -Sections $sections.ToArray() -Bytes $bytes
        if ([string]::IsNullOrWhiteSpace($dll)) { Fail-Evidence 'PE import descriptor has an empty DLL name.' }
        $null = $modules.Add($dll)
        $lookup = if ($oft -ne 0) { $oft } else { $firstThunk }
        $thunkTerminated = $false
        for ($ti = 0; $ti -lt 128; $ti++) {
            $thunkRva = $lookup + ([UInt64]$ti * 8)
            $thunkOffset = Convert-RvaToOffset -Rva $thunkRva -Size 8 -Sections $sections.ToArray() -FileSize $bytes.Length
            $value = Read-U64 -Bytes $bytes -Offset $thunkOffset
            if ($value -eq 0) { $thunkTerminated = $true; break }
            if ($value -gt [UInt32]::MaxValue) { Fail-Evidence 'Ordinal imports are not in the accepted compiler profile.' }
            $nameOffset = Convert-RvaToOffset -Rva ([UInt64]$value) -Size 3 -Sections $sections.ToArray() -FileSize $bytes.Length
            $apiName = Read-AsciiZAtRva -Rva ([UInt64]$value + 2) -Sections $sections.ToArray() -Bytes $bytes
            if ([string]::IsNullOrWhiteSpace($apiName)) { Fail-Evidence 'PE import-by-name entry is empty.' }
            $null = $modules.Contains($dll)
            $null = $symbols.Add($apiName)
            $null = Convert-RvaToOffset -Rva ($firstThunk + ([UInt64]$ti * 8)) -Size 8 -Sections $sections.ToArray() -FileSize $bytes.Length
        }
        if (-not $thunkTerminated) { Fail-Evidence ("PE thunk array for '{0}' has no null terminator." -f $dll) }
        $descriptorCount++
    }
    if (-not $terminated) { Fail-Evidence 'PE import descriptor array did not terminate.' }

    $expectedModules = @('D3D11.dll', 'DXGI.dll', 'KERNEL32.dll', 'USER32.dll')
    $expectedSymbols = @(
        'CloseHandle', 'CreateFileA', 'CreateMutexA', 'CreateThread',
        'CreateWindowExA', 'CreateDXGIFactory', 'D3D11CreateDeviceAndSwapChain',
        'DestroyWindow', 'DispatchMessageA', 'ExitProcess', 'GetFileSizeEx',
        'GetModuleHandleA', 'GetStdHandle', 'IsWindow', 'PeekMessageA',
        'QueryPerformanceCounter', 'QueryPerformanceFrequency', 'ReadFile',
        'ReleaseMutex', 'ShowWindow', 'TranslateMessage', 'UpdateWindow',
        'WaitForSingleObject', 'WriteFile', 'wsprintfA'
    ) | Sort-Object
    $actualModules = @($modules | Sort-Object)
    $actualSymbols = @($symbols | Sort-Object)
    if (($actualModules -join '|') -cne ($expectedModules -join '|')) {
        Fail-Evidence ('PE import DLL set differs from the locked profile: {0}' -f ($actualModules -join ', '))
    }
    if (($actualSymbols -join '|') -cne ($expectedSymbols -join '|')) {
        Fail-Evidence ('PE import API set differs from the locked profile: {0}' -f ($actualSymbols -join ', '))
    }

    return [pscustomobject]@{
        machine = ('0x{0:X4}' -f $machine)
        optional_header = ('0x{0:X4}' -f $magic)
        subsystem = $subsystem
        section_names = $actualSections
        import_descriptor_count = $descriptorCount
        import_modules = $actualModules
        import_symbols = $actualSymbols
    }
}
function Assert-Contains {
    param([string] $Text, [string] $Needle, [string] $Description)
    if ($Text.IndexOf($Needle, [System.StringComparison]::Ordinal) -lt 0) {
        Fail-Evidence "Missing $Description marker: $Needle"
    }
}

$vendorFacts = [System.Collections.Generic.List[object]]::new()
foreach ($item in @($lock.vendored_files)) {
    $path = Join-Path $repo ([string]$item.path)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail-Evidence "Pinned compiler input is missing: $($item.path)" }
    $blob = Get-GitBlobSha1 -Path $path -RelativePath ([string]$item.path)
    if ($blob -cne ([string]$item.sha1).ToLowerInvariant()) {
        Fail-Evidence "Pinned compiler input changed: $($item.path). Expected $($item.sha1); actual $blob."
    }
    $vendorFacts.Add([pscustomobject]@{
        path = [string]$item.path
        git_blob_sha1 = $blob
        sha256 = Get-FileSha256 -Path $path
    })
}
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { Fail-Evidence 'Build/Runtime/SharnouEngine.exe does not exist.' }
foreach ($path in @($sourcePath, $interactiveSourcePath, $verificationExePath, $testLog, $buildLog, $runtimeLog, $runtimeExitFile, $interactiveRuntimeLog, $peVerifier)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail-Evidence "Required build evidence path is missing: $path" }
}
$testText = [System.IO.File]::ReadAllText($testLog)
$testMatch = [regex]::Match($testText, 'Stage 7A tests:\s*23 passed,\s*0 failed,\s*23 total\.')
if (-not $testMatch.Success) { Fail-Evidence 'Compiler regression log does not show 23/23 passing tests.' }
$runtimeText = [System.IO.File]::ReadAllText($runtimeLog)
$runtimeExit = [System.IO.File]::ReadAllText($runtimeExitFile).Trim()
if ($runtimeExit -cne '0') { Fail-Evidence "Native Engine verification runtime exit code is '$runtimeExit', not 0." }
$interactiveText = [System.IO.File]::ReadAllText($interactiveRuntimeLog)
if ($interactiveText -notmatch '(?m)^EXIT_CODE=0$') { Fail-Evidence 'Interactive Engine did not exit with code zero after the graceful-close test.' }
if ($interactiveText -notmatch '(?m)^MAIN_WINDOW_HANDLE=[1-9][0-9]*$') { Fail-Evidence 'Interactive Engine did not expose a nonzero main window handle.' }
Assert-Contains -Text $interactiveText -Needle 'BUILD_PROFILE=E0.1.1_INTERACTIVE_D3D11_WINDOW' -Description 'interactive Engine profile'
Assert-Contains -Text $interactiveText -Needle 'RUNTIME_D3D11_INTERACTIVE_WINDOW=PASS' -Description 'interactive Engine graceful-close'
Assert-Contains -Text $runtimeText -Needle 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms=' -Description 'native D3D11 frame'
Assert-Contains -Text $runtimeText -Needle 'RUNTIME_D3D11_CLEAR_PRESENT=PASS' -Description 'native runtime'
Assert-Contains -Text $runtimeText -Needle 'ENGINE_BUILD_RESULT=PASS' -Description 'Engine target'
$compilerBuildText = [System.IO.File]::ReadAllText($buildLog)
Assert-Contains -Text $compilerBuildText -Needle 'Created native x64 PE32+ executable:' -Description 'compiler output'
$peOutput = & $peVerifier -Path $exePath *>&1 | Out-String
if ($peOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the interactive executable.' }
$verificationPeOutput = & $peVerifier -Path $verificationExePath *>&1 | Out-String
if ($verificationPeOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the bounded verification executable.' }
$peProfile = Get-ActualPeProfile -Path $exePath
$verificationPeProfile = Get-ActualPeProfile -Path $verificationExePath

$facts = [ordered]@{
    compiler_repository = [string]$lock.compiler.repository
    compiler_commit = [string]$lock.compiler.commit
    compiler_language = [string]$lock.compiler.language
    native_self_hosted_compiler = [bool]$lock.compiler.native_executable
    native_cpp_frontend = [bool]$lock.compiler.native_cpp_frontend
    entry_source = [string]$lock.source.entry
    entry_source_sha256 = Get-FileSha256 -Path $sourcePath
    interactive_entry_source = [string]$lock.source.interactive_entry
    interactive_entry_source_sha256 = Get-FileSha256 -Path $interactiveSourcePath
    compiler_lock_sha256 = Get-FileSha256 -Path $lockPath
    compiler_stage0_sha256 = Get-FileSha256 -Path (Join-Path $vendorRoot 'Stage0\SharnouCompiler.ps1')
    pe_verifier_sha256 = Get-FileSha256 -Path $peVerifier
    build_script_sha256 = Get-FileSha256 -Path (Join-Path $PSScriptRoot 'build-sharnou-engine.ps1')
    evidence_verifier_sha256 = Get-FileSha256 -Path $PSCommandPath
    vendored_files = @($vendorFacts.ToArray())
    compiler_regression = [ordered]@{
        suite = 'Stage 7A'
        expected_assertions = 23
        passed_assertions = 23
        failed_assertions = 0
        summary = $testMatch.Value
        log_sha256 = Get-FileSha256 -Path $testLog
    }
    compiler_build_log_sha256 = Get-FileSha256 -Path $buildLog
    executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.exe'
        role = 'persistent interactive D3D11 window; close the window to exit'
        sha256 = Get-FileSha256 -Path $exePath
        size_bytes = (Get-Item -LiteralPath $exePath).Length
        machine = $peProfile.machine
        optional_header = $peProfile.optional_header
        subsystem = $peProfile.subsystem
        section_names = @($peProfile.section_names)
        import_descriptor_count = $peProfile.import_descriptor_count
        import_modules = @($peProfile.import_modules)
        import_symbols = @($peProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    verification_executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.Verify.exe'
        role = 'bounded 3-frame E0.1 CI verification probe'
        sha256 = Get-FileSha256 -Path $verificationExePath
        size_bytes = (Get-Item -LiteralPath $verificationExePath).Length
        machine = $verificationPeProfile.machine
        optional_header = $verificationPeProfile.optional_header
        subsystem = $verificationPeProfile.subsystem
        section_names = @($verificationPeProfile.section_names)
        import_descriptor_count = $verificationPeProfile.import_descriptor_count
        import_modules = @($verificationPeProfile.import_modules)
        import_symbols = @($verificationPeProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    runtime = [ordered]@{
        exit_code = [int]$runtimeExit
        log_sha256 = Get-FileSha256 -Path $runtimeLog
        d3d11_frame_marker = 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms='
        clear_present = 'PASS'
        interactive_window = 'PASS: remained alive for 2 seconds, exposed a main window, accepted WM_CLOSE, exited 0'
        interactive_close_log_sha256 = Get-FileSha256 -Path $interactiveRuntimeLog
        interactive_close_exit_code = 0
        geometry_rendering = 'NOT_IMPLEMENTED'
        hardware_or_warp_mode = 'NOT_REPORTED_BY_COMPILER_INTRINSIC'
        bounded_process_timeout_seconds = 90
    }
    runner = [ordered]@{
        github_sha = [string]$env:GITHUB_SHA
        image_os = [string]$env:ImageOS
        image_version = [string]$env:ImageVersion
        os_version = [System.Environment]::OSVersion.Version.ToString()
        powershell_version = $PSVersionTable.PSVersion.ToString()
        process_architecture = if ([System.Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    }
}
$manifest = [ordered]@{
    schema = 'sharnou-engine-build-evidence/1'
    generated_utc = [System.DateTime]::UtcNow.ToString('o')
    qualification_scope = 'E0.1 bounded D3D11 clear/present probe plus E0.1.1 persistent interactive-window lifetime and graceful-close verification'
    outcome = 'PASS_FOR_DECLARED_SCOPE_ONLY'
    facts = $facts
    explicit_non_claims = @(
        'The complete C++ Sharnou Engine source tree is not compiled by this pipeline.',
        'The pinned Stage0 compiler is PowerShell-hosted and is not a self-hosted native compiler executable.',
        'No C++ frontend is implemented or claimed.',
        'No indexed triangle, mesh, shader pipeline, scene rendering, PBR, or gameplay is rendered by this bootstrap.',
        'The persistent interactive window was exercised for a bounded 2-second lifetime and closed through a Win32 WM_CLOSE request; long-duration stability is not claimed.',
        'The D3D11 intrinsic does not report whether hardware or WARP created the device.',
        'The Sharnou-IDE --self-test and --runtime-test=300 integration contract is not implemented by this bootstrap.',
        'No release, installer, default-branch merge, or complete Engine acceptance is performed.'
    )
}
if ($WriteEvidence) {
    $json = $manifest | ConvertTo-Json -Depth 16
    [System.IO.File]::WriteAllText($manifestPath, $json + [System.Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    Write-Host 'PASS: wrote machine-readable native Engine build evidence.' -ForegroundColor Green
    Write-Host ('Evidence SHA-256: {0}' -f (Get-FileSha256 -Path $manifestPath))
    Write-Host ('Executable SHA-256: {0}' -f $facts.executable.sha256)
    Write-Host ('PE imports: {0} modules / {1} APIs' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
    return
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail-Evidence 'Machine-readable Engine build evidence manifest is missing.' }
$existing = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ([string]$existing.schema -cne [string]$manifest.schema) { Fail-Evidence 'Evidence schema does not match.' }
if ([string]$existing.outcome -cne 'PASS_FOR_DECLARED_SCOPE_ONLY') { Fail-Evidence 'Evidence manifest outcome is not the required scoped PASS.' }
$existingFacts = $existing.facts | ConvertTo-Json -Depth 16 -Compress
$currentFacts = $facts | ConvertTo-Json -Depth 16 -Compress
if ($existingFacts -cne $currentFacts) {
    Fail-Evidence 'The generated evidence manifest does not match the current source, toolchain, binary, PE import table, tests, runtime logs, or runner.'
}
Write-Host 'PASS: independent evidence re-verification matched the current files and actual PE import table.' -ForegroundColor Green
Write-Host ('EXECUTABLE_SHA256={0}' -f $facts.executable.sha256)
Write-Host ('PE_IMPORTS={0} DLLs / {1} symbols' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
Write-Host ('RUNTIME_EXIT_CODE={0}' -f $facts.runtime.exit_code)
Write-Host ('COMPILER_REGRESSION={0}' -f $facts.compiler_regression.summary)
) { Fail-Evidence 'Interactive Engine did not exit with code zero after the graceful-close test.' }
if ($interactiveText -notmatch '(?m)^MAIN_WINDOW_HANDLE=[1-9][0-9]*
Assert-Contains -Text $runtimeText -Needle 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms=' -Description 'native D3D11 frame'
Assert-Contains -Text $runtimeText -Needle 'RUNTIME_D3D11_CLEAR_PRESENT=PASS' -Description 'native runtime'
Assert-Contains -Text $runtimeText -Needle 'ENGINE_BUILD_RESULT=PASS' -Description 'Engine target'
$compilerBuildText = [System.IO.File]::ReadAllText($buildLog)
Assert-Contains -Text $compilerBuildText -Needle 'Created native x64 PE32+ executable:' -Description 'compiler output'
$peOutput = & $peVerifier -Path $exePath *>&1 | Out-String
if ($peOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the interactive executable.' }
$verificationPeOutput = & $peVerifier -Path $verificationExePath *>&1 | Out-String
if ($verificationPeOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the bounded verification executable.' }
$peProfile = Get-ActualPeProfile -Path $exePath
$verificationPeProfile = Get-ActualPeProfile -Path $verificationExePath

$facts = [ordered]@{
    compiler_repository = [string]$lock.compiler.repository
    compiler_commit = [string]$lock.compiler.commit
    compiler_language = [string]$lock.compiler.language
    native_self_hosted_compiler = [bool]$lock.compiler.native_executable
    native_cpp_frontend = [bool]$lock.compiler.native_cpp_frontend
    entry_source = [string]$lock.source.entry
    entry_source_sha256 = Get-FileSha256 -Path $sourcePath
    interactive_entry_source = [string]$lock.source.interactive_entry
    interactive_entry_source_sha256 = Get-FileSha256 -Path $interactiveSourcePath
    compiler_lock_sha256 = Get-FileSha256 -Path $lockPath
    compiler_stage0_sha256 = Get-FileSha256 -Path (Join-Path $vendorRoot 'Stage0\SharnouCompiler.ps1')
    pe_verifier_sha256 = Get-FileSha256 -Path $peVerifier
    build_script_sha256 = Get-FileSha256 -Path (Join-Path $PSScriptRoot 'build-sharnou-engine.ps1')
    evidence_verifier_sha256 = Get-FileSha256 -Path $PSCommandPath
    vendored_files = @($vendorFacts.ToArray())
    compiler_regression = [ordered]@{
        suite = 'Stage 7A'
        expected_assertions = 23
        passed_assertions = 23
        failed_assertions = 0
        summary = $testMatch.Value
        log_sha256 = Get-FileSha256 -Path $testLog
    }
    compiler_build_log_sha256 = Get-FileSha256 -Path $buildLog
    executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.exe'
        role = 'persistent interactive D3D11 window; close the window to exit'
        sha256 = Get-FileSha256 -Path $exePath
        size_bytes = (Get-Item -LiteralPath $exePath).Length
        machine = $peProfile.machine
        optional_header = $peProfile.optional_header
        subsystem = $peProfile.subsystem
        section_names = @($peProfile.section_names)
        import_descriptor_count = $peProfile.import_descriptor_count
        import_modules = @($peProfile.import_modules)
        import_symbols = @($peProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    verification_executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.Verify.exe'
        role = 'bounded 3-frame E0.1 CI verification probe'
        sha256 = Get-FileSha256 -Path $verificationExePath
        size_bytes = (Get-Item -LiteralPath $verificationExePath).Length
        machine = $verificationPeProfile.machine
        optional_header = $verificationPeProfile.optional_header
        subsystem = $verificationPeProfile.subsystem
        section_names = @($verificationPeProfile.section_names)
        import_descriptor_count = $verificationPeProfile.import_descriptor_count
        import_modules = @($verificationPeProfile.import_modules)
        import_symbols = @($verificationPeProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    runtime = [ordered]@{
        exit_code = [int]$runtimeExit
        log_sha256 = Get-FileSha256 -Path $runtimeLog
        d3d11_frame_marker = 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms='
        clear_present = 'PASS'
        interactive_window = 'COMPILED; user-driven window-close lifecycle is not executed in unattended CI'
        geometry_rendering = 'NOT_IMPLEMENTED'
        hardware_or_warp_mode = 'NOT_REPORTED_BY_COMPILER_INTRINSIC'
        bounded_process_timeout_seconds = 90
    }
    runner = [ordered]@{
        github_sha = [string]$env:GITHUB_SHA
        image_os = [string]$env:ImageOS
        image_version = [string]$env:ImageVersion
        os_version = [System.Environment]::OSVersion.Version.ToString()
        powershell_version = $PSVersionTable.PSVersion.ToString()
        process_architecture = if ([System.Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    }
}
$manifest = [ordered]@{
    schema = 'sharnou-engine-build-evidence/1'
    generated_utc = [System.DateTime]::UtcNow.ToString('o')
    qualification_scope = 'E0.1 native .sharnou bootstrap and bounded D3D11 clear/present vertical slice'
    outcome = 'PASS_FOR_DECLARED_SCOPE_ONLY'
    facts = $facts
    explicit_non_claims = @(
        'The complete C++ Sharnou Engine source tree is not compiled by this pipeline.',
        'The pinned Stage0 compiler is PowerShell-hosted and is not a self-hosted native compiler executable.',
        'No C++ frontend is implemented or claimed.',
        'No indexed triangle, mesh, shader pipeline, scene rendering, PBR, or gameplay is rendered by this bootstrap.',
        'The persistent interactive window is compiled and PE-verified; user-driven close behavior has not been independently exercised by unattended CI.',
        'The D3D11 intrinsic does not report whether hardware or WARP created the device.',
        'The Sharnou-IDE --self-test and --runtime-test=300 integration contract is not implemented by this bootstrap.',
        'No release, installer, default-branch merge, or complete Engine acceptance is performed.'
    )
}
if ($WriteEvidence) {
    $json = $manifest | ConvertTo-Json -Depth 16
    [System.IO.File]::WriteAllText($manifestPath, $json + [System.Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    Write-Host 'PASS: wrote machine-readable native Engine build evidence.' -ForegroundColor Green
    Write-Host ('Evidence SHA-256: {0}' -f (Get-FileSha256 -Path $manifestPath))
    Write-Host ('Executable SHA-256: {0}' -f $facts.executable.sha256)
    Write-Host ('PE imports: {0} modules / {1} APIs' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
    return
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail-Evidence 'Machine-readable Engine build evidence manifest is missing.' }
$existing = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ([string]$existing.schema -cne [string]$manifest.schema) { Fail-Evidence 'Evidence schema does not match.' }
if ([string]$existing.outcome -cne 'PASS_FOR_DECLARED_SCOPE_ONLY') { Fail-Evidence 'Evidence manifest outcome is not the required scoped PASS.' }
$existingFacts = $existing.facts | ConvertTo-Json -Depth 16 -Compress
$currentFacts = $facts | ConvertTo-Json -Depth 16 -Compress
if ($existingFacts -cne $currentFacts) {
    Fail-Evidence 'The generated evidence manifest does not match the current source, toolchain, binary, PE import table, tests, runtime logs, or runner.'
}
Write-Host 'PASS: independent evidence re-verification matched the current files and actual PE import table.' -ForegroundColor Green
Write-Host ('EXECUTABLE_SHA256={0}' -f $facts.executable.sha256)
Write-Host ('PE_IMPORTS={0} DLLs / {1} symbols' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
Write-Host ('RUNTIME_EXIT_CODE={0}' -f $facts.runtime.exit_code)
Write-Host ('COMPILER_REGRESSION={0}' -f $facts.compiler_regression.summary)
Assert-Contains -Text $runtimeText -Needle 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms=' -Description 'native D3D11 frame'
Assert-Contains -Text $runtimeText -Needle 'RUNTIME_D3D11_CLEAR_PRESENT=PASS' -Description 'native runtime'
Assert-Contains -Text $runtimeText -Needle 'ENGINE_BUILD_RESULT=PASS' -Description 'Engine target'
$compilerBuildText = [System.IO.File]::ReadAllText($buildLog)
Assert-Contains -Text $compilerBuildText -Needle 'Created native x64 PE32+ executable:' -Description 'compiler output'
$peOutput = & $peVerifier -Path $exePath *>&1 | Out-String
if ($peOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the interactive executable.' }
$verificationPeOutput = & $peVerifier -Path $verificationExePath *>&1 | Out-String
if ($verificationPeOutput -notmatch 'PE verifier:\s*PASS') { Fail-Evidence 'Vendored Sharnou PE verifier did not emit PASS for the bounded verification executable.' }
$peProfile = Get-ActualPeProfile -Path $exePath
$verificationPeProfile = Get-ActualPeProfile -Path $verificationExePath

$facts = [ordered]@{
    compiler_repository = [string]$lock.compiler.repository
    compiler_commit = [string]$lock.compiler.commit
    compiler_language = [string]$lock.compiler.language
    native_self_hosted_compiler = [bool]$lock.compiler.native_executable
    native_cpp_frontend = [bool]$lock.compiler.native_cpp_frontend
    entry_source = [string]$lock.source.entry
    entry_source_sha256 = Get-FileSha256 -Path $sourcePath
    interactive_entry_source = [string]$lock.source.interactive_entry
    interactive_entry_source_sha256 = Get-FileSha256 -Path $interactiveSourcePath
    compiler_lock_sha256 = Get-FileSha256 -Path $lockPath
    compiler_stage0_sha256 = Get-FileSha256 -Path (Join-Path $vendorRoot 'Stage0\SharnouCompiler.ps1')
    pe_verifier_sha256 = Get-FileSha256 -Path $peVerifier
    build_script_sha256 = Get-FileSha256 -Path (Join-Path $PSScriptRoot 'build-sharnou-engine.ps1')
    evidence_verifier_sha256 = Get-FileSha256 -Path $PSCommandPath
    vendored_files = @($vendorFacts.ToArray())
    compiler_regression = [ordered]@{
        suite = 'Stage 7A'
        expected_assertions = 23
        passed_assertions = 23
        failed_assertions = 0
        summary = $testMatch.Value
        log_sha256 = Get-FileSha256 -Path $testLog
    }
    compiler_build_log_sha256 = Get-FileSha256 -Path $buildLog
    executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.exe'
        role = 'persistent interactive D3D11 window; close the window to exit'
        sha256 = Get-FileSha256 -Path $exePath
        size_bytes = (Get-Item -LiteralPath $exePath).Length
        machine = $peProfile.machine
        optional_header = $peProfile.optional_header
        subsystem = $peProfile.subsystem
        section_names = @($peProfile.section_names)
        import_descriptor_count = $peProfile.import_descriptor_count
        import_modules = @($peProfile.import_modules)
        import_symbols = @($peProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    verification_executable = [ordered]@{
        path = 'Build/Runtime/SharnouEngine.Verify.exe'
        role = 'bounded 3-frame E0.1 CI verification probe'
        sha256 = Get-FileSha256 -Path $verificationExePath
        size_bytes = (Get-Item -LiteralPath $verificationExePath).Length
        machine = $verificationPeProfile.machine
        optional_header = $verificationPeProfile.optional_header
        subsystem = $verificationPeProfile.subsystem
        section_names = @($verificationPeProfile.section_names)
        import_descriptor_count = $verificationPeProfile.import_descriptor_count
        import_modules = @($verificationPeProfile.import_modules)
        import_symbols = @($verificationPeProfile.import_symbols)
        independent_pe_verifier = 'PASS'
    }
    runtime = [ordered]@{
        exit_code = [int]$runtimeExit
        log_sha256 = Get-FileSha256 -Path $runtimeLog
        d3d11_frame_marker = 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms='
        clear_present = 'PASS'
        interactive_window = 'COMPILED; user-driven window-close lifecycle is not executed in unattended CI'
        geometry_rendering = 'NOT_IMPLEMENTED'
        hardware_or_warp_mode = 'NOT_REPORTED_BY_COMPILER_INTRINSIC'
        bounded_process_timeout_seconds = 90
    }
    runner = [ordered]@{
        github_sha = [string]$env:GITHUB_SHA
        image_os = [string]$env:ImageOS
        image_version = [string]$env:ImageVersion
        os_version = [System.Environment]::OSVersion.Version.ToString()
        powershell_version = $PSVersionTable.PSVersion.ToString()
        process_architecture = if ([System.Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    }
}
$manifest = [ordered]@{
    schema = 'sharnou-engine-build-evidence/1'
    generated_utc = [System.DateTime]::UtcNow.ToString('o')
    qualification_scope = 'E0.1 native .sharnou bootstrap and bounded D3D11 clear/present vertical slice'
    outcome = 'PASS_FOR_DECLARED_SCOPE_ONLY'
    facts = $facts
    explicit_non_claims = @(
        'The complete C++ Sharnou Engine source tree is not compiled by this pipeline.',
        'The pinned Stage0 compiler is PowerShell-hosted and is not a self-hosted native compiler executable.',
        'No C++ frontend is implemented or claimed.',
        'No indexed triangle, mesh, shader pipeline, scene rendering, PBR, or gameplay is rendered by this bootstrap.',
        'The persistent interactive window is compiled and PE-verified; user-driven close behavior has not been independently exercised by unattended CI.',
        'The D3D11 intrinsic does not report whether hardware or WARP created the device.',
        'The Sharnou-IDE --self-test and --runtime-test=300 integration contract is not implemented by this bootstrap.',
        'No release, installer, default-branch merge, or complete Engine acceptance is performed.'
    )
}
if ($WriteEvidence) {
    $json = $manifest | ConvertTo-Json -Depth 16
    [System.IO.File]::WriteAllText($manifestPath, $json + [System.Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    Write-Host 'PASS: wrote machine-readable native Engine build evidence.' -ForegroundColor Green
    Write-Host ('Evidence SHA-256: {0}' -f (Get-FileSha256 -Path $manifestPath))
    Write-Host ('Executable SHA-256: {0}' -f $facts.executable.sha256)
    Write-Host ('PE imports: {0} modules / {1} APIs' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
    return
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail-Evidence 'Machine-readable Engine build evidence manifest is missing.' }
$existing = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ([string]$existing.schema -cne [string]$manifest.schema) { Fail-Evidence 'Evidence schema does not match.' }
if ([string]$existing.outcome -cne 'PASS_FOR_DECLARED_SCOPE_ONLY') { Fail-Evidence 'Evidence manifest outcome is not the required scoped PASS.' }
$existingFacts = $existing.facts | ConvertTo-Json -Depth 16 -Compress
$currentFacts = $facts | ConvertTo-Json -Depth 16 -Compress
if ($existingFacts -cne $currentFacts) {
    Fail-Evidence 'The generated evidence manifest does not match the current source, toolchain, binary, PE import table, tests, runtime logs, or runner.'
}
Write-Host 'PASS: independent evidence re-verification matched the current files and actual PE import table.' -ForegroundColor Green
Write-Host ('EXECUTABLE_SHA256={0}' -f $facts.executable.sha256)
Write-Host ('PE_IMPORTS={0} DLLs / {1} symbols' -f $facts.executable.import_modules.Count, $facts.executable.import_symbols.Count)
Write-Host ('RUNTIME_EXIT_CODE={0}' -f $facts.runtime.exit_code)
Write-Host ('COMPILER_REGRESSION={0}' -f $facts.compiler_regression.summary)
