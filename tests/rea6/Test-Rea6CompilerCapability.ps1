[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$expectedCompilerHead = '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$expectedEngineProductBaseSha = '2d96f2525d7d57cb4ba0a141af34af666472c701'
$expectedBlobs = [ordered]@{
    'Stage0/SharnouCompiler.ps1' = '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
    'Tools/SharnouPEVerify.ps1' = '42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
    'Tests/Test-PeDllExports.ps1' = 'a70e34cba094497484c706a4df9dd3f3e9baa7ff'
    'Tests/Test-PeDllHostInvocation.ps1' = 'edf838ad48246b7468e1469bea575866e8c56198'
    'Tests/Test-StringPointerLengthAbi.ps1' = '2493ace307478e5bdbef105caf002d1b021253ae'
    'Test.ps1' = '699eb04aefdf1149aa5807107ce351f8c2aae676'
    'Tests/Test-Stage7A.ps1' = '80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
}
$errors = New-Object 'System.Collections.Generic.List[string]'
$suiteResults = New-Object 'System.Collections.Generic.List[object]'
$compilerRoot = [IO.Path]::GetFullPath($CompilerRoot)
$evidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
$candidateRoot = Join-Path $evidenceRoot 'candidate'
$logsRoot = Join-Path $evidenceRoot 'logs'
New-Item -ItemType Directory -Path $candidateRoot,$logsRoot -Force | Out-Null
$reportPath = Join-Path $candidateRoot 'REA6-Compiler-Capability.json'
$fixturePath = Join-Path $candidateRoot 'REA6-Export-Probe.sharnou'
$dllPath = Join-Path $candidateRoot 'SharnouShaderCompiler.dll'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Get-U16([byte[]]$Bytes,[int]$Offset) {
    if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) { throw 'PE U16 read out of bounds.' }
    [BitConverter]::ToUInt16($Bytes,$Offset)
}
function Get-U32([byte[]]$Bytes,[int]$Offset) {
    if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) { throw 'PE U32 read out of bounds.' }
    [BitConverter]::ToUInt32($Bytes,$Offset)
}
function Read-AsciiZ([byte[]]$Bytes,[int]$Offset,[int]$Limit) {
    if ($Offset -lt 0 -or $Limit -gt $Bytes.Length -or $Offset -ge $Limit) { throw 'PE string range is invalid.' }
    $builder = New-Object System.Text.StringBuilder
    for ($i=$Offset; $i -lt $Limit; $i++) {
        if ($Bytes[$i] -eq 0) { return $builder.ToString() }
        if ($Bytes[$i] -gt 127) { throw 'PE name contains non-ASCII bytes.' }
        [void]$builder.Append([char]$Bytes[$i])
    }
    throw 'PE string is not null terminated within its section.'
}
function Get-PeAudit([string]$Path) {
    [byte[]]$b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw 'Output does not have a complete MZ header.' }
    $pe = [int](Get-U32 $b 0x3C)
    if ($pe -lt 0 -or ($pe + 24) -gt $b.Length) { throw 'PE header offset is invalid.' }
    if ($b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45 -or $b[$pe+2] -ne 0 -or $b[$pe+3] -ne 0) { throw 'PE signature invalid.' }
    $machine = Get-U16 $b ($pe+4)
    $sectionCount = Get-U16 $b ($pe+6)
    $optionalBytes = Get-U16 $b ($pe+20)
    $fileCharacteristics = Get-U16 $b ($pe+22)
    $opt = $pe + 24
    if (($opt + $optionalBytes) -gt $b.Length -or (Get-U16 $b $opt) -ne 0x20B) { throw 'Image is not a bounded PE32+ image.' }
    $dirCount = Get-U32 $b ($opt+108)
    if ($dirCount -lt 16) { throw 'PE32+ data directory table is incomplete.' }
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $table = $opt + $optionalBytes
    for ($i=0; $i -lt $sectionCount; $i++) {
        $h = $table + ($i*40)
        if (($h+40) -gt $b.Length) { throw 'PE section table is truncated.' }
        $name = [Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0))
        $sections.Add([pscustomobject]@{
            name=$name
            virtualSize=[uint64](Get-U32 $b ($h+8))
            rva=[uint64](Get-U32 $b ($h+12))
            rawSize=[uint64](Get-U32 $b ($h+16))
            rawPointer=[uint64](Get-U32 $b ($h+20))
            flags=[uint32](Get-U32 $b ($h+36))
        })
    }
    function Convert-Rva([uint64]$Rva,[uint64]$Size,$SectionList,[int]$Length) {
        foreach ($s in $SectionList) {
            if ($Rva -ge $s.rva -and ($Rva+$Size) -le ($s.rva+$s.rawSize)) {
                $off = [uint64]$s.rawPointer + ($Rva-[uint64]$s.rva)
                if (($off+$Size) -gt [uint64]$Length) { throw 'RVA mapping exceeds file length.' }
                return [int]$off
            }
        }
        throw ('RVA is not backed by raw section data: 0x{0:X8}' -f $Rva)
    }
    $exportRva = [uint64](Get-U32 $b ($opt+112))
    $exportSize = [uint64](Get-U32 $b ($opt+116))
    if ($exportRva -eq 0 -or $exportSize -lt 40) { throw 'Export directory is absent or truncated.' }
    $expOff = Convert-Rva $exportRva 40 $sections $b.Length
    $ordinalBase = Get-U32 $b ($expOff+16)
    $functionCount = Get-U32 $b ($expOff+20)
    $nameCount = Get-U32 $b ($expOff+24)
    if ($functionCount -gt 4096 -or $nameCount -gt 4096) { throw 'Export count exceeds the audit bound.' }
    $funcRva = [uint64](Get-U32 $b ($expOff+28))
    $nameRva = [uint64](Get-U32 $b ($expOff+32))
    $ordRva = [uint64](Get-U32 $b ($expOff+36))
    $funcOff = Convert-Rva $funcRva ([uint64]4*$functionCount) $sections $b.Length
    $nameOff = Convert-Rva $nameRva ([uint64]4*$nameCount) $sections $b.Length
    $ordOff = Convert-Rva $ordRva ([uint64]2*$nameCount) $sections $b.Length
    $exports = New-Object 'System.Collections.Generic.List[object]'
    for ($i=0; $i -lt $nameCount; $i++) {
        $nRva = [uint64](Get-U32 $b ($nameOff+($i*4)))
        $nOff = Convert-Rva $nRva 1 $sections $b.Length
        $nameLimit = $b.Length
        foreach ($s in $sections) {
            if ($nRva -ge $s.rva -and $nRva -lt ($s.rva+$s.rawSize)) {
                $nameLimit = [int]($s.rawPointer+$s.rawSize)
                break
            }
        }
        $name = Read-AsciiZ $b $nOff $nameLimit
        $ordinalIndex = Get-U16 $b ($ordOff+($i*2))
        if ($ordinalIndex -ge $functionCount) { throw 'Export ordinal index is outside the function table.' }
        $functionRva = [uint64](Get-U32 $b ($funcOff+([int]$ordinalIndex*4)))
        if ($functionRva -ge $exportRva -and $functionRva -lt ($exportRva+$exportSize)) { throw "Export '$name' is a forwarder." }
        $sectionName = ''
        foreach ($s in $sections) {
            if ($functionRva -ge $s.rva -and $functionRva -lt ($s.rva+$s.rawSize) -and (($s.flags -band 0x20000000) -ne 0)) {
                $sectionName = $s.name
                break
            }
        }
        if (-not $sectionName) { throw "Export '$name' does not map to executable section bytes." }
        $exports.Add([pscustomobject]@{name=$name;ordinal=[uint32]($ordinalBase+$ordinalIndex);rva=('0x{0:X8}' -f $functionRva);section=$sectionName})
    }
    $imports = New-Object 'System.Collections.Generic.List[string]'
    $normalRva = [uint64](Get-U32 $b ($opt+120))
    $normalSize = [uint64](Get-U32 $b ($opt+124))
    if ($normalRva -ne 0 -or $normalSize -ne 0) {
        if ($normalRva -eq 0 -or $normalSize -lt 20) { throw 'Normal import directory is malformed.' }
        $cursor = Convert-Rva $normalRva 20 $sections $b.Length
        $limit = [Math]::Min($b.Length,$cursor+[int][Math]::Min($normalSize,65536))
        $terminated = $false
        while (($cursor+20) -le $limit) {
            $allZero = $true
            for ($j=0;$j -lt 5;$j++) { if ((Get-U32 $b ($cursor+($j*4))) -ne 0) { $allZero=$false;break } }
            if ($allZero) { $terminated=$true;break }
            $nameRva = [uint64](Get-U32 $b ($cursor+12))
            $nameOff = Convert-Rva $nameRva 1 $sections $b.Length
            $limitName = $b.Length
            foreach ($s in $sections) { if ($nameRva -ge $s.rva -and $nameRva -lt ($s.rva+$s.rawSize)) {$limitName=[int]($s.rawPointer+$s.rawSize);break} }
            $imports.Add((Read-AsciiZ $b $nameOff $limitName))
            $cursor += 20
        }
        if (-not $terminated) { throw 'Normal import descriptor array has no bounded terminator.' }
    }
    $delayRva = [uint64](Get-U32 $b ($opt+216))
    $delaySize = [uint64](Get-U32 $b ($opt+220))
    $delayImports = New-Object 'System.Collections.Generic.List[string]'
    if ($delayRva -ne 0 -or $delaySize -ne 0) {
        if ($delayRva -eq 0 -or $delaySize -lt 32) { throw 'Delay-import directory is malformed.' }
        $cursor = Convert-Rva $delayRva 32 $sections $b.Length
        $limit = [Math]::Min($b.Length,$cursor+[int][Math]::Min($delaySize,65536))
        $terminated = $false
        while (($cursor+32) -le $limit) {
            $allZero = $true
            for ($j=0;$j -lt 8;$j++) { if ((Get-U32 $b ($cursor+($j*4))) -ne 0) {$allZero=$false;break} }
            if ($allZero) {$terminated=$true;break}
            $attrs = Get-U32 $b $cursor
            $rawName = [uint64](Get-U32 $b ($cursor+4))
            $nameRva = if (($attrs -band 1) -ne 0) { $rawName } else { $rawName - (Get-U32 $b ($opt+24)) }
            $nameOff = Convert-Rva $nameRva 1 $sections $b.Length
            $limitName = $b.Length
            foreach ($s in $sections) {if($nameRva -ge $s.rva -and $nameRva -lt ($s.rva+$s.rawSize)){$limitName=[int]($s.rawPointer+$s.rawSize);break}}
            $delayImports.Add((Read-AsciiZ $b $nameOff $limitName))
            $cursor += 32
        }
        if (-not $terminated) { throw 'Delay-import descriptor array has no bounded terminator.' }
    }
    [pscustomobject]@{
        byteLength=$b.Length
        machine=('0x{0:X4}' -f $machine)
        optionalHeader=('0x{0:X4}' -f (Get-U16 $b $opt))
        coffCharacteristics=('0x{0:X4}' -f $fileCharacteristics)
        isDll=(($fileCharacteristics -band 0x2000) -ne 0)
        sectionCount=$sectionCount
        exportFunctionCount=$functionCount
        exportNameCount=$nameCount
        sections=$sections.ToArray()
        exports=$exports.ToArray()
        normalImports=$imports.ToArray()
        delayImports=$delayImports.ToArray()
        exportDirectoryRva=('0x{0:X8}' -f $exportRva)
        exportDirectorySize=('0x{0:X8}' -f $exportSize)
    }
}
function New-DynamicAssembly {
    param([Reflection.AssemblyName]$Name)
    $method = [Reflection.Emit.AssemblyBuilder].GetMethod(
        'DefineDynamicAssembly',
        [Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,
        $null,
        [Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),
        $null
    )
    if ($null -ne $method) {
        return $method.Invoke($null,[object[]]@($Name,[Reflection.Emit.AssemblyBuilderAccess]::Run))
    }
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($Name,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function New-InteropType {
    $assemblyName = New-Object Reflection.AssemblyName('REA6NativeLoader')
    $asm = New-DynamicAssembly -Name $assemblyName
    $mod = $asm.DefineDynamicModule('REA6NativeLoaderModule')
    $tb = $mod.DefineType('REA6NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
    $attrs = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl
    $preserve = [Reflection.MethodImplAttributes]::PreserveSig
    $m = $tb.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$attrs,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode)
    $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor $preserve)
    $m = $tb.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$attrs,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi)
    $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor $preserve)
    $m = $tb.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$attrs,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None)
    $m.SetImplementationFlags($m.GetMethodImplementationFlags() -bor $preserve)
    $tb.CreateType()
}
function New-ExportDelegateType {
    $assemblyName = New-Object Reflection.AssemblyName('REA6ExportDelegate')
    $asm = New-DynamicAssembly -Name $assemblyName
    $mod = $asm.DefineDynamicModule('REA6ExportDelegateModule')
    $tb = $mod.DefineType('REA6FourSlotExport',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ctorAttrs = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor = $tb.DefineConstructor($ctorAttrs,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invokeAttrs = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $invoke = $tb.DefineMethod('Invoke',$invokeAttrs,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ctorAttr = [Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $custom = New-Object Reflection.Emit.CustomAttributeBuilder($ctorAttr,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi))
    $tb.SetCustomAttribute($custom)
    $tb.CreateType()
}
function Invoke-Suite([string]$Name,[string]$RelativePath,[int]$ExpectedPasses) {
    $path = Join-Path $compilerRoot ($RelativePath.Replace('/',[IO.Path]::DirectorySeparatorChar))
    $logPath = Join-Path $logsRoot ($Name + '.log')
    $output = @()
    $exceptionText = ''
    $exitCode = 0
    $succeeded = $false
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing suite: $RelativePath" }
        $global:LASTEXITCODE = 0
        $output = @(& $path *>&1)
        $exitCode = [int]$global:LASTEXITCODE
        $succeeded = ($? -and $exitCode -eq 0)
    } catch {
        $exceptionText = [string]$_.Exception.Message
        $output += ('EXCEPTION: ' + $exceptionText)
        $succeeded = $false
        $exitCode = 1
    }
    $text = (($output | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
    [IO.File]::WriteAllText($logPath,$text + [Environment]::NewLine,$utf8)
    $passCount = @($output | Where-Object { ([string]$_) -match '^\s*PASS:' }).Count
    $failCount = @($output | Where-Object { ([string]$_) -match '^\s*FAIL:' }).Count
    $ok = $succeeded -and $passCount -eq $ExpectedPasses -and $failCount -eq 0
    $result = [pscustomobject]@{
        name=$Name
        path=$RelativePath
        expectedPasses=$ExpectedPasses
        passed=$passCount
        failed=$failCount
        exitCode=$exitCode
        succeeded=$ok
        log=('logs/' + $Name + '.log')
        exception=$exceptionText
    }
    $suiteResults.Add($result)
    if (-not $ok) { $errors.Add("Suite $Name did not meet its exact record floor: expected=$ExpectedPasses actualPass=$passCount fail=$failCount exit=$exitCode") }
}
$compilerHead = ''
$remote = ''
$module = [IntPtr]::Zero
$free = $null
$request = [IntPtr]::Zero
$response = [IntPtr]::Zero
$capRequest = [IntPtr]::Zero
$capResponse = [IntPtr]::Zero
$compilerBlobResults = New-Object 'System.Collections.Generic.List[object]'
$engineChangedFiles = @()
$engineScopePass = $false
$runtime = [ordered]@{
    loaded=$false; compileExportResolved=$false; capabilitiesExportResolved=$false
    compileResult=$null; capabilitiesResult=$null; zeroCapacityResult=$null; outputByteAfterWrite=$null
    outputByteAfterZeroCapacity=$null; requestPointerAbove4GiB=$false; responsePointerAbove4GiB=$false
    freed=$false
}
$peAudit = $null
$forbiddenOriginalCompilerDependency = $false
$fixtureText = @'
export fn ShnCompileHlslV1(string request, string response) {
    return sh_span_read_u8(request, 1) - 64;
}
export fn ShnGetShaderCompilerCapabilitiesV1(string request, string response) {
    return sh_span_write_u8(response, 0, 90) + sh_span_read_u8(request, 0) + 7;
}
'@
try {
    $engineRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    $actualEngineHead = (& git -C $engineRoot rev-parse HEAD).Trim()
    $engineOrigin = (& git -C $engineRoot remote get-url origin 2>$null).Trim()
    if ($engineOrigin -notmatch 'Sharnou/Sharnou-Engine') { $errors.Add("Unexpected Engine origin: $engineOrigin") }
    if ($actualEngineHead -ne $EngineHead) { $errors.Add("Engine checkout HEAD mismatch: $actualEngineHead") }
    & git -C $engineRoot merge-base --is-ancestor $expectedEngineProductBaseSha $EngineHead
    if ($LASTEXITCODE -ne 0) { $errors.Add("Accepted E4 product base is not an ancestor of the exact gate head.") }
    $engineChangedFiles = @(& git -C $engineRoot diff --name-only ($expectedEngineProductBaseSha + '...' + $EngineHead))
    if ($LASTEXITCODE -ne 0) { $errors.Add("Could not enumerate the E4-to-gate source delta.") }
    $engineScopePass = $true
    foreach ($changedPath in $engineChangedFiles) {
        $allowed = ($changedPath -eq '.github/workflows/dg-0-2c1-rea6-compiler-capability.yml' -or $changedPath -eq 'docs/Implementation/REA6-Sharnou-Shader-Compiler-Implementation.md' -or $changedPath.StartsWith('tests/rea6/'))
        if (-not $allowed) {
            $engineScopePass = $false
            $errors.Add("Unexpected Engine product-source delta outside REA6 qualification files: $changedPath")
        }
    }
    if (-not $engineScopePass) { $errors.Add("Engine qualification branch changed files outside the approved harness/documentation-only allowlist.") }
    $compilerHead = (& git -C $compilerRoot rev-parse HEAD).Trim()
    if ($compilerHead -ne $expectedCompilerHead) { $errors.Add("Compiler HEAD mismatch: $compilerHead") }
    $remote = (& git -C $compilerRoot remote get-url origin 2>$null).Trim()
    if ($remote -notmatch 'Sharnou/Sharnou-Compiler') { $errors.Add("Unexpected compiler origin: $remote") }
    foreach ($path in $expectedBlobs.Keys) {
        $actualBlob = (& git -C $compilerRoot rev-parse ("HEAD:" + $path)).Trim()
        $exists = Test-Path -LiteralPath (Join-Path $compilerRoot ($path.Replace('/',[IO.Path]::DirectorySeparatorChar))) -PathType Leaf
        $ok = $exists -and $actualBlob -eq $expectedBlobs[$path]
        $compilerBlobResults.Add([pscustomobject]@{path=$path;expectedBlob=$expectedBlobs[$path];actualBlob=$actualBlob;passed=$ok})
        if (-not $ok) { $errors.Add("Compiler source identity mismatch: $path ($actualBlob)") }
    }
    $runnerBuild = [Environment]::OSVersion.Version.Build
    if ($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or -not [Environment]::Is64BitProcess -or $runnerBuild -ne 20348) {
        $errors.Add("Unexpected runner: OS=$env:RUNNER_OS ARCH=$env:RUNNER_ARCH Process64=$([Environment]::Is64BitProcess) Build=$runnerBuild")
    }
} catch {
    $errors.Add("Compiler input preflight exception: " + $_.Exception.Message)
}
Invoke-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
Invoke-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
Invoke-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
Invoke-Suite 'stage7a' 'Test.ps1' 23
try {
    $compiler = Join-Path $compilerRoot 'Stage0/SharnouCompiler.ps1'
    $verifier = Join-Path $compilerRoot 'Tools/SharnouPEVerify.ps1'
    [IO.File]::WriteAllText($fixturePath,$fixtureText + [Environment]::NewLine,$utf8)
    if (Test-Path -LiteralPath $dllPath) { Remove-Item -LiteralPath $dllPath -Force }
    & $compiler -Source $fixturePath -Output $dllPath -OutputKind DynamicLibrary
    if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) { throw 'Sharnou compiler did not emit SharnouShaderCompiler.dll.' }
    & $verifier -Path $dllPath -ImageKind DynamicLibrary
    $peAudit = Get-PeAudit $dllPath
    if ($peAudit.machine -ne '0x8664' -or $peAudit.optionalHeader -ne '0x020B' -or -not $peAudit.isDll) { throw 'Emitted image is not an AMD64 PE32+ DLL.' }
    $expectedNames = @('ShnCompileHlslV1','ShnGetShaderCompilerCapabilitiesV1')
    $actualNames = @($peAudit.exports | ForEach-Object { $_.name } | Sort-Object -Unique)
    if (($actualNames -join '|') -ne (($expectedNames | Sort-Object) -join '|') -or $peAudit.exports.Count -ne 2 -or $peAudit.exportFunctionCount -ne 2) { throw ('Exact export set mismatch: ' + ($actualNames -join ',')) }
    $forbidden = @($peAudit.normalImports + $peAudit.delayImports | Where-Object { $_ -match '(?i)^D3DCompiler_47\.dll$|d3dcompiler' })
    $forbiddenOriginalCompilerDependency = ($forbidden.Count -ne 0)
    if ($forbiddenOriginalCompilerDependency) { throw 'Original compiler DLL appears in normal/delay imports.' }
    if ($fixtureText -match '(?i)D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress') { throw 'Probe fixture contains forbidden delegation or dynamic-loader references.' }
    $fileHash = Get-Sha256 $dllPath
    $dllBytes = (Get-Item -LiteralPath $dllPath).Length
    $runtimeDll = $dllPath
    $interop = New-InteropType
    $load = $interop.GetMethod('LoadLibraryW')
    $get = $interop.GetMethod('GetProcAddress')
    $free = $interop.GetMethod('FreeLibrary')
    $loadArgs = [object[]]::new(1)
    $loadArgs[0] = [string]$runtimeDll
    $module = [IntPtr]$load.Invoke([object]$null,$loadArgs)
    if ($module -eq [IntPtr]::Zero) { throw 'LoadLibraryW failed for the emitted DLL.' }
    $runtime.loaded = $true
    $delegateType = New-ExportDelegateType
    $compileArgs = [object[]]::new(2)
    $compileArgs[0] = [IntPtr]$module
    $compileArgs[1] = [string]'ShnCompileHlslV1'
    $capArgs = [object[]]::new(2)
    $capArgs[0] = [IntPtr]$module
    $capArgs[1] = [string]'ShnGetShaderCompilerCapabilitiesV1'
    $compileAddress = [IntPtr]$get.Invoke([object]$null,$compileArgs)
    $capAddress = [IntPtr]$get.Invoke([object]$null,$capArgs)
    if ($compileAddress -eq [IntPtr]::Zero -or $capAddress -eq [IntPtr]::Zero) { throw 'GetProcAddress failed for one or both exact exports.' }
    $runtime.compileExportResolved = $true
    $runtime.capabilitiesExportResolved = $true
    $compileDelegate = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($compileAddress,$delegateType)
    $capDelegate = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($capAddress,$delegateType)
    try {
        $request = [Runtime.InteropServices.Marshal]::AllocHGlobal(2)
        $response = [Runtime.InteropServices.Marshal]::AllocHGlobal(2)
        $capRequest = [Runtime.InteropServices.Marshal]::AllocHGlobal(1)
        $capResponse = [Runtime.InteropServices.Marshal]::AllocHGlobal(1)
        [Runtime.InteropServices.Marshal]::WriteByte($request,0,[byte]12)
        [Runtime.InteropServices.Marshal]::WriteByte($request,1,[byte]33)
        [Runtime.InteropServices.Marshal]::WriteByte($response,0,[byte]17)
        [Runtime.InteropServices.Marshal]::WriteByte($capRequest,0,[byte]50)
        [Runtime.InteropServices.Marshal]::WriteByte($capResponse,0,[byte]17)
        $runtime.requestPointerAbove4GiB = ($request.ToInt64() -gt [uint32]::MaxValue) -and ($capRequest.ToInt64() -gt [uint32]::MaxValue)
        $runtime.responsePointerAbove4GiB = ($response.ToInt64() -gt [uint32]::MaxValue) -and ($capResponse.ToInt64() -gt [uint32]::MaxValue)
        if (-not $runtime.requestPointerAbove4GiB -or -not $runtime.responsePointerAbove4GiB) { throw 'Host allocations did not exercise pointer values above 4 GiB.' }
        $runtime.compileResult = [int]$compileDelegate.DynamicInvoke([object[]]@($request,[uint32]2,$response,[uint32]2))
        if ($runtime.compileResult -ne -31) { throw "Signed compile result mismatch: $($runtime.compileResult)" }
        $runtime.capabilitiesResult = [int]$capDelegate.DynamicInvoke([object[]]@($capRequest,[uint32]1,$capResponse,[uint32]1))
        if ($runtime.capabilitiesResult -ne 58) { throw "Capabilities result mismatch: $($runtime.capabilitiesResult)" }
        $runtime.outputByteAfterWrite = [int][Runtime.InteropServices.Marshal]::ReadByte($capResponse,0)
        if ($runtime.outputByteAfterWrite -ne 90) { throw 'Caller-owned response buffer did not receive the exact marker.' }
        [Runtime.InteropServices.Marshal]::WriteByte($capResponse,0,[byte]17)
        $zeroCapacityResult = [int]$capDelegate.DynamicInvoke([object[]]@($capRequest,[uint32]1,$capResponse,[uint32]0))
        $runtime.zeroCapacityResult = $zeroCapacityResult
        $runtime.outputByteAfterZeroCapacity = [int][Runtime.InteropServices.Marshal]::ReadByte($capResponse,0)
        if ($zeroCapacityResult -ne 56 -or $runtime.outputByteAfterZeroCapacity -ne 17) { throw 'Zero response capacity did not prevent the caller-buffer write.' }
    } finally {
        foreach ($p in @($request,$response,$capRequest,$capResponse)) {
            if ($p -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($p) }
        }
    }
$freeArgs = [object[]]::new(1)
    $freeArgs[0] = [IntPtr]$module
    if (-not [bool]$free.Invoke([object]$null,$freeArgs)) { throw 'FreeLibrary failed.' }
    $runtime.freed = $true
} catch {
    $errors.Add("Fresh DLL capability probe failed: " + $_.Exception.Message)
    if ($module -and $module -ne [IntPtr]::Zero -and -not $runtime.freed) {
        try { $freeArgs = [object[]]::new(1); $freeArgs[0] = [IntPtr]$module; [void]$free.Invoke([object]$null,$freeArgs); $runtime.freed = $true } catch { }
    }
}
$sourceHashes = New-Object 'System.Collections.Generic.List[object]'
foreach ($path in $expectedBlobs.Keys) {
    $full = Join-Path $compilerRoot ($path.Replace('/',[IO.Path]::DirectorySeparatorChar))
    if (Test-Path -LiteralPath $full -PathType Leaf) {
        $sourceHashes.Add([pscustomobject]@{path=$path;gitBlob=$expectedBlobs[$path];sha256=(Get-Sha256 $full);bytes=[int64](Get-Item $full).Length})
    }
}
$report = [ordered]@{
    schema='sharnou-rea6-compiler-capability/1'
    status=if ($errors.Count -eq 0 -and $suiteResults.Count -eq 4 -and @($suiteResults | Where-Object {-not $_.succeeded}).Count -eq 0 -and $runtime.freed) {'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI'} else {'FAIL_REA6_0'}
    disposition='PENDING_INDEPENDENT_PACKAGE_REVIEW'
    engine_repository='Sharnou/Sharnou-Engine'
    engine_source_head=$EngineHead
    engine_origin=$engineOrigin
    engine_product_base_sha=$expectedEngineProductBaseSha
    engine_qualification_delta_files=$engineChangedFiles
    engine_qualification_delta_allowlist_passed=$engineScopePass
    compiler_repository='Sharnou/Sharnou-Compiler'
    compiler_source_head=$compilerHead
    expected_compiler_source_head=$expectedCompilerHead
    compiler_origin=$remote
    runner=[ordered]@{os=$env:RUNNER_OS;architecture=$env:RUNNER_ARCH;windows_build=[Environment]::OSVersion.Version.Build;is64BitProcess=[Environment]::Is64BitProcess;powerShellVersion=$PSVersionTable.PSVersion.ToString();imageOS=$env:ImageOS;imageVersion=$env:ImageVersion}
    source_blob_identities=$compilerBlobResults.ToArray()
    source_sha256_inventory=$sourceHashes.ToArray()
    inherited_suites=$suiteResults.ToArray()
    compiler_probe=[ordered]@{
        fixture_path='candidate/REA6-Export-Probe.sharnou'
        fixture_sha256=if (Test-Path $fixturePath) {Get-Sha256 $fixturePath} else {$null}
        output_path='candidate/SharnouShaderCompiler.dll'
        output_bytes=if (Test-Path $dllPath) {[int64](Get-Item $dllPath).Length} else {$null}
        output_sha256=if (Test-Path $dllPath) {Get-Sha256 $dllPath} else {$null}
        pe=$peAudit
        runtime=$runtime
        forbidden_original_compiler_dependency=$forbiddenOriginalCompilerDependency
        shader_compiler_implemented=$false
        hlsl_codegen_qualified=$false
        d3d11_shader_creation_qualified=$false
    }
    diagnostics=$errors.ToArray()
    milestone_acceptance=$false
    implementation_qualified=$false
}
[IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 30) + [Environment]::NewLine,$utf8)
$manifestPath = Join-Path $evidenceRoot 'evidence-manifest.tsv'
$manifestRows = New-Object 'System.Collections.Generic.List[string]'
foreach ($file in (Get-ChildItem -LiteralPath $evidenceRoot -Recurse -File | Sort-Object FullName)) {
    if ($file.FullName -eq $manifestPath) { continue }
    $relative = $file.FullName.Substring($evidenceRoot.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    $manifestRows.Add(((Get-Sha256 $file.FullName) + [char]9 + [string]$file.Length + [char]9 + $relative))
}
[IO.File]::WriteAllLines($manifestPath,$manifestRows.ToArray(),$utf8)
Write-Host ("REA6.0: status=" + $report.status + " diagnostics=" + $errors.Count)
if ($errors.Count -ne 0 -or $report.status -ne 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI') { exit 1 }
