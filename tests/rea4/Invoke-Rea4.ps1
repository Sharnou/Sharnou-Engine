[CmdletBinding()]
param(
  [switch]$GateOnly,
  [switch]$ChildMode,
  [string]$EvidenceRoot = 'Build/Evidence/DG-0.2C.1/REA.4',
  [string]$ExpectedHead = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ShaExpected = 'e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7'
$SizeExpected = 4575232L
$VersionExpected = '10.0.20348.5773'
$BuildExpected = '20348'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([IO.Path]::IsPathRooted($EvidenceRoot)) { $EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot) }
else { $EvidenceRoot = [IO.Path]::GetFullPath((Join-Path $RepoRoot $EvidenceRoot)) }

function Write-Json([string]$Path, [object]$Value) {
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
  [IO.File]::WriteAllText($Path, (($Value | ConvertTo-Json -Depth 30) + [string][char]10), [Text.UTF8Encoding]::new($false))
}
function Hash-Bytes([byte[]]$Bytes) {
  $h = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
  finally { $h.Dispose() }
}
function Read-Pe([string]$Path) {
  $s = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  try {
    $r = [IO.BinaryReader]::new($s)
    if ($s.Length -lt 256) { throw 'PE file shorter than minimum header.' }
    if ($r.ReadUInt16() -ne 0x5A4D) { throw 'MZ signature mismatch.' }
    $s.Position = 0x3C; $off = $r.ReadInt32()
    if ($off -lt 64 -or $off -gt ($s.Length - 26)) { throw 'PE offset outside file.' }
    $s.Position = $off
    if ($r.ReadUInt32() -ne 0x4550) { throw 'PE signature mismatch.' }
    $machine = $r.ReadUInt16(); $sections = $r.ReadUInt16()
    $s.Position = $off + 24; $magic = $r.ReadUInt16()
    return [ordered]@{ machine = ('0x{0:X4}' -f $machine); optional_header_magic = ('0x{0:X4}' -f $magic); section_count = $sections }
  } finally { $s.Dispose() }
}
function Get-SpecimenGate {
  $path = [IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32\D3DCompiler_47.dll'))
  $g = [ordered]@{
    schema = 'sharnou-dg-0.2c1-rea4-specimen-identity/1'; specimen_label = 'REA-SPEC-0001'
    absolute_path = $path; expected_sha256 = $ShaExpected; expected_size_bytes = $SizeExpected
    expected_file_version = $VersionExpected; source_commit = if ($ExpectedHead) { $ExpectedHead } else { $env:GITHUB_SHA }
    acquired_at_utc = [DateTime]::UtcNow.ToString('o'); dll_load_attempted = $false; d3dcompile_invocations = 0
  }
  $checks = [ordered]@{}
  try {
    $checks.path_exists = Test-Path -LiteralPath $path -PathType Leaf
    if (-not $checks.path_exists) { throw "Exact bound specimen missing: $path" }
    $item = Get-Item -LiteralPath $path
    $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $pe = Read-Pe $path
    $g.file_size_bytes = [long]$item.Length; $g.sha256 = $hash
    $g.file_version = $v.FileVersion; $g.product_version = $v.ProductVersion; $g.pe = $pe
    $g.os = [ordered]@{
      caption = $os.Caption; build = [Environment]::OSVersion.Version.Build.ToString(); architecture = $os.OSArchitecture
      runner_os = $env:RUNNER_OS; runner_arch = $env:RUNNER_ARCH; image_os = $env:ImageOS; image_version = $env:ImageVersion
      process_is_64_bit = [Environment]::Is64BitProcess; os_is_64_bit = [Environment]::Is64BitOperatingSystem
      powershell_version = $PSVersionTable.PSVersion.ToString()
    }
    $checks.sha256_exact = ($hash -eq $ShaExpected)
    $checks.size_exact = ([long]$item.Length -eq $SizeExpected)
    $checks.version_exact = ($v.FileVersion -like "$VersionExpected*")
    $checks.pe_amd64 = ($pe.machine -eq '0x8664')
    $checks.pe32_plus = ($pe.optional_header_magic -eq '0x020B')
    $checks.process_amd64 = ([Environment]::Is64BitProcess -and $env:RUNNER_ARCH -eq 'X64')
    $checks.os_64_bit = [Environment]::Is64BitOperatingSystem
    $checks.windows_runner = ($env:RUNNER_OS -eq 'Windows')
    $checks.windows_server_2022_build = ($g.os.build -eq $BuildExpected)
    $checks.runner_image_recorded = (-not [string]::IsNullOrWhiteSpace($env:ImageOS) -and -not [string]::IsNullOrWhiteSpace($env:ImageVersion))
    $bad = @($checks.GetEnumerator() | Where-Object { -not [bool]$_.Value } | ForEach-Object { $_.Key })
    $g.checks = $checks; $g.failed_checks = $bad
    $g.status = if ($bad.Count -eq 0) { 'PASS_EXACT_SPECIMEN_IDENTITY' } else { 'STOP_AND_DEFER' }
  } catch {
    $g.checks = $checks; $g.failed_checks = @('identity_read_or_validation_error'); $g.status = 'STOP_AND_DEFER'; $g.error = $_.Exception.Message
  }
  return [pscustomobject]$g
}
function Get-ModuleSnapshot {
  $rows = [Collections.Generic.List[object]]::new(); $p = $null; $err = $null
  try {
    $p = [Diagnostics.Process]::GetCurrentProcess()
    foreach ($m in $p.Modules) { $rows.Add([ordered]@{ name = $m.ModuleName; path = $m.FileName }) }
  } catch { $err = $_.Exception.Message }
  finally { if ($null -ne $p) { $p.Dispose() } }
  return [pscustomobject]@{ modules = @($rows | Sort-Object path); enumeration_error = $err }
}
function Read-Blob([IntPtr]$Blob, [string]$CaseId, [string]$Kind, [string]$OutDir) {
  $b = [ordered]@{
    pointer_present = ($Blob -ne [IntPtr]::Zero); read_attempted = $false; read_ok = $false
    size_bytes = $null; data_pointer_present = $false; output_path = $null; sha256 = $null
    release_called = $false; release_attempt_count = 0; release_remaining_count = $null
    release_error = $null; read_error = $null
  }
  if ($Blob -eq [IntPtr]::Zero) { return [pscustomobject]$b }
  $release = $null
  try {
    $vt = [Runtime.InteropServices.Marshal]::ReadIntPtr($Blob)
    if ($vt -eq [IntPtr]::Zero) { throw 'Non-null interface pointer has null vtable.' }
    $releasePtr = [Runtime.InteropServices.Marshal]::ReadIntPtr($vt, 2 * [IntPtr]::Size)
    if ($releasePtr -eq [IntPtr]::Zero) { throw 'ID3D10Blob Release vtable slot is null; a safe Release call cannot be made.' }
    $release = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($releasePtr, [type][Rea4BlobReleaseFn])
    $getPtr = [Runtime.InteropServices.Marshal]::ReadIntPtr($vt, 3 * [IntPtr]::Size)
    $getSize = [Runtime.InteropServices.Marshal]::ReadIntPtr($vt, 4 * [IntPtr]::Size)
    if ($getPtr -eq [IntPtr]::Zero -or $getSize -eq [IntPtr]::Zero) { throw 'Required ID3D10Blob data-access vtable slot is null.' }
    $getPointer = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($getPtr, [type][Rea4BlobGetBufferPointerFn])
    $getLength = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($getSize, [type][Rea4BlobGetBufferSizeFn])
    $b.read_attempted = $true
    $n = $getLength.Invoke($Blob).ToUInt64()
    if ($n -gt 67108864) { throw "Blob exceeds bounded 64 MiB evidence cap: $n" }
    $data = $getPointer.Invoke($Blob)
    $b.size_bytes = [long]$n; $b.data_pointer_present = ($data -ne [IntPtr]::Zero)
    if ($n -gt 0 -and $data -eq [IntPtr]::Zero) { throw 'Nonempty blob has a null data pointer.' }
    $bytes = [byte[]]::new([int]$n)
    if ($n -gt 0) { [Runtime.InteropServices.Marshal]::Copy($data, $bytes, 0, $bytes.Length) }
    $leaf = "$CaseId.$Kind.bin"; [IO.File]::WriteAllBytes((Join-Path $OutDir $leaf), $bytes)
    $b.output_path = "outputs/$leaf"; $b.sha256 = Hash-Bytes $bytes; $b.read_ok = $true
  } catch { $b.read_error = $_.Exception.Message }
  finally {
    if ($null -ne $release) {
      try { $b.release_attempt_count = 1; $b.release_remaining_count = [uint32]$release.Invoke($Blob); $b.release_called = $true }
      catch { $b.release_error = $_.Exception.Message }
    }
  }
  return [pscustomobject]$b
}
function Invoke-Case([string]$Id, [string]$SourceFile, [string]$Entry, [string]$Target, [bool]$ExpectSuccess, [string]$MacroName = '', [string]$MacroDefinition = '') {
  $src = [IO.File]::ReadAllBytes($SourceFile); $srcHash = Hash-Bytes $src
  $pin = [Runtime.InteropServices.GCHandle]::Alloc($src, [Runtime.InteropServices.GCHandleType]::Pinned)
  $entryPtr = [IntPtr]::Zero; $targetPtr = [IntPtr]::Zero; $macroPtr = [IntPtr]::Zero
  $macroNamePtr = [IntPtr]::Zero; $macroDefPtr = [IntPtr]::Zero
  $code = [IntPtr]::Zero; $diag = [IntPtr]::Zero
  try {
    $entryPtr = [Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($Entry)
    $targetPtr = [Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($Target)
    $defines = [IntPtr]::Zero
    if ($MacroName) {
      $macroNamePtr = [Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($MacroName)
      $macroDefPtr = [Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($MacroDefinition)
      $macroPtr = [Runtime.InteropServices.Marshal]::AllocHGlobal(32)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($macroPtr, 0, $macroNamePtr)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($macroPtr, 8, $macroDefPtr)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($macroPtr, 16, [IntPtr]::Zero)
      [Runtime.InteropServices.Marshal]::WriteIntPtr($macroPtr, 24, [IntPtr]::Zero)
      $defines = $macroPtr
    }
    $started = [DateTime]::UtcNow
    $hr = [int]$script:compile.Invoke($pin.AddrOfPinnedObject(), [UIntPtr]::new([UInt64]$src.Length), [IntPtr]::Zero, $defines, [IntPtr]::Zero, $entryPtr, $targetPtr, [uint32]0, [uint32]0, [ref]$code, [ref]$diag)
    $ended = [DateTime]::UtcNow
    $outDir = Join-Path $script:childRoot 'outputs'
    $codeData = Read-Blob $code $Id 'code' $outDir
    $diagData = Read-Blob $diag $Id 'diagnostics' $outDir
    $releaseOk = $true
    foreach ($blob in @($codeData, $diagData)) {
      if ($blob.pointer_present -and (-not $blob.release_called -or $blob.release_attempt_count -ne 1 -or $blob.release_error -or -not $blob.read_ok)) { $releaseOk = $false }
    }
    $success = ($hr -ge 0)
    $met = if ($ExpectSuccess) { ($success -and $codeData.pointer_present -and $codeData.read_ok -and $releaseOk) } else { ((-not $success) -and $releaseOk) }
    $hex = '0x{0:X8}' -f [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$hr), 0)
    $sourceRel = [IO.Path]::GetRelativePath($PSScriptRoot, $SourceFile).Replace('\', '/')
    $tuple = [ordered]@{
      pSrcData = 'non-null pinned in-memory source bytes'; SrcDataSize = [long]$src.Length
      pSourceName = 'NULL'; pDefines = if ($MacroName) { 'non-null D3D_SHADER_MACRO[2]' } else { 'NULL' }
      pInclude = 'NULL'; pEntrypoint = $Entry; pTarget = $Target; Flags1 = 0; Flags2 = 0
      ppCode = 'non-null address of caller-owned output pointer; initialized NULL'
      ppErrorMsgs = 'non-null address of caller-owned output pointer; initialized NULL'
    }
    $record = [ordered]@{
      schema = 'sharnou-dg-0.2c1-rea4-case/1'; case_id = $Id; source_path = "corpus/$([IO.Path]::GetFileName($SourceFile))"
      source_repository_path = $sourceRel; source_size_bytes = [long]$src.Length; source_sha256 = $srcHash
      argument_count = 11; argument_tuple = $tuple
      macro_array = if ($MacroName) { @(@{Name=$MacroName;Definition=$MacroDefinition},@{Name=$null;Definition=$null}) } else { $null }
      expected_hresult_class = if ($ExpectSuccess) { 'nonnegative-success' } else { 'negative-failure' }
      hresult_signed_int32 = $hr; hresult_hex = $hex; succeeded = $success
      started_at_utc = $started.ToString('o'); completed_at_utc = $ended.ToString('o')
      duration_ms = [Math]::Round(($ended-$started).TotalMilliseconds,3)
      ppCode = $codeData; ppErrorMsgs = $diagData; release_balance_ok = $releaseOk; expectation_met = [bool]$met
      release_ledger = @(
        @{output='ppCode';pointer_present=$codeData.pointer_present;release_called=$codeData.release_called;release_attempt_count=$codeData.release_attempt_count;remaining_count=$codeData.release_remaining_count;error=$codeData.release_error},
        @{output='ppErrorMsgs';pointer_present=$diagData.pointer_present;release_called=$diagData.release_called;release_attempt_count=$diagData.release_attempt_count;remaining_count=$diagData.release_remaining_count;error=$diagData.release_error}
      )
      macro_consumption_proof = if ($MacroName) { 'Frozen HLSL contains preprocessing errors unless REA4_TINT_MODE is present and equals 7; its conditional branch changes the emitted shader expression.' } else { $null }
    }
    Write-Json (Join-Path (Join-Path $script:childRoot 'cases') "$Id.json") $record
    Write-Host ("REA4_CASE id={0} hresult={1} succeeded={2} code_ptr={3} code_bytes={4} diag_ptr={5} diag_bytes={6} release_ok={7}" -f $Id,$hex,$success,$codeData.pointer_present,$codeData.size_bytes,$diagData.pointer_present,$diagData.size_bytes,$releaseOk)
    return [pscustomobject]$record
  } finally {
    if ($macroPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($macroPtr) }
    if ($macroNamePtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($macroNamePtr) }
    if ($macroDefPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($macroDefPtr) }
    if ($entryPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($entryPtr) }
    if ($targetPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($targetPtr) }
    if ($pin.IsAllocated) { $pin.Free() }
  }
}
function Invoke-Child {
  $script:childRoot = Join-Path $EvidenceRoot 'child'
  New-Item -ItemType Directory -Path (Join-Path $script:childRoot 'cases'),(Join-Path $script:childRoot 'outputs') -Force | Out-Null
  $gate = Get-SpecimenGate; Write-Json (Join-Path $script:childRoot 'specimen-gate.json') $gate
  if ($gate.status -ne 'PASS_EXACT_SPECIMEN_IDENTITY') { throw 'Child identity gate failed: no D3DCompiler load or D3DCompile call was allowed.' }
  if (-not [Environment]::Is64BitProcess -or $env:RUNNER_ARCH -ne 'X64') { throw 'Child PowerShell process is not AMD64.' }

  # Prevent replacement of the specimen between the final digest check and module load.
  $lease = [IO.File]::Open($gate.absolute_path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  $module = [IntPtr]::Zero; $freed = $false
  try {
    if ($lease.Length -ne $SizeExpected) { throw 'Locked specimen size changed.' }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $lockedHash = ([BitConverter]::ToString($hasher.ComputeHash($lease))).Replace('-', '').ToLowerInvariant() }
    finally { $hasher.Dispose() }
    if ($lockedHash -ne $ShaExpected) { throw "Locked specimen SHA-256 mismatch: $lockedHash" }

    $native = Join-Path $PSScriptRoot 'Rea4Native.cs'
    $nativeHash = (Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash.ToLowerInvariant()
    Add-Type -Path $native
    $before = Get-ModuleSnapshot
    if ($before.enumeration_error) { throw "Pre-load module snapshot failed: $($before.enumeration_error)" }
    $module = [Rea4NativeMethods]::LoadLibraryExW($gate.absolute_path, [IntPtr]::Zero, [Rea4NativeMethods]::LOAD_LIBRARY_SEARCH_SYSTEM32)
    if ($module -eq [IntPtr]::Zero) { throw "LoadLibraryExW failed for exact specimen; Win32=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
    $pathBuffer = [Text.StringBuilder]::new(32768)
    if ([Rea4NativeMethods]::GetModuleFileNameW($module,$pathBuffer,$pathBuffer.Capacity) -eq 0) { throw 'GetModuleFileNameW failed.' }
    $loadedPath = [IO.Path]::GetFullPath($pathBuffer.ToString())
    if (-not [string]::Equals($loadedPath,$gate.absolute_path,[StringComparison]::OrdinalIgnoreCase)) { throw "Loaded module path mismatch: $loadedPath" }
    $proc = [Rea4NativeMethods]::GetProcAddress($module,'D3DCompile')
    if ($proc -eq [IntPtr]::Zero) { throw "GetProcAddress(D3DCompile) failed; Win32=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
    $script:compile = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($proc,[type][Rea4D3DCompileFn])
    $after = Get-ModuleSnapshot
    if ($after.enumeration_error) { throw "Post-load module snapshot failed: $($after.enumeration_error)" }
    $beforePaths = @($before.modules | ForEach-Object { $_.path })
    $added = @($after.modules | Where-Object { $beforePaths -notcontains $_.path })
    $envRecord = [ordered]@{
      schema='sharnou-dg-0.2c1-rea4-runtime-environment/1'; source_commit=$ExpectedHead; process_id=$PID
      process_architecture_amd64=[Environment]::Is64BitProcess; os=$gate.os
      specimen=@{path=$gate.absolute_path;sha256=$gate.sha256;size_bytes=$gate.file_size_bytes;file_version=$gate.file_version;pe=$gate.pe}
      load_method='LoadLibraryExW(exact absolute path, LOAD_LIBRARY_SEARCH_SYSTEM32)'
      loaded_module_path=$loadedPath; d3dcompile_export_pointer_nonnull=($proc -ne [IntPtr]::Zero)
      native_interop_source_sha256=$nativeHash; module_snapshot_before=$before; module_snapshot_after=$after; newly_observed_modules=$added
      dependency_scope_note='Loaded-module delta is a point-in-time process observation, not a complete static or transitive dependency closure.'
    }
    Write-Json (Join-Path $script:childRoot 'runtime-environment.json') $envRecord

    $corpus = Get-Content (Join-Path $PSScriptRoot 'corpus.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($input in $corpus.inputs) {
      $bytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $input.path))
      if ($bytes.Length -ne $input.size_bytes -or (Hash-Bytes $bytes) -ne $input.sha256) { throw "Frozen input mismatch: $($input.path)" }
    }
    $engine = Join-Path $PSScriptRoot 'engine_shader.hlsl'; $macro = Join-Path $PSScriptRoot 'macro_probe.hlsl'
    $cases = [Collections.Generic.List[object]]::new()
    foreach ($i in 1..3) { $cases.Add((Invoke-Case ("baseline-vs-{0:D3}" -f $i) $engine 'VS' 'vs_5_0' $true)) }
    foreach ($i in 1..3) { $cases.Add((Invoke-Case ("baseline-ps-{0:D3}" -f $i) $engine 'PS' 'ps_5_0' $true)) }
    $cases.Add((Invoke-Case 'macro-ps-001' $macro 'PS' 'ps_5_0' $true 'REA4_TINT_MODE' '7'))
    $cases.Add((Invoke-Case 'negative-missing-entrypoint-001' $engine 'REA4_ENTRYPOINT_DOES_NOT_EXIST' 'ps_5_0' $false))

    $repeat = [Collections.Generic.List[object]]::new()
    foreach ($stage in @(@{Name='VS';Prefix='baseline-vs-';Target='vs_5_0'},@{Name='PS';Prefix='baseline-ps-';Target='ps_5_0'})) {
      $group = @($cases | Where-Object { $_.case_id.StartsWith($stage.Prefix) } | Sort-Object case_id)
      $signatures = @($group | ForEach-Object { '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.hresult_hex,$_.ppCode.size_bytes,$_.ppCode.sha256,$_.ppErrorMsgs.pointer_present,$_.ppErrorMsgs.size_bytes,$_.ppErrorMsgs.sha256 } | Select-Object -Unique)
      $repeat.Add(@{stage=$stage.Name;target=$stage.Target;repetitions=$group.Count;signature_count=$signatures.Count;stable=($group.Count -eq 3 -and $signatures.Count -eq 1);signatures=$signatures})
    }
    $badCases = @($cases | Where-Object { -not $_.expectation_met } | ForEach-Object { $_.case_id })
    $badRelease = @($cases | Where-Object { -not $_.release_balance_ok } | ForEach-Object { $_.case_id })
    $unstable = @($repeat | Where-Object { -not $_.stable } | ForEach-Object { $_.stage })
    $summary = [ordered]@{
      schema='sharnou-dg-0.2c1-rea4-runtime-summary/1'
      status=if ($cases.Count -eq 8 -and $badCases.Count -eq 0 -and $badRelease.Count -eq 0 -and $unstable.Count -eq 0) {'PASS_RUNTIME_CORPUS'} else {'REVISE_OR_DEFER'}
      source_commit=$ExpectedHead; specimen_sha256=$gate.sha256; dll_loads=1; d3dcompile_invocations=$cases.Count
      com_method_invocations='ID3D10Blob GetBufferSize/GetBufferPointer/Release only on returned D3DCompile blobs'
      com_activation=$false; registry_changes=$false; dll_registration=$false; engine_source_or_binary_modified=$false
      sharnou_rbx_abi_modified=$false; arbitrary_dll_search=$false; compiler_or_engine_build=$false
      callback_or_include_handler=$false; unauthorized_exports=$false; case_count=$cases.Count
      expected_case_ids=@($corpus.cases); observed_case_ids=@($cases | ForEach-Object { $_.case_id })
      expectation_failures=$badCases; release_balance_violations=$badRelease
      repeatability=@($repeat); unstable_repeatability_stages=$unstable
      output_files=@(Get-ChildItem (Join-Path $script:childRoot 'outputs') -File | Sort-Object Name | ForEach-Object {@{path="outputs/$($_.Name)";size_bytes=$_.Length;sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
      unknowns=@('No cross-version or cross-build behavior is inferred.','No export other than D3DCompile is invoked.','No complete delay-only dependency closure is claimed.','No behavior outside the frozen eight cases is inferred.','No post-final-Release buffer-pointer lifetime is claimed.')
    }
    Write-Json (Join-Path $script:childRoot 'runtime-summary.json') $summary
    if ($summary.status -ne 'PASS_RUNTIME_CORPUS') { throw 'Runtime case expectations, reference-release ledger or repeatability failed.' }
  }
  finally {
    try {
      if ($module -ne [IntPtr]::Zero) {
        $freed = [Rea4NativeMethods]::FreeLibrary($module)
        if (-not $freed) { throw "FreeLibrary failed; Win32=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
      }
    } finally { $lease.Dispose() }
  }
  Write-Json (Join-Path $script:childRoot 'child-completion.json') ([ordered]@{
    schema='sharnou-dg-0.2c1-rea4-child-completion/1';status='PASS_CHILD_COMPLETED';process_id=$PID
    process_exit_code=0;specimen_sha256_rechecked_before_load=$ShaExpected;d3dcompile_invocations=8
    target_library_freed=$freed;all_returned_blob_references_released=$true
  })
}

try {
  if ($GateOnly) {
    $gate = Get-SpecimenGate; Write-Json (Join-Path $EvidenceRoot 'specimen-gate.json') $gate
    Write-Host "REA.4 exact specimen gate: $($gate.status), sha256=$($gate.sha256)"
    if ($gate.status -ne 'PASS_EXACT_SPECIMEN_IDENTITY') { exit 40 }; exit 0
  }
  if ($ChildMode) { Invoke-Child; exit 0 }

  $parentGate = Get-SpecimenGate
  Write-Json (Join-Path $EvidenceRoot 'runner-gate/specimen-gate.json') $parentGate
  if ($parentGate.status -ne 'PASS_EXACT_SPECIMEN_IDENTITY') { throw 'Runtime parent identity gate failed; target DLL was not loaded.' }
  $pwsh = (Get-Command pwsh -ErrorAction Stop).Source
  $psi = [Diagnostics.ProcessStartInfo]::new(); $psi.FileName=$pwsh; $psi.UseShellExecute=$false
  $psi.CreateNoWindow=$true; $psi.RedirectStandardOutput=$true; $psi.RedirectStandardError=$true
  foreach ($a in @('-NoProfile','-NonInteractive','-File',$PSCommandPath,'-ChildMode','-EvidenceRoot',$EvidenceRoot,'-ExpectedHead',$ExpectedHead)) { [void]$psi.ArgumentList.Add($a) }
  $p = [Diagnostics.Process]::new(); $p.StartInfo=$psi; $start=[DateTime]::UtcNow
  if (-not $p.Start()) { throw 'Could not start disposable child process.' }
  $stdout=$p.StandardOutput.ReadToEndAsync(); $stderr=$p.StandardError.ReadToEndAsync()
  $timeout = -not $p.WaitForExit(120000)
  if ($timeout) { try { $p.Kill($true) } catch {}; [void]$p.WaitForExit(10000); $exit=$null } else { $exit=$p.ExitCode }
  $outText=$stdout.GetAwaiter().GetResult(); $errText=$stderr.GetAwaiter().GetResult(); $p.Dispose()
  $caseLogLines = ([regex]::Matches($outText, '(?m)^REA4_CASE id=')).Count
  $parent = [ordered]@{
    schema='sharnou-dg-0.2c1-rea4-parent-supervision/1';source_commit=$ExpectedHead
    status=if (-not $timeout -and $exit -eq 0 -and $caseLogLines -eq 8) {'PASS_CHILD_EXITED_ZERO'} else {'FAIL_CHILD_TIMEOUT_NONZERO_OR_INCOMPLETE_CASE_LOG'}
    child_timeout_seconds=120;child_timed_out=$timeout;child_exit_code=$exit;captured_case_log_lines=$caseLogLines
    started_at_utc=$start.ToString('o');completed_at_utc=[DateTime]::UtcNow.ToString('o')
    child_stdout=$outText;child_stderr=$errText;parent_gate_status=$parentGate.status;parent_specimen_sha256=$parentGate.sha256
  }
  Write-Json (Join-Path $EvidenceRoot 'parent-supervision.json') $parent
  if (-not [string]::IsNullOrWhiteSpace($outText)) { Write-Host $outText }
  if (-not [string]::IsNullOrWhiteSpace($errText)) { Write-Host ('REA4_CHILD_STDERR ' + $errText) }
  if ($parent.status -ne 'PASS_CHILD_EXITED_ZERO') { throw 'Disposable runtime child timed out, returned nonzero, or omitted a per-case log record.' }
  Write-Host 'PASS REA.4 isolated child completed.'
} catch {
  Write-Json (Join-Path $EvidenceRoot 'execution-error.json') ([ordered]@{
    schema='sharnou-dg-0.2c1-rea4-execution-error/1';status='EXECUTION_FAILED_OR_DEFERRED'
    message=$_.Exception.Message;timestamp_utc=[DateTime]::UtcNow.ToString('o')
    load_status='NOT_ASSERTED_HERE; consult gate, environment and child records'
  })
  Write-Error $_; exit 1
}