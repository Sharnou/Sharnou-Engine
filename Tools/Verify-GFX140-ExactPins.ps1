[CmdletBinding()]
param(
    [string]$EngineCommit = '4102ae293b1e9fa2c44e271c3f3b4f425603e924',
    [string]$CompilerCommit = '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67',
    [string]$OutputPath = (Join-Path $PSScriptRoot 'gfx-140-source-verification.json')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$api = 'https://api.github.com'
$headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Sharnou-GFX140-ExactPinVerifier' }
if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { $headers.Authorization = "Bearer $($env:GITHUB_TOKEN)" }

function Get-ExactGitBlob {
    param([string]$Repository,[string]$Commit,[string]$Path,[string]$ExpectedSha)
    $escapedPath = [string]::Join('/', @($Path -split '/' | ForEach-Object { [Uri]::EscapeDataString($_) }))
    $contentUrl = '{0}/repos/{1}/contents/{2}?ref={3}' -f $script:api, $Repository, $escapedPath, $Commit
    $entry = Invoke-RestMethod -Method Get -Uri $contentUrl -Headers $script:headers -UseBasicParsing
    if ([string]$entry.sha -cne $ExpectedSha) { throw "Tree identity mismatch: $Repository $Commit $Path expected $ExpectedSha actual $($entry.sha)" }
    $blob = Invoke-RestMethod -Method Get -Uri "$script:api/repos/$Repository/git/blobs/$ExpectedSha" -Headers $script:headers -UseBasicParsing
    if ([string]$blob.sha -cne $ExpectedSha -or [string]$blob.encoding -cne 'base64') { throw "Blob API identity/encoding mismatch: $Repository $Path" }
    $bytes = [Convert]::FromBase64String([string]$blob.content)
    $prefix = [Text.Encoding]::ASCII.GetBytes(("blob " + $bytes.Length + [char]0))
    $joined = [byte[]]::new($prefix.Length + $bytes.Length)
    [Array]::Copy($prefix,0,$joined,0,$prefix.Length); [Array]::Copy($bytes,0,$joined,$prefix.Length,$bytes.Length)
    $sha1 = [Security.Cryptography.SHA1]::Create()
    try { $actual = ([BitConverter]::ToString($sha1.ComputeHash($joined))).Replace('-','').ToLowerInvariant() } finally { $sha1.Dispose() }
    if ($actual -cne $ExpectedSha) { throw "Recomputed Git blob SHA mismatch: $Repository $Path expected $ExpectedSha actual $actual" }
    return [pscustomobject]@{
        Text = [Text.Encoding]::UTF8.GetString($bytes)
        RecomputedGitBlob = $actual
        GithubBlobSha = [string]$blob.sha
    }
}
function Require-Pattern {
    param([string]$Text,[string]$Pattern,[string]$Claim)
    if ($Text -notmatch $Pattern) { throw "Source-path assertion failed: $Claim ($Pattern)" }
    return $true
}

function Require-Literal {
    param([string]$Text,[string]$Literal,[string]$Claim)
    if (-not $Text.Contains($Literal)) { throw "Source-path literal assertion failed: $Claim" }
    return $true
}

$inputs = @(
    @{ Key='engine_translation_unit'; Repo='Sharnou/Sharnou-Engine'; Commit=$EngineCommit; Path='src/SharnouEngine.cpp'; Blob='41eed35c2f676d9e65d2b7184718728264ea1243' },
    @{ Key='engine_build_script'; Repo='Sharnou/Sharnou-Engine'; Commit=$EngineCommit; Path='toolchain/build-sharnou-engine.ps1'; Blob='506b9595b817e90e5ba48b12d05fcd3d90451547' },
    @{ Key='engine_toolchain_contract'; Repo='Sharnou/Sharnou-Engine'; Commit=$EngineCommit; Path='toolchain/sharnou-toolchain.contract.json'; Blob='2fff6bb8420991a87e7a0797580d362df9b3c2d7' },
    @{ Key='compiler_readme'; Repo='Sharnou/Sharnou-Compiler'; Commit=$CompilerCommit; Path='README.md'; Blob='cb43aaddc6a11438e74e8bd93deca5118f38e215' },
    @{ Key='stage0_source'; Repo='Sharnou/Sharnou-Compiler'; Commit=$CompilerCommit; Path='Stage0/SharnouCompiler.ps1'; Blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469' }
)
$texts = @{}; $identity = @()
foreach ($spec in $inputs) {
    $retrieved = Get-ExactGitBlob -Repository $spec.Repo -Commit $spec.Commit -Path $spec.Path -ExpectedSha $spec.Blob
    $texts[$spec.Key] = [string]$retrieved.Text
    $identity += [pscustomobject]@{
        repository = $spec.Repo
        commit = $spec.Commit
        path = $spec.Path
        expected_git_blob = $spec.Blob
        github_blob_sha = [string]$retrieved.GithubBlobSha
        recomputed_git_blob = [string]$retrieved.RecomputedGitBlob
        result = 'MATCH'
    }
}
$stage0 = $texts.stage0_source; $engine = $texts.engine_translation_unit; $build = $texts.engine_build_script; $readme = $texts.compiler_readme; $contract = $texts.engine_toolchain_contract
$builtinNames = @('sh_string_length','sh_string_is_null','sh_string_equal','sh_log','sh_memory_fill','sh_memory_byte_at','sh_span_read_u8','sh_span_read_u8_at','sh_span_write_u8','sh_file_exists','sh_file_size','sh_asset_read_count','sh_asset_read_byte','sh_window_probe','sh_window_pump_once','sh_thread_sync_probe','sh_d3d11_render_demo')
$missingBuiltins = @($builtinNames | Where-Object { $stage0 -notmatch [regex]::Escape("Name = '$_'") })
if ($missingBuiltins.Count -gt 0) { throw "Pinned Stage0 builtin registry missing: $($missingBuiltins -join ', ')" }

$checks = [ordered]@{}
$checks['stage0_cli_source_output_outputkind'] = Require-Pattern $stage0 '\[string\]\s*\$Source[\s\S]{0,300}\[string\]\s*\$Output[\s\S]{0,300}ValidateSet\(''Executable'',\s*''DynamicLibrary''\)' 'Stage0 CLI is Source/Output/OutputKind'
$checks['stage0_call_argument_type_checked'] = Require-Pattern $stage0 '\.Type\s*-ne\s*\$expectedParameters\[' 'call argument types are checked against declared parameter types'
$checks['string_parameters_consume_two_gp_slots'] = Require-Literal $stage0 "if (`$parameter.Type -eq 'String') { `$abiRegisterCount += 2 } else { `$abiRegisterCount++ }" 'String parameters consume two GP slots in the parameter-count loop'
$checks['abi_register_count_limited_to_four'] = Require-Literal $stage0 "if (`$abiRegisterCount -gt 4)" 'the ABI parameter-count loop rejects more than four GP slots'
$checks['internal_call_32_byte_shadow_space'] = Require-Pattern $stage0 '32-byte caller-provided home/shadow area|0xEC,\s*0x20' 'internal call reserves 32-byte shadow space'
$checks['fixed_builtin_registry_17'] = ($builtinNames.Count -eq 17)
$checks['dynamic_library_rejects_os_import_fixups'] = Require-Pattern $stage0 'DynamicLibrary output cannot contain OS-import call fixups' 'DLL output rejects OS import fixups'
$checks['fixed_d3d11_intrinsic'] = Require-Pattern $stage0 'D3D11CreateDeviceAndSwapChain|ClearRenderTargetView|IDXGISwapChain' 'hard-coded D3D11 intrinsic path'
$checks['no_general_dynamic_loader_api'] = ($stage0 -notmatch '\b(LoadLibraryA|LoadLibraryW|GetProcAddress)\b')
$checks['engine_uses_com_smart_pointers'] = Require-Pattern $engine 'ComPtr<ID3D11Device>' 'Engine uses COM smart pointers'
$checks['engine_uses_shader_compilation'] = Require-Pattern $engine '\bD3DCompile\s*\(' 'Engine calls D3DCompile'
$checks['engine_uses_wndproc_callback'] = Require-Pattern $engine 'LRESULT\s+CALLBACK\s+wndProc' 'Engine defines WndProc callback'
$checks['engine_uses_indexed_geometry_draw'] = Require-Pattern $engine 'DrawIndexed\s*\(' 'Engine issues indexed geometry draw'
$checks['engine_uses_threads_atomics_filesystem'] = (Require-Pattern $engine 'std::jthread' 'Engine uses jthread') -and (Require-Pattern $engine 'std::atomic' 'Engine uses atomics') -and (Require-Pattern $engine 'std::filesystem' 'Engine uses filesystem')
$checks['build_cli_is_not_stage0_cli'] = ($build -match '--target' -and $build -match '--source-root' -and $build -match '--entry' -and $stage0 -match '\$Source' -and $stage0 -match '\$Output')
$checks['contract_forbids_external_toolchain_downloads'] = Require-Pattern $contract '"external_downloads"\s*:\s*false' 'toolchain contract prohibits external downloads'
$checks['readme_identifies_powershell_dotnet_stage0'] = Require-Pattern $readme 'PowerShell/.NET Stage 0 native x64 bootstrap compiler' 'README describes Stage0 implementation'
foreach ($key in $checks.Keys) { if ($checks[$key] -ne $true) { throw "Independent source verification failed: $key" } }

$report = [ordered]@{
    schema='sharnou-gfx-140-exact-pin-source-verification/1'
    verifier='Tools/Verify-GFX140-ExactPins.ps1'
    verifier_runtime=$PSVersionTable.PSVersion.ToString()
    execution_environment=[Environment]::OSVersion.VersionString
    engine_commit=$EngineCommit
    compiler_commit=$CompilerCommit
    source_identities=$identity
    source_path_checks=$checks
    builtin_registry=$builtinNames
    builtin_count=$builtinNames.Count
    disposition='SOURCE_PATH_REPRODUCED_STATIC_ONLY'
    limitations=@('This script does not build or execute SharnouEngine.exe.','This script does not prove generic FFI, arbitrary pointer/aggregate layout, callbacks, general COM, or geometry rendering.','Artifact replay is a separate evidence operation; this script alone cannot qualify #140.')
}
$json = $report | ConvertTo-Json -Depth 12
[System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($OutputPath),$json,[System.Text.UTF8Encoding]::new($false))
Write-Output 'GFX140_SOURCE_VERIFY=PASS_STATIC_ONLY'
Write-Output "ENGINE_PIN=$EngineCommit"
Write-Output "COMPILER_PIN=$CompilerCommit"
Write-Output "SOURCE_INPUTS=$($identity.Count)"
Write-Output "BUILTINS=$($builtinNames.Count)"
Write-Output "CHECKS=$($checks.Count)"
Write-Output "REPORT=$([System.IO.Path]::GetFullPath($OutputPath))"
