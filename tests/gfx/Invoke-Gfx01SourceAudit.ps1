[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$EvidenceRoot,[string]$SourceRoot=$env:GITHUB_WORKSPACE)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ExpectedHead='4b570a462543dcee3f16287219236727e4b2c5ff'
$Pins=[ordered]@{
 'src/SharnouEngine.cpp'='41eed35c2f676d9e65d2b7184718728264ea1243'
 'src/RuntimeSelfTest.cpp'='72e1618ebcfde50a2e5f0559c0ddc6c953565cca'
 'src/asset/RuntimeAssetIntake.hpp'='3c013744c5f43dc1fa59dc939826d00fe154119e'
 'src/asset/Ktx2Container.hpp'='1f30613e3252d4a0c162014f4cbfb171139d809f'
 'src/asset/AssetFormatPolicy.hpp'='a1658e7614c843c747d2848bf8cccca0b5f6fa3a'
 'src/render/GpuDrivenScene.hpp'='bf765519e72b64d3902101432aa14b7202dc156d'
 'src/render/GpuHiZPyramid.hpp'='4d79f04ea59776880b2aebf7bb2b0a3d58a03905'
 'src/render/GpuSkinning.hpp'='10c0664dad414a8c1739d3764db6448f9ee2a69a'
 'src/render/GpuTimestampProfiler.hpp'='428e82fe722b2aea81fdded2a22732b4768d4dc9'
 'src/render/FrustumLOD.hpp'='55fb0adf45fd27eab47167aab770caa4fc8b9c6e'
 'src/render/HiZOcclusion.hpp'='e06fe9b1a03e3a71d714cec64e04b379212079f4'
 'src/render/MaterialBatcher.hpp'='da7953de00a6f9bfa8babf1aba17da6ac538eea0'
 'src/render/ProductionGpuVisibility.hpp'='bd85476c98f411f9f4ac41e9e678457243aecd20'
 'src/render/RenderFrameGraph.hpp'='d8d151abe8767cb3a2d2e247c5f9b2da5a820c10'
 'src/render/ShadowCulling.hpp'='c4ca449f4712fb432425438dbdc0b9c10b417ef5'
 'src/render/TransientGpuAllocator.hpp'='e3a224273d3a1d7ad8ecdb4212d86868e9b4c222'
 'src/world/AsyncWorldStreaming.hpp'='f620f190fd78482a41d4384af63a9113211d2432'
 'src/world/StreamingUploadQueue.hpp'='6e843479c13b269036a93435a151fb14a1cdfb12'
 'src/runtime/RuntimeStack.hpp'='afbcb72f4626c2076ff86f8c707f57afda263c6a'
 'toolchain/build-sharnou-engine.ps1'='506b9595b817e90e5ba48b12d05fcd3d90451547'
 'toolchain/sharnou-toolchain.contract.json'='2fff6bb8420991a87e7a0797580d362df9b3c2d7'
 'toolchain/verify-sharnou-toolchain.ps1'='f002478345f035541dee04e3b11c6aa666d03550'
 '.github/workflows/windows-build.yml'='91e7618babff8269b8f541908761dffc68e87344'
 'assets/textures/README.md'='3bf6bc74e9f34cda077f85e2db2a639ccb409df0'
}
function Invoke-GitCommand([string[]]$GitArgs){$v=& git -C $SourceRoot @GitArgs;if($LASTEXITCODE-ne 0){throw "git failed: $($GitArgs-join ' ')"};return ([string]$v).Trim()}
$head=Invoke-GitCommand @('rev-parse','HEAD')
if($head-ne $ExpectedHead){throw "GFX01_BASELINE_HEAD:$head"}
$records=[Collections.Generic.List[object]]::new()
foreach($path in $Pins.Keys){
 $actual=Invoke-GitCommand @('rev-parse',"HEAD:$path")
 $expectedBlob=([string]$Pins[$path]).Trim().ToLowerInvariant();$actualBlob=([string]$actual).Trim().ToLowerInvariant();if(-not [string]::Equals($actualBlob,$expectedBlob,[StringComparison]::Ordinal)){throw "GFX01_SOURCE_BLOB_MISMATCH:$($path):expected=$expectedBlob;actual=$actualBlob"}
 $file=Join-Path $SourceRoot $path
 if(-not(Test-Path -LiteralPath $file -PathType Leaf)){throw "GFX01_SOURCE_FILE_MISSING:$path"}
 $records.Add([pscustomobject]@{path=$path;git_blob=$actual;bytes=(Get-Item $file).Length})
}
$entry=Get-Content (Join-Path $SourceRoot 'src/SharnouEngine.cpp') -Raw
$self=Get-Content (Join-Path $SourceRoot 'src/RuntimeSelfTest.cpp') -Raw
$build=Get-Content (Join-Path $SourceRoot 'toolchain/build-sharnou-engine.ps1') -Raw
$ci=Get-Content (Join-Path $SourceRoot '.github/workflows/windows-build.yml') -Raw
$ktx=Get-Content (Join-Path $SourceRoot 'src/asset/Ktx2Container.hpp') -Raw
$upload=Get-Content (Join-Path $SourceRoot 'src/world/StreamingUploadQueue.hpp') -Raw
$stream=Get-Content (Join-Path $SourceRoot 'src/world/AsyncWorldStreaming.hpp') -Raw
$avifCount=([regex]::Matches($entry,'avifDecoderCreate')).Count
$d3dCount=([regex]::Matches($entry,'D3DCompile\(')).Count
$renderIncludes=([regex]::Matches($entry,'#include\s+"render/')).Count
$selfRenderIncludes=([regex]::Matches($self,'#include\s+"render/')).Count
if($avifCount-ne 1-or $d3dCount-ne 2-or $renderIncludes-ne 0-or $selfRenderIncludes-lt 10){throw 'GFX01_ENTRY_CALLSITE_ASSERTION'}
if($build-notmatch '--entry\s+\$engineSource'-or $build-notmatch 'sharnou-cxx\.exe'-or $build-notmatch 'fail-closed'){throw 'GFX01_BUILD_CONTRACT_ASSERTION'}
if($ci-match 'build-sharnou-engine\.ps1'){throw 'GFX01_CI_BUILD_WORKFLOW_CHANGED'}
if($ktx-notmatch 'hasValidKtx2'-or $ktx-notmatch 'bytes\.size\(\)\s*<\s*80'){throw 'GFX01_KTX2_HEADER_ASSERTION'}
if($upload-match 'ID3D11|ID3D12|Fence|CopyResource|CopyTextureRegion'){throw 'GFX01_UPLOAD_QUEUE_SOURCE_CLASSIFICATION_CHANGED'}
if($stream-notmatch 'filesystem::exists'-or $stream-notmatch 'State::Resident'){throw 'GFX01_STREAMING_SOURCE_CLASSIFICATION_CHANGED'}
$compilerCandidates=@('toolchain/bin/sharnou-cxx.exe','toolchain/bin/sharnoucc.exe','Build/Toolchain/sharnou-cxx.exe','Build/Toolchain/sharnoucc.exe')
$compilerPresent=@($compilerCandidates|Where-Object {Test-Path (Join-Path $env:GITHUB_WORKSPACE $_) -PathType Leaf}).Count-gt 0
$assets=Invoke-GitCommand @('ls-tree','-r','--name-only','HEAD','--','assets')
$visualAssetFiles=@($assets -split [regex]::Escape([Environment]::NewLine)|Where-Object {$_ -match '\.(gltf|glb|ktx2|avif|png|tif|tiff|exr)$'})
if($visualAssetFiles.Count-ne 0){throw "GFX01_BASELINE_ASSET_POPULATION_CHANGED:$($visualAssetFiles -join ',')"}
[IO.Directory]::CreateDirectory($EvidenceRoot)|Out-Null
$report=[ordered]@{
 schema='sharnou-gfx-0-1-source-audit-report/1'
 disposition='SOURCE_BASELINE_PARTIAL_PASS_HARDWARE_BUILD_ART_AND_INDEPENDENT_EVIDENCE_OPEN'
 engine_commit=$head
 source_records=$records.ToArray()
 observations=[ordered]@{
  declared_build_entry='src/SharnouEngine.cpp'
  production_entry_d3dcompile_call_sites=$d3dCount
  production_entry_avif_decoder_create_calls=$avifCount
  production_entry_render_helper_direct_includes=$renderIncludes
  self_test_render_helper_direct_includes=$selfRenderIncludes
  build_script_invokes_declared_entry=$true
  current_ci_invokes_product_build_script=$false
  approved_sharnou_compiler_present_in_repo=$compilerPresent
  compiler_contract_fail_closed=$true
  texture_or_scene_assets_in_baseline_tree=@($visualAssetFiles)
  ktx2_source_scope='identifier and selected basic header accessors; not full validation or Basis transcode'
  streaming_upload_source_scope='CPU upload-request queue; no GPU resource/fence APIs in this class'
  world_streaming_source_scope='file existence and CPU state transition; not GPU residency proof'
 }
 non_claims=[ordered]@{
  production_object_link_map='NOT_PRODUCED'
  production_executable='NOT_BUILT'
  final_exe_dll_import_table='NOT_AVAILABLE'
  real_hardware_renderer_capture='NOT_EXECUTED'
  authored_watercolor_scene_fixture='NOT_PRESENT'
  independent_source_evidence_rerun='NOT_COMPLETED'
 }
 qualification=[ordered]@{
  source_identity='PASS'
  source_callsite_inventory='PASS'
  build_graph='OPEN'
  import_closure='OPEN'
  hardware_runtime='OPEN'
  asset_fixture='OPEN'
  overall='NOT_ACCEPTED'
 }
 hashes_are_integrity_evidence_not_signatures=$true
}
$out=Join-Path $EvidenceRoot 'GFX-0.1-Source-Audit-Report.json'
[IO.File]::WriteAllText($out,($report|ConvertTo-Json -Depth 60),[Text.UTF8Encoding]::new($false))
$sum=[Collections.Generic.List[string]]::new()
Get-ChildItem $EvidenceRoot -File -Recurse|Sort-Object FullName|ForEach-Object {$sha=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant();$rel=$_.FullName.Substring([IO.Path]::GetFullPath($EvidenceRoot).TrimEnd([IO.Path]::DirectorySeparatorChar).Length+1).Replace('\','/');$sum.Add(($sha + [char]9 + [string]$_.Length + [char]9 + $rel))}
[IO.File]::WriteAllLines((Join-Path $EvidenceRoot 'GFX-0.1-SHA256SUMS.txt'),$sum,[Text.UTF8Encoding]::new($false))
Write-Host "GFX-0.1 source inventory PASS; build/import/hardware/asset gates remain open."
