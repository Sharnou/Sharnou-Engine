$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) ".."))
$forbiddenFiles = @("CMakeLists.txt","CMakePresets.json","vcpkg.json","*.sln","*.slnx","*.vcxproj","*.vcxproj.filters")
$violations = New-Object System.Collections.Generic.List[string]

foreach($pattern in $forbiddenFiles){
  Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like $pattern -and $_.FullName -notmatch "[\\/]legacy[\\/]" } |
    ForEach-Object { $violations.Add("FORBIDDEN BUILD FILE: $($_.FullName.Substring($root.Length).TrimStart([char[]]@('\','/')))") }
}

# Executable/build-capable text is scanned for active forbidden tool usage.
# JSON contracts intentionally describe rejected tools and are not executable tool usage.
$activeExtensions = @(".ps1",".cmd",".bat",".yml",".yaml",".cpp",".c",".cc",".h",".hpp")
$forbiddenText = @(
  "(?i)\bmsbuild(\.exe)?\b",
  "(?i)\bdevenv(\.exe)?\b",
  "(?i)\bvcpkg(\.exe)?\b",
  "(?i)\bcmake(\.exe)?\b",
  "(?i)\bUnity(\.exe)?\b",
  "(?i)\bUnrealBuildTool(\.exe)?\b"
)
Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
  Where-Object {
    $_.FullName -notmatch "[\\/]\.git[\\/]" -and
    $_.FullName -notmatch "[\\/]legacy[\\/]" -and
    $_.FullName -notmatch "[\\/]tools[\\/]sharnou-policy\.ps1$" -and
    $activeExtensions -contains $_.Extension.ToLowerInvariant()
  } |
  ForEach-Object {
    $path=$_.FullName
    $content=Get-Content -LiteralPath $path -Raw
    foreach($pattern in $forbiddenText){
      if($content -match $pattern){
        $violations.Add("FORBIDDEN ACTIVE TOOL REFERENCE: $($path.Substring($root.Length).TrimStart([char[]]@('\','/'))) -> $pattern")
      }
    }
  }

# Source texture intake policy:
# - KTX2 is the canonical 3D texture input/cook container; this check does not claim runtime sampling or GPU residency.
# - AVIF is the shipped raster/2D/UI image format.
$textureDir = Join-Path $root "assets/textures"
if(Test-Path $textureDir){
  Get-ChildItem -LiteralPath $textureDir -Recurse -File -Force | ForEach-Object {
    if($_.Name -match "^README\.md$"){ return }
    $ext=$_.Extension.ToLowerInvariant()
    if($ext -notin @(".avif",".ktx2")){
      $violations.Add("REJECTED TEXTURE FORMAT: $($_.FullName.Substring($root.Length).TrimStart([char[]]@('\','/')))")
    }
  }
}

# Source geometry intake policy:
# glTF/GLB are approved authored/interchange/bootstrap source containers; the final runtime uses cooked Sharnou-native geometry.
# FBX/OBJ require a registered, independently qualified Sharnou-owned importer; no such importer is currently established.
$modelDir = Join-Path $root "assets/models"
if(Test-Path $modelDir){
  Get-ChildItem -LiteralPath $modelDir -Recurse -File -Force | ForEach-Object {
    if($_.Name -match "^README\.md$"){ return }
    $ext=$_.Extension.ToLowerInvariant()
    if($ext -notin @(".gltf",".glb")){
      $violations.Add("REJECTED UNQUALIFIED SOURCE MODEL FORMAT: $($_.FullName.Substring($root.Length).TrimStart([char[]]@('\','/')))")
    }
  }
}

if($violations.Count -gt 0){ $violations | ForEach-Object { Write-Host $_ }; exit 1 }
Write-Host "PASS: Sharnou Engine is using the Sharnou-only authoring/runtime policy."
Write-Host "PASS: No Visual Studio/MSBuild/Windows SDK/CMake/vcpkg build path is active."
Write-Host "PASS: KTX2 is the declared 3D texture input/cook container; AVIF is for shipped raster/2D/UI."
Write-Host "PASS: glTF/GLB are source/interchange inputs; final runtime geometry is Sharnou-native cooked content."
Write-Host "INFO: FBX/OBJ remain excluded until a Sharnou-owned importer is registered and independently qualified."
Write-Host "INFO: This policy check does not qualify parsing, cooking, texture transcoding, GPU upload or runtime loading."
Write-Host "PASS: Declarative JSON contracts are excluded from active-tool execution scanning."
