[CmdletBinding()]
param([string] $ReportPath = (Join-Path $PSScriptRoot '..\..\Build\Evidence\PowerShellRegression.json'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$sizeGuard = Join-Path $repoRoot 'tools\size_guard.ps1'
$policyGuard = Join-Path $repoRoot 'tools\sharnou-policy.ps1'
$policyRules = Join-Path $repoRoot 'tools\sharnou-policy.rules.json'
$assetPack = Join-Path $repoRoot 'tools\sharnou-gltf-pack.ps1'
$packageManifestGenerator = Join-Path $repoRoot 'tools\new-runtime-package-manifest.ps1'
$packageManifestSchema = Join-Path $repoRoot 'tools\schemas\sharnou-runtime-package-1.schema.json'
$powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:passed = 0
$script:failed = 0
$script:cases = New-Object System.Collections.Generic.List[object]
function Assert-Case([bool]$ok,[string]$name,[string]$detail='') {
    if ($ok) {
        $script:passed++
        $script:cases.Add([pscustomobject]@{ name=$name; outcome='PASS'; detail='' })
        Write-Host "PASS: $name"
    }
    else {
        $script:failed++
        $script:cases.Add([pscustomobject]@{ name=$name; outcome='FAIL'; detail=$detail })
        Write-Host "FAIL: $name $detail"
    }
}
function Get-FileIdentity([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Cannot hash missing test input: $path" }
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Invoke-Child([string[]]$ChildArguments) {
    $previousErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $powerShellExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass @ChildArguments 2>&1 | Out-String
        $exitCode = [int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorAction
    }
    return [pscustomobject]@{ code = $exitCode; output = [string]$output }
}
function Save-Text([string]$path,[string]$value) {
    [IO.File]::WriteAllText($path,$value,[Text.UTF8Encoding]::new($false))
}
function Make-Record([string]$root,[string]$name,[byte[]]$bytes) {
    $path = Join-Path $root $name
    $parent = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllBytes($path,$bytes)
    return [pscustomobject]@{ path=$name; size_bytes=$bytes.Length; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Save-Manifest([string]$path,[object[]]$members) {
    $m = [pscustomobject]@{ schema='sharnou-runtime-package/1'; members=@($members) }
    Save-Text $path ($m | ConvertTo-Json -Depth 8)
}
function Size-Test([string]$manifest,[string]$root,[long]$limit,[string]$report='',[int]$maximumMembers=100000) {
    $arguments = @('-File',$sizeGuard,'-ManifestPath',$manifest,'-PackageRoot',$root,'-LimitBytes',[string]$limit,'-MaximumMembers',[string]$maximumMembers)
    if (-not [string]::IsNullOrWhiteSpace($report)) { $arguments += @('-ReportPath',$report) }
    return Invoke-Child $arguments
}
function Policy-Test([string]$root) {
    return Invoke-Child @('-File',$policyGuard,'-Root',$root,'-RulesPath',$policyRules)
}
function Asset-Test([string]$mode,[string]$path,[long]$maxOutputBytes = 536870912,[switch]$force) {
    $arguments = @('-File',$assetPack,'-Mode',$mode,'-Path',$path)
    if ($mode -eq 'decompress') { $arguments += @('-MaxOutputBytes',[string]$maxOutputBytes) }
    if ($force.IsPresent) { $arguments += '-Force' }
    return Invoke-Child $arguments
}
function PackageManifest-Test([string]$root,[string]$manifest,[string]$report,[long]$limit,[int]$maximumMembers=100000,[switch]$force) {
    $arguments = @(
        '-File',$packageManifestGenerator,
        '-PackageRoot',$root,
        '-ManifestPath',$manifest,
        '-ReportPath',$report,
        '-LimitBytes',[string]$limit,
        '-MaximumMembers',[string]$maximumMembers
    )
    if ($force.IsPresent) { $arguments += '-Force' }
    return Invoke-Child $arguments
}

$temp = Join-Path $env:TEMP ('Sharnou-PS-' + [Guid]::NewGuid().ToString('N'))
$pkg = Join-Path $temp 'package'
$policy = Join-Path $temp 'policy'
$manifest = Join-Path $temp 'manifest.json'
New-Item -ItemType Directory -Path $pkg,$policy -Force | Out-Null
try {
    Write-Host "HOST_POWERSHELL=$($PSVersionTable.PSVersion)"
    $record = Make-Record $pkg 'SharnouEngine.exe' ([byte[]](1..10))
    Save-Manifest $manifest @($record)
    $sizeReport = Join-Path $temp 'SizeGuardReport.json'
    $r = Size-Test $manifest $pkg 10 $sizeReport
    $parsedSizeReport = if (Test-Path -LiteralPath $sizeReport -PathType Leaf) { Get-Content -LiteralPath $sizeReport -Raw | ConvertFrom-Json } else { $null }
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('SIZE_GUARD_RESULT=PASS') -and $null -ne $parsedSizeReport -and $parsedSizeReport.total_bytes -eq 10 -and $parsedSizeReport.manifest_sha256.Length -eq 64) 'size guard exact-limit package passes and emits hash-bound report' $r.output
    $r = Size-Test $manifest $pkg 11
    Assert-Case ($r.code -eq 0) 'size guard under-limit package passes' $r.output
    $r = Size-Test $manifest $pkg 9
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('exceeds limit')) 'size guard over-limit package fails' $r.output

    # A real package can contain the executable, runtime DLLs and non-executable payloads.
    $multiPackage = Join-Path $temp 'multi-member-package'
    New-Item -ItemType Directory -Path $multiPackage -Force | Out-Null
    $multiRecords = @(
        (Make-Record $multiPackage 'SharnouEngine.exe' ([byte[]](1..10))),
        (Make-Record $multiPackage 'Runtime/SharnouGraphics.dll' ([byte[]](1..23))),
        (Make-Record $multiPackage 'Assets/Characters/hero.bin' ([byte[]](1..31)))
    )
    $multiManifest = Join-Path $temp 'multi-package-manifest.json'
    Save-Manifest $multiManifest $multiRecords
    $multiTotal = ($multiRecords | Measure-Object -Property size_bytes -Sum).Sum
    $multiReport = Join-Path $temp 'MultiPackageReport.json'
    $r = Size-Test $multiManifest $multiPackage $multiTotal $multiReport
    $parsedMulti = if (Test-Path -LiteralPath $multiReport -PathType Leaf) { Get-Content -LiteralPath $multiReport -Raw | ConvertFrom-Json } else { $null }
    Assert-Case ($r.code -eq 0 -and $null -ne $parsedMulti -and $parsedMulti.total_bytes -eq $multiTotal -and $parsedMulti.member_count -eq 3) 'size guard closes and totals EXE, DLL and data members' $r.output

    $r = Size-Test (Join-Path $temp 'absent.json') $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output -match 'manifest is\s+missing') 'missing manifest fails closed' $r.output

    Save-Text $manifest ''
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output -match 'manifest is\s+empty') 'empty manifest fails closed' $r.output
    Save-Text $manifest '{"schema":'
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0) 'malformed manifest fails closed' $r.output
    $duplicateJson = '{"schema":"sharnou-runtime-package/1","schema":"sharnou-runtime-package/1","members":[]}'
    Save-Text $manifest $duplicateJson
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Duplicate JSON object member name')) 'duplicate top-level JSON member rejected' $r.output

    $escapedDuplicateJson = '{"schema":"sharnou-runtime-package/1","members":[],"\u0073chema":"sharnou-runtime-package/1"}'
    Save-Text $manifest $escapedDuplicateJson
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Duplicate JSON object member name')) 'escaped-equivalent JSON member name rejected' $r.output

    $nestedDuplicateJson = '{"schema":"sharnou-runtime-package/1","members":[{"path":"SharnouEngine.exe","path":"SharnouEngine.exe","size_bytes":10,"sha256":"' + $record.sha256 + '"}]}'
    Save-Text $manifest $nestedDuplicateJson
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Duplicate JSON object member name')) 'nested duplicate JSON member rejected' $r.output

    $manifestBody = [Text.UTF8Encoding]::new($false).GetBytes('{"schema":"sharnou-runtime-package/1","members":[]}')
    $bomBytes = [byte[]]@([byte]0xEF,[byte]0xBB,[byte]0xBF) + $manifestBody
    [IO.File]::WriteAllBytes($manifest,$bomBytes)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('without a byte-order mark')) 'UTF-8 BOM is rejected' $r.output

    [IO.File]::WriteAllBytes($manifest,[byte[]]@([byte]0x7B,[byte]0x22,[byte]0x78,[byte]0x22,[byte]0x3A,[byte]0x22,[byte]0xC3,[byte]0x28,[byte]0x22,[byte]0x7D))
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('not valid UTF-8')) 'malformed UTF-8 manifest is rejected' $r.output

    Save-Manifest $manifest @()
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('no members')) 'empty package member list fails closed' $r.output

    Save-Text $manifest ('{"schema":"sharnou-runtime-package/1","members":[]}' + (' ' * 16777217))
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum size')) 'oversized package manifest rejected before parsing' $r.output

    $longPath = ('a' * 1025) + '.bin'
    $longPathMember = [pscustomobject]@{ path=$longPath; size_bytes=1; sha256=('0' * 64) }
    Save-Manifest $manifest @($longPathMember)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum path length')) 'overlong package member path rejected' $r.output

    $deepPath = (@(1..65 | ForEach-Object { 'x' }) -join '/') + '/asset.bin'
    $deepPathMember = [pscustomobject]@{ path=$deepPath; size_bytes=1; sha256=('0' * 64) }
    Save-Manifest $manifest @($deepPathMember)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum segment depth')) 'excessively nested package path rejected' $r.output

    $nestedOpen = '[' * 66
    $nestedClose = ']' * 66
    $deepJson = '{"schema":"sharnou-runtime-package/1","members":[],"extra":' + $nestedOpen + '0' + $nestedClose + '}'
    Save-Text $manifest $deepJson
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('nesting exceeds maximum depth')) 'excessively nested manifest JSON rejected' $r.output

    $manyMembers = @(
        [pscustomobject]@{ path='one.bin'; size_bytes=0; sha256=('0' * 64) },
        [pscustomobject]@{ path='two.bin'; size_bytes=0; sha256=('0' * 64) },
        [pscustomobject]@{ path='three.bin'; size_bytes=0; sha256=('0' * 64) }
    )
    Save-Manifest $manifest $manyMembers
    $r = Size-Test $manifest $pkg 100 '' 2
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum member count 2')) 'manifest member-count limit rejects the first member beyond the configured bound' $r.output

    $bad = [pscustomobject]@{ path='SharnouEngine.exe'; size_bytes=9; sha256=$record.sha256 }
    Save-Manifest $manifest @($bad)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Byte-count mismatch')) 'manifest byte-count mismatch rejected' $r.output
    $bad = [pscustomobject]@{ path='SharnouEngine.exe'; size_bytes=10; sha256=('0' * 64) }
    Save-Manifest $manifest @($bad)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('SHA-256 mismatch')) 'manifest hash mismatch rejected' $r.output

    Save-Manifest $manifest @($record,$record)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output -match 'Duplicate package\s+member') 'duplicate member rejected' $r.output
    $caseVariant = [pscustomobject]@{ path='sharnouengine.exe'; size_bytes=10; sha256=$record.sha256 }
    Save-Manifest $manifest @($record,$caseVariant)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output -match 'Duplicate package\s+member') 'case-insensitive duplicate member rejected' $r.output
    $absolute = [pscustomobject]@{ path='C:/outside.bin'; size_bytes=1; sha256=('0' * 64) }
    Save-Manifest $manifest @($record,$absolute)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('traversal')) 'absolute package path rejected' $r.output
    $reserved = [pscustomobject]@{ path='CON.txt'; size_bytes=1; sha256=('0' * 64) }
    Save-Manifest $manifest @($record,$reserved)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Reserved Windows device name')) 'reserved Windows device paths rejected' $r.output
    $escape = [pscustomobject]@{ path='../outside.bin'; size_bytes=1; sha256=('0' * 64) }
    Save-Manifest $manifest @($record,$escape)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('traversal')) 'traversal path rejected' $r.output

    $other = Make-Record $pkg 'other.dll' ([byte[]](1,2))
    Save-Manifest $manifest @($record)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output -match 'Unmanifested package\s+file') 'unmanifested package file rejected' $r.output
    Remove-Item -LiteralPath (Join-Path $pkg 'other.dll') -Force

    $other = Make-Record $pkg 'Other.dll' ([byte[]](1,2))
    Save-Manifest $manifest @($other)
    $r = Size-Test $manifest $pkg 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('SharnouEngine.exe')) 'required Engine executable enforced' $r.output

    # Policy positive fixture: valid assets, a documentary comment and an ignored legacy directory.
    New-Item -ItemType Directory -Path (Join-Path $policy 'src'),(Join-Path $policy 'assets\textures'),(Join-Path $policy 'assets\models'),(Join-Path $policy 'legacy') -Force | Out-Null
    Save-Text (Join-Path $policy 'src\comment.ps1') ("# cmake.exe --build ." + [Environment]::NewLine + "Write-Output 'clean'" + [Environment]::NewLine)
    Save-Text (Join-Path $policy 'README.md') 'Documentary mention of rejected tool names.'
    [IO.File]::WriteAllBytes((Join-Path $policy 'assets\textures\hero.ktx2'),[byte[]](0,1))
    [IO.File]::WriteAllBytes((Join-Path $policy 'assets\textures\ui.avif'),[byte[]](0,1))
    [IO.File]::WriteAllBytes((Join-Path $policy 'assets\models\hero.glb'),[byte[]](0,1))
    Save-Text (Join-Path $policy 'legacy\CMakeLists.txt') 'ignored legacy file'
    $r = Policy-Test $policy
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('SHARNOU_POLICY_RESULT=PASS')) 'policy clean fixture and comments pass' $r.output

    Save-Text (Join-Path $policy 'src\bad.ps1') 'cmake.exe --build .'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('FORBIDDEN_ACTIVE_INVOCATION')) 'active forbidden command rejected' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'src\bad.ps1') -Force

    Save-Text (Join-Path $policy 'src\inline.ps1') "Write-Output 'ready'; cmake.exe --build ."
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('direct-command:cmake.exe')) 'PowerShell AST detects chained command invocation' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'src\inline.ps1') -Force

    Save-Text (Join-Path $policy 'src\pipeline.ps1') 'Get-Location | cmake.exe --build .'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('direct-command:cmake.exe')) 'PowerShell AST detects pipeline command invocation' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'src\pipeline.ps1') -Force

    Save-Text (Join-Path $policy 'src\literal.ps1') "Write-Output 'cmake.exe is mentioned as a literal, not executed'"
    $r = Policy-Test $policy
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('SHARNOU_POLICY_RESULT=PASS')) 'PowerShell AST does not flag tool names inside ordinary string arguments' $r.output

    Save-Text (Join-Path $policy 'chained.yml') 'run: echo ready && cmake.exe --build .'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('chained-command')) 'workflow validator detects chained shell tool invocation' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'chained.yml') -Force

    Save-Text (Join-Path $policy 'chained.cmd') 'echo ready & cmake.exe --build .'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('chained-command')) 'batch validator detects chained shell tool invocation' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'chained.cmd') -Force

    Save-Text (Join-Path $policy 'src\start-process.ps1') 'Start-Process -FilePath "cmake.exe" -ArgumentList "--build ."'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('FORBIDDEN_ACTIVE_INVOCATION')) 'policy validator rejects Start-Process tool bootstrap' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'src\start-process.ps1') -Force

    Save-Text (Join-Path $policy 'workflow.yml') 'run: cmake.exe --build .'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('FORBIDDEN_ACTIVE_INVOCATION')) 'policy validator rejects inline workflow run command' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'workflow.yml') -Force

    Save-Text (Join-Path $policy 'src\launcher.cpp') 'int main() { system("msbuild.exe /build"); }'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('native-process-launch')) 'policy validator rejects native process-launch of prohibited build tool' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'src\launcher.cpp') -Force

    Save-Text (Join-Path $policy 'CMakeLists.txt') 'forbidden build file'
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('FORBIDDEN_BUILD_FILE')) 'forbidden build file rejected' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'CMakeLists.txt') -Force

    [IO.File]::WriteAllBytes((Join-Path $policy 'assets\textures\bad.png'),[byte[]](0,1))
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('REJECTED_TEXTURE_FORMAT')) 'noncanonical runtime texture rejected' $r.output
    Remove-Item -LiteralPath (Join-Path $policy 'assets\textures\bad.png') -Force

    [IO.File]::WriteAllBytes((Join-Path $policy 'assets\models\bad.fbx'),[byte[]](0,1))
    $r = Policy-Test $policy
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('REJECTED_RUNTIME_MODEL_FORMAT')) 'noncanonical runtime model rejected' $r.output


    # The .gltfz helper is a bounded transport codec, never a runtime asset format.
    $scene = Join-Path $temp 'scene-authoring.gltf'
    $sceneBytes = [Text.UTF8Encoding]::new($false).GetBytes('{"asset":{"version":"2.0"}}')
    [IO.File]::WriteAllBytes($scene,$sceneBytes)
    $r = Asset-Test 'compress' $scene
    $compressed = $scene + 'z'
    Assert-Case ($r.code -eq 0 -and (Test-Path -LiteralPath $compressed) -and $r.output.Contains('TRANSPORT_ONLY_NOT_RUNTIME')) 'glTF gzip compression labels output as transport-only' $r.output

    $roundTripGzip = Join-Path $temp 'roundtrip.gltfz'
    Copy-Item -LiteralPath $compressed -Destination $roundTripGzip
    $r = Asset-Test 'decompress' $roundTripGzip
    $roundTrip = Join-Path $temp 'roundtrip.gltf'
    $sameBytes = $false
    if (Test-Path -LiteralPath $roundTrip) {
        $sameBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($roundTrip)) -ceq [Convert]::ToBase64String($sceneBytes)
    }
    Assert-Case ($r.code -eq 0 -and $sameBytes) 'glTF gzip round trip preserves exact bytes' $r.output

    $r = Asset-Test 'decompress' $roundTripGzip
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Output already exists')) 'asset helper refuses overwrite without Force' $r.output
    $r = Asset-Test 'decompress' $roundTripGzip 536870912 -force
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('ASSET_PACK_RESULT=PASS')) 'asset helper replaces output only with explicit Force' $r.output

    $missingAsset = Asset-Test 'compress' (Join-Path $temp 'missing.gltf')
    Assert-Case ($missingAsset.code -ne 0) 'asset helper rejects missing input' $missingAsset.output
    $wrongExtension = Join-Path $temp 'wrong.txt'
    Save-Text $wrongExtension 'not a glTF file'
    $r = Asset-Test 'compress' $wrongExtension
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('must be .gltf')) 'asset helper rejects incorrect input extension' $r.output

    $corruptGzip = Join-Path $temp 'corrupt.gltfz'
    [IO.File]::WriteAllBytes($corruptGzip,[byte[]](1,2,3,4,5,6))
    $r = Asset-Test 'decompress' $corruptGzip
    Assert-Case ($r.code -ne 0 -and -not (Test-Path -LiteralPath (Join-Path $temp 'corrupt.gltf'))) 'asset helper rejects corrupt gzip without partial output' $r.output

    $bombGzip = Join-Path $temp 'bounded.gltfz'
    $bombStream = [IO.File]::Create($bombGzip)
    $bombCodec = [IO.Compression.GZipStream]::new($bombStream,[IO.Compression.CompressionLevel]::Optimal)
    $bombBytes = New-Object byte[] 10000
    $bombCodec.Write($bombBytes,0,$bombBytes.Length)
    $bombCodec.Dispose()
    $bombStream.Dispose()
    $r = Asset-Test 'decompress' $bombGzip 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('MaxOutputBytes') -and -not (Test-Path -LiteralPath (Join-Path $temp 'bounded.gltf'))) 'asset helper enforces decompression size bound and removes partial output' $r.output

    $temporaryOutputs = @(Get-ChildItem -LiteralPath $temp -Filter '*.tmp' -File -ErrorAction SilentlyContinue)
    Assert-Case ($temporaryOutputs.Count -eq 0) 'asset helper cleans temporary output after failed operations'

    $r = Policy-Test $repoRoot
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('SHARNOU_POLICY_RESULT=PASS')) 'actual Engine repository policy passes' $r.output

    # These fixtures use tiny placeholder executable bytes. They verify package inventory and integrity only.
    $generatedPackage = Join-Path $temp 'manifest-producer-package'
    $generatedManifest = Join-Path $temp 'generated-runtime-manifest.json'
    $generatedSizeReport = Join-Path $temp 'generated-runtime-size-report.json'
    New-Item -ItemType Directory -Path $generatedPackage -Force | Out-Null
    $generatedRecords = @(
        (Make-Record $generatedPackage 'SharnouEngine.exe' ([byte[]](1..10))),
        (Make-Record $generatedPackage 'Runtime/SharnouGraphics.dll' ([byte[]](1..20))),
        (Make-Record $generatedPackage 'Assets/Characters/hero.bin' ([byte[]](1..5)))
    )
    $generatedTotal = ($generatedRecords | Measure-Object -Property size_bytes -Sum).Sum
    $r = PackageManifest-Test $generatedPackage $generatedManifest $generatedSizeReport $generatedTotal
    $generatedJson = if (Test-Path -LiteralPath $generatedManifest -PathType Leaf) { [IO.File]::ReadAllText($generatedManifest) } else { '' }
    $generatedObject = if (-not [string]::IsNullOrWhiteSpace($generatedJson)) { $generatedJson | ConvertFrom-Json } else { $null }
    $generatedReport = if (Test-Path -LiteralPath $generatedSizeReport -PathType Leaf) { Get-Content -LiteralPath $generatedSizeReport -Raw | ConvertFrom-Json } else { $null }
    $manifestBytes = if (Test-Path -LiteralPath $generatedManifest -PathType Leaf) { [IO.File]::ReadAllBytes($generatedManifest) } else { [byte[]]@() }
    $manifestHasBom = $manifestBytes.Length -ge 3 -and $manifestBytes[0] -eq 0xEF -and $manifestBytes[1] -eq 0xBB -and $manifestBytes[2] -eq 0xBF
    $manifestHasCr = $manifestBytes -contains [byte]13
    $manifestHasOneFinalLf = $manifestBytes.Length -gt 0 -and $manifestBytes[$manifestBytes.Length - 1] -eq [byte]10 -and
        ($manifestBytes.Length -lt 2 -or $manifestBytes[$manifestBytes.Length - 2] -ne [byte]10)
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('PACKAGE_MANIFEST_RESULT=PASS') -and
        $null -ne $generatedObject -and $generatedObject.schema -ceq 'sharnou-runtime-package/1' -and
        $null -ne $generatedReport -and $generatedReport.total_bytes -eq $generatedTotal -and
        $generatedReport.member_count -eq 3 -and -not $manifestHasBom -and -not $manifestHasCr -and $manifestHasOneFinalLf) 'manifest producer writes strict UTF-8/no-BOM/LF and reconciles size report' $r.output

    $generatedMembers = @($generatedObject.members)
    $generatedOrder = @($generatedMembers | ForEach-Object { [string]$_.path })
    $expectedOrder = @('Assets/Characters/hero.bin','Runtime/SharnouGraphics.dll','SharnouEngine.exe')
    $pathsSorted = (($generatedOrder -join '|') -ceq ($expectedOrder -join '|'))
    Assert-Case ($pathsSorted -and $generatedMembers.Count -eq 3) 'manifest producer emits deterministic path order' ($generatedOrder -join '|')

    $manifestHashBeforeRepeat = (Get-FileHash -LiteralPath $generatedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    $r = PackageManifest-Test $generatedPackage $generatedManifest $generatedSizeReport $generatedTotal
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('pass -Force')) 'manifest producer refuses overwrite without Force' $r.output
    $manifestHashAfterRefusal = (Get-FileHash -LiteralPath $generatedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Case ($manifestHashAfterRefusal -ceq $manifestHashBeforeRepeat) 'refused manifest overwrite preserves original bytes'

    $r = PackageManifest-Test $generatedPackage $generatedManifest $generatedSizeReport $generatedTotal 100000 -force
    $manifestHashAfterForce = (Get-FileHash -LiteralPath $generatedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('PACKAGE_MANIFEST_RESULT=PASS') -and
        $manifestHashAfterForce -ceq $manifestHashBeforeRepeat) 'manifest Force replacement is byte-deterministic' $r.output

    $missingRoot = PackageManifest-Test (Join-Path $temp 'missing-package-root') (Join-Path $temp 'missing-root-manifest.json') (Join-Path $temp 'missing-root-report.json') 100
    Assert-Case ($missingRoot.code -ne 0 -and $missingRoot.output.Contains('Package root is missing')) 'manifest producer rejects missing package root' $missingRoot.output

    $noExePackage = Join-Path $temp 'package-without-engine-exe'
    New-Item -ItemType Directory -Path $noExePackage -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $noExePackage 'readme.txt'),[byte[]](1,2,3))
    $r = PackageManifest-Test $noExePackage (Join-Path $temp 'no-exe-manifest.json') (Join-Path $temp 'no-exe-report.json') 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('root-level SharnouEngine.exe')) 'manifest producer requires root-level SharnouEngine.exe' $r.output

    $nestedExePackage = Join-Path $temp 'package-with-nested-engine-exe'
    New-Item -ItemType Directory -Path (Join-Path $nestedExePackage 'Runtime') -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $nestedExePackage 'Runtime\SharnouEngine.exe'),[byte[]](1,2,3))
    $r = PackageManifest-Test $nestedExePackage (Join-Path $temp 'nested-exe-manifest.json') (Join-Path $temp 'nested-exe-report.json') 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('root-level SharnouEngine.exe')) 'manifest producer rejects nested executable as package root entry' $r.output

    $r = PackageManifest-Test $generatedPackage (Join-Path $generatedPackage 'manifest.json') (Join-Path $temp 'inside-manifest-report.json') 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Manifest path must be outside')) 'manifest producer rejects manifest path inside package' $r.output

    $r = PackageManifest-Test $generatedPackage (Join-Path $temp 'outside-report-check.json') (Join-Path $generatedPackage 'report.json') 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Report path must be outside')) 'manifest producer rejects report path inside package' $r.output

    $sameOutputPath = Join-Path $temp 'same-output.json'
    $r = PackageManifest-Test $generatedPackage $sameOutputPath $sameOutputPath 100
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('different files')) 'manifest producer rejects manifest/report output collision' $r.output

    $r = PackageManifest-Test $generatedPackage (Join-Path $temp 'over-limit-manifest.json') (Join-Path $temp 'over-limit-report.json') ($generatedTotal - 1)
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('35 bytes')) 'manifest producer propagates independent size-guard rejection' $r.output

    $r = PackageManifest-Test $generatedPackage (Join-Path $temp 'member-limit-manifest.json') (Join-Path $temp 'member-limit-report.json') 100 2
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('Package inventory exceeds')) 'manifest producer enforces bounded filesystem entry count' $r.output

    $lockedPackage = Join-Path $temp 'package-with-locked-file'
    New-Item -ItemType Directory -Path $lockedPackage -Force | Out-Null
    $lockedExe = Join-Path $lockedPackage 'SharnouEngine.exe'
    [IO.File]::WriteAllBytes($lockedExe,[byte[]](1,2,3,4))
    $lockedStream = [IO.File]::Open($lockedExe,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $r = PackageManifest-Test $lockedPackage (Join-Path $temp 'locked-manifest.json') (Join-Path $temp 'locked-report.json') 100
    }
    finally {
        $lockedStream.Dispose()
    }
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('PACKAGE_MANIFEST_ERROR=') -and $r.output.Contains('another process')) 'manifest producer fails closed on a locked package member' $r.output

    $junctionTarget = Join-Path $temp 'junction-target'
    $junctionPackage = Join-Path $temp 'package-with-junction'
    $junctionPath = Join-Path $junctionPackage 'LinkedAssets'
    New-Item -ItemType Directory -Path $junctionTarget,$junctionPackage -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $junctionPackage 'SharnouEngine.exe'),[byte[]](1,2,3,4))
    $mklinkCommand = 'mklink /J "{0}" "{1}"' -f $junctionPath,$junctionTarget
    $mklinkOutput = & $env:ComSpec /c $mklinkCommand 2>&1 | Out-String
    $mklinkExitCode = [int]$LASTEXITCODE
    if ($mklinkExitCode -eq 0 -and (Test-Path -LiteralPath $junctionPath)) {
        try {
            $r = PackageManifest-Test $junctionPackage (Join-Path $temp 'junction-manifest.json') (Join-Path $temp 'junction-report.json') 100
            Assert-Case ($r.code -ne 0 -and $r.output.Contains('reparse point')) 'manifest producer rejects a directory junction in the package' $r.output
        }
        finally {
            & $env:ComSpec /c ('rmdir "{0}"' -f $junctionPath) 2>&1 | Out-Null
        }
    }
    else {
        Assert-Case $false 'Windows runner permits creation of a directory-junction security fixture' ([string]$mklinkOutput)
    }

    $outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
    $report = [pscustomobject]@{
        schema='sharnou-powershell-regression/2'
        outcome=$outcome
        passed=$script:passed
        failed=$script:failed
        total=($script:passed + $script:failed)
        powershell=[string]$PSVersionTable.PSVersion
        os=[Environment]::OSVersion.VersionString
        runner_os=[string]$env:RUNNER_OS
        runner_arch=[string]$env:RUNNER_ARCH
        source_commit=[string]$env:GITHUB_SHA
        source_ref=[string]$env:GITHUB_REF
        workflow_run_id=[string]$env:GITHUB_RUN_ID
        input_sha256=[pscustomobject]@{
            size_guard=(Get-FileIdentity $sizeGuard)
            policy_guard=(Get-FileIdentity $policyGuard)
            policy_rules=(Get-FileIdentity $policyRules)
            asset_pack=(Get-FileIdentity $assetPack)
            package_manifest_generator=(Get-FileIdentity $packageManifestGenerator)
            package_manifest_schema=(Get-FileIdentity $packageManifestSchema)
            regression_tests=(Get-FileIdentity $PSCommandPath)
        }
        cases=@($script:cases.ToArray())
    }
    $reportFullPath = [IO.Path]::GetFullPath($ReportPath)
    $reportParent = Split-Path -Parent $reportFullPath
    if (-not (Test-Path -LiteralPath $reportParent -PathType Container)) { New-Item -ItemType Directory -Path $reportParent -Force | Out-Null }
    Save-Text $reportFullPath ($report | ConvertTo-Json -Depth 5)
    Write-Host ($report | ConvertTo-Json -Depth 5)
    Write-Host "POWERSHELL_REGRESSION_RESULT=$($report.outcome)"
    if ($script:failed -ne 0) { exit 1 }
    exit 0
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
