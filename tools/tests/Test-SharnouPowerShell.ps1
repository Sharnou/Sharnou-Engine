[CmdletBinding()]
param([string] $ReportPath = (Join-Path $PSScriptRoot '..\..\Build\Evidence\PowerShellRegression.json'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$sizeGuard = Join-Path $repoRoot 'tools\size_guard.ps1'
$policyGuard = Join-Path $repoRoot 'tools\sharnou-policy.ps1'
$policyRules = Join-Path $repoRoot 'tools\sharnou-policy.rules.json'
$assetPack = Join-Path $repoRoot 'tools\sharnou-gltf-pack.ps1'
$manifestWriter = Join-Path $repoRoot 'tools\New-SharnouRuntimePackageManifest.ps1'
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
function Size-Test([string]$manifest,[string]$root,[long]$limit,[string]$report='',[int]$maxManifestMembers=100000) {
    $arguments = @('-File',$sizeGuard,'-ManifestPath',$manifest,'-PackageRoot',$root,'-LimitBytes',[string]$limit,'-MaxManifestMembers',[string]$maxManifestMembers)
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
function Manifest-Write-Test([string]$root,[string]$manifest,[long]$limit = 1073741824,[switch]$force,[int]$maximumMembers = 100000) {
    $arguments = @('-File',$manifestWriter,'-PackageRoot',$root,'-ManifestPath',$manifest,'-LimitBytes',[string]$limit,'-MaximumMembers',[string]$maximumMembers)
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
    $manifestHashBeforeAliasAttempt = Get-FileIdentity $manifest
    $r = Size-Test $manifest $pkg 10 $manifest
    $manifestHashAfterAliasAttempt = Get-FileIdentity $manifest
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('must differ') -and $manifestHashAfterAliasAttempt -ceq $manifestHashBeforeAliasAttempt) 'size report cannot overwrite its source manifest' $r.output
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

    Save-Manifest $manifest @($record,$record)
    $r = Size-Test $manifest $pkg 100 '' 1
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum member count 1')) 'configured stricter manifest member ceiling is enforced' $r.output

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

    # The package manifest producer inventories an existing staging tree; it does not build or qualify the Engine executable.
    $producerPackage = Join-Path $temp 'manifest-producer-package'
    New-Item -ItemType Directory -Path $producerPackage -Force | Out-Null
    $null = Make-Record $producerPackage 'SharnouEngine.exe' ([byte[]](1..16))
    $null = Make-Record $producerPackage 'Runtime/Graphics.dll' ([byte[]](1..23))
    $null = Make-Record $producerPackage 'Assets/World/region.bin' ([byte[]](1..31))
    $producedManifest = Join-Path $temp 'ProducedPackageManifest.json'
    $r = Manifest-Write-Test $producerPackage $producedManifest 70
    $producedObject = if (Test-Path -LiteralPath $producedManifest -PathType Leaf) { Get-Content -LiteralPath $producedManifest -Raw | ConvertFrom-Json } else { $null }
    $producedPaths = if ($null -ne $producedObject) { @($producedObject.members | ForEach-Object { [string]$_.path }) } else { @() }
    $ordinalPaths = [string[]]$producedPaths.Clone()
    [Array]::Sort($ordinalPaths,[StringComparer]::Ordinal)
    $producerShaFirst = if (Test-Path -LiteralPath $producedManifest -PathType Leaf) { Get-FileIdentity $producedManifest } else { '' }
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('PACKAGE_MANIFEST_RESULT=PASS') -and $null -ne $producedObject -and $producedObject.schema -ceq 'sharnou-runtime-package/1' -and @($producedObject.members).Count -eq 3 -and (($producedPaths -join '|') -ceq ($ordinalPaths -join '|'))) 'manifest producer emits complete ordinal-sorted package inventory' $r.output

    $r = Size-Test $producedManifest $producerPackage 70
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('SIZE_GUARD_RESULT=PASS')) 'manifest producer output is accepted by independent size guard' $r.output

    $r = Manifest-Write-Test $producerPackage $producedManifest 70
    $producerShaAfterNoForce = if (Test-Path -LiteralPath $producedManifest -PathType Leaf) { Get-FileIdentity $producedManifest } else { '' }
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('specify -Force') -and $producerShaAfterNoForce -ceq $producerShaFirst) 'manifest producer refuses implicit replacement and preserves existing manifest' $r.output

    $r = Manifest-Write-Test $producerPackage $producedManifest 70 -force
    $producerShaAfterForce = if (Test-Path -LiteralPath $producedManifest -PathType Leaf) { Get-FileIdentity $producedManifest } else { '' }
    Assert-Case ($r.code -eq 0 -and $r.output.Contains('PACKAGE_MANIFEST_RESULT=PASS') -and $producerShaAfterForce -ceq $producerShaFirst) 'manifest producer creates byte-identical output for an unchanged staging tree' $r.output

    $null = Make-Record $producerPackage 'Assets/World/extra.bin' ([byte[]](90,91,92))
    $r = Manifest-Write-Test $producerPackage $producedManifest 100 -force
    $updatedObject = if (Test-Path -LiteralPath $producedManifest -PathType Leaf) { Get-Content -LiteralPath $producedManifest -Raw | ConvertFrom-Json } else { $null }
    Assert-Case ($r.code -eq 0 -and @($updatedObject.members).Count -eq 4 -and @($updatedObject.members | Where-Object { $_.path -ceq 'Assets/World/extra.bin' }).Count -eq 1) 'manifest producer updates exact membership after staging content changes' $r.output

    $missingExePackage = Join-Path $temp 'manifest-missing-exe'
    New-Item -ItemType Directory -Path $missingExePackage -Force | Out-Null
    $null = Make-Record $missingExePackage 'Runtime/Graphics.dll' ([byte[]](1,2,3))
    $missingExeManifest = Join-Path $temp 'MissingEnginePackageManifest.json'
    $r = Manifest-Write-Test $missingExePackage $missingExeManifest
    Assert-Case ($r.code -ne 0 -and $r.output -match 'exactly one\s+SharnouEngine\.exe' -and -not (Test-Path -LiteralPath $missingExeManifest)) 'manifest producer refuses a staged package without root Engine executable' $r.output

    $insideManifest = Join-Path $producerPackage 'PackageManifest.json'
    $r = Manifest-Write-Test $producerPackage $insideManifest
    Assert-Case ($r.code -ne 0 -and $r.output -match 'outside\s+the package root' -and -not (Test-Path -LiteralPath $insideManifest)) 'manifest producer refuses to place its manifest inside the package' $r.output

    $tooSmallManifest = Join-Path $temp 'TooSmallPackageManifest.json'
    $r = Manifest-Write-Test $producerPackage $tooSmallManifest 1
    Assert-Case ($r.code -ne 0 -and ($r.output.Contains('exceeds limit') -or $r.output.Contains('configured size limit')) -and -not (Test-Path -LiteralPath $tooSmallManifest)) 'manifest producer does not publish a package exceeding the size limit' $r.output

    $boundedPackage = Join-Path $temp 'manifest-bounded-inventory'
    New-Item -ItemType Directory -Path $boundedPackage -Force | Out-Null
    $null = Make-Record $boundedPackage 'SharnouEngine.exe' ([byte[]](1,2))
    $null = Make-Record $boundedPackage 'one.bin' ([byte[]](3,4))
    $null = Make-Record $boundedPackage 'two.bin' ([byte[]](5,6))
    $boundedManifest = Join-Path $temp 'BoundedInventoryManifest.json'
    $r = Manifest-Write-Test $boundedPackage $boundedManifest 100 -maximumMembers 2
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('maximum entry count 2') -and -not (Test-Path -LiteralPath $boundedManifest)) 'manifest producer enforces filesystem inventory bounds' $r.output

    $lockedPackage = Join-Path $temp 'manifest-locked-package'
    New-Item -ItemType Directory -Path $lockedPackage -Force | Out-Null
    $lockedExe = Join-Path $lockedPackage 'SharnouEngine.exe'
    [IO.File]::WriteAllBytes($lockedExe,[byte[]](1..32))
    $lockedStream = [IO.File]::Open($lockedExe,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $lockedManifest = Join-Path $temp 'LockedPackageManifest.json'
    try {
        $r = Manifest-Write-Test $lockedPackage $lockedManifest
    }
    finally {
        $lockedStream.Dispose()
    }
    Assert-Case ($r.code -ne 0 -and -not (Test-Path -LiteralPath $lockedManifest)) 'manifest producer fails closed when a package file is locked against read access' $r.output

    $junctionPackage = Join-Path $temp 'manifest-reparse-package'
    $junctionTarget = Join-Path $temp 'manifest-reparse-target'
    New-Item -ItemType Directory -Path $junctionPackage,$junctionTarget -Force | Out-Null
    $null = Make-Record $junctionPackage 'SharnouEngine.exe' ([byte[]](1,2,3))
    $junctionPath = Join-Path $junctionPackage 'ExternalDirectory'
    New-Item -ItemType Junction -Path $junctionPath -Target $junctionTarget -ErrorAction Stop | Out-Null
    $junctionManifest = Join-Path $temp 'JunctionPackageManifest.json'
    $r = Manifest-Write-Test $junctionPackage $junctionManifest
    Assert-Case ($r.code -ne 0 -and $r.output.Contains('reparse point') -and -not (Test-Path -LiteralPath $junctionManifest)) 'manifest producer rejects directory reparse points before publication' $r.output
    Remove-Item -LiteralPath $junctionPath -Force -ErrorAction SilentlyContinue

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

    $outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
    $report = [pscustomobject]@{
        schema='sharnou-powershell-regression/3'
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
            package_manifest_writer=(Get-FileIdentity $manifestWriter)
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
