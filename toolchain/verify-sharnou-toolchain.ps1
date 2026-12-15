[CmdletBinding()]
param(
    [string] $Compiler = '',
    [string] $RepositoryRoot = '',
    [string] $LockPath = '',
    [string] $ReportPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:ExpectedLockSchema = 'sharnou-compiler-distribution-lock/1'
$script:ExpectedDriverContract = 'sharnou-engine-cxx-driver/1'

function Get-FullPath([string]$Path) { return [System.IO.Path]::GetFullPath($Path) }

function Assert-NoReparsePath([string]$Path) {
    $full = Get-FullPath $Path
    $volume = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($volume)) { throw "Path has no filesystem root: $Path" }
    $cursor = $volume
    foreach ($part in ($full.Substring($volume.Length) -split '[\\/]')) {
        if ([string]::IsNullOrEmpty($part)) { continue }
        $cursor = Join-Path $cursor $part
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Reparse-point path component is not allowed: $cursor"
            }
        }
    }
}

function Resolve-LockedMemberPath([string]$Root,[string]$RelativePath) {
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or
        [System.IO.Path]::IsPathRooted($RelativePath) -or
        $RelativePath -match '^[A-Za-z]:' -or
        $RelativePath -match '(^|[\\/])\.\.?([\\/]|$)' -or
        $RelativePath.Contains(':') -or $RelativePath.Contains([string][char]0)) {
        throw "Unsafe compiler distribution member path: '$RelativePath'."
    }
    $rootFull = (Get-FullPath $Root).TrimEnd([char[]]@([char]92,[char]47))
    $memberFull = Get-FullPath (Join-Path $rootFull $RelativePath)
    if (-not $memberFull.StartsWith($rootFull + [System.IO.Path]::DirectorySeparatorChar,[System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Compiler distribution member escaped repository root: '$RelativePath'."
    }
    Assert-NoReparsePath $memberFull
    return $memberFull
}

function Get-ExclusiveFileIdentity([string]$Path) {
    $stream=$null; $sha=$null
    try {
        $stream=[System.IO.File]::Open($Path,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::None)
        $initial=[long]$stream.Length
        $sha=[System.Security.Cryptography.SHA256]::Create()
        $digest=[System.BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
        if ($initial -ne [long]$stream.Length) { throw "Compiler file changed while hashing: $Path" }
        return [pscustomobject]@{size_bytes=$initial;sha256=$digest}
    } finally {
        if ($null -ne $sha) {$sha.Dispose()}
        if ($null -ne $stream) {$stream.Dispose()}
    }
}

function Read-CompilerPeProfile([string]$Path) {
    $bytes=[System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x100 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw 'Locked compiler member is not an MZ PE image.' }
    $pe=[int][System.BitConverter]::ToUInt32($bytes,0x3C)
    if ($pe -lt 0 -or $pe+24 -gt $bytes.Length) { throw 'Compiler PE header offset is outside the file.' }
    if ($bytes[$pe] -ne 0x50 -or $bytes[$pe+1] -ne 0x45 -or $bytes[$pe+2] -ne 0 -or $bytes[$pe+3] -ne 0) { throw 'Compiler PE signature is invalid.' }
    $machine=[System.BitConverter]::ToUInt16($bytes,$pe+4)
    $optionalSize=[System.BitConverter]::ToUInt16($bytes,$pe+20)
    $optional=$pe+24
    if ($optionalSize -lt 70 -or $optional+$optionalSize -gt $bytes.Length) { throw 'Compiler PE optional header is truncated.' }
    return [pscustomobject]@{
        machine=('0x{0:X4}' -f $machine)
        optional_header=('0x{0:X4}' -f [System.BitConverter]::ToUInt16($bytes,$optional))
        subsystem=[int][System.BitConverter]::ToUInt16($bytes,$optional+68)
    }
}

function Write-VerificationReport([string]$Path,[object]$Report) {
    $parent=Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null=New-Item -ItemType Directory -Path $parent -Force
    }
    if (Test-Path -LiteralPath $Path) {
        $item=Get-Item -LiteralPath $Path -Force
        if ($item.PSIsContainer -or (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { throw "Unsafe report destination: $Path" }
    }
    $json=$Report | ConvertTo-Json -Depth 16
    $json=$json.Replace("`r`n","`n").Replace("`r","`n").TrimEnd([char[]]@([char]13,[char]10))+"`n"
    [System.IO.File]::WriteAllText($Path,$json,[System.Text.UTF8Encoding]::new($false))
}

$root=if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) {Get-FullPath (Join-Path $PSScriptRoot '..')} else {Get-FullPath $RepositoryRoot}
$lockFull=if ([string]::IsNullOrWhiteSpace($LockPath)) {Join-Path $PSScriptRoot 'compiler.lock.json'} else {Get-FullPath $LockPath}
$reportFull=if ([string]::IsNullOrWhiteSpace($ReportPath)) {Join-Path $root 'Build\Evidence\CompilerVerification.json'} else {Get-FullPath $ReportPath}
$outcome='REJECTED'; $reasonCode='VERIFICATION_ERROR'; $reason='Compiler verification did not complete.'
$lockHash=$null; $source=$null; $driver=$null; $compilerPath=$null; $identity=$null; $peProfile=$null; $exitCode=1
try {
    Assert-NoReparsePath $root
    Assert-NoReparsePath $lockFull
    if (-not (Test-Path -LiteralPath $lockFull -PathType Leaf)) {
        $outcome='BLOCKED'; $reasonCode='COMPILER_DISTRIBUTION_LOCK_MISSING'
        $reason='No compiler distribution lock exists. A PE machine check cannot qualify a compiler.'; $exitCode=2
    } else {
        $lockHash=(Get-FileHash -LiteralPath $lockFull -Algorithm SHA256).Hash.ToLowerInvariant()
        $lock=[System.IO.File]::ReadAllText($lockFull,[System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ([string]$lock.schema -cne $script:ExpectedLockSchema) { throw "Unsupported compiler lock schema; expected $($script:ExpectedLockSchema)." }
        $source=[pscustomobject]@{
            repository=[string]$lock.source.repository
            commit=[string]$lock.source.commit
            entry_point=[string]$lock.source.entry_point
            entry_point_git_blob_sha1=[string]$lock.source.entry_point_git_blob_sha1
            source_language=[string]$lock.source.source_language
            native_cpp_frontend=[bool]$lock.source.native_cpp_frontend
        }
        $driver=[pscustomobject]@{
            id=[string]$lock.engine_driver_contract.id
            status=[string]$lock.engine_driver_contract.status
            compatibility_gate=[string]$lock.engine_driver_contract.compatibility_gate
            qualification_disposition=[string]$lock.engine_driver_contract.qualification_disposition
        }
        if ([string]$lock.status -cne 'APPROVED_DISTRIBUTION' -or [string]$lock.binary_distribution.status -cne 'APPROVED') {
            $outcome='BLOCKED'; $exitCode=2
            if ([string]$lock.engine_driver_contract.status -cne 'ACCEPTED') {
                $reasonCode='COMPILER_SOURCE_OR_DRIVER_CONTRACT_NOT_QUALIFIED'
                $reason='Pinned compiler source does not have an ACCEPTED Engine driver compatibility disposition. Product compilation is blocked.'
            } else {
                $reasonCode='APPROVED_EXECUTABLE_DISTRIBUTION_ABSENT'
                $reason='Pinned compiler source exists, but no approved standalone compiler executable distribution is pinned.'
            }
        } elseif ([string]$lock.engine_driver_contract.id -cne $script:ExpectedDriverContract -or
                  [string]$lock.engine_driver_contract.status -cne 'ACCEPTED' -or
                  [string]$lock.engine_driver_contract.qualification_disposition -cne 'ACCEPT') {
            $outcome='BLOCKED'; $reasonCode='ENGINE_DRIVER_CONTRACT_NOT_ACCEPTED'
            $reason='Compiler distribution cannot be used by the Engine until its driver compatibility gate is ACCEPTED.'; $exitCode=2
        } else {
            $members=@($lock.binary_distribution.members)
            if ($members.Count -ne 1) { throw 'Approved compiler lock must contain exactly one executable distribution member.' }
            $member=$members[0]
            $compilerPath=Resolve-LockedMemberPath -Root $root -RelativePath ([string]$member.path)
            if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
                $override=Get-FullPath $Compiler
                if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals($override,$compilerPath)) { throw 'Compiler override differs from immutable compiler lock path.' }
            }
            if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) { throw "Pinned compiler executable is missing: $($member.path)" }
            $identity=Get-ExclusiveFileIdentity $compilerPath
            if ($identity.size_bytes -ne [long]$member.size_bytes) { throw 'Compiler executable byte length differs from lock.' }
            if ($identity.sha256 -cne [string]$member.sha256) { throw 'Compiler executable SHA-256 differs from lock.' }
            $peProfile=Read-CompilerPeProfile $compilerPath
            if ($peProfile.machine -cne [string]$member.machine -or
                $peProfile.optional_header -cne [string]$member.optional_header -or
                $peProfile.subsystem -ne [int]$member.subsystem) { throw 'Compiler PE profile differs from lock.' }
            $outcome='PASS'; $reasonCode='APPROVED_COMPILER_IDENTITY_MATCH'
            $reason='Locked compiler bytes, PE profile and accepted Engine driver contract match.'; $exitCode=0
        }
    }
} catch {
    $outcome='REJECTED'; $reasonCode='LOCK_OR_EXECUTABLE_VALIDATION_FAILED'; $reason=$_.Exception.Message; $exitCode=1
}
$report=[pscustomobject]@{
    schema='sharnou-compiler-verification/1'
    outcome=$outcome
    reason_code=$reasonCode
    reason=$reason
    source=$source
    driver_contract=$driver
    lock=[pscustomobject]@{path=$lockFull;sha256=$lockHash}
    compiler=[pscustomobject]@{path=$compilerPath;identity=$identity;pe=$peProfile}
    engine_build_authorized=($outcome -ceq 'PASS')
}
Write-VerificationReport -Path $reportFull -Report $report
Write-Host "COMPILER_VERIFICATION_RESULT=$outcome"
Write-Host "COMPILER_VERIFICATION_REASON=$reasonCode"
Write-Host "COMPILER_VERIFICATION_REPORT=$reportFull"
if ($null -ne $lockHash) {Write-Host "COMPILER_LOCK_SHA256=$lockHash"}
exit $exitCode
