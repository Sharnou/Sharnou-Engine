[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$lockPath = Join-Path $PSScriptRoot 'compiler.lock.json'
$verifierPath = Join-Path $PSScriptRoot 'vendor\Tools\SharnouPEVerify.ps1'
$enginePath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
$verificationPath = Join-Path $repo 'Build\Runtime\SharnouEngine.Verify.exe'
$evidenceRoot = Join-Path $repo 'Build\Evidence'
$reportPath = Join-Path $evidenceRoot 'PeImportProfileTests.json'

foreach ($required in @($lockPath, $verifierPath, $enginePath, $verificationPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required PE import-profile test input is missing: $required"
    }
}

$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json
if ([string]$lock.pe_import_profile.schema -cne 'sharnou-pe-import-profile/1') {
    throw 'Compiler lock does not contain the expected PE import profile.'
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-pe-profile-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function Record-Result {
    param([string]$Name, [bool]$Success, [string]$Detail = '')
    if ($Success) {
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name;outcome='PASS'})
        Write-Host "PASS: $Name" -ForegroundColor Green
    } else {
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name;outcome='FAIL';detail=$Detail})
        Write-Host "FAIL: $Name - $Detail" -ForegroundColor Red
    }
}

function Invoke-ExpectedPass {
    param([string]$Name, [string]$BinaryPath)
    $success = $false
    $detail = ''
    try {
        $output = & $script:verifierPath -Path $BinaryPath -ImportProfilePath $script:lockPath *>&1 | Out-String
        if ($output -notmatch 'PE verifier:\s*PASS') {
            throw "PE verifier did not emit PASS. Output: $output"
        }
        $success = $true
    } catch {
        $detail = [string]$_.Exception.Message
    }
    Record-Result -Name $Name -Success $success -Detail $detail
}

function Invoke-ExpectedReject {
    param(
        [string]$Name,
        [string]$BinaryPath,
        [string]$ProfilePath,
        [string]$ExpectedError
    )
    $rejected = $false
    $detail = ''
    try {
        $null = & $script:verifierPath -Path $BinaryPath -ImportProfilePath $ProfilePath *>&1
    } catch {
        $detail = [string]$_.Exception.Message
        if ($detail.IndexOf($ExpectedError, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $rejected = $true
        } else {
            $detail = "Unexpected verifier failure. Expected marker '$ExpectedError'; actual: $detail"
        }
    }
    if (-not $rejected -and [string]::IsNullOrWhiteSpace($detail)) {
        $detail = 'Verifier returned normally for a deliberately mismatched import profile.'
    }
    Record-Result -Name $Name -Success $rejected -Detail $detail
}

function Write-LockFixture {
    param([object]$Document, [string]$Name)
    $path = Join-Path $script:tempRoot $Name
    $json = $Document | ConvertTo-Json -Depth 64
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Read-PeU16 {
    param([byte[]]$Bytes, [int]$Offset)
    return [System.BitConverter]::ToUInt16($Bytes, $Offset)
}

function Read-PeU32 {
    param([byte[]]$Bytes, [int]$Offset)
    return [System.BitConverter]::ToUInt32($Bytes, $Offset)
}

function Read-PeU64 {
    param([byte[]]$Bytes, [int]$Offset)
    return [System.BitConverter]::ToUInt64($Bytes, $Offset)
}

function Write-PeU32 {
    param([byte[]]$Bytes, [int]$Offset, [uint32]$Value)
    [byte[]]$encoded = [System.BitConverter]::GetBytes($Value)
    [System.Array]::Copy($encoded, 0, $Bytes, $Offset, 4)
}

function Write-PeU64 {
    param([byte[]]$Bytes, [int]$Offset, [uint64]$Value)
    [byte[]]$encoded = [System.BitConverter]::GetBytes($Value)
    [System.Array]::Copy($encoded, 0, $Bytes, $Offset, 8)
}

function Get-PeLayout {
    param([byte[]]$Bytes)
    $pe = [int](Read-PeU32 -Bytes $Bytes -Offset 0x3C)
    $sectionCount = [int](Read-PeU16 -Bytes $Bytes -Offset ($pe + 6))
    $optionalSize = [int](Read-PeU16 -Bytes $Bytes -Offset ($pe + 20))
    $optional = $pe + 24
    $sectionTable = $optional + $optionalSize
    $sections = [System.Collections.Generic.List[object]]::new()
    for ($index = 0; $index -lt $sectionCount; $index++) {
        $header = $sectionTable + ($index * 40)
        $name = [System.Text.Encoding]::ASCII.GetString($Bytes, $header, 8).Trim([char[]]@(0))
        $sections.Add([pscustomobject]@{
            Name = $name
            VirtualSize = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($header + 8))
            Rva = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($header + 12))
            RawSize = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($header + 16))
            RawPointer = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($header + 20))
        })
    }
    $importRva = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($optional + 120))
    $importSize = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($optional + 124))
    $iatRva = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($optional + 208))
    $iatSize = [uint64](Read-PeU32 -Bytes $Bytes -Offset ($optional + 212))
    return [pscustomobject]@{
        PeOffset = $pe
        OptionalOffset = $optional
        Sections = @($sections.ToArray())
        ImportRva = $importRva
        ImportSize = $importSize
        ImportOffset = Get-PeRvaOffset -Sections $sections.ToArray() -Rva $importRva -Size 20 -FileSize $Bytes.Length
        IatRva = $iatRva
        IatSize = $iatSize
    }
}

function Get-PeRvaOffset {
    param(
        [object[]]$Sections,
        [uint64]$Rva,
        [uint64]$Size,
        [int]$FileSize
    )
    foreach ($section in $Sections) {
        $start = [uint64]$section.Rva
        $span = [uint64]$section.RawSize
        if ($Rva -ge $start -and ($Rva + $Size) -le ($start + $span)) {
            $offset = [uint64]$section.RawPointer + ($Rva - $start)
            if (($offset + $Size) -gt [uint64]$FileSize) { throw 'Fixture RVA resolves outside the file.' }
            return [int]$offset
        }
    }
    throw ('Fixture RVA 0x{0:X8} is not backed by raw section data.' -f $Rva)
}

function Get-PeImportDescriptor {
    param([byte[]]$Bytes, [object]$Layout, [int]$Index)
    $offset = [int]$Layout.ImportOffset + ($Index * 20)
    return [pscustomobject]@{
        Offset = $offset
        OriginalFirstThunk = Read-PeU32 -Bytes $Bytes -Offset $offset
        NameRva = Read-PeU32 -Bytes $Bytes -Offset ($offset + 12)
        FirstThunk = Read-PeU32 -Bytes $Bytes -Offset ($offset + 16)
    }
}

function Get-PeLookupCount {
    param([byte[]]$Bytes, [object]$Layout, [object]$Descriptor)
    $lookupRva = if ($Descriptor.OriginalFirstThunk -ne 0) {
        [uint64]$Descriptor.OriginalFirstThunk
    } else {
        [uint64]$Descriptor.FirstThunk
    }
    $offset = Get-PeRvaOffset -Sections $Layout.Sections -Rva $lookupRva -Size 8 -FileSize $Bytes.Length
    for ($index = 0; $index -lt 128; $index++) {
        $value = Read-PeU64 -Bytes $Bytes -Offset ($offset + ($index * 8))
        if ($value -eq 0) { return $index }
    }
    throw 'Base fixture import lookup table has no terminator.'
}

function New-MutatedPeFixture {
    param(
        [string]$Name,
        [scriptblock]$Mutator,
        [object]$Argument = $null
    )
    [byte[]]$bytes = [System.IO.File]::ReadAllBytes($script:enginePath)
    $layout = Get-PeLayout -Bytes $bytes
    & $Mutator $bytes $layout $Argument
    $path = Join-Path $script:tempRoot ($Name + '.exe')
    [System.IO.File]::WriteAllBytes($path, $bytes)
    return $path
}

function Invoke-ExpectedBinaryReject {
    param([string]$Name, [string]$BinaryPath, [string]$ExpectedError)
    $rejected = $false
    $detail = ''
    try {
        $null = & $script:verifierPath -Path $BinaryPath -ImportProfilePath $script:lockPath *>&1
    } catch {
        $message = [string]$_.Exception.Message
        if ($message.IndexOf($ExpectedError, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $rejected = $true
        } else {
            $detail = "Unexpected verifier error. Expected marker '$ExpectedError'; actual: $message"
        }
    }
    if (-not $rejected -and [string]::IsNullOrWhiteSpace($detail)) {
        $detail = "Verifier accepted malformed PE fixture; expected '$ExpectedError'."
    }
    Record-Result -Name $Name -Success $rejected -Detail $detail
}

try {
    $script:verifierPath = $verifierPath
    $script:lockPath = $lockPath
    $script:tempRoot = $tempRoot

    Invoke-ExpectedPass -Name 'interactive Engine matches exact five-DLL/28-symbol profile' -BinaryPath $enginePath
    Invoke-ExpectedPass -Name 'bounded verification Engine matches exact five-DLL/28-symbol profile' -BinaryPath $verificationPath

    $wrongModuleJson = $lock | ConvertTo-Json -Depth 64
    $wrongModule = $wrongModuleJson | ConvertFrom-Json
    $wrongModule.pe_import_profile.import_modules[0] = 'UNEXPECTED.dll'
    $wrongModulePath = Write-LockFixture -Document $wrongModule -Name 'wrong-module.json'
    Invoke-ExpectedReject -Name 'unexpected DLL profile is rejected' -BinaryPath $enginePath -ProfilePath $wrongModulePath -ExpectedError 'Exact DLL import profile mismatch'

    $wrongApiJson = $lock | ConvertTo-Json -Depth 64
    $wrongApi = $wrongApiJson | ConvertFrom-Json
    $wrongApi.pe_import_profile.import_symbols[0] = 'UnexpectedApi'
    $wrongApiPath = Write-LockFixture -Document $wrongApi -Name 'wrong-api.json'
    Invoke-ExpectedReject -Name 'unexpected API profile is rejected' -BinaryPath $enginePath -ProfilePath $wrongApiPath -ExpectedError 'Exact API import profile mismatch'

    $wrongSchemaJson = $lock | ConvertTo-Json -Depth 64
    $wrongSchema = $wrongSchemaJson | ConvertFrom-Json
    $wrongSchema.pe_import_profile.schema = 'unsupported-import-profile/0'
    $wrongSchemaPath = Write-LockFixture -Document $wrongSchema -Name 'wrong-schema.json'
    Invoke-ExpectedReject -Name 'unsupported import profile schema is rejected' -BinaryPath $enginePath -ProfilePath $wrongSchemaPath -ExpectedError 'Unsupported pinned PE import profile schema'

    $missingDescriptorField = New-MutatedPeFixture -Name 'missing-descriptor-name' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        Write-PeU32 -Bytes $bytes -Offset ($first.Offset + 12) -Value 0
    }
    Invoke-ExpectedBinaryReject -Name 'missing descriptor name field is rejected' -BinaryPath $missingDescriptorField -ExpectedError 'has missing fields'

    $invalidNameRva = New-MutatedPeFixture -Name 'invalid-name-rva' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        Write-PeU32 -Bytes $bytes -Offset ($first.Offset + 12) -Value ([uint32]::MaxValue)
    }
    Invoke-ExpectedBinaryReject -Name 'unmapped DLL name RVA is rejected' -BinaryPath $invalidNameRva -ExpectedError 'RVA 0xFFFFFFFF'

    $nonAsciiDll = New-MutatedPeFixture -Name 'non-ascii-dll-name' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $nameOffset = Get-PeRvaOffset -Sections $layout.Sections -Rva $first.NameRva -Size 1 -FileSize $bytes.Length
        $bytes[$nameOffset] = 0xFF
    }
    Invoke-ExpectedBinaryReject -Name 'non-ASCII DLL import name is rejected' -BinaryPath $nonAsciiDll -ExpectedError 'Import name contains non-ASCII bytes'

    $unterminatedDll = New-MutatedPeFixture -Name 'unterminated-dll-name' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $rdata = $layout.Sections | Where-Object Name -eq '.rdata' | Select-Object -First 1
        if ($null -eq $rdata) { throw 'Fixture PE has no .rdata section.' }
        $start = [int]$rdata.RawPointer
        $end = [int]($rdata.RawPointer + $rdata.RawSize)
        for ($offset = $start; $offset -lt $end; $offset++) { $bytes[$offset] = 0x41 }
        Write-PeU32 -Bytes $bytes -Offset ($first.Offset + 12) -Value ([uint32]$rdata.Rva)
    }
    Invoke-ExpectedBinaryReject -Name 'unterminated DLL import string is rejected' -BinaryPath $unterminatedDll -ExpectedError 'Unterminated import string'

    $truncatedDescriptors = New-MutatedPeFixture -Name 'truncated-descriptor-table' -Mutator {
        param($bytes, $layout)
        Write-PeU32 -Bytes $bytes -Offset ($layout.OptionalOffset + 124) -Value 20
    }
    Invoke-ExpectedBinaryReject -Name 'truncated import descriptor array is rejected' -BinaryPath $truncatedDescriptors -ExpectedError 'Import descriptor array is truncated'

    $unterminatedDescriptors = New-MutatedPeFixture -Name 'unterminated-descriptor-table' -Mutator {
        param($bytes, $layout)
        [System.Array]::Copy($bytes, $layout.ImportOffset, $bytes, ($layout.ImportOffset + [int]$layout.ImportSize - 20), 20)
    }
    Invoke-ExpectedBinaryReject -Name 'missing null import descriptor is rejected' -BinaryPath $unterminatedDescriptors -ExpectedError 'Import descriptor array is truncated'

    $invalidLookupRva = New-MutatedPeFixture -Name 'invalid-lookup-rva' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        Write-PeU32 -Bytes $bytes -Offset $first.Offset -Value ([uint32]::MaxValue)
    }
    Invoke-ExpectedBinaryReject -Name 'unmapped thunk lookup RVA is rejected' -BinaryPath $invalidLookupRva -ExpectedError 'RVA 0xFFFFFFFF'

    $unterminatedThunks = New-MutatedPeFixture -Name 'unterminated-thunk-table' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $lookupOffset = Get-PeRvaOffset -Sections $layout.Sections -Rva $first.OriginalFirstThunk -Size 8 -FileSize $bytes.Length
        $firstImportByNameRva = Read-PeU64 -Bytes $bytes -Offset $lookupOffset
        $rdata = $layout.Sections | Where-Object Name -eq '.rdata' | Select-Object -First 1
        if ($rdata.RawSize -lt (128 * 8)) { throw 'Fixture .rdata section is too small for the unterminated thunk test.' }
        $tableRva = [uint32]$rdata.Rva
        $tableOffset = [int]$rdata.RawPointer
        for ($index = 0; $index -lt 128; $index++) {
            Write-PeU64 -Bytes $bytes -Offset ($tableOffset + ($index * 8)) -Value $firstImportByNameRva
        }
        Write-PeU32 -Bytes $bytes -Offset $first.Offset -Value $tableRva
    }
    Invoke-ExpectedBinaryReject -Name 'lookup table without a null thunk is rejected' -BinaryPath $unterminatedThunks -ExpectedError 'has no null thunk'

    $overlappingIat = New-MutatedPeFixture -Name 'overlapping-iat-ranges' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $second = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 1
        $firstLookupCount = Get-PeLookupCount -Bytes $bytes -Layout $layout -Descriptor $first
        $secondLookupCount = Get-PeLookupCount -Bytes $bytes -Layout $layout -Descriptor $second
        if ($secondLookupCount -ne 1) { throw 'Expected the second baseline descriptor to contain one API for the overlap fixture.' }
        $overlapStart = [uint32]($first.FirstThunk + (($firstLookupCount - 1) * 8))
        Write-PeU32 -Bytes $bytes -Offset ($second.Offset + 16) -Value $overlapStart
    }
    Invoke-ExpectedBinaryReject -Name 'overlapping IAT arrays are rejected' -BinaryPath $overlappingIat -ExpectedError 'IAT arrays overlap'

    $undersizedIatDirectory = New-MutatedPeFixture -Name 'undersized-iat-directory' -Mutator {
        param($bytes, $layout)
        Write-PeU32 -Bytes $bytes -Offset ($layout.OptionalOffset + 212) -Value 8
    }
    Invoke-ExpectedBinaryReject -Name 'IAT range beyond declared directory is rejected' -BinaryPath $undersizedIatDirectory -ExpectedError 'Complete IAT array'

    $nonAsciiApi = New-MutatedPeFixture -Name 'non-ascii-api-name' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $lookupOffset = Get-PeRvaOffset -Sections $layout.Sections -Rva $first.OriginalFirstThunk -Size 8 -FileSize $bytes.Length
        $importByNameRva = Read-PeU64 -Bytes $bytes -Offset $lookupOffset
        $apiNameOffset = (Get-PeRvaOffset -Sections $layout.Sections -Rva $importByNameRva -Size 3 -FileSize $bytes.Length) + 2
        $bytes[$apiNameOffset] = 0x80
    }
    Invoke-ExpectedBinaryReject -Name 'non-ASCII imported API name is rejected' -BinaryPath $nonAsciiApi -ExpectedError 'Import name contains non-ASCII bytes'

    $unterminatedApi = New-MutatedPeFixture -Name 'unterminated-api-name' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $lookupOffset = Get-PeRvaOffset -Sections $layout.Sections -Rva $first.OriginalFirstThunk -Size 8 -FileSize $bytes.Length
        $rdata = $layout.Sections | Where-Object Name -eq '.rdata' | Select-Object -First 1
        if ($null -eq $rdata -or $rdata.RawSize -lt 3) { throw 'Fixture PE has no usable .rdata section.' }
        $start = [int]$rdata.RawPointer
        $end = [int]($rdata.RawPointer + $rdata.RawSize)
        for ($offset = $start; $offset -lt $end; $offset++) { $bytes[$offset] = 0x41 }
        $bytes[$start] = 0
        $bytes[$start + 1] = 0
        Write-PeU64 -Bytes $bytes -Offset $lookupOffset -Value ([uint64]$rdata.Rva)
    }
    Invoke-ExpectedBinaryReject -Name 'unterminated imported API string is rejected' -BinaryPath $unterminatedApi -ExpectedError 'Unterminated import string'

    $reorderedDescriptors = New-MutatedPeFixture -Name 'reordered-import-descriptors' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $second = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 1
        [byte[]]$firstBytes = New-Object byte[] 20
        [byte[]]$secondBytes = New-Object byte[] 20
        [System.Array]::Copy($bytes, $first.Offset, $firstBytes, 0, 20)
        [System.Array]::Copy($bytes, $second.Offset, $secondBytes, 0, 20)
        [System.Array]::Copy($secondBytes, 0, $bytes, $first.Offset, 20)
        [System.Array]::Copy($firstBytes, 0, $bytes, $second.Offset, 20)
    }
    Invoke-ExpectedBinaryReject -Name 'reordered import descriptor rows are rejected' -BinaryPath $reorderedDescriptors -ExpectedError 'Exact import descriptor DLL mismatch at index 0'

    $wrongDescriptorDll = New-MutatedPeFixture -Name 'wrong-descriptor-dll-mapping' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $d3d11 = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 4
        Write-PeU32 -Bytes $bytes -Offset ($first.Offset + 12) -Value ([uint32]$d3d11.NameRva)
    }
    Invoke-ExpectedBinaryReject -Name 'DLL row reassignment with unchanged unique DLL set is rejected' -BinaryPath $wrongDescriptorDll -ExpectedError 'Exact import descriptor DLL mismatch at index 0'

    $reorderedSymbols = New-MutatedPeFixture -Name 'reordered-import-symbols' -Mutator {
        param($bytes, $layout)
        $first = Get-PeImportDescriptor -Bytes $bytes -Layout $layout -Index 0
        $lookupOffset = Get-PeRvaOffset -Sections $layout.Sections -Rva $first.OriginalFirstThunk -Size 16 -FileSize $bytes.Length
        $firstValue = Read-PeU64 -Bytes $bytes -Offset $lookupOffset
        $secondValue = Read-PeU64 -Bytes $bytes -Offset ($lookupOffset + 8)
        Write-PeU64 -Bytes $bytes -Offset $lookupOffset -Value $secondValue
        Write-PeU64 -Bytes $bytes -Offset ($lookupOffset + 8) -Value $firstValue
    }
    Invoke-ExpectedBinaryReject -Name 'reordered imported API symbols within one descriptor are rejected' -BinaryPath $reorderedSymbols -ExpectedError 'Exact import descriptor symbol mismatch at index 0'

    foreach ($directoryCase in @(
        [pscustomobject]@{index=0;name='EXPORT'},
        [pscustomobject]@{index=2;name='RESOURCE'},
        [pscustomobject]@{index=3;name='EXCEPTION'},
        [pscustomobject]@{index=4;name='SECURITY'},
        [pscustomobject]@{index=6;name='DEBUG'},
        [pscustomobject]@{index=9;name='TLS'},
        [pscustomobject]@{index=10;name='LOAD_CONFIG'},
        [pscustomobject]@{index=11;name='BOUND_IMPORT'},
        [pscustomobject]@{index=13;name='DELAY_IMPORT'},
        [pscustomobject]@{index=14;name='CLR'}
    )) {
        $index = [int]$directoryCase.index
        $name = [string]$directoryCase.name
        $directoryFixture = New-MutatedPeFixture -Name ('unexpected-directory-' + $name.ToLowerInvariant()) -Argument $index -Mutator {
            param($bytes, $layout, $directoryIndex)
            $index = [int]$directoryIndex
            $entry = $layout.OptionalOffset + 112 + ($index * 8)
            $directoryRva = if ($index -eq 4) { 0x200 } else { 0x5000 }
            Write-PeU32 -Bytes $bytes -Offset $entry -Value ([uint32]$directoryRva)
            Write-PeU32 -Bytes $bytes -Offset ($entry + 4) -Value ([uint32]8)
        }
        Invoke-ExpectedBinaryReject -Name ("unexpected {0} directory is rejected" -f $name) -BinaryPath $directoryFixture -ExpectedError ("Unsupported PE data directory index {0} ({1}) is present" -f $index, $name)
    }

    $tooFewDirectories = New-MutatedPeFixture -Name 'directory-count-15' -Mutator {
        param($bytes, $layout)
        Write-PeU32 -Bytes $bytes -Offset ($layout.OptionalOffset + 108) -Value ([uint32]15)
    }
    Invoke-ExpectedBinaryReject -Name 'fewer than sixteen data directories are rejected' -BinaryPath $tooFewDirectories -ExpectedError 'PE data-directory count must be exactly 16'

    $tooManyDirectories = New-MutatedPeFixture -Name 'directory-count-17' -Mutator {
        param($bytes, $layout)
        Write-PeU32 -Bytes $bytes -Offset ($layout.OptionalOffset + 108) -Value ([uint32]17)
    }
    Invoke-ExpectedBinaryReject -Name 'more than sixteen data directories are rejected' -BinaryPath $tooManyDirectories -ExpectedError 'PE data-directory count must be exactly 16'

    $report = [pscustomobject]@{
        schema = 'sharnou-pe-import-profile-tests/1'
        sourceSha = [string]$env:GITHUB_SHA
        profileSchema = [string]$lock.pe_import_profile.schema
        expectedDllCount = @($lock.pe_import_profile.import_modules).Count
        expectedApiCount = @($lock.pe_import_profile.import_symbols).Count
        parserFixtureCount = 27
        passed = $passed
        failed = $failed
        total = $passed + $failed
        tests = @($results.ToArray())
    }
    New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
    $reportJson = $report | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($reportPath, $reportJson, [System.Text.UTF8Encoding]::new($false))
    Write-Output $reportJson
    if ($failed -ne 0) { throw "PE import-profile regression tests failed: $failed of $($passed + $failed)." }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
