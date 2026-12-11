param(
    [string]$CorpusPath = (Join-Path $PSScriptRoot "REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json"),
    [string]$OutputDirectory = "",
    [string]$ReportPath = ""
)
$ErrorActionPreference = "Stop"

function Convert-HexToBytes([string]$Hex) {
    if (($Hex.Length % 2) -ne 0) { throw "Odd-length hex input." }
    [byte[]]$bytes = [System.Array]::CreateInstance([byte], [int]($Hex.Length / 2))
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    return ,$bytes
}
function Get-Sha256([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant()
    } finally { $sha.Dispose() }
}
function Read-U32([byte[]]$Bytes, [int]$Offset) {
    return [BitConverter]::ToUInt32($Bytes, $Offset)
}
function Expand-ByteEncoding($Encoding) {
    if ($Encoding.kind -eq "hex") {
        [byte[]]$literal = Convert-HexToBytes $Encoding.hex
        return ,$literal
    }
    if ($Encoding.kind -ne "segments") { throw "Unsupported byte encoding kind: $($Encoding.kind)" }
    $stream = New-Object System.IO.MemoryStream
    try {
        foreach ($segment in $Encoding.segments) {
            if ($segment.kind -eq "hex") {
                [byte[]]$part = Convert-HexToBytes $segment.hex
                $stream.Write($part, 0, $part.Length)
            } elseif ($segment.kind -eq "repeat_byte") {
                [int]$count = $segment.count
                [byte]$value = [Convert]::ToByte($segment.byte_hex, 16)
                [byte[]]$part = [System.Array]::CreateInstance([byte], $count)
                if ($value -ne 0) {
                    for ($i = 0; $i -lt $count; $i++) { $part[$i] = $value }
                }
                $stream.Write($part, 0, $part.Length)
            } else { throw "Unsupported segment kind: $($segment.kind)" }
        }
        [byte[]]$expanded = $stream.ToArray()
        return ,$expanded
    } finally { $stream.Dispose() }
}
function Get-RequestLayout([byte[]]$Bytes) {
    [int]$body = $Bytes.Length - 1
    if ($body -gt 1100000) { return "RESOURCE_LIMIT" }
    if ($body -lt 64 -or $Bytes.Length -lt 65) { return "INVALID_REQUEST" }

    $magic = [Text.Encoding]::ASCII.GetString($Bytes, 1, 4)
    $headerBytes = Read-U32 $Bytes 5
    $abi = Read-U32 $Bytes 9
    $flags = Read-U32 $Bytes 13
    $requestBytes = Read-U32 $Bytes 17
    [uint64]$sourceOffset = Read-U32 $Bytes 21
    [uint64]$sourceBytes = Read-U32 $Bytes 25
    [uint64]$tableOffset = Read-U32 $Bytes 29
    [uint64]$count = Read-U32 $Bytes 33
    [uint64]$stride = Read-U32 $Bytes 37

    if ($magic -ne "SHNP" -or $headerBytes -ne 64 -or $abi -ne 65536 -or $flags -ne 0 -or $requestBytes -ne $body) {
        return "INVALID_REQUEST"
    }
    for ($i = 0; $i -lt 6; $i++) {
        if ((Read-U32 $Bytes (41 + 4 * $i)) -ne 0) { return "INVALID_REQUEST" }
    }
    if ($sourceOffset -gt $body) { return "INVALID_REQUEST" }
    if ($count -gt 32 -or $sourceBytes -gt 1048576) { return "RESOURCE_LIMIT" }

    if ($count -eq 0) {
        if ($tableOffset -ne 0 -or $stride -ne 0 -or $sourceOffset -ne 64) { return "INVALID_REQUEST" }
    } else {
        if ($tableOffset -ne 64 -or $stride -ne 16 -or $sourceOffset -ne (64 + 16 * $count)) { return "INVALID_REQUEST" }
    }

    [uint64]$tableEnd = $tableOffset + ($count * $stride)
    [uint64]$sourceEnd = $sourceOffset + $sourceBytes
    if ($tableEnd -gt $body -or $sourceEnd -gt $body -or $tableEnd -lt $tableOffset -or $sourceEnd -lt $sourceOffset) {
        return "INVALID_REQUEST"
    }

    [uint64]$cursor = $sourceEnd
    for ($n = 0; $n -lt [int]$count; $n++) {
        [int]$p = 1 + [int]$tableOffset + (16 * $n)
        [uint64]$nameOffset = Read-U32 $Bytes $p
        [uint64]$nameBytes = Read-U32 $Bytes ($p + 4)
        [uint64]$defOffset = Read-U32 $Bytes ($p + 8)
        [uint64]$defBytes = Read-U32 $Bytes ($p + 12)
        [uint64]$nameEnd = $nameOffset + $nameBytes
        [uint64]$defEnd = $defOffset + $defBytes
        if ($nameEnd -gt 4294967295 -or $defEnd -gt 4294967295 -or $nameEnd -gt $body -or $defEnd -gt $body) {
            return "INVALID_REQUEST"
        }
        if ($nameOffset -ne $cursor -or $defOffset -ne $nameEnd) { return "INVALID_REQUEST" }
        $cursor = $defEnd
    }
    if ($cursor -ne $body) { return "INVALID_REQUEST" }
    return "VALID_CANONICAL"
}

$corpus = Get-Content -LiteralPath $CorpusPath -Raw | ConvertFrom-Json
$corePath = Join-Path $PSScriptRoot "REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json"
$core = Get-Content -LiteralPath $corePath -Raw | ConvertFrom-Json
if ($core.vector_count -ne 69 -or $core.vectors.Count -ne 69) { throw "The existing tagged core must contain exactly 69 vectors." }

$coreIds = @{}
foreach ($vector in $core.vectors) { $coreIds[$vector.id] = $true }
$seen = @{}
$results = New-Object System.Collections.Generic.List[object]
$pass = 0
$resultCodes = @{
    "SHP_SUCCESS" = [uint32]0
    "SHP_RESOURCE_OR_CAPACITY" = [uint32]1
    "SHP_INVALID_REQUEST" = [uint32]2
    "SHN_PP_UNSUPPORTED_DIRECTIVE" = [uint32]4097
    "SHN_PP_CONDITIONAL_STRUCTURE" = [uint32]4098
    "SHN_PP_MACRO_TABLE" = [uint32]4099
    "SHN_PP_ERROR_DIRECTIVE" = [uint32]4100
    "SHN_LEX_INVALID_CHARACTER" = [uint32]8193
    "SHN_LEX_NON_ASCII_SOURCE" = [uint32]8196
}
foreach ($case in $corpus.cases) {
    if ($seen.ContainsKey($case.id)) { throw "Duplicate B3RE ID: $($case.id)" }
    $seen[$case.id] = $true
    if ($coreIds.ContainsKey($case.id)) { throw "B3RE/core ID collision: $($case.id)" }
    if ($case.disposition -ne "CANDIDATE_RETAINED_PENDING_C2" -or $case.freeze_eligible -ne $false) {
        throw "Unexpected freeze/disposition marker: $($case.id)"
    }

    [byte[]]$request = Expand-ByteEncoding $case.request.encoding
    [byte[]]$response = Convert-HexToBytes $case.expected.response.hex
    $requestHash = Get-Sha256 $request
    $responseHash = Get-Sha256 $response
    if ($request.Length -ne $case.request.outer_bytes -or $requestHash -ne $case.request.sha256) { throw "Request length/hash mismatch: $($case.id)" }
    if ($response.Length -ne $case.expected.response.bytes -or $responseHash -ne $case.expected.response.sha256) { throw "Response length/hash mismatch: $($case.id)" }
    if ($request.Length -lt 65 -or $request[0] -ne 0 -or [Text.Encoding]::ASCII.GetString($request, 1, 4) -ne "SHNP") {
        throw "Bad SHNP outer tag: $($case.id)"
    }
    if ((Read-U32 $request 17) -ne ($request.Length - 1) -or (Read-U32 $request 17) -ne $case.request.body_request_bytes) {
        throw "RequestBytes mismatch: $($case.id)"
    }

    $layout = Get-RequestLayout $request
    if ($layout -ne $case.request.structure.classification) { throw "Request layout mismatch: $($case.id): $layout" }

    if ([Text.Encoding]::ASCII.GetString($response, 0, 4) -ne "SHP1" -or (Read-U32 $response 4) -ne 36) {
        throw "Bad SHP1 header: $($case.id)"
    }
    $diagnostic = [pscustomobject]@{
        byte_offset = (Read-U32 $response 12)
        byte_length = (Read-U32 $response 16)
        line = (Read-U32 $response 20)
        column = (Read-U32 $response 24)
    }
    if (-not $resultCodes.ContainsKey([string]$case.expected.result)) { throw "Unknown result label: $($case.id)" }
    if ((Read-U32 $response 8) -ne $case.expected.result_code -or
        (Read-U32 $response 8) -ne $resultCodes[[string]$case.expected.result] -or
        $diagnostic.byte_offset -ne $case.expected.diagnostic.byte_offset -or
        $diagnostic.byte_length -ne $case.expected.diagnostic.byte_length -or
        $diagnostic.line -ne $case.expected.diagnostic.line -or
        $diagnostic.column -ne $case.expected.diagnostic.column -or
        (Read-U32 $response 28) -ne $case.expected.payload_bytes -or
        (Read-U32 $response 32) -ne $case.expected.required_bytes) {
        throw "SHP1 field mismatch: $($case.id)"
    }
    if ($response.Length -ne (36 + (Read-U32 $response 28))) { throw "SHP1 payload length mismatch: $($case.id)" }
    if ((Read-U32 $response 8) -eq 1) {
        if ((Read-U32 $response 32) -ne 0) { throw "Hard resource response must report RequiredBytes=0: $($case.id)" }
    } elseif ($response.Length -ne (Read-U32 $response 32)) {
        throw "SHP1 RequiredBytes does not equal complete response length: $($case.id)"
    }
    if ($case.output_capacity -lt 36 -or $case.output_capacity -lt $response.Length) { throw "Output capacity mismatch: $($case.id)" }

    if ($OutputDirectory) {
        if (-not (Test-Path -LiteralPath $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory | Out-Null }
        [IO.File]::WriteAllBytes((Join-Path $OutputDirectory ($case.id + ".request.bin")), $request)
        [IO.File]::WriteAllBytes((Join-Path $OutputDirectory ($case.id + ".response.bin")), $response)
    }
    $pass++
    $results.Add([pscustomobject]@{
        id = $case.id
        request_bytes = $request.Length
        request_sha256 = $requestHash
        request_layout = $layout
        response_bytes = $response.Length
        response_sha256 = $responseHash
        result = $case.expected.result
        status = "PASS"
    })
}
$expectedIds = 1..28 | ForEach-Object { "B3RE-{0:D3}" -f $_ }
foreach ($expectedId in $expectedIds) { if (-not $seen.ContainsKey($expectedId)) { throw "Missing B3RE case: $expectedId" } }
if ($pass -ne 28 -or $seen.Count -ne 28) { throw "Expected exactly 28 unique B3RE cases." }

$report = [pscustomobject]@{
    schema = "sharnou-rea61b3-b3-0-b3re-corpus-validation/1"
    disposition = "INDEPENDENT_REPLAY_REQUIRED_C2_PENDING"
    case_count = $pass
    core_case_count = 69
    combined_proposed_case_count = 97
    frozen_acceptance_count = $null
    core_id_overlap_count = 0
    results = $results
}
$json = $report | ConvertTo-Json -Depth 12
if ($ReportPath) { Set-Content -LiteralPath $ReportPath -Value $json -Encoding UTF8 }
Write-Output $json
