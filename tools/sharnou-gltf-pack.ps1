[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('compress', 'decompress')]
    [string] $Mode,

    [Parameter(Mandatory = $true)]
    [string] $Path,

    [ValidateRange(1, 1073741824)]
    [long] $MaxBytes = 268435456
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-GltfTransport {
    param([string] $Message)
    throw "GLTF_TRANSPORT_REJECTED: $Message"
}

function Assert-NoDuplicateJsonProperties {
    param([System.Text.Json.JsonElement] $Element, [string] $Location)
    if ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Object) {
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($property in $Element.EnumerateObject()) {
            if (-not $names.Add($property.Name)) {
                Stop-GltfTransport "Duplicate JSON property '$($property.Name)' at $Location."
            }
            Assert-NoDuplicateJsonProperties -Element $property.Value -Location "$Location.$($property.Name)"
        }
    } elseif ($Element.ValueKind -eq [System.Text.Json.JsonValueKind]::Array) {
        $index = 0
        foreach ($item in $Element.EnumerateArray()) {
            Assert-NoDuplicateJsonProperties -Element $item -Location ($Location + '[' + $index + ']')
            $index++
        }
    }
}

function Assert-Gltf20Json {
    param([string] $GltfPath, [long] $MaximumBytes)
    $file = Get-Item -LiteralPath $GltfPath -Force
    if ($file.Length -le 0) { Stop-GltfTransport 'The glTF source is empty.' }
    if ($file.Length -gt $MaximumBytes) {
        Stop-GltfTransport "The glTF source is $($file.Length) bytes; configured maximum is $MaximumBytes."
    }
    if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-GltfTransport 'Symbolic links and reparse points are not accepted as glTF transport inputs.'
    }

    $bytes = [System.IO.File]::ReadAllBytes($GltfPath)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        Stop-GltfTransport 'UTF-8 BOM is not accepted by this transport wrapper.'
    }

    try {
        $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
        $text = $utf8.GetString($bytes)
    }
    catch {
        Stop-GltfTransport "The glTF source is not valid UTF-8: $($_.Exception.Message)"
    }

    $document = $null
    try {
        $document = [System.Text.Json.JsonDocument]::Parse($text)
        if ($document.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            Stop-GltfTransport 'The glTF JSON root must be an object.'
        }
        Assert-NoDuplicateJsonProperties -Element $document.RootElement -Location '$'

        $assetElement = [System.Text.Json.JsonElement]::new()
        if (-not $document.RootElement.TryGetProperty('asset', [ref]$assetElement) -or
            $assetElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            Stop-GltfTransport 'The glTF asset object is missing or malformed.'
        }
        $versionElement = [System.Text.Json.JsonElement]::new()
        if (-not $assetElement.TryGetProperty('version', [ref]$versionElement) -or
            $versionElement.ValueKind -ne [System.Text.Json.JsonValueKind]::String -or
            $versionElement.GetString() -cne '2.0') {
            Stop-GltfTransport 'Only glTF 2.0 JSON sources are accepted by this transport wrapper.'
        }
    }
    catch {
        if ($_.Exception.Message -like 'GLTF_TRANSPORT_REJECTED:*') { throw }
        Stop-GltfTransport "The glTF JSON source is malformed: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $document) { $document.Dispose() }
    }
}

function Copy-StreamBounded {
    param(
        [System.IO.Stream] $InputStream,
        [System.IO.Stream] $OutputStream,
        [long] $MaximumBytes
    )
    $buffer = [byte[]]::new(65536)
    [long]$total = 0
    while (($read = $InputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
        if ([long]$read -gt ($MaximumBytes - $total)) {
            Stop-GltfTransport "Decompressed or source data exceeds the configured $MaximumBytes-byte limit."
        }
        $OutputStream.Write($buffer, 0, $read)
        $total += $read
    }
    return $total
}

try {
    $inputPath = [System.IO.Path]::GetFullPath($Path)
}
catch {
    Stop-GltfTransport "Input path cannot be resolved: $($_.Exception.Message)"
}
if (-not [System.IO.File]::Exists($inputPath)) {
    Stop-GltfTransport "Input file does not exist: $inputPath"
}

$inputItem = Get-Item -LiteralPath $inputPath -Force
if (($inputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Stop-GltfTransport 'Symbolic links and reparse points are not accepted as transport inputs.'
}
if ($inputItem.Length -gt $MaxBytes) {
    Stop-GltfTransport "Compressed/source input is $($inputItem.Length) bytes; configured maximum is $MaxBytes."
}

if ($Mode -ceq 'compress') {
    if ([System.IO.Path]::GetExtension($inputPath) -ine '.gltf') {
        Stop-GltfTransport 'Compression input must use the .gltf extension.'
    }
    Assert-Gltf20Json -GltfPath $inputPath -MaximumBytes $MaxBytes
    $outputPath = $inputPath + 'z'
}
else {
    if ([System.IO.Path]::GetExtension($inputPath) -ine '.gltfz') {
        Stop-GltfTransport 'Decompression input must use the .gltfz transport extension.'
    }
    $outputPath = $inputPath.Substring(0, $inputPath.Length - 1)
}

if ([System.IO.File]::Exists($outputPath)) {
    Stop-GltfTransport "Refusing to overwrite an existing output file: $outputPath"
}
$outputDirectory = [System.IO.Path]::GetDirectoryName($outputPath)
if (-not [System.IO.Directory]::Exists($outputDirectory)) {
    Stop-GltfTransport "Output directory does not exist: $outputDirectory"
}

$tempPath = $outputPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
$sourceStream = $null
$destinationStream = $null
$codec = $null
[long]$processedBytes = 0

try {
    $sourceStream = [System.IO.File]::Open($inputPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    $destinationStream = [System.IO.File]::Open($tempPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)

    if ($Mode -ceq 'compress') {
        $codec = [System.IO.Compression.GZipStream]::new(
            $destinationStream,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $true
        )
        $processedBytes = Copy-StreamBounded -InputStream $sourceStream -OutputStream $codec -MaximumBytes $MaxBytes
        $codec.Dispose()
        $codec = $null
    }
    else {
        $codec = [System.IO.Compression.GZipStream]::new(
            $sourceStream,
            [System.IO.Compression.CompressionMode]::Decompress,
            $true
        )
        $processedBytes = Copy-StreamBounded -InputStream $codec -OutputStream $destinationStream -MaximumBytes $MaxBytes
        $codec.Dispose()
        $codec = $null
    }

    $destinationStream.Flush($true)
    $destinationStream.Dispose()
    $destinationStream = $null
    $sourceStream.Dispose()
    $sourceStream = $null

    if ($Mode -ceq 'decompress') {
        Assert-Gltf20Json -GltfPath $tempPath -MaximumBytes $MaxBytes
    }

    [System.IO.File]::Move($tempPath, $outputPath)
}
catch {
    if ($null -ne $codec) {
        try { $codec.Dispose() } catch {}
    }
    if ($null -ne $destinationStream) {
        try { $destinationStream.Dispose() } catch {}
    }
    if ($null -ne $sourceStream) {
        try { $sourceStream.Dispose() } catch {}
    }
    if ([System.IO.File]::Exists($tempPath)) {
        try { [System.IO.File]::Delete($tempPath) } catch {}
    }
    if ($_.Exception.Message -like 'GLTF_TRANSPORT_REJECTED:*') { throw }
    Stop-GltfTransport "Transport operation failed without publishing output: $($_.Exception.Message)"
}

$outputItem = Get-Item -LiteralPath $outputPath
[pscustomobject]@{
    schema = 'sharnou-gltf-transport-result/1'
    outcome = 'PASS'
    mode = $Mode
    purpose = 'NON_RUNTIME_TRANSPORT_ONLY'
    inputPath = $inputPath
    inputBytes = $inputItem.Length
    outputPath = $outputPath
    outputBytes = $outputItem.Length
    processedBytes = $processedBytes
    outputSha256 = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
    maximumBytes = $MaxBytes
} | ConvertTo-Json -Depth 5
