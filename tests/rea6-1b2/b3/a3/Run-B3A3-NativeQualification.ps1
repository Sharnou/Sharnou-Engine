[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ProbeDll,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$WorkflowPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess -or $env:RUNNER_OS -ne 'Windows') { throw 'B3-A3 native qualification requires 64-bit Windows.' }
if (-not [BitConverter]::IsLittleEndian) { throw 'B3-A3 native qualification requires little-endian Windows.' }
if (-not (Test-Path -LiteralPath $ProbeDll -PathType Leaf)) { throw "Missing compiled native probe: $ProbeDll" }
if (-not (Test-Path -LiteralPath $WorkflowPath -PathType Leaf)) { throw 'Missing native qualification workflow.' }

function Sha([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $h.Dispose() }
}
function FileSha([string]$path) {
    $s = [IO.File]::OpenRead($path); $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-', '').ToLowerInvariant() }
    finally { $h.Dispose(); $s.Dispose() }
}
function Hex([byte[]]$bytes) { return ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant() }
function Equal([byte[]]$a, [byte[]]$b) {
    if ($null -eq $a -or $null -eq $b -or $a.Length -ne $b.Length) { return $false }
    for ($i=0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
    return $true
}
function Check([string]$name, [bool]$ok, [string]$detail='') {
    $script:checks.Add([pscustomobject]@{name=$name;result=$(if($ok){'PASS'}else{'FAIL'});detail=$detail})
    if (-not $ok) { $script:failures.Add($name + ': ' + $detail) }
}
function Pack([byte[]]$source, [AllowNull()][string]$macroDefinition, [bool]$includeMacro=$true) {
    $macroCount = 0
    $name = [byte[]]@()
    $definition = [byte[]]@()
    if ($includeMacro) {
        $macroCount = 1
        $name = [Text.Encoding]::ASCII.GetBytes('REA4_TINT_MODE')
        $definition = [Text.Encoding]::ASCII.GetBytes($macroDefinition)
    }
    $sourceOffset = 64 + ($macroCount * 16)
    $cursor = $sourceOffset + $source.Length
    $nameOffset = $cursor
    $definitionOffset = $cursor + $name.Length
    $requestBytes = $definitionOffset + $definition.Length
    $tableOffset = if ($macroCount -gt 0) { 64 } else { 0 }
    $stride = if ($macroCount -gt 0) { 16 } else { 0 }
    $m = [IO.MemoryStream]::new()
    $w = [IO.BinaryWriter]::new($m)
    try {
        $w.Write([UInt32]1347307603); $w.Write([UInt32]64); $w.Write([UInt32]65536)
        $w.Write([UInt32]0); $w.Write([UInt32]$requestBytes); $w.Write([UInt32]$sourceOffset)
        $w.Write([UInt32]$source.Length); $w.Write([UInt32]$tableOffset); $w.Write([UInt32]$macroCount)
        $w.Write([UInt32]$stride)
        for ($i=0; $i -lt 6; $i++) { $w.Write([UInt32]0) }
        if ($macroCount -gt 0) {
            $w.Write([UInt32]$nameOffset); $w.Write([UInt32]$name.Length)
            $w.Write([UInt32]$definitionOffset); $w.Write([UInt32]$definition.Length)
        }
        $w.Write($source)
        if ($macroCount -gt 0) { $w.Write($name); $w.Write($definition) }
        $w.Flush()
        $body = $m.ToArray()
    } finally { $w.Dispose(); $m.Dispose() }
    $outer = [byte[]]::new($body.Length + 1)
    $outer[0] = 0
    [Buffer]::BlockCopy($body, 0, $outer, 1, $body.Length)
    return ,$outer
}
function Projection([byte[]]$source, [int[]]$preservedLines) {
    $out = [byte[]]::new($source.Length)
    $start = 0
    $line = 1
    while ($start -lt $source.Length) {
        $end = $start
        while ($end -lt $source.Length -and $source[$end] -ne 10) { $end++ }
        $preserve = ($preservedLines -contains $line)
        for ($i=$start; $i -lt $end; $i++) {
            if ($preserve) { $out[$i] = $source[$i] }
            elseif ($source[$i] -eq 13) { $out[$i] = 13 }
            else { $out[$i] = 32 }
        }
        if ($end -lt $source.Length) {
            $out[$end] = 10
            $start = $end + 1
            $line++
        } else { $start = $source.Length }
    }
    return ,$out
}
function SHP1([int]$code, [int]$offset, [int]$length, [int]$line, [int]$column, [byte[]]$payload, [int]$requiredOverride=-1) {
    $required = 36 + $payload.Length
    if ($requiredOverride -ge 0) { $required = $requiredOverride }
    $m = [IO.MemoryStream]::new(); $w = [IO.BinaryWriter]::new($m)
    try {
        $w.Write([UInt32]827344979); $w.Write([UInt32]36); $w.Write([UInt32]$code)
        $w.Write([UInt32]$offset); $w.Write([UInt32]$length); $w.Write([UInt32]$line)
        $w.Write([UInt32]$column); $w.Write([UInt32]$payload.Length); $w.Write([UInt32]$required)
        if ($payload.Length -gt 0) { $w.Write($payload) }
        $w.Flush()
        return ,$m.ToArray()
    } finally { $w.Dispose(); $m.Dispose() }
}
function LineTuple([byte[]]$source, [int]$offset) {
    $start = $offset
    while ($start -gt 0 -and $source[$start-1] -ne 10) { $start-- }
    $end = $offset
    while ($end -lt $source.Length -and $source[$end] -ne 10) { $end++ }
    $line = 1
    for ($i=0; $i -lt $offset; $i++) { if ($source[$i] -eq 10) { $line++ } }
    return [pscustomobject]@{offset=$offset;length=($end-$offset);line=$line;column=($offset-$start+1)}
}
function Span([int]$length, [byte]$fill=0xA5) {
    $raw = [Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(2, $length + 2))
    $script:allocations.Add($raw)
    [Runtime.InteropServices.Marshal]::WriteByte($raw, 0, [byte]0xA5)
    for ($i=0; $i -lt $length; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($raw, $i+1, $fill) }
    [Runtime.InteropServices.Marshal]::WriteByte($raw, $length+1, [byte]0x5A)
    return [pscustomobject]@{Raw=$raw;Pointer=[IntPtr]::Add($raw,1);Length=$length}
}
function Put([object]$span, [byte[]]$bytes) {
    for ($i=0; $i -lt $bytes.Length; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($span.Pointer, $i, $bytes[$i]) }
}
function GetSpan([object]$span) {
    $bytes = [byte[]]::new($span.Length)
    for ($i=0; $i -lt $span.Length; $i++) { $bytes[$i] = [Runtime.InteropServices.Marshal]::ReadByte($span.Pointer, $i) }
    return ,$bytes
}
function NewAssembly([string]$name) {
    $an = [Reflection.AssemblyName]::new($name)
    $method = [Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly', [Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static, $null, [Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]), $null)
    if ($null -ne $method) { return $method.Invoke($null, [object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)) }
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function DelegateType {
    $ab = NewAssembly 'B3A3NativeCall'; $mb = $ab.DefineDynamicModule('M')
    $tb = $mb.DefineType('B3A3Call',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ca = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $c = $tb.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ia = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $i = $tb.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
    $i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ci = [Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ci,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $tb.CreateType()
}
function InvokePair([System.Delegate]$fn, [object]$inputSpan, [object]$outputSpan) {
    return [int]$fn.Invoke($inputSpan.Pointer,[UInt32]$inputSpan.Length,$outputSpan.Pointer,[UInt32]$outputSpan.Length)
}
function AddSuccess([string]$id, [string]$sourceText, [int[]]$keepLines, [string]$macroDefinition='7', [bool]$includeMacro=$true) {
    $src = [Text.Encoding]::ASCII.GetBytes($sourceText)
    $payload = Projection $src $keepLines
    $response = SHP1 0 0 0 0 0 $payload
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro=$macroDefinition;include_macro=$includeMacro;expected=$response;expected_result=0;expected_payload=$payload;diagnostic=$null})
}
function AddLineError([string]$id, [string]$sourceText, [int]$hashOffset, [int]$code, [byte[]]$payload, [string]$macroDefinition='7', [bool]$includeMacro=$true) {
    $src = [Text.Encoding]::ASCII.GetBytes($sourceText)
    $d = LineTuple $src $hashOffset
    $response = SHP1 $code $d.offset $d.length $d.line $d.column $payload
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro=$macroDefinition;include_macro=$includeMacro;expected=$response;expected_result=$code;expected_payload=$payload;diagnostic=$d})
}
function AddEofError([string]$id, [string]$sourceText, [byte[]]$payload, [string]$macroDefinition='7', [bool]$includeMacro=$true) {
    $src = [Text.Encoding]::ASCII.GetBytes($sourceText)
    $line = 1; $lastLf = -1
    for ($i=0; $i -lt $src.Length; $i++) { if ($src[$i] -eq 10) { $line++; $lastLf=$i } }
    $d = [pscustomobject]@{offset=$src.Length;length=0;line=$line;column=1}
    $response = SHP1 4098 $d.offset 0 $d.line $d.column $payload
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro=$macroDefinition;include_macro=$includeMacro;expected=$response;expected_result=4098;expected_payload=$payload;diagnostic=$d})
}
function TestCase([object]$case, [System.Delegate]$fn) {
    $request = Pack $case.source $case.macro $case.include_macro
    $inputSpan = Span $request.Length 0
    $outputCapacity = $case.expected.Length + 24
    $outputSpan = Span $outputCapacity 0xA5
    try {
        Put $inputSpan $request
        $inputBefore = GetSpan $inputSpan
        $ret = InvokePair $fn $inputSpan $outputSpan
        $actual = GetSpan $outputSpan
        $observed = [byte[]]::new($case.expected.Length)
        [Buffer]::BlockCopy($actual,0,$observed,0,$observed.Length)
        $tailClean = $true
        for ($i=$case.expected.Length; $i -lt $actual.Length; $i++) { if ($actual[$i] -ne 0xA5) { $tailClean=$false; break } }
        $inputClean = Equal (GetSpan $inputSpan) $inputBefore
        $guards = ([Runtime.InteropServices.Marshal]::ReadByte($inputSpan.Raw,0) -eq 0xA5 -and [Runtime.InteropServices.Marshal]::ReadByte($inputSpan.Raw,$inputSpan.Length+1) -eq 0x5A -and [Runtime.InteropServices.Marshal]::ReadByte($outputSpan.Raw,0) -eq 0xA5 -and [Runtime.InteropServices.Marshal]::ReadByte($outputSpan.Raw,$outputSpan.Length+1) -eq 0x5A)
        $exact = Equal $observed $case.expected
        $ok = ($ret -eq 0 -and $exact -and $tailClean -and $inputClean -and $guards)
        Check $case.id $ok ("return=$ret; expected_bytes=$($case.expected.Length); observed_sha256=$(Sha $observed); expected_sha256=$(Sha $case.expected); tail_clean=$tailClean; input_immutable=$inputClean; guards=$guards")
        $script:ledger.Add([pscustomobject]@{
            id=$case.id;request_bytes=$request.Length;request_sha256=(Sha $request);source_bytes=$case.source.Length
            source_sha256=(Sha $case.source);macro_definition=$case.macro;native_return=$ret
            expected_response_bytes=$case.expected.Length;expected_response_sha256=(Sha $case.expected)
            actual_response_sha256=(Sha $observed);expected_response_hex=(Hex $case.expected)
            actual_response_hex=(Hex $observed);diagnostic=$case.diagnostic
            projection_sha256=$(if($case.expected_result -eq 0){Sha $case.expected_payload}else{$null})
            disposition=$(if($ok){'PASS'}else{'REVISE'});tail_clean=$tailClean;input_immutable=$inputClean;guards_preserved=$guards
        })
    } finally { }
}
function AddProjectionInputs {
    $LF = [char]10; $CR = [char]13
    AddSuccess 'IF_EQ_TRUE_ELSE_MASK' ("#if REA4_TINT_MODE == 7" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(2,6)
    AddSuccess 'IF_EQ_FALSE_ELSE_ACTIVE' ("#if REA4_TINT_MODE == 8" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(4,6)
    AddSuccess 'IF_NE_TRUE' ("#if REA4_TINT_MODE != 8" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(2,6)
    AddSuccess 'IF_NE_FALSE' ("#if REA4_TINT_MODE != 7" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(4,6)
    AddSuccess 'IFNDEF_UNKNOWN_IDENTIFIER' ("#ifndef NOT_DEFINED" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(2,6)
    AddSuccess 'IFNDEF_DEFINED_IDENTIFIER' ("#ifndef REA4_TINT_MODE" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(4,6)
    AddSuccess 'IFNDEF_ADMITTED_NAME_WITHOUT_MACRO' ("#ifndef REA4_TINT_MODE" + $LF + "A" + $LF + "#else" + $LF + "B" + $LF + "#endif" + $LF + "Z" + $LF) @(2,6) '7' $false
    AddSuccess 'NESTED_BRANCH_AND_ELSE_STACK' ("#if REA4_TINT_MODE == 7" + $LF + "A" + $LF + "#if REA4_TINT_MODE == 8" + $LF + "B" + $LF + "#else" + $LF + "C" + $LF + "#endif" + $LF + "#else" + $LF + "D" + $LF + "#endif" + $LF + "Z" + $LF) @(2,6,11)
    AddSuccess 'INACTIVE_PARENT_NESTED_STRUCTURE' ("#if REA4_TINT_MODE == 8" + $LF + "D0" + $LF + "#if REA4_TINT_MODE == 7" + $LF + "D1" + $LF + "#else" + $LF + "D2" + $LF + "#endif" + $LF + "#else" + $LF + "LIVE" + $LF + "#endif" + $LF + "TAIL" + $LF) @(9,11)
    AddSuccess 'VALID_ERROR_DIRECTIVE_IN_INACTIVE_BRANCH' ("#if REA4_TINT_MODE == 8" + $LF + "#error ignored while inactive" + $LF + "#else" + $LF + "LIVE" + $LF + "#endif" + $LF) @(4)
    AddSuccess 'CRLF_AND_DIRECTIVE_PREFIX_WHITESPACE' ((' ' + [char]9 + [char]11 + [char]12 + [char]13 + '#if REA4_TINT_MODE == 7' + [char]13 + $LF + [char]9 + 'ACTIVE' + [char]13 + $LF + '#else' + [char]13 + $LF + 'INACTIVE' + [char]13 + $LF + '#endif' + [char]13 + $LF)) @(2)
    AddSuccess 'WHITESPACE_ONLY_ACTIVE_AND_EMPTY_LINES' ("  " + $LF + "#if REA4_TINT_MODE == 7" + $LF + "" + $LF + "X ; // #if text is not a directive" + $LF + "#endif" + $LF) @(1,3,4)
    AddSuccess 'HASH_NOT_FIRST_NONSPACE_BYTE' ("float x; #if REA4_TINT_MODE == 7" + $LF + '"#error is string data"' + $LF) @(1,2)
    AddSuccess 'IFNDEF_CASE_SENSITIVE_NAME' ("#ifndef rea4_tint_mode" + $LF + "LOWER" + $LF + "#else" + $LF + "NOT_LOWER" + $LF + "#endif" + $LF) @(2) '7' $false
    AddSuccess 'LEADING_ZERO_MACRO_AND_DECIMAL' ("#if REA4_TINT_MODE == 0000007" + $LF + "SEVEN" + $LF + "#endif" + $LF) @(2) '0000000007'
    AddSuccess 'INT32_MAX_COMPARE' ("#if REA4_TINT_MODE == 2147483647" + $LF + "MAX" + $LF + "#endif" + $LF) @(2) '2147483647'
    AddSuccess 'INACTIVE_NON_DIRECTIVE_MASK_PRESERVES_CRLF' ("#if REA4_TINT_MODE == 8" + $LF + "secret-token-123" + [char]13 + $LF + "#else" + $LF + "public" + [char]13 + $LF + "#endif" + $LF) @(4)
    AddSuccess 'CR_IN_DIRECTIVE_TRAILING_WHITESPACE' ("#if REA4_TINT_MODE == 7" + [char]13 + $LF + "YES" + $LF + "#endif" + $LF) @(2)
    AddSuccess 'VT_FF_HT_SP_DIRECTIVE_PREFIX' ([char]11 + [char]12 + [char]9 + ' ' + '#if REA4_TINT_MODE != 8' + $LF + 'YES' + $LF + '#endif' + $LF) @(2)
    AddSuccess 'EMPTY_SOURCE' '' @()
    AddSuccess 'SINGLE_ACTIVE_LINE_WITHOUT_FINAL_LF' 'ACTIVE' @(1)
    AddSuccess 'MULTILINE_ACTIVE_SOURCE_IDENTITY' ("A  B" + $LF + "  C" + $LF + 'x;#if "not a directive"' + $LF) @(1,2,3)
    AddSuccess 'DEPTH_32_ACCEPTED' ((('#if REA4_TINT_MODE == 7' + $LF) * 32) + 'A' + $LF + (('#endif' + $LF) * 32) + 'Z') @(33,66)
    AddSuccess 'NESTED_INACTIVE_ELSE_REACTIVATION' ("#if REA4_TINT_MODE == 8" + $LF + "#if REA4_TINT_MODE == 7" + $LF + "NO" + $LF + "#else" + $LF + "STILL_NO" + $LF + "#endif" + $LF + "#else" + $LF + "YES" + $LF + "#endif" + $LF) @(8)
}
function AddErrors {
    $LF = [char]10
    $fixedUnsupported = [Text.Encoding]::ASCII.GetBytes('unsupported directive')
    $fixedStructure = [Text.Encoding]::ASCII.GetBytes('invalid conditional structure')
    $fixedMacro = [Text.Encoding]::ASCII.GetBytes('invalid macro table')
    AddLineError 'UNSUPPORTED_INCLUDE_ACTIVE' ("#include ""shader.h""" ) 0 4097 $fixedUnsupported
    AddLineError 'UNSUPPORTED_INCLUDE_IN_INACTIVE_PARENT' ("#if REA4_TINT_MODE == 8" + $LF + "#include ""shader.h""" + $LF + "#endif" + $LF) 24 4097 $fixedUnsupported
    AddLineError 'UNSUPPORTED_IFDEF' '#ifdef REA4_TINT_MODE' 0 4097 $fixedUnsupported
    AddLineError 'UNSUPPORTED_ELIF' '#elif REA4_TINT_MODE == 7' 0 4097 $fixedUnsupported
    AddLineError 'IF_UNKNOWN_IDENTIFIER_IS_MACRO_ERROR' ("#if UNKNOWN == 7" + $LF + "X" + $LF + "#endif") 0 4099 $fixedMacro
    AddLineError 'IF_ADMITTED_IDENTIFIER_WITHOUT_DEFINITION' ("#if REA4_TINT_MODE == 7" + $LF + "X" + $LF + "#endif") 0 4099 $fixedMacro '7' $false
    AddLineError 'IF_MISSING_OPERATOR' '#if REA4_TINT_MODE 7' 0 4098 $fixedStructure
    AddLineError 'IF_SINGLE_EQUAL' '#if REA4_TINT_MODE = 7' 0 4098 $fixedStructure
    AddLineError 'IF_TRIPLE_EQUAL' '#if REA4_TINT_MODE === 7' 0 4098 $fixedStructure
    AddLineError 'IF_NONDECIMAL_LITERAL' '#if REA4_TINT_MODE == +7' 0 4098 $fixedStructure
    AddLineError 'IF_DECIMAL_OVERFLOW' '#if REA4_TINT_MODE == 2147483648' 0 4098 $fixedStructure
    AddLineError 'IF_TRAILING_TOKEN' '#if REA4_TINT_MODE == 7 junk' 0 4098 $fixedStructure
    AddLineError 'IF_MISSING_CONDITION' '#if' 0 4098 $fixedStructure
    AddLineError 'IFNDEF_TRAILING_TOKEN' '#ifndef UNKNOWN trailing' 0 4098 $fixedStructure
    AddLineError 'ELSE_TRAILING_TOKEN' ("#if REA4_TINT_MODE == 7" + $LF + "A" + $LF + "#else trailing") 26 4098 $fixedStructure
    AddLineError 'ENDIF_TRAILING_TOKEN' ("#if REA4_TINT_MODE == 7" + $LF + "#endif junk") 24 4098 $fixedStructure
    AddLineError 'ELSE_WITHOUT_IF' '#else' 0 4098 $fixedStructure
    AddLineError 'ENDIF_WITHOUT_IF' '#endif' 0 4098 $fixedStructure
    AddLineError 'DUPLICATE_ELSE' ("#if REA4_TINT_MODE == 7" + $LF + "#else" + $LF + "#else" + $LF) 30 4098 $fixedStructure
    AddLineError 'ERROR_REQUIRES_NONEMPTY_MESSAGE' '#error' 0 4098 $fixedStructure
    AddLineError 'ERROR_REQUIRES_SP_OR_HT_SEPARATOR' ('#error' + [char]12 + 'bad') 0 4098 $fixedStructure
    AddLineError 'CR_DOES_NOT_TERMINATE_DIRECTIVE_LINE' ("#if REA4_TINT_MODE == 7" + [char]13 + 'X' + $LF) 0 4098 $fixedStructure
    AddLineError 'ERROR_EOF_OPAQUE_PAYLOAD_WITH_TAB_COLUMN' ([char]9 + '#error' + [char]9 + 'eof') 1 4100 ([Text.Encoding]::ASCII.GetBytes('eof'))
    AddLineError 'ERROR_ACTIVE_OPAQUE_MESSAGE_AND_TRAILING_SPACES' ([char]9 + '#error' + [char]9 + 'message' + [char]9 + 'bytes  ' + $LF) 1 4100 ([Text.Encoding]::ASCII.GetBytes("message" + [char]9 + 'bytes  '))
    AddLineError 'ERROR_ACTIVE_MESSAGE_PRESERVES_TRAILING_TAB' ('#error text' + [char]9) 0 4100 ([Text.Encoding]::ASCII.GetBytes('text' + [char]9))
    AddLineError 'INACTIVE_ERROR_EMPTY_MESSAGE_STRUCTURE' ("#if REA4_TINT_MODE == 8" + $LF + "#error" + $LF + "#endif" + $LF) 24 4098 $fixedStructure
    $src33 = (('#if REA4_TINT_MODE == 7' + $LF) * 33)
    AddLineError 'DEPTH_33_REJECTED' $src33 768 4098 $fixedStructure
    AddEofError 'UNMATCHED_IF_AT_EOF_WITHOUT_FINAL_LF' '#if REA4_TINT_MODE == 7' $fixedStructure
    AddEofError 'UNMATCHED_IF_AT_EOF_AFTER_FINAL_LF' ("#if REA4_TINT_MODE == 7" + $LF) $fixedStructure
}
$script:checks = [Collections.Generic.List[object]]::new()
$script:failures = [Collections.Generic.List[string]]::new()
$script:cases = [Collections.Generic.List[object]]::new()
$script:ledger = [Collections.Generic.List[object]]::new()
$script:allocations = [Collections.Generic.List[IntPtr]]::new()
$module = [IntPtr]::Zero
try {
    $buildReportPath = Join-Path $EvidenceRoot 'B3A3-Build-Report.json'
    if (-not (Test-Path -LiteralPath $buildReportPath -PathType Leaf)) { throw 'Build-only report not found; compile/inspection stage must run first.' }
    $buildReport = Get-Content -LiteralPath $buildReportPath -Raw | ConvertFrom-Json -Depth 20
    Check 'Prior A3 build and PE boundary stage passed 29/29' ($buildReport.disposition -eq 'BUILD_PASS_NOT_QUALIFIED' -and $buildReport.pass_count -eq 29 -and $buildReport.fail_count -eq 0) "disposition=$($buildReport.disposition); pass=$($buildReport.pass_count); fail=$($buildReport.fail_count)"
    Check 'Exact native probe binary hash matches build report' ((FileSha $ProbeDll) -eq $buildReport.probe.sha256) "sha256=$(FileSha $ProbeDll)"
    Check 'Probe exports only B3A3Validate; candidate retains only Lexer' (($buildReport.probe.exports.Count -eq 1 -and $buildReport.probe.exports[0] -eq 'B3A3Validate') -and ($buildReport.candidate.exports.Count -eq 1 -and $buildReport.candidate.exports[0] -eq 'Lexer')) ''

    $isolated = Join-Path (Split-Path $ProbeDll -Parent) 'B3A3-Isolated-Native-Run'
    if (Test-Path -LiteralPath $isolated) { Remove-Item -LiteralPath $isolated -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $isolated -Force
    $isolatedDll = Join-Path $isolated 'B3A3-ConditionalProjectionProbe.dll'
    Copy-Item -LiteralPath $ProbeDll -Destination $isolatedDll
    $isolatedFiles = @(Get-ChildItem -LiteralPath $isolated -Force)
    Check 'Runtime directory contains only the native test DLL' ($isolatedFiles.Count -eq 1 -and $isolatedFiles[0].Name -eq 'B3A3-ConditionalProjectionProbe.dll') ($isolatedFiles.Name -join ',')
    Check 'Isolated native test DLL exact hash' ((FileSha $isolatedDll) -eq $buildReport.probe.sha256) (FileSha $isolatedDll)

    $delegate = DelegateType
    $module = [IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$isolatedDll)
    $address = [IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($module,'B3A3Validate')
    $fn = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegate)
    AddProjectionInputs
    AddErrors
    foreach ($case in $script:cases) { TestCase $case $fn }

    $validSource = [Text.Encoding]::ASCII.GetBytes("#if REA4_TINT_MODE == 7" + [char]10 + 'ACTIVE' + [char]10 + '#endif')
    $validRequest = Pack $validSource '7'
    $short35 = Span 35 0xA5
    $shortBefore = GetSpan $short35
    $shortInput = Span $validRequest.Length 0
    Put $shortInput $validRequest
    $shortReturn = [int]$fn.Invoke($shortInput.Pointer,[UInt32]$shortInput.Length,$short35.Pointer,[UInt32]35)
    Check 'Output capacity 35 returns -2 with no output writes' ($shortReturn -eq -2 -and (Equal $shortBefore (GetSpan $short35))) "return=$shortReturn"

    $needSuccess = 36 + $validSource.Length
    $resourceOutput = Span ($needSuccess - 1) 0xA5
    $resourceInput = Span $validRequest.Length 0
    Put $resourceInput $validRequest
    $resourceReturn = InvokePair $fn $resourceInput $resourceOutput
    $resourceExpected = SHP1 1 0 0 0 0 ([byte[]]@()) $needSuccess
    $resourceActual = [byte[]]::new(36)
    [Buffer]::BlockCopy((GetSpan $resourceOutput),0,$resourceActual,0,36)
    $resourceTail = $true
    $resourceFull = GetSpan $resourceOutput
    $resourceTailChanges = [Collections.Generic.List[string]]::new()
    for ($i=36; $i -lt $resourceFull.Length; $i++) { if ($resourceFull[$i] -ne 0xA5) { $resourceTail=$false; $resourceTailChanges.Add(('{0}:{1:X2}' -f $i,$resourceFull[$i])) } }
    Check 'One-byte-short projection capacity commits only exact SHP1 resource header' ($resourceReturn -eq 0 -and (Equal $resourceActual $resourceExpected) -and $resourceTail) "return=$resourceReturn; required=$needSuccess; capacity=$($needSuccess-1); tail_clean=$resourceTail; changed=$($resourceTailChanges -join ','); tail_hex=$(Hex ([byte[]]$resourceFull[36..($resourceFull.Length-1)]))"

    $nullOutput = Span 36 0xA5
    $nullBefore = GetSpan $nullOutput
    $nullReturn = [int]$fn.Invoke($shortInput.Pointer,[UInt32]$shortInput.Length,[IntPtr]::Zero,[UInt32]0)
    Check 'Null output pointer returns -1 and preserves input request' ($nullReturn -eq -1 -and (Equal (GetSpan $shortInput) $validRequest)) "return=$nullReturn"
    $nullInputReturn = [int]$fn.Invoke([IntPtr]::Zero,[UInt32]0,$nullOutput.Pointer,[UInt32]36)
    Check 'Null input pointer returns -1 and preserves output' ($nullInputReturn -eq -1 -and (Equal (GetSpan $nullOutput) $nullBefore)) "return=$nullInputReturn"

    $legacy = [Text.Encoding]::ASCII.GetBytes('LEGACY')
    $legacyInput = Span $legacy.Length 0
    $legacyOut = Span 36 0xA5
    Put $legacyInput $legacy
    $legacyBefore = GetSpan $legacyOut
    $legacyReturn = InvokePair $fn $legacyInput $legacyOut
    Check 'Non-tagged input returns private dispatch sentinel without output writes' ($legacyReturn -eq -3 -and (Equal (GetSpan $legacyOut) $legacyBefore)) "return=$legacyReturn"

    $report = [ordered]@{
        schema='sharnou-rea61b3-b3-a3-native-runtime-qualification/1'
        disposition=$(if($script:failures.Count -eq 0){'PRIMARY_NATIVE_PASS_PENDING_INDEPENDENT_REVIEW'}else{'REVISE'})
        ancestry=[ordered]@{
            engine_commit=$env:GITHUB_SHA
            compiler_commit='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
            e4c_source_ancestor='2d96f2525d7d57cb4ba0a141af34af666472c701'
            probe_sha256=(FileSha $ProbeDll)
            candidate_sha256=$buildReport.candidate.sha256
            build_report_sha256=(FileSha $buildReportPath)
        }
        runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
        corpus=[ordered]@{
            positive_projection_cases=@($script:cases | Where-Object expected_result -eq 0).Count
            negative_diagnostic_cases=@($script:cases | Where-Object expected_result -ne 0).Count
            total_cases=$script:cases.Count
            accepted_cases=@($script:ledger | Where-Object disposition -eq 'PASS').Count
        }
        runtime=[ordered]@{
            loaded_binary='B3A3-ConditionalProjectionProbe.dll'
            export='B3A3Validate'
            isolated_directory_only=$true
            caller_input_immutability_checked=$true
            output_tail_and_guard_bytes_checked=$true
        }
        check_count=$script:checks.Count
        pass_count=@($script:checks | Where-Object result -eq 'PASS').Count
        fail_count=@($script:checks | Where-Object result -eq 'FAIL').Count
        checks=$script:checks.ToArray()
        failures=$script:failures.ToArray()
        limitations=@(
            'The primary native runtime lane tests only the isolated B3A3Validate test export.',
            'The E4-C product DLL is not modified, loaded or called.',
            'The A3 production candidate is compiled and PE-inspected only; its Lexer export is not invoked.',
            'This primary lane is not independent downloaded-package review and does not authorize B3-A4.'
        )
    }
    $reportPath = Join-Path $EvidenceRoot 'B3A3-Native-Report.json'
    $report | ConvertTo-Json -Depth 18 | Set-Content -LiteralPath $reportPath -Encoding utf8
    $script:ledger.ToArray() | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A3-Native-Case-Ledger.json') -Encoding utf8
    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $EvidenceRoot 'Run-B3A3-NativeQualification.ps1') -Force
    Copy-Item -LiteralPath $WorkflowPath -Destination (Join-Path $EvidenceRoot 'rea6-1b3-b3-a3-native-qualification.yml') -Force

    $manifest = @()
    foreach ($file in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse | Where-Object { $_.Name -notin @('B3A3-Native-SHA256SUMS.txt') } | Sort-Object FullName)) {
        $relative = $file.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/')
        $manifest += ('{0}  {1}  {2}' -f $file.Length,(FileSha $file.FullName),$relative)
    }
    $manifest | Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A3-Native-SHA256SUMS.txt') -Encoding utf8

    if ($script:failures.Count -ne 0) { throw "B3-A3 native qualification failed: $($script:failures.Count) discrepancies: $($script:failures -join '; ')" }
    $archive = Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A3-Native-Evidence.zip'
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
    [IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$archive,[IO.Compression.CompressionLevel]::Optimal,$false)
    Write-Host ("B3-A3 PRIMARY NATIVE PASS: {0}/{1} cases, {2}/{3} checks; independent review remains required; {4}" -f $report.corpus.accepted_cases,$report.corpus.total_cases,$report.pass_count,$report.check_count,$archive) -ForegroundColor Green
} finally {
    if ($module -ne [IntPtr]::Zero) { try { [Runtime.InteropServices.NativeLibrary]::Free($module) } catch {} }
    foreach ($pointer in $script:allocations) { if ($pointer -ne [IntPtr]::Zero) { try { [Runtime.InteropServices.Marshal]::FreeHGlobal($pointer) } catch {} } }
}
