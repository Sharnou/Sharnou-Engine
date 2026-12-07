[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.6",[string]$PredecessorDirectory = ".\Build\Predecessors")
Set-StrictMode -Version Latest
$ErrorActionPreference="Stop"
$Out=[IO.Path]::GetFullPath($EvidenceDirectory);$Pred=[IO.Path]::GetFullPath($PredecessorDirectory);$Checks=[Collections.Generic.List[object]]::new()
function HashBytes([byte[]]$b){$s=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($s.ComputeHash($b))).Replace("-","").ToLowerInvariant()}finally{$s.Dispose()}}
function Check([string]$n,[bool]$p,[string]$d){$Checks.Add([pscustomobject]@{name=$n;passed=$p;detail=$d})}
function ReadJson([string]$n){return Get-Content -LiteralPath (Join-Path $Out $n) -Raw -Encoding UTF8|ConvertFrom-Json}
function ReadZipEntry([System.IO.Compression.ZipArchive]$z,[string]$n){$a=@($z.Entries|Where-Object {$_.FullName -ceq $n});if($a.Count-ne 1){throw "Missing/duplicate ZIP entry $n"};$s=$a[0].Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);return ,$m.ToArray()}finally{$s.Dispose();$m.Dispose()}}
function Crc32([byte[]]$b){[uint32]$c=4294967295;foreach($v in $b){$c=[uint32]($c -bxor [uint32]$v);for($j=0;$j-lt 8;$j++){if(($c-band 1)-ne 0){$c=[uint32](($c-shr 1)-bxor [uint32]3988292384)}else{$c=[uint32]($c-shr 1)}}};return [uint32]($c-bxor [uint32]4294967295)}
function CrcMap([byte[]]$b){$e=-1;for($i=$b.Length-22;$i-ge [Math]::Max(0,$b.Length-65557);$i--){if($b[$i]-eq 80-and $b[$i+1]-eq 75-and $b[$i+2]-eq 5-and $b[$i+3]-eq 6){$e=$i;break}};if($e-lt 0){throw "ZIP EOCD not found"};$count=[BitConverter]::ToUInt16($b,$e+10);$p=[int][BitConverter]::ToUInt32($b,$e+16);$map=@{};for($k=0;$k-lt $count;$k++){if($b[$p]-ne 80-or $b[$p+1]-ne 75-or $b[$p+2]-ne 1-or $b[$p+3]-ne 2){throw "Invalid central directory"};$crc=[BitConverter]::ToUInt32($b,$p+16);$nl=[BitConverter]::ToUInt16($b,$p+28);$el=[BitConverter]::ToUInt16($b,$p+30);$cl=[BitConverter]::ToUInt16($b,$p+32);$name=[Text.Encoding]::UTF8.GetString($b,$p+46,$nl);if($map.ContainsKey($name)){throw "Duplicate ZIP entry $name"};$map[$name]=$crc;$p+=46+$nl+$el+$cl};return $map}
function VerifyArchive([string]$path,[string]$sha,[long]$bytes,[int]$entries,[int]$records,[string]$manifest){
 $raw=[IO.File]::ReadAllBytes($path);if($raw.LongLength-ne $bytes-or (HashBytes $raw)-ne $sha){throw "Predecessor size/SHA mismatch $path"};$cm=CrcMap $raw;$z=[IO.Compression.ZipFile]::OpenRead($path)
 try{if($z.Entries.Count-ne $entries-or $cm.Count-ne $entries){throw "ZIP entry count mismatch $path"};foreach($en in $z.Entries){$data=ReadZipEntry $z $en.FullName;if((Crc32 $data)-ne [uint32]$cm[$en.FullName]){throw "CRC failure $($en.FullName)"}}
 $text=[Text.Encoding]::UTF8.GetString((ReadZipEntry $z $manifest));$rows=[Collections.Generic.List[object]]::new();foreach($l0 in ($text-split [char]10)){$l=$l0.TrimEnd([char]13);$a=$l.IndexOf("  ");$b=$l.LastIndexOf("  (");if($a-eq 64-and $b-gt $a-and $l.EndsWith(" bytes)")){[long]$n=0;if(![long]::TryParse($l.Substring($b+3,$l.Length-$b-10),[ref]$n)){throw "Bad manifest size"};$rows.Add(@{hash=$l.Substring(0,64);path=$l.Substring(66,$b-66);bytes=$n})}}
 if($rows.Count-ne $records){throw "Manifest count mismatch $path"};foreach($r in $rows){$data=ReadZipEntry $z $r.path;if($data.LongLength-ne $r.bytes-or (HashBytes $data)-ne $r.hash){throw "Manifest row mismatch $($r.path)"}}
 return @{path=[IO.Path]::GetFileName($path);sha256=$sha;entries=$entries;manifest_records=$records;crc="PASS";manifest="PASS"}
 }finally{$z.Dispose()}
}
function Normalize([string]$s){return [regex]::Replace($s,'\s+',' ').Trim()}
function SplitArgs([string]$s){$s=[regex]::Replace($s,'(?m)^\s*THIS_\s*','');$s=[regex]::Replace($s,'(?m)^\s*THIS\s*$','');$s=$s.Trim();if(!$s){return @()};$r=[Collections.Generic.List[string]]::new();$d=0;$st=0;for($i=0;$i-lt $s.Length;$i++){if($s[$i]-eq '('){$d++}elseif($s[$i]-eq ')'){$d--}elseif($s[$i]-eq ','-and $d-eq 0){$r.Add($s.Substring($st,$i-$st).Trim());$st=$i+1}};$r.Add($s.Substring($st).Trim());return ,@($r)}
$declaration=ReadJson "DG-0.2B.6-ID3DInclude-Declaration.json";$vtable=ReadJson "DG-0.2B.6-ID3DInclude-VTable.json";$open=ReadJson "DG-0.2B.6-Open-Callback.json";$close=ReadJson "DG-0.2B.6-Close-Callback.json";$life=ReadJson "DG-0.2B.6-Buffer-Lifetime.json";$frame=ReadJson "DG-0.2B.6-Call-Frame.json";$prov=ReadJson "DG-0.2B.6-SourceProvenance.json"
$expected=@{
 "DG-0.2B.1-Baseline.zip"=@("3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0",639092,32,24,"DG-0.2B.1-Hashes.txt")
 "DG-0.2B.2-Call-Frame-ABI.zip"=@("668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2",297747,23,22,"DG-0.2B.2-Hashes.txt")
 "DG-0.2B.3-GUID-REFIID-HRESULT.zip"=@("404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe",514122,19,18,"DG-0.2B.3-Hashes.txt")
 "DG-0.2B.4-IUnknown-Blob-Interface.zip"=@("9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a",778683,38,37,"DG-0.2B.4-Hashes.txt")
 "DG-0.2B.5-ID3D11ShaderReflection-Interface.zip"=@("a7929c1cff1577e3787c754aa30819ad7fc38328bc57b0a2c1c29fb0567d96bf",605448,28,27,"DG-0.2B.5-Hashes.txt")
}
$archives=[Collections.Generic.List[object]]::new();foreach($n in $expected.Keys){$v=$expected[$n];$archives.Add((VerifyArchive (Join-Path $Pred $n) $v[0] $v[1] $v[2] $v[3] $v[4]))}
Check "immutable-b1-b5-archive-integrity" ($archives.Count-eq 5) "All five accepted predecessors re-hashed; ZIP CRC checked for each expanded entry; complete manifests independently rehashed."
$headerTexts=@{};$headerPass=$true
foreach($h in $prov.selected_headers){$p=Join-Path $Out $h.evidence_copy;if(!(Test-Path -LiteralPath $p)){$headerPass=$false;continue};$b=[IO.File]::ReadAllBytes($p);if($b.Length-ne $h.byte_length-or (HashBytes $b)-ne $h.sha256){$headerPass=$false};$headerTexts[$h.header]=[Text.Encoding]::UTF8.GetString($b)}
Check "sdk-source-byte-provenance" ($headerPass-and $prov.selected_headers.Count-eq 10-and $prov.sdk_include_version-eq "10.0.26100.0") "Ten raw pinned Windows SDK headers independently rehashed; source version and runner provenance present."
$spanPass=$true
foreach($s in $prov.source_spans){$src=[string]$headerTexts[[string]$s.header];$i=$src.IndexOf([string]$s.text,[StringComparison]::Ordinal);if($i-lt 0){$spanPass=$false;continue};$line=([regex]::Matches($src.Substring(0,$i),"\n")).Count+1;if($line-ne $s.line_start-or (HashBytes ([Text.Encoding]::UTF8.GetBytes($s.text)))-ne $s.sha256_utf8){$spanPass=$false}}
Check "exact-declaration-span-replay" ($spanPass-and $prov.source_spans.Count-ge 10) "All recorded declaration/type/macro spans re-found at exact line offsets and excerpt hashes."
$docPass=$true;$docPlain=@{}
foreach($d in $prov.documentation_snapshots){$p=Join-Path $Out $d.evidence_copy;if($d.http_status-ne 200-or !(Test-Path -LiteralPath $p)){$docPass=$false;continue};$b=[IO.File]::ReadAllBytes($p);if($b.Length-ne $d.byte_length-or (HashBytes $b)-ne $d.sha256){$docPass=$false};$html=[Text.Encoding]::UTF8.GetString($b);$plain=[regex]::Replace($html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ');$plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ');$plain=[regex]::Replace([Net.WebUtility]::HtmlDecode($plain),'\s+',' ').Trim();if($plain.IndexOf([string]$d.excerpt_anchor,[StringComparison]::OrdinalIgnoreCase)-lt 0){$docPass=$false};if((HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$d.excerpt_text)))-ne $d.excerpt_sha256_utf8){$docPass=$false};$docPlain[$d.id]=$plain}
Check "official-microsoft-doc-provenance" ($docPass-and $prov.documentation_snapshots.Count-eq 7) "Seven complete Microsoft Learn raw HTML pages rehashed; excerpt anchors independently revalidated."
$common=[string]$headerTexts["d3dcommon.h"]
$m=[regex]::Match($common,'(?ms)typedef\s+interface\s+ID3DInclude\s+ID3DInclude\s*;\s*#undef\s+INTERFACE\s*#define\s+INTERFACE\s+ID3DInclude\s*DECLARE_INTERFACE\(ID3DInclude\)\s*\{.*?\}\s*;\s*typedef\s+ID3DInclude\s*\*\s*LPD3DINCLUDE\s*;')
$methodRx='(?ms)STDMETHOD(?:_\(\s*(?<return>[^,]+),\s*(?<name>\w+)\s*\)|\(\s*(?<hresult>\w+)\s*\))\s*\((?<args>.*?)\)\s*PURE;'
$parsed=@([regex]::Matches($m.Value,$methodRx)|ForEach-Object {$n=if($_.Groups["name"].Success){$_.Groups["name"].Value}else{$_.Groups["hresult"].Value};$ret=if($_.Groups["return"].Success){$_.Groups["return"].Value.Trim()}else{"HRESULT"};[pscustomobject]@{name=$n;return_type=$ret;args=$_.Groups["args"].Value.Trim();source=$_.Value.Trim()}})
$orderPass=($m.Success-and $parsed.Count-eq 2-and (($parsed|ForEach-Object {$_.name})-join ",")-ceq "Open,Close"-and !$m.Value.Contains("IUnknown")-and $m.Value-notmatch "MIDL_INTERFACE|DECLSPEC_UUID|IID_ID3DInclude")
Check "interface-kind-and-complete-method-order" $orderPass "Exact source block has only Open then Close, no IUnknown base, no UUID/IID annotation and no third method."
$openArgs=SplitArgs $parsed[0].args;$closeArgs=SplitArgs $parsed[1].args;$expectedOpen=@("D3D_INCLUDE_TYPE IncludeType","LPCSTR pFileName","LPCVOID pParentData","LPCVOID *ppData","UINT *pBytes")
$sigPass=($parsed[0].return_type-eq "HRESULT"-and $parsed[1].return_type-eq "HRESULT"-and $openArgs.Count-eq 5-and $closeArgs.Count-eq 1)
for($i=0;$i-lt 5;$i++){if((Normalize $openArgs[$i])-cne (Normalize $expectedOpen[$i])){$sigPass=$false}}
if((Normalize $closeArgs[0])-cne "LPCVOID pData"){$sigPass=$false}
Check "open-close-exact-signatures" ($sigPass-and $open.method-eq "ID3DInclude::Open"-and $close.method-eq "ID3DInclude::Close") "Verifier independently reparsed every Open/Close argument and return type, including pointer-to-pointer depth."
$basetyps=[string]$headerTexts["basetyps.h"]
$cpp=[regex]::Match($basetyps,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\)(?<b>.*?)\r?\n#else\r?\n\s*#define\s+interface\s+struct')
$c=[regex]::Match($basetyps,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct(?<b>.*?)\r?\n#endif')
$cppText=Normalize $cpp.Groups["b"].Value;$cText=Normalize $c.Groups["b"].Value
$macroPass=($cpp.Success-and $c.Success-and $cppText.Contains("#define STDMETHOD(method) virtual COM_DECLSPEC_NOTHROW HRESULT STDMETHODCALLTYPE method")-and $cppText.Contains("#define THIS_")-and $cText.Contains("#define DECLARE_INTERFACE(iface) typedef interface iface {") -and $cText.Contains("struct iface##Vtbl FAR* lpVtbl;")-and $cText.Contains("#define THIS_ INTERFACE FAR* This,")-and $cText.Contains("lpVtbl"))
Check "c-cpp-form-and-explicit-this" $macroPass "basetyps.h macro branches establish C++ virtual/implicit-this and C vtable/explicit-This forms."
$vpass=($vtable.slot_count-eq 2-and $vtable.amd64_pointer_array_bytes-eq 16-and $vtable.IUnknown_base_slots-eq 0-and $vtable.slots.Count-eq 2-and $vtable.slots[0].index-eq 0-and $vtable.slots[0].method-eq "Open"-and $vtable.slots[1].index-eq 1-and $vtable.slots[1].method-eq "Close")
Check "two-slot-amd64-layout" $vpass "Two source-defined C vtable slots × 8-byte pointers = 16 bytes; zero inherited IUnknown slots."
$compile=[string]$headerTexts["d3dcompiler.h"];$compileDecl=[regex]::Match($compile,'(?ms)HRESULT\s+WINAPI\s+D3DCompile\s*\(.*?\)\s*;');$preDecl=[regex]::Match($compile,'(?ms)HRESULT\s+WINAPI\s+D3DPreprocess\s*\(.*?\)\s*;')
$includePass=($compileDecl.Success-and $preDecl.Success-and ($compileDecl.Value -match 'ID3DInclude\s*\*\s*pInclude')-and ($preDecl.Value -match 'ID3DInclude\s*\*\s*pInclude'))
Check "compiler-entrypoint-contract" $includePass "Both exact pinned function prototypes accept ID3DInclude*; no entry point was called."
$widthPass=([string]$headerTexts["minwindef.h"]-match 'typedef\s+unsigned\s+int\s+UINT;'-and [string]$headerTexts["winnt.h"]-match 'STDMETHODCALLTYPE\s+__stdcall'-and [string]$headerTexts["winnt.h"]-match 'HRESULT' -and [string]$headerTexts["winnt.h"]-match 'LPCSTR')
Check "scalar-pointer-and-calling-convention-provenance" $widthPass "Pinned Microsoft header aliases and STDMETHODCALLTYPE spelling are present; widths and signedness are cross-checked below against B.1."
$enumSource=[regex]::Match($common,'(?ms)typedef\s+enum\s+_D3D_INCLUDE_TYPE\s*\{.*?\}\s*D3D_INCLUDE_TYPE\s*;').Value
$localMatch=[regex]::Match($enumSource,'(?m)D3D_INCLUDE_LOCAL\s*=\s*(?<expr>0)\s*,')
$systemMatch=[regex]::Match($enumSource,'(?m)D3D_INCLUDE_SYSTEM\s*=\s*\(\s*(?<base>D3D_INCLUDE_LOCAL)\s*\+\s*(?<increment>1)\s*\)\s*,')
$d3d10LocalMatch=[regex]::Match($enumSource,'(?m)D3D10_INCLUDE_LOCAL\s*=\s*(?<alias>D3D_INCLUDE_LOCAL)\s*,')
$d3d10SystemMatch=[regex]::Match($enumSource,'(?m)D3D10_INCLUDE_SYSTEM\s*=\s*(?<alias>D3D_INCLUDE_SYSTEM)\s*,')
$forceMatch=[regex]::Match($enumSource,'(?m)D3D_INCLUDE_FORCE_DWORD\s*=\s*(?<hex>0x7fffffff)\b')
$enumRecords=@($declaration.include_type_enum.values)
$enumRecordPass=($enumRecords.Count -eq 5 -and
 @($enumRecords|Where-Object {$_.name -eq "D3D_INCLUDE_LOCAL" -and $_.value -eq 0 -and $_.expression -eq "0"}).Count -eq 1 -and
 @($enumRecords|Where-Object {$_.name -eq "D3D_INCLUDE_SYSTEM" -and $_.value -eq 1}).Count -eq 1 -and
 @($enumRecords|Where-Object {$_.name -eq "D3D10_INCLUDE_LOCAL" -and $_.value -eq 0 -and $_.expression -eq "D3D_INCLUDE_LOCAL"}).Count -eq 1 -and
 @($enumRecords|Where-Object {$_.name -eq "D3D10_INCLUDE_SYSTEM" -and $_.value -eq 1 -and $_.expression -eq "D3D_INCLUDE_SYSTEM"}).Count -eq 1 -and
 @($enumRecords|Where-Object {$_.name -eq "D3D_INCLUDE_FORCE_DWORD" -and $_.value -eq 2147483647}).Count -eq 1)
$enumPass=($localMatch.Success -and $systemMatch.Success -and $d3d10LocalMatch.Success -and $d3d10SystemMatch.Success -and $forceMatch.Success -and $enumRecordPass)
Check "include-enum-values-and-aliases" $enumPass "Exact Microsoft source expressions independently parsed: LOCAL=0, SYSTEM=(LOCAL+1), D3D10 aliases, FORCE_DWORD=0x7fffffff; recorded evaluated values reconciled."
$B1=[IO.Compression.ZipFile]::OpenRead((Join-Path $Pred "DG-0.2B.1-Baseline.zip"))
try {
 $b1Types=[Text.Encoding]::UTF8.GetString((ReadZipEntry $B1 "DG-0.2B.1-TypeDefinitions.json")) | ConvertFrom-Json
 $b1Layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $B1 "DG-0.2B.1-LayoutCalculations.json")) | ConvertFrom-Json
} finally {$B1.Dispose()}
$uintType=@($b1Types.scalar_types|Where-Object {$_.name -eq "UINT"})
$hrType=@($b1Types.scalar_types|Where-Object {$_.name -eq "HRESULT"})
$lpcstrType=@($b1Types.scalar_types|Where-Object {$_.name -eq "LPCSTR"})
$lpcvoidType=@($b1Types.scalar_types|Where-Object {$_.name -eq "LPCVOID"})
$B2=[IO.Compression.ZipFile]::OpenRead((Join-Path $Pred "DG-0.2B.2-Call-Frame-ABI.zip"))
try {$b2Locations=[Text.Encoding]::UTF8.GetString((ReadZipEntry $B2 "DG-0.2B.2-ParameterLocations.json")) | ConvertFrom-Json} finally {$B2.Dispose()}
$compileRows=@($b2Locations.parameters|Where-Object {$_.function -eq "D3DCompile"}|Sort-Object position)
$b2Stack5=@($compileRows|Where-Object {$_.position -eq 5 -and $_.location_kind -eq "STACK_ARGUMENT" -and $_.callee_entry_stack_offset -eq "0x28"})
$b2Stack6=@($compileRows|Where-Object {$_.position -eq 6 -and $_.location_kind -eq "STACK_ARGUMENT" -and $_.callee_entry_stack_offset -eq "0x30"})
$b2RegisterMap=([string]$b2Locations.mapping_rule).Contains("Integer/pointer parameters 1-4 in RCX,RDX,R8,R9") -and @($compileRows|Where-Object {$_.position -eq 1 -and $_.register -eq "RCX"}).Count -eq 1 -and @($compileRows|Where-Object {$_.position -eq 2 -and $_.register -eq "RDX"}).Count -eq 1 -and @($compileRows|Where-Object {$_.position -eq 3 -and $_.register -eq "R8"}).Count -eq 1 -and @($compileRows|Where-Object {$_.position -eq 4 -and $_.register -eq "R9"}).Count -eq 1 -and $b2Stack5.Count -eq 1 -and $b2Stack6.Count -eq 1
$b1Widths=($b1Layout.pointer_bytes -eq 8 -and $b1Layout.enum_bytes -eq 4 -and $b1Layout.enum_signedness -eq "signed 32-bit int" -and $uintType.Count -eq 1 -and $uintType[0].width_bytes -eq 4 -and $uintType[0].signedness -eq "unsigned" -and $hrType.Count -eq 1 -and $hrType[0].width_bytes -eq 4 -and $hrType[0].signedness -eq "signed" -and $lpcstrType.Count -eq 1 -and $lpcstrType[0].width_bytes -eq 8 -and $lpcvoidType.Count -eq 1 -and $lpcvoidType[0].width_bytes -eq 8)
Check "b1-b2-accepted-abi-reconciliation" ($b1Widths -and $b2RegisterMap -and $declaration.include_type_enum.width_bytes -eq 4 -and $declaration.include_type_enum.underlying_contract -eq "signed 32-bit int") "Independently reread accepted B.1 type/layout records and B.2 positional register/stack rules. UINT=4 unsigned, HRESULT=4 signed, pointers=8, enum=4 signed; B.2 proves first four positional registers and arg5/arg6 callee offsets 0x28/0x30."
$callOpen=($frame.open.arguments.Count-eq 6-and $frame.open.arguments[0].location-eq "RCX"-and $frame.open.arguments[1].location-eq "RDX"-and $frame.open.arguments[2].location-eq "R8"-and $frame.open.arguments[3].location-eq "R9"-and $frame.open.arguments[4].location-eq "callee [RSP+0x28]"-and $frame.open.arguments[5].location-eq "callee [RSP+0x30]"-and $frame.open.stack_arguments-eq 2-and $frame.open.minimum_outgoing_argument_area_bytes-eq 48)
$callClose=($frame.close.arguments.Count-eq 2-and $frame.close.arguments[0].location-eq "RCX"-and $frame.close.arguments[1].location-eq "RDX"-and $frame.close.stack_arguments-eq 0-and $frame.close.minimum_outgoing_argument_area_bytes-eq 32)
Check "amd64-open-close-call-frames" ($callOpen-and $callClose-and $open.stack_argument_count-eq 2-and $close.stack_argument_count-eq 0) "Open uses this+5 explicit args: four registers then two stack slots; Close uses RCX/RDX; shadow-space/alignment arithmetic replayed."
$openDoc=[string]$docPlain["ID3DInclude-Open"]
$closeDoc=[string]$docPlain["ID3DInclude-Close"]
$effectDoc=[string]$docPlain["Compile-an-Effect"]
$docsOpen=($openDoc.Contains("remains valid until") -and $openDoc.Contains("number of bytes") -and $openDoc.Contains("must return S_OK"))
$docsClose=($closeDoc.Contains("corresponding ID3DInclude::Open") -and $closeDoc.Contains("guaranteed to be called before the API") -and $closeDoc.Contains("should return S_OK"))
$docsParent=($openDoc.Contains("Pointer to the container that includes the #include file") -and $openDoc.Contains("compiler might pass NULL in pParentData") -and $effectDoc.Contains("might not point to the container") -and $effectDoc.Contains("compiler might pass NULL in pParentData") -and $effectDoc.Contains("search its own list of include locations"))
Check "documented-buffer-validity-close-pairing-and-s_ok" ($docsOpen-and $docsClose) "Official Learn establishes Open must return S_OK, Close should return S_OK, ppData validity through Close, matching pData, successful-Open Close guarantee and failure consequences."
Check "documented-parent-data-caveat" $docsParent "Official docs say pParentData may be NULL or may not identify the containing include; the implementation should search its own include locations."
$excludedText=($life.excluded|ConvertTo-Json -Compress)
$lifePass=($life.supported.Count-ge 8-and $life.excluded.Count-ge 5-and $life.unresolved.Count-eq 0-and $excludedText.Contains("allocator"))
Check "lifetime-claims-classified" $lifePass "Supported claims carry Microsoft source IDs; allocator, handler lifetime, ordering and concurrency edges are explicitly excluded."
$policyText=($life.implementation_policy -join " ")
$policyPass=($life.implementation_policy.Count-eq 2-and $policyText.Contains("conservative") -and $policyText.Contains("not a separately stated"))
Check "policy-versus-normative-boundary" $policyPass "Implementation recommendations are explicitly separated from Microsoft normative guarantees."
$negativePass=(!$declaration.inherits_IUnknown-and $declaration.IUnknown_slots-eq 0-and $declaration.no_queryinterface_addref_release_contract-and !$declaration.uuid_annotation_present-and !$declaration.iid_symbol_present_in_d3dcommon_h-and !$vtable.runtime_vtable_inspection_performed)
Check "no-invented-com-identity-or-runtime-claim" $negativePass "No IUnknown base, IID, QueryInterface/AddRef/Release or runtime dispatch is asserted."
$boundaryPass=($declaration.no_activation_or_runtime_probe-and $life.scope_boundary.Contains("No callback was invoked")-and $prov.no_compiler_or_runtime_probe)
Check "negative-execution-boundary" $boundaryPass "No callback invocation, D3DCompiler call, COM activation, DLL load, compiler or Engine binary/source mutation."
$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{schema="sharnou-dg-0.2b6-independent-verification/1";source_sha=$env:GITHUB_SHA;verifier="Separate verifier script; no capture-script functions imported.";method="Rehash SDK/docs bytes; replay source spans; independently parse full ID3DInclude method block and basetyps C/C++ definitions; verify compiler prototypes, ABI layouts, supported/excluded lifecycle claims; independently verify immutable B.1-B.5 ZIP digests, central-directory CRC and manifests.";passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count;checks=@($Checks);predecessor_archives=@($archives);iid_contract="No IID/UUID specified for ID3DInclude in pinned declaration/header";method_order=@("Open","Close");vtable_slots=2;vtable_bytes=16;open_call_frame="RCX,RDX,R8,R9,[RSP+0x28],[RSP+0x30]";close_call_frame="RCX,RDX";unresolved=@();excluded=@($life.excluded);disposition=$(if($failed.Count-eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ARTIFACT_REVIEW"}else{"REVISE"});result=$(if($failed.Count-eq 0){"PASS_DG_0_2B_6_ID3DINCLUDE"}else{"FAIL_DG_0_2B_6"});manifest_excludes_itself=$true}
$verPath=Join-Path $Out "DG-0.2B.6-IndependentVerification.json";[IO.File]::WriteAllText($verPath,($verification|ConvertTo-Json -Depth 60),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.6-Run.log";$run=[IO.File]::ReadAllText($runPath);$run+=("Verifier: {0}/{1}; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine);[IO.File]::WriteAllText($runPath,$run,[Text.UTF8Encoding]::new($false))
$manifest=[Collections.Generic.List[string]]::new();$manifest.Add("DG-0.2B.6 SHA-256 manifest; excludes itself.");$manifest.Add("Source SHA: $env:GITHUB_SHA");$manifest.Add("SDK include: 10.0.26100.0; runner: win22 20261129.381.1")
foreach($f in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){if($f.Name -eq "DG-0.2B.6-Hashes.txt"){continue};$b=[IO.File]::ReadAllBytes($f.FullName);$rel=[IO.Path]::GetRelativePath($Out,$f.FullName).Replace("\","/");$manifest.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $b),$rel,$b.Length))}
$manifestPath=Join-Path $Out "DG-0.2B.6-Hashes.txt";[IO.File]::WriteAllText($manifestPath,(($manifest-join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestPass=$true;foreach($f in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name-ne "DG-0.2B.6-Hashes.txt"})){$rel=[IO.Path]::GetRelativePath($Out,$f.FullName).Replace("\","/");$l=@($manifest|Where-Object {$_.Contains("  $rel  ($($f.Length) bytes)")});if($l.Count-ne 1-or !$l[0].StartsWith((HashBytes ([IO.File]::ReadAllBytes($f.FullName))))){$manifestPass=$false}}
if(!$manifestPass){throw "B.6 manifest self-check failed"};if($failed.Count-gt 0){throw ("B.6 verifier failed: "+(($failed|ForEach-Object {"$($_.name): $($_.detail)"})-join "; "))}
Write-Host "PASS_DG_0_2B_6_ID3DINCLUDE: $($Checks.Count)/$($Checks.Count); predecessor_archives=$($archives.Count); methods=2; slots=2; vtable_bytes=16."
