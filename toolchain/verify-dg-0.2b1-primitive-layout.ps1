[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.1")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root=[System.IO.Path]::GetFullPath($EvidenceDirectory)
$checks=[System.Collections.Generic.List[object]]::new()
$fail=[System.Collections.Generic.List[string]]::new()
function C([string]$n,[bool]$ok,[string]$d){$checks.Add([pscustomobject]@{name=$n;passed=$ok;detail=$d});if(!$ok){$fail.Add("$n : $d")};Write-Host ("[{0}] {1} - {2}" -f $(if($ok){"PASS"}else{"FAIL"}),$n,$d)}
function HashText([string]$s){$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)))).Replace("-","").ToLowerInvariant()}finally{$a.Dispose()}}
function J([string]$n){$p=Join-Path $root $n;if(!(Test-Path $p)){throw "Missing $n"};return (Get-Content $p -Raw -Encoding UTF8 | ConvertFrom-Json)}
function A([int]$v,[int]$a){return [int]([Math]::Ceiling($v/[double]$a)*$a)}
$t=J "DG-0.2B.1-TypeDefinitions.json";$l=J "DG-0.2B.1-LayoutCalculations.json";$p=J "DG-0.2B.1-SourceProvenance.json"
$hashFile=Join-Path $root "DG-0.2B.1-Hashes.txt";$unresolvedFile=Join-Path $root "DG-0.2B.1-Unresolved.md";$diffFile=Join-Path $root "DG-0.2B.1-DeclarationDiff.md"
C "runner" ($p.runner_image.os_build -eq 20348 -and $p.runner_image.runner_arch -eq "X64" -and $p.runner_image.image_version -eq "20261129.381.1") "Windows Server 2022 AMD64 pinned image"
C "sdk" ($p.sdk_include_version -eq "10.0.26100.0" -and @($p.matched_microsoft_sdk_product | Where-Object {$_.publisher -eq "Microsoft Corporation" -and $_.display_name -eq "Windows Software Development Kit - Windows 10.0.26100.9457"}).Count -eq 1) "Pinned Microsoft SDK include/product provenance"
C "no runtime" ($t.no_compiler_probe -eq $true -and $t.no_runtime_calls -eq $true) "No compiler probes, D3D APIs, COM methods or callbacks"
$hm=@{};$bad=0
foreach($h in $p.selected_headers){$f=Join-Path $root ($h.evidence_copy -replace "/",[IO.Path]::DirectorySeparatorChar);if(!(Test-Path $f)){$bad++;continue};$it=Get-Item $f;$sha=(Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant();if($it.Length -ne [int64]$h.byte_length -or $sha -ne $h.sha256){$bad++};$hm[[string]$h.header]=[IO.File]::ReadAllText($f)}
C "raw headers" ($bad -eq 0 -and $hm.Count -eq $p.selected_headers.Count) "Rehashed $($p.selected_headers.Count) raw Microsoft headers"
$all=@();$all+=@($t.typedef_source_blocks);$all+=@($t.special_declarations);$all+=@($t.function_declarations);$all+=@($t.refiid_source_context);$bad=0
foreach($b in $all){
    if($null -eq $b -or $b.extraction -eq "NOT_FOUND" -or !$hm.ContainsKey([string]$b.header)){$bad++;continue}
    $src=[string]$hm[[string]$b.header]
    $at=$src.IndexOf([string]$b.text,[StringComparison]::Ordinal)
    if($at -lt 0){$bad++;continue}
    $actualStart=1+([regex]::Matches($src.Substring(0,$at),'\r?\n')).Count
    $actualEnd=$actualStart+([regex]::Matches([string]$b.text,'\r?\n')).Count
    if($actualStart -ne [int]$b.line_start -or $actualEnd -ne [int]$b.line_end -or (HashText ([string]$b.text)) -ne [string]$b.sha256_utf8){$bad++}
}
C "source spans" ($bad -eq 0 -and $all.Count -gt 0) "Source blocks, line spans and extraction hashes ($($all.Count) records)"
$expected=@{CHAR=@("char",1,1);BYTE=@("unsigned char",1,1);WORD=@("unsigned short",2,2);SHORT=@("short",2,2);USHORT=@("unsigned short",2,2);INT=@("int",4,4);UINT=@("unsigned int",4,4);LONG=@("long",4,4);ULONG=@("unsigned long",4,4);DWORD=@("unsigned long",4,4);BOOL=@("int",4,4);HRESULT=@("long",4,4);INT8=@("signed char",1,1);INT16=@("short",2,2);INT32=@("int",4,4);INT64=@("__int64",8,8);UINT8=@("unsigned char",1,1);UINT16=@("unsigned short",2,2);UINT32=@("unsigned int",4,4);UINT64=@("unsigned __int64",8,8);SIZE_T=@("ULONG_PTR",8,8);SSIZE_T=@("LONG_PTR",8,8);INT_PTR=@("__int64",8,8);UINT_PTR=@("unsigned __int64",8,8);LONG_PTR=@("__int64",8,8);ULONG_PTR=@("unsigned __int64",8,8);DWORD_PTR=@("ULONG_PTR",8,8);LPCSTR=@("pointer to const CHAR",8,8);LPCVOID=@("pointer to const void",8,8);LPVOID=@("pointer to void",8,8);GUID=@("struct _GUID",16,4)}
$bad=0;foreach($s in $t.scalar_types){if(!$expected.ContainsKey([string]$s.name)){$bad++;continue};$e=$expected[[string]$s.name];if($s.canonical_type -ne $e[0] -or [int]$s.width_bytes -ne $e[1] -or [int]$s.alignment_bytes -ne $e[2] -or !$s.source_evidence_found){$bad++}};if($t.scalar_types.Count -ne $expected.Count){$bad++}
C "scalar typedefs" ($bad -eq 0) "All 31 fixed-width, Win32, pointer-sized and pointer aliases against independent LLP64 expectations"
$bad=0
foreach($s in $l.structs){$cur=0;$max=1;foreach($m in $s.members){$off=A $cur ([int]$m.alignment_bytes);if([int]$m.offset_bytes -ne $off -or [int]$m.padding_before -ne ($off-$cur)){$bad++};$cur=$off+[int]$m.size_bytes;if([int]$m.alignment_bytes -gt $max){$max=[int]$m.alignment_bytes}};$sz=A $cur $max;$pad=0;foreach($m in $s.members){$pad += [int]$m.padding_before};if([int]$s.alignment_bytes -ne $max -or [int]$s.size_bytes -ne $sz -or [int]$s.tail_padding_bytes -ne ($sz-$cur) -or [int]$s.internal_padding_bytes -ne $pad){$bad++}}
C "layout arithmetic" ($bad -eq 0 -and $l.structs.Count -eq 2) "Independent recalculation of both aggregate layouts"
$g=@($l.structs | Where-Object {$_.type -eq "GUID"});$ok=$g.Count -eq 1
if($ok){$want=@(@("Data1","unsigned long",0,4,4),@("Data2","unsigned short",4,2,2),@("Data3","unsigned short",6,2,2),@("Data4","unsigned char[8]",8,8,1));if($g[0].members.Count -ne 4){$ok=$false}else{for($i=0;$i -lt 4;$i++){$m=$g[0].members[$i];$w=$want[$i];if($m.name -ne $w[0] -or $m.declared_type -ne $w[1] -or [int]$m.offset_bytes -ne $w[2] -or [int]$m.size_bytes -ne $w[3] -or [int]$m.alignment_bytes -ne $w[4]){$ok=$false}}}}
C "GUID source fields" $ok "GUID native field types/order/offsets match guiddef.h"
$m=@($l.structs | Where-Object {$_.type -eq "D3D_SHADER_MACRO"});$ok=$m.Count -eq 1
if($ok){$x=$m[0];$ok=$x.members.Count -eq 2 -and $x.members[0].name -eq "Name" -and $x.members[1].name -eq "Definition" -and $x.members[0].declared_type -eq "LPCSTR" -and $x.members[1].declared_type -eq "LPCSTR" -and [int]$x.size_bytes -eq 16 -and [int]$x.alignment_bytes -eq 8}
C "shader macro" $ok "Two LPCSTR fields; offsets 0/8, size 16, alignment 8"
$inc=@($t.special_declarations | Where-Object {$_.id -eq "D3D_INCLUDE_TYPE"});$ok=$inc.Count -eq 1
if($ok){$x=[string]$inc[0].text;$ok=$x -match 'D3D_INCLUDE_LOCAL\s*=\s*0' -and $x -match 'D3D_INCLUDE_SYSTEM\s*=\s*\(\s*D3D_INCLUDE_LOCAL\s*\+\s*1\s*\)' -and $x -match 'D3D10_INCLUDE_LOCAL\s*=\s*D3D_INCLUDE_LOCAL' -and $x -match 'D3D10_INCLUDE_SYSTEM\s*=\s*D3D_INCLUDE_SYSTEM' -and $x -match 'D3D_INCLUDE_FORCE_DWORD\s*=\s*0x7fffffff'}
C "include enum aliases" $ok "LOCAL=0, SYSTEM=LOCAL+1, D3D10 names are aliases (not 2/3)"
C "enum width" (@($l.enum_contracts | Where-Object {$_.size_bytes -eq 4 -and $_.alignment_bytes -eq 4}).Count -eq 3) "Three relevant enums are 32-bit"
$apis=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble");$names=@($t.function_declarations | ForEach-Object {$_.id});$ok=$names.Count -eq 6;foreach($n in $apis){if($names -notcontains $n){$ok=$false}}
C "six prototypes" $ok "All six WINAPI declarations captured"
$need=@("LPCVOID","LPCSTR","CONST D3D_SHADER_MACRO*","ID3DInclude*","ID3DBlob**","void**","REFIID");$ok=$true;foreach($n in $need){if(@($t.pointer_forms | Where-Object {$_.spelling -eq $n -and [int]$_.width_bytes -eq 8 -and [int]$_.alignment_bytes -eq 8}).Count -ne 1){$ok=$false}}
C "pointer forms" $ok "Interface pointers and pointer-to-pointer representations are 8-byte values"
$ref=[string]$t.refiid_source_context.text;$ok=$ref -match '(?s)#ifdef\s+__cplusplus\s*#define\s+REFIID\s+const\s+IID\s*&' -and $ref -match '(?s)#else\s*#define\s+REFIID\s+const\s+IID\s*\*\s*__MIDL_CONST'
C "REFIID forms" $ok "C++ const IID& and C const IID*"
$docs=@($p.microsoft_rule_summaries);$ok=$docs.Count -ge 3;foreach($d in $docs){if((HashText ([string]$d.rule_summary)) -ne [string]$d.rule_summary_sha256 -or (HashText ([string]$d.verified_excerpt)) -ne [string]$d.verified_excerpt_sha256){$ok=$false}}
C "Microsoft rule refs" $ok "Three first-party data-model, x64 layout and pack-rule snapshots hashed"
$pack=0
foreach($h in $p.selected_headers){
    if(!$hm.ContainsKey([string]$h.header)){continue}
    $srcLines=[string]$hm[[string]$h.header] -split '\r?\n'
    foreach($ln in $srcLines){
        if($ln -match '^\s*#\s*pragma\s+pack|^\s*#\s*include\s*[<"].*(?:pshpack|poppack)|\bDECLSPEC_ALIGN\s*\(|__declspec\s*\(\s*align'){$pack++}
    }
}
C "pack inventory" ($pack -eq $p.packing_directives.Count) "Independent directive count $pack equals source provenance manifest"
$ok=$true;foreach($target in @(@{f="guiddef.h";n=22},@{f="d3dcommon.h";n=397})){if(!$hm.ContainsKey($target.f)){$ok=$false;continue};$ls=[string]$hm[$target.f] -split '\r?\n';$lo=[Math]::Max(0,$target.n-41);$hi=[Math]::Min($ls.Length-1,$target.n+15);$near=$ls[$lo..$hi] -join [Environment]::NewLine;if($near -match '(?im)^\s*#\s*pragma\s+pack|^\s*#\s*include\s*[<"].*(?:pshpack|poppack)|\bDECLSPEC_ALIGN\s*\(|__declspec\s*\(\s*align'){$ok=$false}}
C "target pack context" $ok "No target-local pack/alignment override near GUID and D3D_SHADER_MACRO"

$pass=$fail.Count -eq 0
$v=[pscustomobject]@{schema="sharnou-dg-0.2b1-independent-verification/1";source_sha=$t.source_sha;sdk_include_version=$p.sdk_include_version;runner_image=$p.runner_image;verifier="Separate independent PowerShell implementation.";method="Rehash headers; validate exact source spans; recalculate layouts; check typedef map, enum aliases, pointer forms, REFIID and packing inventory.";compiler_or_runtime_probe=$false;passed_checks=@($checks | Where-Object {$_.passed}).Count;failed_checks=@($checks | Where-Object {!$_.passed}).Count;checks=@($checks);unresolved=@($fail);result=$(if($pass){"PASS_DG_0_2B_1_BOUNDED_TYPE_LAYOUT"}else{"FAIL_DG_0_2B_1"});disposition=$(if($pass){"ACCEPT_CANDIDATE_PENDING_ZIP_INSPECTION"}else{"REVISE_OR_DEFER"})}
$v | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $root "DG-0.2B.1-IndependentVerification.json") -Encoding UTF8
if($pass){@("# DG-0.2B.1 unresolved items","","**Independent verifier:** PASS for the bounded primitive type/layout surface.","","No unresolved type width/signedness, pointer representation, GUID/D3D_SHADER_MACRO layout, enum alias, source provenance, source span, or pack-inventory fact remains inside B.1 scope.","","**Disposition:** ACCEPT CANDIDATE only. External ZIP inspection and digest reconciliation remain mandatory before milestone acceptance.","","Excluded: B.2 call frames, B.3 semantic GUID/HRESULT contracts, B.4/B.5 COM vtables, B.6 callback ABI/lifetime, runtime invocation, Engine source/import/EXE modification, OS support, redistribution and loader safety.") | Set-Content $unresolvedFile -Encoding UTF8
if(Test-Path $diffFile){$d=Get-Content $diffFile -Raw -Encoding UTF8;$d=$d -replace 'SOURCE-CAPTURE CANDIDATE; independent layout verification pending\. This is not ACCEPT\.','independent verifier PASS; external ZIP inspection and digest reconciliation pending. Not yet milestone ACCEPT.';Set-Content $diffFile $d -Encoding UTF8}}
else{@("# DG-0.2B.1 unresolved items","","**REVISE / DEFER** - independent verification failed:","",@($fail | ForEach-Object {"- $_"}),"","No next submilestone is authorized.") | Set-Content $unresolvedFile -Encoding UTF8}
$log=Join-Path $root "DG-0.2B.1-Run.log";Add-Content $log ("[{0}] Independent verification {1}; passed={2}; failed={3}." -f [DateTime]::UtcNow.ToString("o"),$v.result,$v.passed_checks,$v.failed_checks)
$manifest=[System.Collections.Generic.List[string]]::new();$manifest.Add("DG-0.2B.1 final SHA-256 manifest; excludes itself. ZIP digest seals the manifest.")
$manifest.Add("Source SHA: $($t.source_sha)");$manifest.Add("Runner image: $($p.runner_image.image_os) $($p.runner_image.image_version)");$manifest.Add("SDK include: $($p.sdk_include_version)")
foreach($h in $p.selected_headers){$f=Join-Path $root ($h.evidence_copy -replace "/",[IO.Path]::DirectorySeparatorChar);if(Test-Path $f){$manifest.Add(("{0}  {1}  ({2} bytes)" -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant(),$h.evidence_copy,(Get-Item $f).Length))}}
foreach($n in @("DG-0.2B.1-TypeDefinitions.json","DG-0.2B.1-LayoutCalculations.json","DG-0.2B.1-SourceProvenance.json","DG-0.2B.1-DeclarationDiff.md","DG-0.2B.1-Unresolved.md","DG-0.2B.1-IndependentVerification.json","DG-0.2B.1-Run.log")){$f=Join-Path $root $n;if(Test-Path $f){$manifest.Add(("{0}  {1}" -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant(),$n))}}
Set-Content $hashFile $manifest -Encoding UTF8
if(!$pass){exit 1}
Write-Host "B.1 independent verifier PASS; ZIP inspection still required."
