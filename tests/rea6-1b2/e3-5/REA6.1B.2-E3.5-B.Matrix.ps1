function SaveInput([string]$Root,[string]$Rel,[byte[]]$Data){
 WriteBytes (Join-Path $Root ($Rel.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Data
 return [pscustomobject]@{path=$Rel;bytes=$Data.Length;sha256=(HashBytes $Data)}
}
function AddCall([Collections.Generic.List[object]]$List,[string]$Lane,[string]$Id,[string]$Mode,[byte[]]$Source,[string]$InputPath,[int]$Capacity,[int]$Return,[byte[]]$Written,[int]$WriteLen,[string]$Class,[int]$TokenCount=0,[string]$TokenSha='',[uint32[]]$HeaderFields=$null,[bool]$NullInput=$false,[bool]$NullOutput=$false){
 $List.Add([pscustomobject]@{lane=$Lane;case_id=$Id;mode=$Mode;input_bytes=$Source;input_path=$InputPath;input_sha256=$(if($null -eq $Source){''}else{HashBytes $Source});input_length=$(if($null -eq $Source){0}else{$Source.Length});capacity=$Capacity;expected_return=$Return;expected_written_bytes=$Written;expected_written_length=$WriteLen;expected_class=$Class;expected_token_count=$TokenCount;expected_token_sha256=$TokenSha;expected_header_fields=$HeaderFields;null_input=$NullInput;null_output=$NullOutput})
}
function AddBoundaryCase([Collections.Generic.List[object]]$List,[string]$Root,[string]$Id,[byte[]]$Source,[string]$Rel,[int]$Capacity,[int]$Return,[byte[]]$Written,[int]$WriteLen,[string]$Class,[int]$TokenCount=0,[string]$TokenSha='',[uint32[]]$HeaderFields=$null,[bool]$NullInput=$false,[bool]$NullOutput=$false){
 if($null -ne $Source){$null=SaveInput $Root $Rel $Source}
 AddCall $List 'BOUNDARY' $Id 'single' $Source $Rel $Capacity $Return $Written $WriteLen $Class $TokenCount $TokenSha $HeaderFields $NullInput $NullOutput
}
function BuildAllCases([string]$Root){
 foreach($d in @('inputs/b2','inputs/projection','inputs/boundary','expected/projection')){New-Item -ItemType Directory -Path (Join-Path $Root $d) -Force|Out-Null}
 $cases=[Collections.Generic.List[object]]::new()
 $b2=ReadJson (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json')
 if($b2.schema-ne 'sharnou-rea6-1b2-byte-lexer-corpus/1' -or $b2.cases.Count-ne 22){throw 'Normative B2 corpus schema/count mismatch.'}
 foreach($v in $b2.cases){
  switch([string]$v.source.kind){
   'frozen'{
    if($v.source.id-eq 'engine_hlsl'){$p=Join-Path $EngineRoot 'tests/rea4/engine_shader.hlsl';$sha='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1';$len=603}
    elseif($v.source.id-eq 'macro_hlsl'){$p=Join-Path $EngineRoot 'tests/rea4/macro_probe.hlsl';$sha='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f';$len=357}
    else{throw "Unknown B2 frozen source $($v.source.id)"}
    [byte[]]$src=ReadBytes $p;if($src.Length-ne $len -or (HashBytes $src)-ne $sha){throw "Frozen B2 source mismatch: $p"}
   }
   'inline_ascii'{$txt=[string]$v.source.text;if($txt.ToCharArray()|Where-Object{[int]$_-gt 127}){throw "Non-ASCII B2 source $($v.id)"};[byte[]]$src=[Text.Encoding]::ASCII.GetBytes($txt)}
   'hex_bytes'{[byte[]]$src=FromHex ([string]$v.source.hex)}
   default{throw "Unknown B2 source type $($v.source.kind)"}
  }
  $rel="inputs/b2/$($v.id).bin";$null=SaveInput $Root $rel $src
  if($v.class-eq 'token_success'){
   $n=[int]$v.expected.token_count_including_eof;$length=36+24*$n;if($length-gt 4194304){throw 'B2 response exceeds E1 bound.'}
   [uint32[]]$h=@(827082835,36,0,$n,0,0,0,0,0)
   AddCall $cases 'B2' $v.id 'exact' $src $rel $length 0 $null $length 'b2_success' $n ([string]$v.expected.token_record_sha256) $h
   [uint32[]]$sh=@(827082835,36,2,0,0,0,0,0,0)
   AddCall $cases 'B2' $v.id 'one-byte-short' $src $rel ($length-1) 0 (Header $sh) 36 'header' 0 '' $sh
  }elseif($v.class-eq 'lexical_rejection'){
   $dm=@{'SHN_LEX_INVALID_CHARACTER'=1;'SHN_LEX_INVALID_NUMBER'=2;'SHN_LEX_UNTERMINATED_COMMENT'=3;'SHN_LEX_NON_ASCII_SOURCE'=4}
   $dk=[int]$dm[[string]$v.expected.diagnostic]
   [uint32[]]$h=@(827082835,36,1,0,$dk,[int]$v.expected.byte_offset,[int]$v.expected.byte_length,[int]$v.expected.line,[int]$v.expected.column)
   [byte[]]$diag=Header $h
   AddCall $cases 'B2' $v.id 'exact' $src $rel 36 0 $diag 36 'header' 0 '' $h
   AddCall $cases 'B2' $v.id 'one-byte-short' $src $rel 35 -2 $null 0 'no-write'
  }else{throw "Unknown B2 class $($v.class)"}
 }
 $proj=BuildProjection
 foreach($c in $proj.cases){
  $rel="inputs/projection/$($c.name).bin";$null=SaveInput $Root $rel $c.bytes
  WriteBytes (Join-Path $Root "expected/projection/$($c.name).bin") $c.response.bytes
  if($c.response.status-eq 0){
   AddCall $cases 'PROJECTION' $c.name 'exact' $c.bytes $rel $c.response.bytes.Length 0 $c.response.bytes $c.response.bytes.Length 'full' $c.response.token_count $c.response.token_sha256 $c.response.header
   [uint32[]]$h=@(827082835,36,2,0,0,0,0,0,0)
   AddCall $cases 'PROJECTION' $c.name 'one-byte-short' $c.bytes $rel ($c.response.bytes.Length-1) 0 (Header $h) 36 'header' 0 '' $h
  }else{
   AddCall $cases 'PROJECTION' $c.name 'exact' $c.bytes $rel 36 0 $c.response.bytes 36 'header' 0 '' $c.response.header
   AddCall $cases 'PROJECTION' $c.name 'one-byte-short' $c.bytes $rel 35 -2 $null 0 'no-write'
  }
 }
 $bound=[Collections.Generic.List[object]]::new()
 [byte[]]$x=[Text.Encoding]::ASCII.GetBytes('x');[byte[]]$at=[Text.Encoding]::ASCII.GetBytes('@');[byte[]]$empty=[byte[]]::new(0)
 [uint32[]]$h2=@(827082835,36,2,0,0,0,0,0,0);[byte[]]$res2=Header $h2
 [uint32[]]$hd=@(827082835,36,1,0,1,0,1,1,1);[byte[]]$diag=Header $hd
 AddBoundaryCase $bound $Root 'T01' $empty 'inputs/boundary/T01.bin' 60 -1 $null 0 'no-write' 0 '' $null $true $false
 AddBoundaryCase $bound $Root 'T02' $x 'inputs/boundary/T02.bin' 84 -1 $null 0 'no-write' 0 '' $null $false $true
 AddBoundaryCase $bound $Root 'T03' $empty 'inputs/boundary/T03.bin' 60 -1 $null 0 'no-write' 0 '' $null $true $true
 AddBoundaryCase $bound $Root 'T04' $x 'inputs/boundary/T04.bin' 0 -2 $null 0 'no-write'
 AddBoundaryCase $bound $Root 'T05' $x 'inputs/boundary/T05.bin' 35 -2 $null 0 'no-write'
 $eof=SuccessResponse @([pscustomobject]@{kind=0;offset=0;length=0;line=1;column=1})
 AddBoundaryCase $bound $Root 'T06' $empty 'inputs/boundary/T06.bin' 60 0 $eof.bytes 60 'full' 1 $eof.token_sha256 $eof.header
 $xr=SuccessResponse @([pscustomobject]@{kind=1;offset=0;length=1;line=1;column=1},[pscustomobject]@{kind=0;offset=1;length=0;line=1;column=2})
 AddBoundaryCase $bound $Root 'T07' $x 'inputs/boundary/T07.bin' 36 0 $res2 36 'header' 0 '' $h2
 AddBoundaryCase $bound $Root 'T08' $x 'inputs/boundary/T08.bin' 84 0 $xr.bytes 84 'full' 2 $xr.token_sha256 $xr.header
 AddBoundaryCase $bound $Root 'T09' $x 'inputs/boundary/T09.bin' 83 0 $res2 36 'header' 0 '' $h2
 AddBoundaryCase $bound $Root 'T10' $at 'inputs/boundary/T10.bin' 36 0 $diag 36 'header' 0 '' $hd
 AddBoundaryCase $bound $Root 'T11' $at 'inputs/boundary/T11.bin' 35 -2 $null 0 'no-write'
 [byte[]]$white=[byte[]]::new(1048576);for($i=0;$i -lt $white.Length;$i++){$white[$i]=32}
 $wr=SuccessResponse @([pscustomobject]@{kind=0;offset=1048576;length=0;line=1;column=1048577})
 AddBoundaryCase $bound $Root 'T12' $white 'inputs/boundary/T12.bin' 60 0 $wr.bytes 60 'full' 1 $wr.token_sha256 $wr.header
 [byte[]]$whitePlus=[byte[]]::new(1048577);for($i=0;$i -lt $whitePlus.Length;$i++){$whitePlus[$i]=32}
 AddBoundaryCase $bound $Root 'T13' $whitePlus 'inputs/boundary/T13.bin' 60 0 $res2 36 'header' 0 '' $h2
 [byte[]]$many=[byte[]]::new(199997);$tok=[Collections.Generic.List[object]]::new()
 for($i=0;$i -lt 99999;$i++){$many[$i*2]=97;if($i -lt 99998){$many[$i*2+1]=32};$tok.Add([pscustomobject]@{kind=1;offset=$i*2;length=1;line=1;column=$i*2+1})}
 $tok.Add([pscustomobject]@{kind=0;offset=199997;length=0;line=1;column=199998})
 $mr=SuccessResponse $tok.ToArray();if($mr.bytes.Length -ne 2400036){throw 'T14 response length mismatch.'}
 AddBoundaryCase $bound $Root 'T14' $many 'inputs/boundary/T14.bin' 2400036 0 $mr.bytes 2400036 'full' 100000 $mr.token_sha256 $mr.header
 [byte[]]$manyPlus=[byte[]]::new(199999);for($i=0;$i -lt 100000;$i++){$manyPlus[$i*2]=97;if($i -lt 99999){$manyPlus[$i*2+1]=32}}
 AddBoundaryCase $bound $Root 'T15' $manyPlus 'inputs/boundary/T15.bin' 60 0 $res2 36 'header' 0 '' $h2
 foreach($b in $bound){$cases.Add($b)}
 if($cases.Count-ne 221 -or @($cases|Where-Object{$_.lane-eq 'B2'}).Count-ne 44 -or @($cases|Where-Object{$_.lane-eq 'PROJECTION'}).Count-ne 162 -or @($cases|Where-Object{$_.lane-eq 'BOUNDARY'}).Count-ne 15){throw "Matrix count mismatch: $($cases.Count)"}
 return [pscustomobject]@{cases=$cases.ToArray();projection=$proj}
}
function NewInterop{
 $an=[Reflection.AssemblyName]::new('E35BNativeInterop');$ab=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run);$m=$ab.DefineDynamicModule('Native')
 $t=$m.DefineType('NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
 $a=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl;$pres=[Reflection.MethodImplAttributes]::PreserveSig
 $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$a,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
 $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$a,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
 $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$a,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
 return $t.CreateType()
}
function NewDelegateType{
 $an=[Reflection.AssemblyName]::new('E35BDelegate');$ab=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run);$m=$ab.DefineDynamicModule('Delegate')
 $t=$m.DefineType('FourCountedSlots',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
 $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
 $ctor=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
 $inv=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$inv.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
 $t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
 return $t.CreateType()
}
function Initialize-PageGuardDiagnostics {
 if('Sharnou.E35B.PageGuard' -as [type]){return}
 $source=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('CnVzaW5nIFN5c3RlbTsKdXNpbmcgU3lzdGVtLkNvbGxlY3Rpb25zLkdlbmVyaWM7CnVzaW5nIFN5c3RlbS5SdW50aW1lLkludGVyb3BTZXJ2aWNlczsKbmFtZXNwYWNlIFNoYXJub3UuRTM1QiB7CiBwdWJsaWMgc3RhdGljIGNsYXNzIFBhZ2VHdWFyZCB7CiAgW1VubWFuYWdlZEZ1bmN0aW9uUG9pbnRlcihDYWxsaW5nQ29udmVudGlvbi5XaW5hcGkpXSBwdWJsaWMgZGVsZWdhdGUgaW50IFZlaChJbnRQdHIgcCk7CiAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yPXRydWUpXSBwdWJsaWMgc3RhdGljIGV4dGVybiBJbnRQdHIgQWRkVmVjdG9yZWRFeGNlcHRpb25IYW5kbGVyKHVpbnQgZmlyc3QsIFZlaCBoKTsKICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3I9dHJ1ZSldIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIHVpbnQgUmVtb3ZlVmVjdG9yZWRFeGNlcHRpb25IYW5kbGVyKEludFB0ciBoKTsKICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3I9dHJ1ZSldIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIGJvb2wgVmlydHVhbFByb3RlY3QoSW50UHRyIHAsIFVJbnRQdHIgbiwgdWludCBwcm90LCBvdXQgdWludCBvbGRQcm90KTsKICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRM YXN0RXJyb3I9dHJ1ZSldIHB1YmxpYyBzdGF0aWMgZXh0ZXJuIEludFB0ciBWaXJ0dWFsQWxsb2MoSW50UHRyIHAsIFVJbnRQdHIgbiwgdWludCB0eXBlLCB1aW50IHByb3QpOwogIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIFNldExhc3RFcnJvcj10cnVlKV0gcHVibGljIHN0YXRpYyBleHRlcm4gYm9vbCBWaXJ0dWFsRnJlZShJbnRQdHIgcCwgVUludFB0ciBuLCB1aW50IHR5cGUpOwogIHN0YXRpYyBWZWggcm9vdGVkOyBzdGF0aWMgSW50UHRyIGNvb2tpZT1JbnRQdHIuWmVybywgcGFnZT1JbnRQdHIuWmVybzsgc3RhdGljIHVsb25nIHNpemU7CiAgc3RhdGljIHJlYWRvbmx5IExpc3Q8c3RyaW5nPiBldmVudHM9bmV3IExpc3Q8c3RyaW5nPigpOyBzdGF0aWMgcmVhZG9ubHkgb2JqZWN0IGdhdGU9bmV3IG9iamVjdCgpOwogIHB1YmxpYyBzdGF0aWMgdm9pZCBBcm0oSW50UHRyIHAsIHVsb25nIG4pIHsKICAgRGlzYXJtKCk7IGxvY2soZ2F0ZSl7ZXZlbnRzLkNsZWFyKCk7cGFnZT1wO3NpemU9bjt9CiAgIHJvb3RlZD1IYW5kbGU7Y29va2llPUFkZFZlY3RvcmVkRXhjZXB0aW9uSGFuZGxlcigxLHJvb3RlZCk7CiAgIGlmKGNvb2tpZT09SW50UHRyLlplcm8pdGhyb3cgbmV3IEludmFsaWRPcGVyYXRpb25FeGNlcHRpb24oIkFkZFZlY3RvcmVkRXhjZXB0aW9uSGFuZGxlciBmYWlsZWQ6ICIrTWFyc2hhbC5HZXRMYXN0V2luMzJFcnJvcigpKTsKICB9CiAgc3RhdGljIGludCBIYW5kbGUoSW50UHRyIHApIHsKICAgdHJ5ewogICAgSW50UHRyIGVyPU1hcnNoYWwuUmVhZEludFB0cihwLDApLCBjeD1NYXJzaGFsLlJlYWRJbnRQdHIocCxJbnRQdHIuU2l6ZSk7CiAgICB1aW50IGNvZGU9dW5jaGVja2VkKCh1aW50KU1hcnNoYWwuUmVhZEludDMyKGVyLDApKTsKICAgIGlmKGNvZGUhPTB4ODAwMDAwMDFVKXJldHVybiAwOwogICAgbG9uZyB2YT1NYXJzaGFsLlJlYWRJbnQ2NChlciwxNiksIHN0YXJ0PXBhZ2UuVG9JbnQ2NCgpOwogICAgaWYodmE8c3RhcnQgfHwgdW5jaGVja2VkKCh1bG9uZykodmEtc3RhcnQpKT49c2l6ZSlyZXR1cm4gMDsKICAgIGludCBjb3VudD1NYXJzaGFsLlJlYWRJbnQzMihlciwyNCk7CiAgICBsb25nIG9wPWNvdW50PjA/TWFyc2hhbC5SZWFkSW50NjQoZXIsMzIpOi0xLCBpbmZvMT1jb3VudD4xP01hcnNoYWwuUmVhZEludDY0KGVyLDQwKTowOwogICAgbG9uZyByaXA9TWFyc2hhbC5SZWFkSW50NjQoY3gsMHhGOCksIHJheD1NYXJzaGFsLlJlYWRJbnQ2NChjeCwweDc4KTsKICAgIGxvbmcgcmN4PU1hcnNoYWwuUmVhZEludDY0KGN4LDB4ODApLCByZHg9TWFyc2hhbC5SZWFkSW50NjQoY3gsMHg4OCk7CiAgICBsb25nIHI4PU1hcnNoYWwuUmVhZEludDY0KGN4LDB4QjgpLCByOT1NYXJzaGFsLlJlYWRJbnQ2NChjeCwweEMwKTsKICAgIGxvbmcgcnNwPU1hcnNoYWwuUmVhZEludDY0KGN4LDB4OTgpLCByYnA9TWFyc2hhbC5SZWFkSW50NjQoY3gsMHhBMCk7CiAgICB1aW50IG9sZDsgYm9vbCBvaz1WaXJ0dWFsUHJvdGVjdChwYWdlLG5ldyBVSW50UHRyKHNpemUpLDB4MDRVLG91dCBvbGQpOwogICAgc3RyaW5nIHJvdz1TdHJpbmcuRm9ybWF0KCJjb2RlPTB4ezA6WDh9O29wPXsxfTtpbmZvMT0weHsyOlh9O3ZhPTB4ezM6WH07cmlwPTB4ezQ6WH07cmF4PTB4ezU6WH07cmN4PTB4ezY6WH07cmR4PTB4ezc6WH07cjg9MHh7ODpYfTtyOT0weHs5Olh9O3JzcD0weHsxMDpYfTtyYnA9MHh7MTE6WH07dW5nYXJkZWQ9ezEyfSIsY29kZSxvcCxpbmZvMSx2YSxyaXAscmF4LHJjeCxyZHgscjgscjkscnNwLHJicCxvayk7CiAgICBsb2NrKGdhdGUpe2V2ZW50cy5BZGQocm93KTt9IHJldHVybiAtMTsKICAgfWNhdGNoe3JldHVybiAwO30KICB9CiAgcHVibGljIHN0YXRpYyBzdHJpbmdbXSBTbmFwc2hvdCgpe2xvY2soZ2F0ZSl7cmV0dXJuIGV2ZW50cy5Ub0FycmF5KCk7fX0KICBwdWJsaWMgc3RhdGljIHZvaWQgRGlzYXJtKCl7SW50UHRyIGg9Y29va2llO2Nvb2tpZT1JbnRQdHIuWmVybztpZihoIT1JbnRQdHIuWmVybylSZW1vdmVWZWN0b3JlZEV4Y2VwdGlvbkhhbmRsZXIoaCk7cm9vdGVkPW51bGw7cGFnZT1JbnRQdHIuWmVybztzaXplPTA7fQogfQp9Cg=='))
 Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
}
function NewGuardedSpan([byte[]]$Payload,[int]$Capacity,[bool]$IsInput,[bool]$PageGuard=$false){
 if($PageGuard){
  if($IsInput){throw 'PAGE_GUARD is reserved for diagnostic output spans.'}
  Initialize-PageGuardDiagnostics
  $page=[Environment]::SystemPageSize;$prefixBytes=64;$suffixBytes=65536
  $guardOffset=[int]([Math]::Ceiling(($prefixBytes+$Capacity)/[double]$page)*$page)
  $dataOffset=$guardOffset-$Capacity
  if($dataOffset-lt $prefixBytes){throw 'PAGE_GUARD layout has no prefix red-zone.'}
  $guardBytes=[int]$page;$size=$guardOffset+$suffixBytes
  $base=[Sharnou.E35B.PageGuard]::VirtualAlloc([IntPtr]::Zero,[UIntPtr]::new([uint64]$size),0x3000,0x04)
  if($base-eq [IntPtr]::Zero){throw 'VirtualAlloc failed for PAGE_GUARD output allocation.'}
  for($i=0;$i-lt $size;$i++){[Runtime.InteropServices.Marshal]::WriteByte($base,$i,[byte]0xA5)}
  $data=[IntPtr]::Add($base,$dataOffset);$guardStart=[IntPtr]::Add($base,$guardOffset)
  [uint32]$oldProtect=0
  if(-not [Sharnou.E35B.PageGuard]::VirtualProtect($guardStart,[UIntPtr]::new([uint64]$guardBytes),0x104,[ref]$oldProtect)){
   [Sharnou.E35B.PageGuard]::VirtualFree($base,[UIntPtr]::Zero,0x8000)|Out-Null
   throw 'VirtualProtect PAGE_GUARD failed.'
  }
  $span=[pscustomobject]@{base=$base;data=$data;size=$size;logical=$Capacity;prefixBytes=$prefixBytes;suffixBytes=$suffixBytes;guardStart=$guardStart;guardBytes=$guardBytes;pageGuard=$true;allocator='VirtualAlloc'}
  $script:allocations.Add($span);return $span
 }
 $logical=if($IsInput){[Math]::Max(1,$Payload.Length)}else{[Math]::Max(1,$Capacity)}
 $prefixBytes=64;$suffixBytes=65536;$size=$prefixBytes+$logical+$suffixBytes
 $base=[Runtime.InteropServices.Marshal]::AllocHGlobal($size);if($base-eq [IntPtr]::Zero){throw 'AllocHGlobal returned NULL.'}
 for($i=0;$i-lt $size;$i++){[Runtime.InteropServices.Marshal]::WriteByte($base,$i,[byte]0xA5)}
 $data=[IntPtr]::Add($base,$prefixBytes);if($IsInput -and $Payload.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Payload,0,$data,$Payload.Length)}
 $span=[pscustomobject]@{base=$base;data=$data;size=$size;logical=$logical;prefixBytes=$prefixBytes;suffixBytes=$suffixBytes;pageGuard=$false;allocator='HGlobal'}
 # Establish that both canary regions really contain the initial sentinel before exposing
 # either pointer to the native export. This distinguishes allocator/setup defects from
 # post-invocation writes and prevents a dirty baseline from being reported as an overrun.
 if(-not (GuardOk $span)){
  [Runtime.InteropServices.Marshal]::FreeHGlobal($base)
  throw 'Fresh HGlobal span failed pre-invocation prefix/suffix canary initialization.'
 }
 $span | Add-Member -NotePropertyName guards_initialized -NotePropertyValue $true
 $script:allocations.Add($span);return $span
}
function ReadPtr([IntPtr]$P,[int]$N){[byte[]]$b=[byte[]]::new($N);if($N-gt 0){[Runtime.InteropServices.Marshal]::Copy($P,$b,0,$N)};return ,$b}
function GuardOk($S){
 for($i=0;$i-lt $S.prefixBytes;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($S.base,$i)-ne 0xA5){return $false}}
 for($i=0;$i-lt $S.suffixBytes;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($S.data,$S.logical+$i)-ne 0xA5){return $false}}
 return $true
}
function GuardReport($S){
 $prefixBad=[Collections.Generic.List[object]]::new();$suffixBad=[Collections.Generic.List[object]]::new()
 $prefixChanged=0;$suffixChanged=0
 for($i=0;$i-lt $S.prefixBytes;$i++){
  $v=[Runtime.InteropServices.Marshal]::ReadByte($S.base,$i)
  if($v-ne 0xA5){$prefixChanged++;if($prefixBad.Count-lt 32){$prefixBad.Add([pscustomobject]@{offset=$i;value=('0x{0:X2}' -f $v)})}}
 }
 for($i=0;$i-lt $S.suffixBytes;$i++){
  $v=[Runtime.InteropServices.Marshal]::ReadByte($S.data,$S.logical+$i)
  if($v-ne 0xA5){$suffixChanged++;if($suffixBad.Count-lt 32){$suffixBad.Add([pscustomobject]@{offset=$i;value=('0x{0:X2}' -f $v)})}}
 }
 return [pscustomobject]@{prefix_changed=$prefixChanged;suffix_changed=$suffixChanged;prefix_first=$prefixBad.ToArray();suffix_first=$suffixBad.ToArray()}
}
function InvokeCase($C,[int]$Index,[string]$Root,[bool]$PageGuard=$false){
 $ins=$null;$outs=$null;[IntPtr]$ip=[IntPtr]::Zero;[IntPtr]$op=[IntPtr]::Zero
 if(-not $C.null_input){
  # Named binding is required: empty byte[] values are valid payloads and must never
  # shift subsequent positional arguments (especially the output capacity).
  $inputPayload=[byte[]]$C.input_bytes
  $ins=NewGuardedSpan -Payload $inputPayload -Capacity ([int]$C.input_length) -IsInput $true -PageGuard $false
  $expectedInputLogical=[Math]::Max(1,[int]$C.input_length)
  if($ins.logical-ne $expectedInputLogical){throw "Input span logical length mismatch at call ${Index}: $($ins.logical)/$expectedInputLogical"}
  $ip=$ins.data
 }
 if(-not $C.null_output){
  # A non-empty ignored payload avoids PowerShell's empty-array argument elision.
  # Output logical length is exactly max(1, declared capacity), not payload length.
  [byte[]]$outputSeed=@(0)
  $outs=NewGuardedSpan -Payload $outputSeed -Capacity ([int]$C.capacity) -IsInput $false -PageGuard $PageGuard
  $expectedOutputLogical=[Math]::Max(1,[int]$C.capacity)
  if($outs.logical-ne $expectedOutputLogical){throw "Output span logical length mismatch at call ${Index}: $($outs.logical)/$expectedOutputLogical; capacity=$($C.capacity)"}
  if($outs.prefixBytes-ne 64 -or $outs.suffixBytes-ne 65536){throw "Output guard layout mismatch at call $Index"}
  $op=$outs.data
 }
 $ia=if($ip-eq [IntPtr]::Zero){[uint64]0}else{[uint64]$ip.ToInt64()};$oa=if($op-eq [IntPtr]::Zero){[uint64]0}else{[uint64]$op.ToInt64()}
 $hi=($ip-eq [IntPtr]::Zero -or $ia-gt [uint64]4294967295);$ho=($op-eq [IntPtr]::Zero -or $oa-gt [uint64]4294967295)
 $disjoint=$true;if($null-ne $ins -and $null-ne $outs){$a=[uint64]$ins.base.ToInt64();$b=[uint64]$outs.base.ToInt64();$disjoint=($a+$ins.size-le $b -or $b+$outs.size-le $a)}
 if(-not $hi -or -not $ho -or -not $disjoint){throw "Pointer/range invalid at call $Index"}
 $progressPath=Join-Path $Root 'native-call-progress.jsonl'
 $before=[ordered]@{event='before';index=$Index;lane=$C.lane;case_id=$C.case_id;mode=$C.mode;input_bytes=$C.input_length;output_capacity=$C.capacity;input_span_logical=$(if($null-ne $ins){$ins.logical}else{$null});output_span_logical=$(if($null-ne $outs){$outs.logical}else{$null});input_prefix_bytes=$(if($null-ne $ins){$ins.prefixBytes}else{$null});output_prefix_bytes=$(if($null-ne $outs){$outs.prefixBytes}else{$null});output_suffix_start_offset=$(if($null-ne $outs){$outs.logical}else{$null});input_pointer=$(if($ip-eq [IntPtr]::Zero){'NULL'}else{'0x{0:X16}' -f $ia});output_pointer=$(if($op-eq [IntPtr]::Zero){'NULL'}else{'0x{0:X16}' -f $oa})}
 [IO.File]::AppendAllText($progressPath,(ConvertTo-Json -InputObject $before -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 Write-Host ("E3.5-B NATIVE BEGIN #{0:D3} {1}/{2}/{3} input={4} capacity={5}" -f $Index,$C.lane,$C.case_id,$C.mode,$C.input_length,$C.capacity)
 if($PageGuard){[Sharnou.E35B.PageGuard]::Arm($outs.guardStart,[uint64]$outs.guardBytes)}
 try{$ret=[int]$script:delegate.Invoke($ip,[uint32]$C.input_length,$op,[uint32]$C.capacity)}finally{if($PageGuard){[Sharnou.E35B.PageGuard]::Disarm()}}
 if($PageGuard){[uint32]$oldProtect=0;$null=[Sharnou.E35B.PageGuard]::VirtualProtect($outs.guardStart,[UIntPtr]::new([uint64]$outs.guardBytes),0x04,[ref]$oldProtect);$script:pageGuardFaults=@([Sharnou.E35B.PageGuard]::Snapshot())}
 $returned=[ordered]@{event='returned';index=$Index;transport_return=$ret}
 [IO.File]::AppendAllText($progressPath,(ConvertTo-Json -InputObject $returned -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 Write-Host ("E3.5-B NATIVE RETURN #{0:D3} return={1}" -f $Index,$ret)
 [byte[]]$sourceAfter=if($null-ne $ins){ReadPtr $ip $C.input_length}else{[byte[]]::new(0)}
 $sourceOk=if($null-ne $ins){EqBytes $sourceAfter $C.input_bytes}else{$true}
 [byte[]]$actual=[byte[]]::new(0)
 if($null-ne $outs){$actual=ReadPtr $op $C.capacity}
 $gin=if($null-ne $ins){GuardOk $ins}else{$true};$gout=if($null-ne $outs){GuardOk $outs}else{$true}
 $zeroInputSentinel=$true
 if($null-ne $ins -and $C.input_length-eq 0){$zeroInputSentinel=([Runtime.InteropServices.Marshal]::ReadByte($ip)-eq 0xA5)}
 $zeroOutputSentinel=$true
 if($null-ne $outs -and $C.capacity-eq 0){$zeroOutputSentinel=([Runtime.InteropServices.Marshal]::ReadByte($op)-eq 0xA5)}
 $tail=$true;for($i=$C.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){$tail=$false;break}}
 $ok=($ret-eq $C.expected_return -and $sourceOk -and $gin -and $gout -and $tail -and $zeroInputSentinel -and $zeroOutputSentinel)
 if($C.expected_class-eq 'no-write'){if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){$ok=$false}}
 elseif($C.expected_class-eq 'b2_success' -or $C.expected_class-eq 'b2_success_capacity_tail'){
  if($actual.Length-lt 36){$ok=$false}else{
   [uint32[]]$h=ReadHeader $actual
   if(($h-join ',')-ne ($C.expected_header_fields-join ',') -or $h[3]-ne $C.expected_token_count){$ok=$false}
   [byte[]]$rec=[byte[]]::new([int]$h[3]*24);if($actual.Length-ge (36+$rec.Length)){[Array]::Copy($actual,36,$rec,0,$rec.Length)}else{$ok=$false}
   if((HashBytes $rec)-ne $C.expected_token_sha256 -or $actual.Length-lt (36+$rec.Length)){$ok=$false}
   $eof=0;$prior=0
   for($j=0;$j-lt $h[3];$j++){
    $q=36+$j*24;$kind=[BitConverter]::ToUInt32($actual,$q);$flags=[BitConverter]::ToUInt32($actual,$q+4);$off=[BitConverter]::ToUInt32($actual,$q+8);$len=[BitConverter]::ToUInt32($actual,$q+12);$line=[BitConverter]::ToUInt32($actual,$q+16);$col=[BitConverter]::ToUInt32($actual,$q+20)
    if($kind-gt 22 -or $flags-ne 0 -or $line-eq 0 -or $col-eq 0 -or ([uint64]$off+[uint64]$len)-gt $C.input_length -or ($j-gt 0 -and $off-lt $prior)){$ok=$false}
    if($kind-eq 0){$eof++;if($j-ne ($h[3]-1) -or $off-ne $C.input_length -or $len-ne 0){$ok=$false}}
    $prior=[uint64]$off+[uint64]$len
   }
   if($eof-ne 1){$ok=$false}
  }
 }elseif($C.expected_written_length-gt 0){
  if($actual.Length-lt $C.expected_written_length){$ok=$false}else{
   [byte[]]$prefix=[byte[]]::new($C.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
   if(-not(EqBytes $prefix $C.expected_written_bytes)){$ok=$false}
   if($prefix.Length-ge 36){[uint32[]]$h=ReadHeader $prefix;if(($h-join ',')-ne ($C.expected_header_fields-join ',')){$ok=$false}}
  }
 }
 if(-not $ok){
  $failedRel=('responses/failure-call-{0:D3}.bin' -f $Index);WriteBytes (Join-Path $Root $failedRel) $actual
  $inputGuardReport=if($null-ne $ins){GuardReport $ins}else{$null}
  $outputGuardReport=if($null-ne $outs){GuardReport $outs}else{$null}
  $suffixSnapshotPath=''
  $suffixSnapshotSha=''
  $suffixSnapshotChangedRuns=@()
  if($null-ne $outs -and $outs.suffixBytes-gt 0){
   [byte[]]$suffixSnapshot=ReadPtr ([IntPtr]::Add($outs.data,$outs.logical)) $outs.suffixBytes
   $suffixSnapshotPath=('memory/output-suffix-call-{0:D3}.bin' -f $Index)
   WriteBytes (Join-Path $Root $suffixSnapshotPath) $suffixSnapshot
   $suffixSnapshotSha=HashBytes $suffixSnapshot
   $ranges=[Collections.Generic.List[object]]::new();$runStart=-1;$runLength=0
   for($q=0;$q-lt $suffixSnapshot.Length;$q++){
    if($suffixSnapshot[$q]-ne 0xA5){if($runStart-lt 0){$runStart=$q};$runLength++}
    elseif($runStart-ge 0){$ranges.Add([pscustomobject]@{offset=$runStart;length=$runLength});$runStart=-1;$runLength=0}
   }
   if($runStart-ge 0){$ranges.Add([pscustomobject]@{offset=$runStart;length=$runLength})}
   $suffixSnapshotChangedRuns=$ranges.ToArray()
  }
  $actualHeaderFields=$null;$actualRecordsSha='';$actualRecordCount=-1
  if($actual.Length-ge 36){
   [uint32[]]$actualHeaderFields=ReadHeader $actual
   $actualRecordCount=[int]$actualHeaderFields[3]
   if($actualHeaderFields[2]-eq 0 -and $actual.Length-ge (36+($actualRecordCount*24))){
    [byte[]]$actualRecords=[byte[]]::new($actualRecordCount*24)
    [Array]::Copy($actual,36,$actualRecords,0,$actualRecords.Length)
    $actualRecordsSha=HashBytes $actualRecords
   }
  }
  $failureDetail=[ordered]@{schema='rea61b2-e35b-native-call-failure/1';index=$Index;lane=$C.lane;case_id=$C.case_id;mode=$C.mode;transport_return=$ret;expected_transport_return=$C.expected_return;input_length=$C.input_length;capacity=$C.capacity;expected_written_length=$C.expected_written_length;actual_output_bytes=$actual.Length;expected_header_fields=$C.expected_header_fields;actual_header_fields=$actualHeaderFields;expected_token_count=$C.expected_token_count;actual_token_count=$actualRecordCount;expected_token_sha256=$C.expected_token_sha256;actual_token_sha256=$actualRecordsSha;source_immutable=$sourceOk;input_guard_preserved=$gin;output_guard_preserved=$gout;unused_output_tail_untouched=$tail;zero_length_input_sentinel_untouched=$zeroInputSentinel;zero_capacity_output_sentinel_untouched=$zeroOutputSentinel;input_guard_report=$inputGuardReport;output_guard_report=$outputGuardReport;page_guard_faults=$script:pageGuardFaults;suffix_snapshot_path=$suffixSnapshotPath;suffix_snapshot_sha256=$suffixSnapshotSha;suffix_changed_runs=$suffixSnapshotChangedRuns;actual_output_file=$failedRel}
  WriteJson (Join-Path $Root 'native-call-failure.json') $failureDetail
  [IO.File]::AppendAllText($progressPath,(ConvertTo-Json -InputObject ([ordered]@{event='failed';index=$Index;case_id=$C.case_id;lane=$C.lane;mode=$C.mode;return=$ret;detail=$failureDetail}) -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
  throw ("Native response check failed: {0}/{1}/{2}; return={3}; source={4}; guards={5}/{6}; tail={7}; zeroSentinels={8}/{9}; actualBytes={10}; actualHeader={11}; actualTokenCount={12}; actualTokenSHA={13}" -f $C.lane,$C.case_id,$C.mode,$ret,$sourceOk,$gin,$gout,$tail,$zeroInputSentinel,$zeroOutputSentinel,$actual.Length,($actualHeaderFields -join ','),$actualRecordCount,$actualRecordsSha)
 }
 $passed=[ordered]@{event='passed';index=$Index;lane=$C.lane;case_id=$C.case_id;mode=$C.mode;source_immutable=$sourceOk;input_guard=$gin;output_guard=$gout;tail_untouched=$tail}
 [IO.File]::AppendAllText($progressPath,(ConvertTo-Json -InputObject $passed -Compress)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 Write-Host ("E3.5-B NATIVE PASS #{0:D3} {1}/{2}/{3}" -f $Index,$C.lane,$C.case_id,$C.mode)
 $rel=('responses/call-{0:D3}.bin' -f $Index);WriteBytes (Join-Path $Root $rel) $actual
 $ah=$null;$td=''
 if($actual.Length-ge 36 -and $C.expected_written_length-ge 36){[uint32[]]$ah=ReadHeader $actual;if($ah[2]-eq 0){[byte[]]$rb=[byte[]]::new([int]$ah[3]*24);[Array]::Copy($actual,36,$rb,0,$rb.Length);$td=HashBytes $rb}}
 return [pscustomobject]@{index=$Index;lane=$C.lane;case_id=$C.case_id;mode=$C.mode;input_path=$C.input_path;input_bytes=$C.input_length;input_sha256=$C.input_sha256;input_pointer=$(if($ip-eq [IntPtr]::Zero){'NULL'}else{'0x{0:X16}' -f $ia});output_pointer=$(if($op-eq [IntPtr]::Zero){'NULL'}else{'0x{0:X16}' -f $oa});input_pointer_above_4gib=$hi;output_pointer_above_4gib=$ho;input_output_ranges_disjoint=$disjoint;output_capacity=$C.capacity;transport_return=$ret;expected_transport_return=$C.expected_return;expected_header_fields=$C.expected_header_fields;actual_header_fields=$ah;expected_token_count=$C.expected_token_count;expected_token_sha256=$C.expected_token_sha256;actual_token_sha256=$td;expected_written_length=$C.expected_written_length;output_path=$rel;output_file_bytes=$actual.Length;output_sha256=(HashBytes $actual);source_immutable=$sourceOk;input_guard_preserved=$gin;output_guard_preserved=$gout;unused_output_tail_untouched=$tail;zero_length_input_sentinel_untouched=$zeroInputSentinel;zero_capacity_output_sentinel_untouched=$zeroOutputSentinel;passed=$ok}
}
function RunSuite([string]$Name,[string]$Rel,[int]$Expected,[string]$Root,[string]$Candidate){
 $path=Join-Path $Root ($Rel.Replace('/',[IO.Path]::DirectorySeparatorChar));if(-not(Test-Path $path)){throw "Compiler test missing: $Rel"}
 Push-Location $Root
 try{$global:LASTEXITCODE=0;$output=@(& $path *>&1);$exit=[int]$global:LASTEXITCODE}finally{Pop-Location}
 $text=(($output|ForEach-Object{[string]$_})-join [Environment]::NewLine);$log="compiler-logs/$Name.log"
 WriteBytes (Join-Path $Candidate $log) ([Text.Encoding]::UTF8.GetBytes($text))
 $p=@($output|Where-Object{([string]$_)-match '^\s*PASS:'}).Count;$f=@($output|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
 if($Name-eq 'stage7a'){$m=[regex]::Match($text,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.');if($m.Success){$p=[int]$m.Groups[1].Value;$f=[int]$m.Groups[2].Value}}
 $ok=($exit-eq 0 -and $p-eq $Expected -and $f-eq 0);$script:suites.Add([pscustomobject]@{name=$Name;path=$Rel;expected=$Expected;passed=$p;failed=$f;exitCode=$exit;passedAll=$ok;log=$log})
 if(-not $ok){throw "Compiler suite $Name failed ($p/$Expected, failed=$f, exit=$exit)"}
}
