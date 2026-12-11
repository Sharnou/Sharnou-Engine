[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$SourceEvidenceRoot,
 [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$PhaseAArtifactZip,
 [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentCulture=$culture
[Threading.Thread]::CurrentThread.CurrentUICulture=$culture

$AcceptedPhaseAHead='0c2196176b0d85e4d3d68d5ee86feea78a2971a0'
$AcceptedEngineProductBase='2d96f2525d7d57cb4ba0a141af34af666472c701'
$AcceptedCompilerHead='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$AcceptedPhaseAArtifactId=16428164852
$AcceptedPhaseAArtifactBytes=105260
$AcceptedPhaseAArtifactSha256='57c8cd4ceb779396e51c5fca7602b73a2415bf1a2ba05658f793cc58d2a30a33'
$ExpectedInnerArchiveBytes=44111
$ExpectedInnerArchiveSha256='52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'

function Assert-Range([byte[]]$Data,[uint64]$Offset,[uint64]$Length,[string]$Label){
 if($Offset -gt [uint64]$Data.LongLength -or $Length -gt ([uint64]$Data.LongLength-$Offset)){
  throw "BOUNDS:${Label}:$Offset+$Length/$($Data.LongLength)"
 }
}
function Add-Range([System.Collections.Generic.List[object]]$Ranges,[byte[]]$Data,[uint64]$Start,[uint64]$Length,[string]$Label){
 if($Length -eq 0){return}
 Assert-Range $Data $Start $Length $Label
 $end=$Start+$Length
 foreach($prior in $Ranges){
  if($Start -lt [uint64]$prior.end -and [uint64]$prior.start -lt $end){
   throw "RDEF_OVERLAPPING_REGIONS:${Label}:$($prior.label)"
  }
 }
 $Ranges.Add([pscustomobject]@{start=$Start;end=$end;label=$Label})
}
function U16([byte[]]$Data,[uint64]$Offset,[string]$Label){
 Assert-Range $Data $Offset 2 $Label
 return [BitConverter]::ToUInt16($Data,[int]$Offset)
}
function U32([byte[]]$Data,[uint64]$Offset,[string]$Label){
 Assert-Range $Data $Offset 4 $Label
 return [BitConverter]::ToUInt32($Data,[int]$Offset)
}
function I32([byte[]]$Data,[uint64]$Offset,[string]$Label){
 Assert-Range $Data $Offset 4 $Label
 return [BitConverter]::ToInt32($Data,[int]$Offset)
}
function Put-U16([byte[]]$Data,[int]$Offset,[uint16]$Value){
 if($Offset -lt 0 -or $Offset -gt $Data.Length-2){throw 'MUTATION_U16_BOUNDS'}
 [Array]::Copy([BitConverter]::GetBytes($Value),0,$Data,$Offset,2)
}
function Put-U32([byte[]]$Data,[int]$Offset,[uint32]$Value){
 if($Offset -lt 0 -or $Offset -gt $Data.Length-4){throw 'MUTATION_U32_BOUNDS'}
 [Array]::Copy([BitConverter]::GetBytes($Value),0,$Data,$Offset,4)
}
function Sha-File([string]$Path){
 $s=[Security.Cryptography.SHA256]::Create();$f=[IO.File]::OpenRead($Path)
 try{return ([BitConverter]::ToString($s.ComputeHash($f))).Replace('-','').ToLowerInvariant()}
 finally{$f.Dispose();$s.Dispose()}
}
function Sha-Bytes([byte[]]$Data){
 $s=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($s.ComputeHash($Data))).Replace('-','').ToLowerInvariant()}
 finally{$s.Dispose()}
}
function Read-AsciiZ([byte[]]$Data,[uint32]$Offset,[string]$Label,[uint32]$MinimumOffset=60){
 if($Offset -lt $MinimumOffset -or $Offset -ge $Data.Length){throw "STRING_OFFSET:${Label}:$Offset"}
 $end=[int]$Offset
 $limit=[Math]::Min($Data.Length,$end+512)
 while($end -lt $limit -and $Data[$end] -ne 0){
  if($Data[$end] -gt 0x7f){throw "STRING_NON_ASCII:${Label}:$Offset"}
  $end++
 }
 if($end -ge $limit){throw "STRING_TERMINATOR:${Label}:$Offset"}
 return [pscustomobject]@{value=[Text.Encoding]::ASCII.GetString($Data,[int]$Offset,$end-[int]$Offset);start=[uint64]$Offset;end=[uint64]($end+1)}
}
function Assert-StringsOutsideRecords([System.Collections.Generic.List[object]]$Strings,[System.Collections.Generic.List[object]]$Ranges){
 foreach($s in $Strings){
  foreach($r in $Ranges){
   if($s.start -lt $r.end -and $r.start -lt $s.end){throw "STRING_OVERLAPS_RECORD:$($s.start):$($r.label)"}
  }
 }
}
function Find-Chunk([byte[]]$Container,[string]$FourCC){
 if($Container.Length -lt 52 -or [Text.Encoding]::ASCII.GetString($Container,0,4) -ne 'DXBC'){throw 'CONTAINER_IDENTITY'}
 if((U32 $Container 20 'container.version') -ne 1 -or (U32 $Container 24 'container.totalSize') -ne $Container.Length){throw 'CONTAINER_HEADER_PROFILE'}
 $count=U32 $Container 28 'container.chunkCount'
 if($count -ne 5){throw "CONTAINER_CHUNK_COUNT:$count"}
 $tableEnd=[uint64]32+[uint64]$count*4
 Assert-Range $Container 32 ([uint64]$count*4) 'container.offsetTable'
 $chunks=New-Object 'System.Collections.Generic.List[object]'
 $seenOffsets=@{};$seenTags=@{}
 for($i=0;$i -lt $count;$i++){
  $off=U32 $Container (32+4*$i) "container.offset[$i]"
  if($off -lt $tableEnd -or ($off%4) -ne 0 -or $seenOffsets.ContainsKey([string]$off)){throw "CONTAINER_OFFSET_INVALID:$i"}
  $seenOffsets[[string]$off]=$true
  Assert-Range $Container $off 8 "container.chunkHeader[$i]"
  $tag=[Text.Encoding]::ASCII.GetString($Container,[int]$off,4)
  if($seenTags.ContainsKey($tag)){throw "CONTAINER_DUPLICATE_FOURCC:$tag"}
  $seenTags[$tag]=$true
  $size=U32 $Container ([uint64]$off+4) "container.chunkSize[$i]"
  Assert-Range $Container ([uint64]$off+8) $size "container.chunkPayload[$i]"
  $chunks.Add([pscustomobject]@{tag=$tag;offset=[uint64]$off;end=([uint64]$off+8+[uint64]$size);size=$size})
 }
 $required=@('RDEF','ISGN','OSGN','SHEX','STAT')
 if((@($chunks|ForEach-Object{$_.tag}|Sort-Object)-join '|') -ne (@($required|Sort-Object)-join '|')){throw 'CONTAINER_REQUIRED_CHUNK_SET'}
 $cursor=$tableEnd
 foreach($chunk in @($chunks|Sort-Object offset)){
  if($chunk.offset -ne $cursor){throw "CONTAINER_GAP_OR_OVERLAP:$($chunk.tag)"}
  $cursor=$chunk.end
 }
 if($cursor -ne [uint64]$Container.Length){throw 'CONTAINER_UNACCOUNTED_BYTES'}
 $match=@($chunks|Where-Object{$_.tag -eq $FourCC})
 if($match.Count -ne 1){throw "CHUNK_CARDINALITY:$FourCC"}
 $entry=$match[0]
 [byte[]]$payload=New-Object 'System.Byte[]' ([int]$entry.size)
 if($entry.size -gt 0){[Array]::Copy($Container,[int]$entry.offset+8,$payload,0,[int]$entry.size)}
 return ,$payload
}
function Add-Canonical([System.Collections.Generic.List[string]]$Rows,[string]$Value){$Rows.Add($Value)}
function Read-TypeRecord(
 [byte[]]$Data,[uint32]$Offset,[int]$Depth,[hashtable]$Seen,
 [System.Collections.Generic.List[object]]$TypeRecords,
 [System.Collections.Generic.List[object]]$MemberRecords,
 [System.Collections.Generic.List[string]]$CanonicalRows,
 [System.Collections.Generic.List[object]]$RegionRanges,
 [System.Collections.Generic.List[object]]$StringRecords
){
 if($Depth -gt 16){throw "TYPE_DEPTH_LIMIT:$Offset"}
 if($Offset -lt 60 -or ($Offset%4) -ne 0){throw "TYPE_OFFSET_INVALID:$Offset"}
 $key=[string]$Offset
 if($Seen.ContainsKey($key)){
  if($Seen[$key] -eq 'ACTIVE'){throw "TYPE_REFERENCE_CYCLE:$Offset"}
  if($Seen[$key] -eq 'DONE'){return}
 }
 Assert-Range $Data $Offset 36 "RDEF.type[$Offset]"
 Add-Range $RegionRanges $Data $Offset 36 "type[$Offset]"
 $Seen[$key]='ACTIVE'
 $klass=U16 $Data $Offset 'type.class'
 $type=U16 $Data ($Offset+2) 'type.type'
 $rows=U16 $Data ($Offset+4) 'type.rows'
 $cols=U16 $Data ($Offset+6) 'type.columns'
 $elements=U16 $Data ($Offset+8) 'type.elements'
 $memberCount=U16 $Data ($Offset+10) 'type.memberCount'
 $memberOffset=U32 $Data ($Offset+12) 'type.memberOffset'
 $unknown=@()
 for($i=0;$i -lt 4;$i++){$unknown+=U32 $Data ($Offset+16+4*$i) "type.unknown[$i]"}
 $nameOffset=U32 $Data ($Offset+32) 'type.nameOffset'
 $name=''
 if($nameOffset -ne 0){
  $nameRecord=Read-AsciiZ $Data $nameOffset 'type.name'
  $name=$nameRecord.value;$StringRecords.Add($nameRecord)
 }
 if($memberCount -gt 128){throw "TYPE_MEMBER_COUNT:$Offset"}
 if($memberCount -gt 0){
  if($memberOffset -lt 60 -or ($memberOffset%4) -ne 0){throw "TYPE_MEMBER_OFFSET:$Offset"}
  Add-Range $RegionRanges $Data $memberOffset ([uint64]$memberCount*12) "typeMembers[$Offset]"
 }elseif($memberOffset -ne 0){throw "TYPE_MEMBER_OFFSET_WITH_ZERO_COUNT:$Offset"}
 $TypeRecords.Add([pscustomobject]@{offset=$Offset;class=$klass;type=$type;rows=$rows;columns=$cols;elements=$elements;member_count=$memberCount;member_offset=$memberOffset;unknown=$unknown;name_offset=$nameOffset;name=$name})
 Add-Canonical $CanonicalRows ("T|$Offset|$klass|$type|$rows|$cols|$elements|$memberCount|$memberOffset|$($unknown -join ',')|$nameOffset|$name")
 for($i=0;$i -lt $memberCount;$i++){
  $o=[uint64]$memberOffset+[uint64]$i*12
  $mn=U32 $Data $o 'member.nameOffset'
  $mt=U32 $Data ($o+4) 'member.typeOffset'
  $mo=U32 $Data ($o+8) 'member.memberOffset'
  $memberNameRecord=Read-AsciiZ $Data $mn 'member.name'
  $memberName=$memberNameRecord.value;$StringRecords.Add($memberNameRecord)
  if($mo -gt 1048576){throw "TYPE_MEMBER_OFFSET_LIMIT:$Offset"}
  $MemberRecords.Add([pscustomobject]@{parent_type_offset=$Offset;index=$i;name_offset=$mn;name=$memberName;type_offset=$mt;member_offset=$mo})
  Add-Canonical $CanonicalRows ("M|$Offset|$i|$mn|$memberName|$mt|$mo")
  Read-TypeRecord $Data $mt ($Depth+1) $Seen $TypeRecords $MemberRecords $CanonicalRows $RegionRanges $StringRecords
 }
 $Seen[$key]='DONE'
}
function Parse-Rdef([byte[]]$Data,[string]$Fixture){
 if($Data.Length -lt 60){throw "RDEF_HEADER_TRUNCATED:$Fixture"}
 $cbCount=U32 $Data 0 'RDEF.cbufferCount';$cbOffset=U32 $Data 4 'RDEF.cbufferOffset'
 $resourceCount=U32 $Data 8 'RDEF.resourceCount';$resourceOffset=U32 $Data 12 'RDEF.resourceOffset'
 if($cbCount -gt 64 -or $resourceCount -gt 128){throw "RDEF_TABLE_COUNT:$Fixture"}
 $targetVersion=U16 $Data 16 'RDEF.targetVersion';$stage=U16 $Data 18 'RDEF.targetStage'
 $flags=U32 $Data 20 'RDEF.flags';$creatorOffset=U32 $Data 24 'RDEF.creatorOffset'
 $rd11=[Text.Encoding]::ASCII.GetString($Data,28,4)
 $headerSize=U32 $Data 32 'RDEF.rd11.headerSize'
 $cbStride=U32 $Data 36 'RDEF.rd11.cbufferStride'
 $resourceStride=U32 $Data 40 'RDEF.rd11.resourceStride'
 $variableStride=U32 $Data 44 'RDEF.rd11.variableStride'
 $typeStride=U32 $Data 48 'RDEF.rd11.typeStride'
 $memberStride=U32 $Data 52 'RDEF.rd11.memberStride'
 $reserved=U32 $Data 56 'RDEF.rd11.reserved'
 if($rd11 -ne 'RD11' -or $headerSize -ne 60 -or $cbStride -ne 24 -or $resourceStride -ne 32 -or $variableStride -ne 40 -or $typeStride -ne 36 -or $memberStride -ne 12){throw "RDEF_RD11_PROFILE:$Fixture"}
 if($creatorOffset -eq 0){throw "RDEF_CREATOR_OFFSET:$Fixture"}
 if($targetVersion -ne 0x0500 -or $stage -notin @(0xfffe,0xffff)){throw "RDEF_TARGET_PROFILE:$Fixture"}
 $ranges=New-Object 'System.Collections.Generic.List[object]'
 $strings=New-Object 'System.Collections.Generic.List[object]'
 Add-Range $ranges $Data 0 60 'header'
 if($resourceCount -gt 0){
  if($resourceOffset -lt 60 -or ($resourceOffset%4) -ne 0){throw 'RDEF_RESOURCE_ALIGNMENT'}
  Add-Range $ranges $Data $resourceOffset ([uint64]$resourceCount*$resourceStride) 'resourceTable'
 }elseif($resourceOffset -ne 0){
  # RD11 fixtures may retain a nonzero, aligned, in-range offset even when the resource count is zero.
  # Preserve that raw field; do not interpret it as a table because the count is authoritative.
  if(($resourceOffset%4) -ne 0 -or $resourceOffset -ge $Data.Length){throw 'RDEF_RESOURCE_OFFSET_WITH_ZERO_COUNT_INVALID'}
 }
 if($cbCount -gt 0){
  if($cbOffset -lt 60 -or ($cbOffset%4) -ne 0){throw 'RDEF_CBUFFER_ALIGNMENT'}
  Add-Range $ranges $Data $cbOffset ([uint64]$cbCount*$cbStride) 'cbufferTable'
 }elseif($cbOffset -ne 0){throw 'RDEF_CBUFFER_OFFSET_WITH_ZERO_COUNT'}
 $creatorRecord=Read-AsciiZ $Data $creatorOffset 'RDEF.creator'
 $creator=$creatorRecord.value;$strings.Add($creatorRecord)
 $rows=New-Object 'System.Collections.Generic.List[string]'
 $types=New-Object 'System.Collections.Generic.List[object]'
 $members=New-Object 'System.Collections.Generic.List[object]'
 $resources=New-Object 'System.Collections.Generic.List[object]'
 $cbuffers=New-Object 'System.Collections.Generic.List[object]'
 $variables=New-Object 'System.Collections.Generic.List[object]'
 $seenTypes=@{}
 Add-Canonical $rows ("H|$targetVersion|$stage|$flags|$creatorOffset|$creator|$rd11|$headerSize|$cbStride|$resourceStride|$variableStride|$typeStride|$memberStride|$reserved")
 for($i=0;$i -lt $resourceCount;$i++){
  $o=[uint64]$resourceOffset+[uint64]$i*$resourceStride
  $no=U32 $Data $o 'resource.nameOffset';$resourceInputType=U32 $Data ($o+4) 'resource.type';$ret=U32 $Data ($o+8) 'resource.returnType'
  $dim=U32 $Data ($o+12) 'resource.dimension';$samples=I32 $Data ($o+16) 'resource.sampleCount'
  $bindPoint=U32 $Data ($o+20) 'resource.bindPoint';$bindCount=U32 $Data ($o+24) 'resource.bindCount';$resourceFlags=U32 $Data ($o+28) 'resource.flags'
  $nameRecord=Read-AsciiZ $Data $no 'resource.name';$name=$nameRecord.value;$strings.Add($nameRecord)
  $resources.Add([pscustomobject]@{index=$i;record_offset=$o;name_offset=$no;name=$name;type=$resourceInputType;return_type=$ret;dimension=$dim;sample_count=$samples;bind_point=$bindPoint;bind_count=$bindCount;flags=$resourceFlags})
  Add-Canonical $rows ("R|$i|$no|$name|$resourceInputType|$ret|$dim|$samples|$bindPoint|$bindCount|$resourceFlags")
 }
 for($i=0;$i -lt $cbCount;$i++){
  $o=[uint64]$cbOffset+[uint64]$i*$cbStride
  $no=U32 $Data $o 'cbuffer.nameOffset';$varCount=U32 $Data ($o+4) 'cbuffer.variableCount';$varOffset=U32 $Data ($o+8) 'cbuffer.variableOffset'
  $cbSize=U32 $Data ($o+12) 'cbuffer.size';$cbFlags=U32 $Data ($o+16) 'cbuffer.flags';$cbType=U32 $Data ($o+20) 'cbuffer.type'
  if($varCount -gt 1024){throw "RDEF_VARIABLE_COUNT:$i"}
  if($varCount -gt 0){
   if($varOffset -lt 60 -or ($varOffset%4) -ne 0){throw "RDEF_VARIABLE_ALIGNMENT:$i"}
   Add-Range $ranges $Data $varOffset ([uint64]$varCount*$variableStride) "variables[$i]"
  }elseif($varOffset -ne 0){throw "RDEF_VARIABLE_OFFSET_WITH_ZERO_COUNT:$i"}
  $nameRecord=Read-AsciiZ $Data $no 'cbuffer.name';$name=$nameRecord.value;$strings.Add($nameRecord)
  $cbuffers.Add([pscustomobject]@{index=$i;record_offset=$o;name_offset=$no;name=$name;variable_count=$varCount;variable_offset=$varOffset;size=$cbSize;flags=$cbFlags;type=$cbType})
  Add-Canonical $rows ("C|$i|$no|$name|$varCount|$varOffset|$cbSize|$cbFlags|$cbType")
  if($cbType -ne 0){Read-TypeRecord $Data $cbType 0 $seenTypes $types $members $rows $ranges $strings}
  $rangeList=New-Object 'System.Collections.Generic.List[object]'
  for($j=0;$j -lt $varCount;$j++){
   $vo=[uint64]$varOffset+[uint64]$j*$variableStride
   $vno=U32 $Data $vo 'variable.nameOffset';$start=U32 $Data ($vo+4) 'variable.startOffset';$size=U32 $Data ($vo+8) 'variable.size'
   $vflags=U32 $Data ($vo+12) 'variable.flags';$typeOffset=U32 $Data ($vo+16) 'variable.typeOffset';$defaultOffset=U32 $Data ($vo+20) 'variable.defaultValueOffset'
   $unknown=@();for($k=0;$k -lt 4;$k++){$unknown+=U32 $Data ($vo+24+4*$k) "variable.unknown[$k]"}
   $vnameRecord=Read-AsciiZ $Data $vno 'variable.name';$vname=$vnameRecord.value;$strings.Add($vnameRecord)
   if([uint64]$start+[uint64]$size -gt [uint64]$cbSize){throw "VARIABLE_OUTSIDE_CBUFFER:$vname"}
   if($defaultOffset -ne 0){Assert-Range $Data $defaultOffset $size "variable.default[$vname]"}
   $rangeList.Add([pscustomobject]@{start=$start;end=([uint64]$start+[uint64]$size);name=$vname})
   $variables.Add([pscustomobject]@{cbuffer_index=$i;index=$j;record_offset=$vo;name_offset=$vno;name=$vname;start_offset=$start;size=$size;flags=$vflags;type_offset=$typeOffset;default_value_offset=$defaultOffset;unknown=$unknown})
   Add-Canonical $rows ("V|$i|$j|$vno|$vname|$start|$size|$vflags|$typeOffset|$defaultOffset|$($unknown -join ',')")
   Read-TypeRecord $Data $typeOffset 0 $seenTypes $types $members $rows $ranges $strings
  }
  $sortedRanges=@($rangeList|Sort-Object start)
  for($k=1;$k -lt $sortedRanges.Count;$k++){if($sortedRanges[$k].start -lt $sortedRanges[$k-1].end){throw "CBUFFER_VARIABLE_OVERLAP:$($sortedRanges[$k].name)"}}
 }
 Assert-StringsOutsideRecords $strings $ranges
 return [pscustomobject]@{
  header=[pscustomobject]@{cbuffer_count=$cbCount;cbuffer_offset=$cbOffset;resource_count=$resourceCount;resource_offset=$resourceOffset;target_version=$targetVersion;target_stage=$stage;flags=$flags;creator_offset=$creatorOffset;creator=$creator;rd11=$rd11;header_size=$headerSize;cbuffer_stride=$cbStride;resource_stride=$resourceStride;variable_stride=$variableStride;type_stride=$typeStride;member_stride=$memberStride;reserved=$reserved}
  resources=$resources.ToArray();cbuffers=$cbuffers.ToArray();variables=$variables.ToArray();types=@($types|Sort-Object offset);members=$members.ToArray();canonical_rows=$rows.ToArray()
 }
}
function Parse-Signature([byte[]]$Data,[string]$Tag){
 if($Data.Length -lt 8){throw "SIGNATURE_HEADER_TRUNCATED:$Tag"}
 $count=U32 $Data 0 "$Tag.count";$unknown=U32 $Data 4 "$Tag.unknown"
 if($count -gt 64){throw "SIGNATURE_COUNT:$Tag"}
 $recordEnd=[uint64]8+[uint64]$count*24
 Assert-Range $Data 8 ([uint64]$count*24) "$Tag.records"
 $ranges=New-Object 'System.Collections.Generic.List[object]'
 $strings=New-Object 'System.Collections.Generic.List[object]'
 if($count -gt 0){Add-Range $ranges $Data 8 ([uint64]$count*24) "$Tag.recordTable"}
 $records=New-Object 'System.Collections.Generic.List[object]';$rows=New-Object 'System.Collections.Generic.List[string]'
 Add-Canonical $rows ("SG|$Tag|$count|$unknown|24")
 for($i=0;$i -lt $count;$i++){
  $o=[uint64]8+[uint64]$i*24
  $nameOffset=U32 $Data $o "$Tag.nameOffset";$semanticIndex=U32 $Data ($o+4) "$Tag.semanticIndex"
  $systemValue=U32 $Data ($o+8) "$Tag.systemValue";$componentType=U32 $Data ($o+12) "$Tag.componentType"
  $register=U32 $Data ($o+16) "$Tag.register"
  $mask=$Data[[int]($o+20)];$rwMask=$Data[[int]($o+21)]
  $tailRaw=[byte[]]@($Data[[int]($o+22)],$Data[[int]($o+23)])
  if($nameOffset -lt $recordEnd){throw "SIGNATURE_STRING_OVERLAPS_RECORDS:${Tag}:$i"}
  $nameRecord=Read-AsciiZ $Data $nameOffset "$Tag.semanticName" ([uint32]$recordEnd);$name=$nameRecord.value;$strings.Add($nameRecord)
  $tail=U16 $Data ($o+22) "$Tag.tail"
  $tailHex=([BitConverter]::ToString($tailRaw)).Replace('-','').ToLowerInvariant()
  $record=[pscustomobject]@{index=$i;record_offset=$o;name_offset=$nameOffset;semantic_name=$name;semantic_index=$semanticIndex;system_value=$systemValue;component_type=$componentType;register=$register;mask=$mask;read_write_mask=$rwMask;tail_u16=$tail;tail_raw_hex=$tailHex}
  $records.Add($record)
  Add-Canonical $rows ("S|$Tag|$i|$nameOffset|$name|$semanticIndex|$systemValue|$componentType|$register|$mask|$rwMask|$tailHex")
 }
 Assert-StringsOutsideRecords $strings $ranges
 return [pscustomobject]@{tag=$Tag;count=$count;header_unknown=$unknown;record_stride=24;records=$records.ToArray();canonical_rows=$rows.ToArray()}
}

$StatNames=@(
 'instruction_count','temp_count','def_count','dcl_count','float_count','int_count','uint_count',
 'static_flow_control_count','dynamic_flow_control_count','macro_instruction_count','temp_array_count',
 'array_instruction_count','cut_count','emit_count','sample_count','load_count','sample_compare_count',
 'sample_bias_count','sample_grad_count','mov_count','movc_count','type_conversion_count','bitwise_count',
 'input_primitive','gs_output_topology','gs_max_output_vertex_count','gather_count','lod_count',
 'sample_frequency','gs_instance_count','control_point_count','hs_output_primitive','hs_partitioning',
 'tessellator_domain','barrier_count','atomic_count','store_count'
)
function Parse-Stat([byte[]]$Data){
 if($Data.Length -ne 148){throw "STAT_SIZE_NOT_148:$($Data.Length)"}
 $values=New-Object 'System.Collections.Generic.List[object]'
 $rows=New-Object 'System.Collections.Generic.List[string]'
 for($i=0;$i -lt 37;$i++){
  $value=U32 $Data ([uint64]$i*4) "STAT[$i]"
  $raw=([BitConverter]::ToString([BitConverter]::GetBytes([uint32]$value))).Replace('-','').ToLowerInvariant()
  $name=$StatNames[$i]
  $values.Add([pscustomobject]@{index=$i;byte_offset=($i*4);name=$name;value=$value;raw_le_hex=$raw})
  Add-Canonical $rows ("ST|$i|$($i*4)|$name|$value|$raw")
 }
 return [pscustomobject]@{payload_bytes=148;dword_count=37;mapping_source='Wine D3DCompiler STAT structure field order; original words retained';values=$values.ToArray();canonical_rows=$rows.ToArray()}
}
function Verify-PackageManifest([string]$Root,[string]$ManifestName){
 $manifest=Join-Path $Root $ManifestName
 if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw "MANIFEST_MISSING:$ManifestName"}
 $map=@{}
 foreach($line in [IO.File]::ReadAllLines($manifest,[Text.Encoding]::UTF8)){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  $p=$line.Split([char]9)
  if($p.Length -ne 3 -or $p[0] -notmatch '^[0-9a-f]{64}$'){throw "MANIFEST_ROW_SHAPE:$ManifestName"}
  [long]$bytes=0
  if(-not [long]::TryParse($p[1],[ref]$bytes) -or $bytes -lt 0){throw "MANIFEST_ROW_SIZE:$ManifestName"}
  $rel=$p[2].Replace('\','/')
  if($rel.StartsWith('/') -or $rel -match '(^|/)\.\.(/|$)' -or $map.ContainsKey($rel)){throw "MANIFEST_PATH_INVALID:$rel"}
  $map[$rel]=[pscustomobject]@{sha256=$p[0];bytes=$bytes}
 }
 $rootFull=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
 $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse|Where-Object{
  $relative=$_.FullName.Substring($rootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
  $relative -ne $ManifestName
 }|ForEach-Object{
  $_.FullName.Substring($rootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
 })
 if((@($actual|Sort-Object -CaseSensitive)-join '|') -ne (@($map.Keys|Sort-Object -CaseSensitive)-join '|')){throw "MANIFEST_CLOSURE_MISMATCH:$ManifestName"}
 foreach($path in $map.Keys){
  $full=Join-Path $Root ($path.Replace('/',[IO.Path]::DirectorySeparatorChar))
  if(-not(Test-Path -LiteralPath $full -PathType Leaf)){throw "MANIFEST_FILE_MISSING:$path"}
  if((Get-Item -LiteralPath $full).Length -ne $map[$path].bytes -or (Sha-File $full) -ne $map[$path].sha256){throw "MANIFEST_FILE_IDENTITY:$path"}
 }
 return $map.Count
}
function Test-ParserReject([string]$Name,[scriptblock]$Action,[string]$ExpectedPrefix){
 $passed=$false;$reason=''
 try{$null=& $Action}catch{$reason=$_.Exception.Message;$passed=$reason.StartsWith($ExpectedPrefix,[StringComparison]::Ordinal)}
 if(-not $passed){throw "MUTATION_NOT_REJECTED_AS_EXPECTED:${Name}:$reason"}
 return [pscustomobject]@{case_id=$Name;expected='REJECT';actual='REJECT';expected_error_prefix=$ExpectedPrefix;actual_error=$reason;passed=$true}
}
function New-CyclicRdef(){
 [byte[]]$d=New-Object 'System.Byte[]' 200
 Put-U32 $d 0 1;Put-U32 $d 4 60;Put-U32 $d 8 0;Put-U32 $d 12 0
 Put-U16 $d 16 0x0500;Put-U16 $d 18 0xfffe;Put-U32 $d 20 0;Put-U32 $d 24 172
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes('RD11'),0,$d,28,4)
 Put-U32 $d 32 60;Put-U32 $d 36 24;Put-U32 $d 40 32;Put-U32 $d 44 40;Put-U32 $d 48 36;Put-U32 $d 52 12;Put-U32 $d 56 0
 Put-U32 $d 60 180;Put-U32 $d 64 1;Put-U32 $d 68 84;Put-U32 $d 72 4;Put-U32 $d 76 0;Put-U32 $d 80 0
 Put-U32 $d 84 186;Put-U32 $d 88 0;Put-U32 $d 92 4;Put-U32 $d 96 0;Put-U32 $d 100 124
 Put-U32 $d 104 0;Put-U32 $d 108 0;Put-U32 $d 112 0;Put-U32 $d 116 0;Put-U32 $d 120 0
 Put-U16 $d 124 5;Put-U16 $d 126 3;Put-U16 $d 128 1;Put-U16 $d 130 1;Put-U16 $d 132 0;Put-U16 $d 134 1
 Put-U32 $d 136 160;Put-U32 $d 140 0;Put-U32 $d 144 0;Put-U32 $d 148 0;Put-U32 $d 152 0;Put-U32 $d 156 188
 Put-U32 $d 160 195;Put-U32 $d 164 124;Put-U32 $d 168 0
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes("Creator"),0,$d,172,7);$d[179]=0
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes("Frame"),0,$d,180,5);$d[185]=0
 $d[186]=[byte][char]'x';$d[187]=0
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes("struct"),0,$d,188,6);$d[194]=0
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes("self"),0,$d,195,4);$d[199]=0
 return ,$d
}

$sourceRoot=[IO.Path]::GetFullPath($SourceEvidenceRoot)
if(-not(Test-Path -LiteralPath $sourceRoot -PathType Container)){throw 'PHASE_A_EVIDENCE_ROOT_MISSING'}
$aReportPath=Join-Path $sourceRoot 'PrimaryReport.json'
$aReport=Get-Content -LiteralPath $aReportPath -Raw|ConvertFrom-Json
if($aReport.schema -ne 'sharnou-rea6-2-0a-primary-report/1' -or
   $aReport.status -ne 'PASS_REA6_2_0A_PRIMARY' -or
   $aReport.engine_gate_head -ne $AcceptedPhaseAHead -or
   $aReport.accepted_engine_product_base -ne $AcceptedEngineProductBase -or
   $aReport.compiler_head -ne $AcceptedCompilerHead -or
   $aReport.input_archive.artifact_id -ne 16123193446 -or
   $aReport.input_archive.bytes -ne $ExpectedInnerArchiveBytes -or
   $aReport.input_archive.sha256 -ne $ExpectedInnerArchiveSha256 -or
   $aReport.mutation_cases -ne 13 -or $aReport.mutation_failed -ne 0 -or $aReport.discrepancies -ne 0){
 throw 'PHASE_A_ACCEPTED_BASELINE_IDENTITY_MISMATCH'
}
$phaseAManifestRows=Verify-PackageManifest $sourceRoot 'evidence-manifest.tsv'
$phaseAZip=[IO.Path]::GetFullPath($PhaseAArtifactZip)
if(-not(Test-Path -LiteralPath $phaseAZip -PathType Leaf) -or
   (Get-Item -LiteralPath $phaseAZip).Length -ne $AcceptedPhaseAArtifactBytes -or
   (Sha-File $phaseAZip) -ne $AcceptedPhaseAArtifactSha256){throw 'PHASE_A_OUTER_ARTIFACT_IDENTITY'}
$innerArchive=Join-Path $sourceRoot 'input/REA4-runtime-evidence.zip'
if(-not(Test-Path -LiteralPath $innerArchive -PathType Leaf) -or
   (Get-Item -LiteralPath $innerArchive).Length -ne $ExpectedInnerArchiveBytes -or
   (Sha-File $innerArchive) -ne $ExpectedInnerArchiveSha256){throw 'PHASE_A_INNER_ARCHIVE_IDENTITY'}
$sourceExtract=Join-Path $sourceRoot 'extracted'
if(-not(Test-Path -LiteralPath $sourceExtract -PathType Container)){throw 'PHASE_A_EXTRACTED_EVIDENCE_MISSING'}

if(-not $env:RUNNER_TEMP){throw 'RUNNER_TEMP_NOT_DEFINED'}
$runnerRoot=[IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd([IO.Path]::DirectorySeparatorChar)
$runnerPrefix=$runnerRoot+[IO.Path]::DirectorySeparatorChar
$root=[IO.Path]::GetFullPath($EvidenceRoot)
if(-not $root.StartsWith($runnerPrefix,[StringComparison]::OrdinalIgnoreCase) -or
   $root -eq $sourceRoot -or
   $sourceRoot.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
 throw 'EVIDENCE_ROOT_MUST_BE_A_SEPARATE_RUNNER_TEMP_CHILD'
}
if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force}
[IO.Directory]::CreateDirectory($root)|Out-Null
[IO.File]::Copy($phaseAZip,(Join-Path $root 'phaseA-outer-artifact.zip'),$true)
$phaseAOut=Join-Path $root 'phaseA'
[IO.Directory]::CreateDirectory($phaseAOut)|Out-Null
Copy-Item -Path (Join-Path $sourceRoot '*') -Destination $phaseAOut -Recurse -Force
$outDir=Join-Path $root 'phaseB'
[IO.Directory]::CreateDirectory($outDir)|Out-Null

$fixtureDefs=@(
 @{id='baseline-vs-001';file='baseline-vs-001.code.bin';bytes=1152;sha='7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0';stage=0xfffe;resources=@('Frame');variables=@('WVP','Tint','UseTexture');resourceFields=@('Frame|0|0|0|0|0|1|1');inputRows=@('POSITION|0|0|3|0|7|7|0000','NORMAL|0|0|3|1|7|7|0000','TEXCOORD|0|0|3|2|3|3|0000');outputRows=@('SV_POSITION|0|1|3|0|15|0|0000','NORMAL|0|0|3|1|7|8|0000','TEXCOORD|0|0|3|2|3|12|0000');stat=@(7,1,0,6,4,0,0,1,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)},
 @{id='baseline-ps-001';file='baseline-ps-001.code.bin';bytes=1336;sha='7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2';stage=0xffff;resources=@('Samp','Albedo','Frame');variables=@('WVP','Tint','UseTexture');resourceFields=@('Samp|3|0|0|0|0|1|1','Albedo|2|5|4|-1|0|1|13','Frame|0|0|0|0|0|1|1');inputRows=@('SV_POSITION|0|1|3|0|15|0|0000','NORMAL|0|0|3|1|7|7|0000','TEXCOORD|0|0|3|2|3|3|0000');outputRows=@('SV_TARGET|0|0|3|0|15|0|0000');stat=@(16,2,0,3,8,0,0,2,1,0,0,0,0,0,1,0,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)},
 @{id='macro-ps-001';file='macro-ps-001.code.bin';bytes=488;sha='e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa';stage=0xffff;resources=@();variables=@();resourceFields=@();inputRows=@('SV_POSITION|0|1|3|0|15|0|0000');outputRows=@('SV_TARGET|0|0|3|0|15|0|0000');stat=@(2,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)}
)
$fixtureResults=New-Object 'System.Collections.Generic.List[object]'
$decoded=@{}
foreach($fixture in $fixtureDefs){
 $binPath=Join-Path $sourceExtract ('Build/Evidence/DG-0.2C.1/REA.4/child/outputs/'+$fixture.file)
 if(-not(Test-Path -LiteralPath $binPath -PathType Leaf)){throw "FIXTURE_MISSING:$($fixture.id)"}
 [byte[]]$container=[IO.File]::ReadAllBytes($binPath)
 $sha=Sha-File $binPath
 if($container.Length -ne $fixture.bytes -or $sha -ne $fixture.sha){throw "FROZEN_FIXTURE_IDENTITY:$($fixture.id)"}
 $rdefBytes=Find-Chunk $container 'RDEF';$isgnBytes=Find-Chunk $container 'ISGN';$osgnBytes=Find-Chunk $container 'OSGN';$statBytes=Find-Chunk $container 'STAT'
 $rdef=Parse-Rdef $rdefBytes $fixture.id
 $isgn=Parse-Signature $isgnBytes 'ISGN'
 $osgn=Parse-Signature $osgnBytes 'OSGN'
 $stat=Parse-Stat $statBytes
 if($rdef.header.target_stage -ne $fixture.stage -or $rdef.header.target_version -ne 0x0500 -or $rdef.header.reserved -ne 0){throw "RDEF_STAGE_OR_VERSION:$($fixture.id)"}
 if($rdef.header.creator -ne 'Microsoft (R) HLSL Shader Compiler 10.1' -or $rdef.header.flags -ne 256){throw "RDEF_CREATOR_OR_FLAGS:$($fixture.id)"}
 if($stat.values.Count -ne 37){throw "STAT_DWORD_LEDGER_INCOMPLETE:$($fixture.id)"}
 $actualResources=@($rdef.resources|ForEach-Object{"$($_.name)|$($_.type)|$($_.return_type)|$($_.dimension)|$($_.sample_count)|$($_.bind_point)|$($_.bind_count)|$($_.flags)"})
 $actualVariables=@($rdef.variables|ForEach-Object{$_.name})
 $actualInputs=@($isgn.records|ForEach-Object{"$($_.semantic_name)|$($_.semantic_index)|$($_.system_value)|$($_.component_type)|$($_.register)|$($_.mask)|$($_.read_write_mask)|$($_.tail_raw_hex)"})
 $actualOutputs=@($osgn.records|ForEach-Object{"$($_.semantic_name)|$($_.semantic_index)|$($_.system_value)|$($_.component_type)|$($_.register)|$($_.mask)|$($_.read_write_mask)|$($_.tail_raw_hex)"})
 if(($actualResources -join '||') -ne ($fixture.resourceFields -join '||')){throw "RDEF_RESOURCE_RAW_FIELDS:$($fixture.id)"}
 if(($actualVariables -join '|') -ne ($fixture.variables -join '|')){throw "RDEF_EXPECTED_VARIABLES:$($fixture.id)"}
 if(($actualInputs -join '||') -ne ($fixture.inputRows -join '||')){throw "SIGNATURE_INPUT_RAW_FIELDS:$($fixture.id)"}
 if(($actualOutputs -join '||') -ne ($fixture.outputRows -join '||')){throw "SIGNATURE_OUTPUT_RAW_FIELDS:$($fixture.id)"}
 $actualStat=@($stat.values|ForEach-Object{[uint32]$_.value})
 if(($actualStat -join '|') -ne ($fixture.stat -join '|')){throw "STAT_RAW_DWORD_VALUES:$($fixture.id)"}
 if($fixture.variables.Count -gt 0){
  $frame=$rdef.cbuffers|Where-Object{$_.name -eq 'Frame'}|Select-Object -First 1
  if($null -eq $frame -or $frame.size -ne 96 -or $frame.variable_count -ne 3){throw "FRAME_CBUFFER_LAYOUT:$($fixture.id)"}
  $expectedVars=@(@{name='WVP';start=0;size=64;class=2;rows=4;cols=4;typeName='float4x4'},@{name='Tint';start=64;size=16;class=1;rows=1;cols=4;typeName='float4'},@{name='UseTexture';start=80;size=16;class=1;rows=1;cols=4;typeName='float4'})
  foreach($ev in $expectedVars){
   $v=$rdef.variables|Where-Object{$_.name -eq $ev.name}|Select-Object -First 1
   if($null -eq $v){throw "FRAME_VARIABLE_MISSING:$($fixture.id):$($ev.name)"}
   $t=$rdef.types|Where-Object{$_.offset -eq $v.type_offset}|Select-Object -First 1
   if($null -eq $t -or $v.start_offset -ne $ev.start -or $v.size -ne $ev.size -or $t.class -ne $ev.class -or $t.rows -ne $ev.rows -or $t.columns -ne $ev.cols -or $t.type -ne 3 -or $t.name -ne $ev.typeName){throw "FRAME_VARIABLE_TYPE_LAYOUT:$($fixture.id):$($ev.name)"}
  }
 }
 $allRows=New-Object 'System.Collections.Generic.List[string]'
 foreach($row in $rdef.canonical_rows){$allRows.Add($row)}
 foreach($row in $isgn.canonical_rows){$allRows.Add($row)}
 foreach($row in $osgn.canonical_rows){$allRows.Add($row)}
 foreach($row in $stat.canonical_rows){$allRows.Add($row)}
 $record=[pscustomobject]@{case_id=$fixture.id;bytes=$container.Length;container_sha256=$sha;rdef=$rdef;isgn=$isgn;osgn=$osgn;stat=$stat;canonical_rows=$allRows.ToArray()}
 $fixtureResults.Add($record)
 $decoded[$fixture.id]=[pscustomobject]@{rdef=$rdefBytes;isgn=$isgnBytes;osgn=$osgnBytes;stat=$statBytes}
}

$mutations=New-Object 'System.Collections.Generic.List[object]'
$base=$decoded['baseline-vs-001']
[byte[]]$m=$base.rdef.Clone();[byte[]]$m=$m[0..58]
$mutations.Add((Test-ParserReject 'rdef-truncated-header' { Parse-Rdef $m 'mutation' } 'RDEF_HEADER_TRUNCATED'))
[byte[]]$m=$base.rdef.Clone();Put-U32 $m 8 ([uint32]::MaxValue)
$mutations.Add((Test-ParserReject 'rdef-resource-count-overflow' { Parse-Rdef $m 'mutation' } 'RDEF_TABLE_COUNT'))
[byte[]]$m=$base.rdef.Clone();Put-U32 $m 12 ([uint32]::MaxValue)
$mutations.Add((Test-ParserReject 'rdef-resource-table-hostile-offset' { Parse-Rdef $m 'mutation' } 'RDEF_RESOURCE_ALIGNMENT'))
[byte[]]$m=$base.rdef.Clone();Put-U32 $m 0 ([uint32]::MaxValue)
$mutations.Add((Test-ParserReject 'rdef-cbuffer-count-overflow' { Parse-Rdef $m 'mutation' } 'RDEF_TABLE_COUNT'))
[byte[]]$cycle=New-CyclicRdef
$mutations.Add((Test-ParserReject 'rdef-recursive-type-cycle' { Parse-Rdef $cycle 'mutation-cycle' } 'TYPE_REFERENCE_CYCLE'))
[byte[]]$m=$base.isgn.Clone();[byte[]]$m=$m[0..30]
$mutations.Add((Test-ParserReject 'signature-truncated-record-table' { Parse-Signature $m 'ISGN' } 'BOUNDS'))
[byte[]]$m=$base.isgn.Clone();Put-U32 $m 8 ([uint32]::MaxValue)
$mutations.Add((Test-ParserReject 'signature-hostile-name-offset' { Parse-Signature $m 'ISGN' } 'STRING_OFFSET'))
[byte[]]$m=$base.isgn.Clone();Put-U32 $m 8 8
$mutations.Add((Test-ParserReject 'signature-name-overlaps-record-table' { Parse-Signature $m 'ISGN' } 'SIGNATURE_STRING_OVERLAPS_RECORDS'))
[byte[]]$m=$base.stat.Clone();[byte[]]$m=$m[0..146]
$mutations.Add((Test-ParserReject 'stat-truncated-payload' { Parse-Stat $m } 'STAT_SIZE_NOT_148'))
[byte[]]$m=$base.stat.Clone();$m+= [byte]0
$mutations.Add((Test-ParserReject 'stat-extra-byte-payload' { Parse-Stat $m } 'STAT_SIZE_NOT_148'))
if($mutations.Count -ne 10 -or @($mutations|Where-Object{-not $_.passed}).Count -ne 0){throw 'STRUCTURE_MUTATION_CORPUS_FAILED'}

$phaseAReportSha=Sha-File $aReportPath
$report=[ordered]@{
 schema='sharnou-rea6-2-0b-primary-report/1'
 status='PASS_REA6_2_0B_PRIMARY'
 disposition='PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW'
 engine_repository='Sharnou/Sharnou-Engine'
 engine_gate_head=$EngineHead
 accepted_engine_product_base=$AcceptedEngineProductBase
 accepted_phase_a_gate_head=$AcceptedPhaseAHead
 compiler_head=$AcceptedCompilerHead
 phase_a_artifact=[ordered]@{artifact_id=$AcceptedPhaseAArtifactId;bytes=$AcceptedPhaseAArtifactBytes;sha256=$AcceptedPhaseAArtifactSha256;phase_a_report_sha256=$phaseAReportSha;manifest_entries=$phaseAManifestRows;inner_archive_sha256=$ExpectedInnerArchiveSha256;outer_archive_retained_as='phaseA-outer-artifact.zip'}
 fixture_count=$fixtureResults.Count
 fixtures=$fixtureResults.ToArray()
 stat_schema=[ordered]@{bytes=148;dwords=37;field_names=$StatNames;mapping_source='Wine D3DCompiler STAT structure field order; every DWORD and raw little-endian byte sequence retained';unknown_fields_assumed=$false}
 mutation_cases=$mutations.Count
 mutation_passed=@($mutations|Where-Object{$_.passed}).Count
 mutation_failed=0
 mutation_results=$mutations.ToArray()
 parser_limits=@(
  'Only the exact frozen SM5.0 RD11 60-byte RDEF header and observed record strides are accepted.',
  'Only classic 24-byte ISGN/OSGN records are decoded; ISG1, OSG1, OSG5, PCSG, PSG1 and other signature profiles are excluded.',
  'STAT is exactly 148 bytes/37 DWORDs for this frozen specimen set; source-mapped names and each raw DWORD are retained.',
  'Offsets are bounded against each chunk payload origin; overlapping fixed records, tables, arrays and strings are rejected.',
  'Type recursion cycles are rejected; completed shared type references are retained as one decoded type record.',
  'No SHEX instruction/operand decoding, HLSL parsing, semantic analysis, typed IR, DXBC codegen, compiler DLL, D3DCompiler, D3D11 shader creation or Engine runtime integration is qualified.'
 )
}
$reportPathOut=Join-Path $outDir 'PrimaryReport.json'
$report|ConvertTo-Json -Depth 80|Set-Content -LiteralPath $reportPathOut -Encoding UTF8
$mutations|ConvertTo-Json -Depth 20|Set-Content (Join-Path $outDir 'MutationResults.json') -Encoding UTF8
$readme=@"
REA6.2-0B primary reflection decode.
Accepted Phase A artifact: $AcceptedPhaseAArtifactId ($AcceptedPhaseAArtifactBytes bytes; SHA-256 $AcceptedPhaseAArtifactSha256).
Phase A immutable gate head: $AcceptedPhaseAHead. Current B gate head: $EngineHead.
Decoded frozen fixtures: $($fixtureResults.Count). RDEF, ISGN and OSGN records were decoded with bounded offsets. STAT is a 37-DWORD source-mapped ledger with exact raw bytes retained.
Malformed structure corpus: $($mutations.Count)/$($mutations.Count) rejected at the expected error boundary.
This is a primary candidate only; independent downloaded-package review and exact-head reconciliation remain required.
"@
[IO.File]::WriteAllText((Join-Path $outDir 'README.txt'),$readme,[Text.Encoding]::UTF8)
[IO.File]::Copy($PSCommandPath,(Join-Path $root 'Invoke-Rea62B.ps1'),$true)
$reviewSource=Join-Path $PSScriptRoot 'Inspect-Rea62BPackage.ps1'
if(-not(Test-Path -LiteralPath $reviewSource -PathType Leaf)){throw 'PHASE_B_INDEPENDENT_REVIEWER_MISSING'}
[IO.File]::Copy($reviewSource,(Join-Path $root 'Inspect-Rea62BPackage.ps1'),$true)
$matrixSource=Join-Path $PSScriptRoot 'REA6.2-0B-Qualification-Matrix.json'
if(-not(Test-Path -LiteralPath $matrixSource -PathType Leaf)){throw 'PHASE_B_MATRIX_MISSING'}
[IO.File]::Copy($matrixSource,(Join-Path $root 'REA6.2-0B-Qualification-Matrix.json'),$true)
$manifestRows=New-Object 'System.Collections.Generic.List[string]'
Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName|ForEach-Object{
 $relative=$_.FullName.Substring($root.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
 $manifestRows.Add((Sha-File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$relative)
}
[IO.File]::WriteAllLines((Join-Path $root 'evidence-manifest.tsv'),$manifestRows,[Text.Encoding]::UTF8)
Write-Host ("REA6.2-0B primary candidate PASS; fixtures={0}; mutations={1}; failures=0" -f $fixtureResults.Count,$mutations.Count)
