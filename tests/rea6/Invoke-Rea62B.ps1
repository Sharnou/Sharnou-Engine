[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$SourceEvidenceRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Assert-Range([byte[]]$Data,[uint64]$Offset,[uint64]$Length,[string]$Label){
 if($Offset -gt [uint64]$Data.LongLength -or $Length -gt ([uint64]$Data.LongLength-$Offset)){
  throw "BOUNDS:$Label:$Offset+$Length/$($Data.LongLength)"
 }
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
function Read-AsciiZ([byte[]]$Data,[uint32]$Offset,[string]$Label){
 if($Offset -ge $Data.Length){throw "STRING_OFFSET:$Label:$Offset"}
 $end=[int]$Offset
 $limit=[Math]::Min($Data.Length,$end+512)
 while($end -lt $limit -and $Data[$end] -ne 0){$end++}
 if($end -ge $limit){throw "STRING_TERMINATOR:$Label:$Offset"}
 return [Text.Encoding]::ASCII.GetString($Data,[int]$Offset,$end-[int]$Offset)
}
function Find-Chunk([byte[]]$Container,[string]$FourCC){
 if($Container.Length -lt 32 -or [Text.Encoding]::ASCII.GetString($Container,0,4) -ne 'DXBC'){throw 'CONTAINER_IDENTITY'}
 $count=U32 $Container 28 'container.chunkCount'
 if($count -gt 64){throw 'CONTAINER_CHUNK_COUNT'}
 for($i=0;$i -lt $count;$i++){
  $off=U32 $Container (32+4*$i) 'container.chunkOffset'
  Assert-Range $Container $off 8 "chunk[$i].header"
  $tag=[Text.Encoding]::ASCII.GetString($Container,[int]$off,4)
  $size=U32 $Container ([uint64]$off+4) "chunk[$i].size"
  Assert-Range $Container ([uint64]$off+8) $size "chunk[$i].payload"
  if($tag -eq $FourCC){
   [byte[]]$payload=New-Object 'System.Byte[]' ([int]$size)
   if($size -gt 0){[Array]::Copy($Container,[int]$off+8,$payload,0,[int]$size)}
   return ,$payload
  }
 }
 throw "CHUNK_MISSING:$FourCC"
}
function Add-Canonical([System.Collections.Generic.List[string]]$Rows,[string]$Value){$Rows.Add($Value)}
function Read-TypeRecord(
 [byte[]]$Data,[uint32]$Offset,[int]$Depth,[hashtable]$Seen,
 [System.Collections.Generic.List[object]]$Types,
 [System.Collections.Generic.List[object]]$Members,
 [System.Collections.Generic.List[string]]$Rows
){
 if($Depth -gt 8){throw "TYPE_DEPTH_LIMIT:$Offset"}
 if($Offset -eq 0){throw 'TYPE_ZERO_OFFSET'}
 if($Seen.ContainsKey([string]$Offset)){
  if($Seen[[string]$Offset] -eq 'ACTIVE'){throw "TYPE_REFERENCE_CYCLE:$Offset"}
  if($Seen[[string]$Offset] -eq 'DONE'){return}
 }
 Assert-Range $Data $Offset 36 "RDEF.type[$Offset]"
 $Seen[[string]$Offset]='ACTIVE'
 $klass=U16 $Data $Offset 'type.class'
 $type=U16 $Data ($Offset+2) 'type.type'
 $rows=U16 $Data ($Offset+4) 'type.rows'
 $cols=U16 $Data ($Offset+6) 'type.cols'
 $elements=U16 $Data ($Offset+8) 'type.elements'
 $memberCount=U16 $Data ($Offset+10) 'type.memberCount'
 $memberOffset=U32 $Data ($Offset+12) 'type.memberOffset'
 $unknown=@()
 for($i=0;$i -lt 4;$i++){$unknown+=U32 $Data ($Offset+16+4*$i) "type.unknown[$i]"}
 $nameOffset=U32 $Data ($Offset+32) 'type.nameOffset'
 $name=if($nameOffset -ne 0){Read-AsciiZ $Data $nameOffset 'type.name'}else{''}
 if($memberCount -gt 128){throw "TYPE_MEMBER_COUNT:$Offset"}
 if($memberCount -gt 0){
  if(($memberOffset % 4) -ne 0){throw "TYPE_MEMBER_ALIGNMENT:$Offset"}
  Assert-Range $Data $memberOffset ([uint64]$memberCount*12) "type.members[$Offset]"
 }
 $Types.Add([pscustomobject]@{offset=$Offset;class=$klass;type=$type;rows=$rows;columns=$cols;elements=$elements;member_count=$memberCount;member_offset=$memberOffset;unknown=$unknown;name_offset=$nameOffset;name=$name})
 Add-Canonical $Rows ("T|$Offset|$klass|$type|$rows|$cols|$elements|$memberCount|$memberOffset|$($unknown -join ',')|$nameOffset|$name")
 for($i=0;$i -lt $memberCount;$i++){
  $o=[uint64]$memberOffset+[uint64]$i*12
  $mn=U32 $Data $o 'member.nameOffset'
  $mt=U32 $Data ($o+4) 'member.typeOffset'
  $mo=U32 $Data ($o+8) 'member.memberOffset'
  $memberName=Read-AsciiZ $Data $mn 'member.name'
  $Members.Add([pscustomobject]@{parent_type_offset=$Offset;index=$i;name_offset=$mn;name=$memberName;type_offset=$mt;member_offset=$mo})
  Add-Canonical $Rows ("M|$Offset|$i|$mn|$memberName|$mt|$mo")
  Read-TypeRecord $Data $mt ($Depth+1) $Seen $Types $Members $Rows
 }
 $Seen[[string]$Offset]='DONE'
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
 $creator=Read-AsciiZ $Data $creatorOffset 'RDEF.creator'
 if($targetVersion -ne 0x0500 -or $stage -notin @(0xfffe,0xffff)){throw "RDEF_TARGET_PROFILE:$Fixture"}
 if($resourceCount -gt 0){if(($resourceOffset%4)-ne 0){throw 'RDEF_RESOURCE_ALIGNMENT'};Assert-Range $Data $resourceOffset ([uint64]$resourceCount*$resourceStride) 'RDEF.resourceTable'}
 if($cbCount -gt 0){if(($cbOffset%4)-ne 0){throw 'RDEF_CBUFFER_ALIGNMENT'};Assert-Range $Data $cbOffset ([uint64]$cbCount*$cbStride) 'RDEF.cbufferTable'}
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
  $no=U32 $Data $o 'resource.nameOffset';$type=U32 $Data ($o+4) 'resource.type';$ret=U32 $Data ($o+8) 'resource.returnType'
  $dim=U32 $Data ($o+12) 'resource.dimension';$samples=I32 $Data ($o+16) 'resource.sampleCount'
  $bindPoint=U32 $Data ($o+20) 'resource.bindPoint';$bindCount=U32 $Data ($o+24) 'resource.bindCount';$resourceFlags=U32 $Data ($o+28) 'resource.flags'
  $name=Read-AsciiZ $Data $no 'resource.name'
  $resources.Add([pscustomobject]@{index=$i;record_offset=$o;name_offset=$no;name=$name;type=$type;return_type=$ret;dimension=$dim;sample_count=$samples;bind_point=$bindPoint;bind_count=$bindCount;flags=$resourceFlags})
  Add-Canonical $rows ("R|$i|$no|$name|$type|$ret|$dim|$samples|$bindPoint|$bindCount|$resourceFlags")
 }
 for($i=0;$i -lt $cbCount;$i++){
  $o=[uint64]$cbOffset+[uint64]$i*$cbStride
  $no=U32 $Data $o 'cbuffer.nameOffset';$varCount=U32 $Data ($o+4) 'cbuffer.variableCount';$varOffset=U32 $Data ($o+8) 'cbuffer.variableOffset'
  $cbSize=U32 $Data ($o+12) 'cbuffer.size';$cbFlags=U32 $Data ($o+16) 'cbuffer.flags';$cbType=U32 $Data ($o+20) 'cbuffer.type'
  if($varCount -gt 1024){throw "RDEF_VARIABLE_COUNT:$i"}
  if($varCount -gt 0){if(($varOffset%4)-ne 0){throw "RDEF_VARIABLE_ALIGNMENT:$i"};Assert-Range $Data $varOffset ([uint64]$varCount*$variableStride) "cbuffer.variables[$i]"}
  $name=Read-AsciiZ $Data $no 'cbuffer.name'
  $cbuffers.Add([pscustomobject]@{index=$i;record_offset=$o;name_offset=$no;name=$name;variable_count=$varCount;variable_offset=$varOffset;size=$cbSize;flags=$cbFlags;type=$cbType})
  Add-Canonical $rows ("C|$i|$no|$name|$varCount|$varOffset|$cbSize|$cbFlags|$cbType")
  $rangeList=New-Object 'System.Collections.Generic.List[object]'
  for($j=0;$j -lt $varCount;$j++){
   $vo=[uint64]$varOffset+[uint64]$j*$variableStride
   $vno=U32 $Data $vo 'variable.nameOffset';$start=U32 $Data ($vo+4) 'variable.startOffset';$size=U32 $Data ($vo+8) 'variable.size'
   $vflags=U32 $Data ($vo+12) 'variable.flags';$typeOffset=U32 $Data ($vo+16) 'variable.typeOffset';$defaultOffset=U32 $Data ($vo+20) 'variable.defaultValueOffset'
   $unknown=@();for($k=0;$k -lt 4;$k++){$unknown+=U32 $Data ($vo+24+4*$k) "variable.unknown[$k]"}
   $vname=Read-AsciiZ $Data $vno 'variable.name'
   if([uint64]$start+[uint64]$size -gt [uint64]$cbSize){throw "VARIABLE_OUTSIDE_CBUFFER:$vname"}
   if($defaultOffset -ne 0){Assert-Range $Data $defaultOffset $size "variable.default[$vname]"}
   $rangeList.Add([pscustomobject]@{start=$start;end=([uint64]$start+[uint64]$size);name=$vname})
   $variables.Add([pscustomobject]@{cbuffer_index=$i;index=$j;record_offset=$vo;name_offset=$vno;name=$vname;start_offset=$start;size=$size;flags=$vflags;type_offset=$typeOffset;default_value_offset=$defaultOffset;unknown=$unknown})
   Add-Canonical $rows ("V|$i|$j|$vno|$vname|$start|$size|$vflags|$typeOffset|$defaultOffset|$($unknown -join ',')")
   Read-TypeRecord $Data $typeOffset 0 $seenTypes $types $members $rows
  }
  $sortedRanges=@($rangeList|Sort-Object start)
  for($k=1;$k -lt $sortedRanges.Count;$k++){if($sortedRanges[$k].start -lt $sortedRanges[$k-1].end){throw "CBUFFER_VARIABLE_OVERLAP:$($sortedRanges[$k].name)"}}
 }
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
 $records=New-Object 'System.Collections.Generic.List[object]';$rows=New-Object 'System.Collections.Generic.List[string]'
 Add-Canonical $rows ("SG|$Tag|$count|$unknown")
 for($i=0;$i -lt $count;$i++){
  $o=[uint64]8+[uint64]$i*24
  $nameOffset=U32 $Data $o "$Tag.nameOffset";$semanticIndex=U32 $Data ($o+4) "$Tag.semanticIndex"
  $systemValue=U32 $Data ($o+8) "$Tag.systemValue";$componentType=U32 $Data ($o+12) "$Tag.componentType"
  $register=U32 $Data ($o+16) "$Tag.register"
  $mask=$Data[[int]($o+20)];$rwMask=$Data[[int]($o+21)];$unused=U16 $Data ($o+22) "$Tag.unused"
  if($nameOffset -lt $recordEnd){throw "SIGNATURE_STRING_OVERLAPS_RECORDS:$Tag:$i"}
  $name=Read-AsciiZ $Data $nameOffset "$Tag.semanticName"
  $records.Add([pscustomobject]@{index=$i;record_offset=$o;name_offset=$nameOffset;semantic_name=$name;semantic_index=$semanticIndex;system_value=$systemValue;component_type=$componentType;register=$register;mask=$mask;read_write_mask=$rwMask;unused=$unused})
  Add-Canonical $rows ("S|$Tag|$i|$nameOffset|$name|$semanticIndex|$systemValue|$componentType|$register|$mask|$rwMask|$unused")
 }
 return [pscustomobject]@{tag=$Tag;count=$count;header_unknown=$unknown;records=$records.ToArray();canonical_rows=$rows.ToArray()}
}
$StatNames=@(
 'instructionCount','tempRegisterCount','defineCount','declarationCount',
 'floatInstructionCount','intInstructionCount','uintInstructionCount',
 'staticFlowControlCount','dynamicFlowControlCount','macroInstructionCount',
 'tempArrayCount','arrayInstructionCount','cutInstructionCount','emitInstructionCount',
 'textureNormalInstructions','textureLoadInstructions','textureCompInstructions',
 'textureBiasInstructions','textureGradientInstructions','movInstructionCount',
 'movcInstructionCount','conversionInstructionCount','unknown22',
 'gsInputPrimitive','gsOutputTopology','gsMaxOutputVertexCount','unknown26',
 'unknown27','isSampleFrequency','gsInstanceCount','hsControlPoints',
 'hsOutputPrimitive','hsPartitioning','dsTessellatorDomain',
 'barrierInstructions','interlockedInstructions','textureStoreInstructions'
)
function Parse-Stat([byte[]]$Data){
 if($Data.Length -ne 148){throw "STAT_SIZE_NOT_148:$($Data.Length)"}
 $values=New-Object 'System.Collections.Generic.List[object]'
 $rows=New-Object 'System.Collections.Generic.List[string]'
 for($i=0;$i -lt 37;$i++){
  $value=U32 $Data ([uint64]$i*4) "STAT[$i]"
  $name=$StatNames[$i]
  $classification=if($i -in @(22,26,27)){'PRESERVED_UNKNOWN'}else{'OBSERVED_FIELD'}
  $values.Add([pscustomobject]@{index=$i;byte_offset=($i*4);name=$name;classification=$classification;value=$value})
  Add-Canonical $rows ("ST|$i|$($i*4)|$name|$classification|$value")
 }
 return [pscustomobject]@{payload_bytes=148;dword_count=37;values=$values.ToArray();canonical_rows=$rows.ToArray();unknown_indices=@(22,26,27)}
}
function Sha-File([string]$Path){
 $s=[Security.Cryptography.SHA256]::Create();$f=[IO.File]::OpenRead($Path)
 try{return ([BitConverter]::ToString($s.ComputeHash($f))).Replace('-','').ToLowerInvariant()}finally{$f.Dispose();$s.Dispose()}
}

if(-not(Test-Path -LiteralPath $SourceEvidenceRoot -PathType Container)){throw 'PHASE_A_EVIDENCE_ROOT_MISSING'}
$aReportPath=Join-Path $SourceEvidenceRoot 'PrimaryReport.json'
$aReport=Get-Content $aReportPath -Raw|ConvertFrom-Json
if($aReport.status -ne 'PASS_REA6_2_0A_PRIMARY' -or $aReport.engine_gate_head -ne $EngineHead -or $aReport.discrepancies -ne 0){throw 'PHASE_A_ACCEPTED_INPUT_EVIDENCE_MISMATCH'}
$sourceExtract=Join-Path $SourceEvidenceRoot 'extracted'
if(-not(Test-Path $sourceExtract -PathType Container)){throw 'PHASE_A_EXTRACTED_EVIDENCE_MISSING'}
$root=[IO.Path]::GetFullPath($EvidenceRoot)
if(Test-Path $root){Remove-Item -LiteralPath $root -Recurse -Force}
[IO.Directory]::CreateDirectory($root)|Out-Null
Copy-Item -Path (Join-Path $SourceEvidenceRoot '*') -Destination $root -Recurse -Force
$phaseA=Join-Path $root 'PrimaryReport.json';if(Test-Path $phaseA){Move-Item $phaseA (Join-Path $root 'REA6.2-0A-PrimaryReport.json') -Force}
$phaseAManifest=Join-Path $root 'evidence-manifest.tsv';if(Test-Path $phaseAManifest){Move-Item $phaseAManifest (Join-Path $root 'REA6.2-0A-manifest.tsv') -Force}
$sourceExtract=Join-Path $root 'extracted'
$outDir=Join-Path $root 'phaseB'
[IO.Directory]::CreateDirectory($outDir)|Out-Null
$fixtureDefs=@(
 @{id='baseline-vs-001';file='baseline-vs-001.code.bin';stage=0xfffe;input=@('POSITION','NORMAL','TEXCOORD');output=@('SV_POSITION','NORMAL','TEXCOORD');resources=@('Frame');variables=@('WVP','Tint','UseTexture')},
 @{id='baseline-ps-001';file='baseline-ps-001.code.bin';stage=0xffff;input=@('SV_POSITION','NORMAL','TEXCOORD');output=@('SV_TARGET');resources=@('Samp','Albedo','Frame');variables=@('WVP','Tint','UseTexture')},
 @{id='macro-ps-001';file='macro-ps-001.code.bin';stage=0xffff;input=@('SV_POSITION');output=@('SV_TARGET');resources=@();variables=@()}
)
$fixtureResults=New-Object 'System.Collections.Generic.List[object]'
foreach($fixture in $fixtureDefs){
 $binPath=Join-Path $sourceExtract ('Build/Evidence/DG-0.2C.1/REA.4/child/outputs/'+$fixture.file)
 if(-not(Test-Path $binPath -PathType Leaf)){throw "FIXTURE_MISSING:$($fixture.id)"}
 [byte[]]$container=[IO.File]::ReadAllBytes($binPath)
 $rdef=Parse-Rdef (Find-Chunk $container 'RDEF') $fixture.id
 $isgn=Parse-Signature (Find-Chunk $container 'ISGN') 'ISGN'
 $osgn=Parse-Signature (Find-Chunk $container 'OSGN') 'OSGN'
 $stat=Parse-Stat (Find-Chunk $container 'STAT')
 if($rdef.header.target_stage -ne $fixture.stage -or $rdef.header.target_version -ne 0x0500){throw "RDEF_STAGE_OR_VERSION:$($fixture.id)"}
 # STAT is an instruction/statistics ledger, not the RDEF target-version or resource/signature-count header.
 # Version/stage are checked against the RDEF target-version DWORD and the SHEX phase is handled by #53.
 if($stat.dword_count -ne 37 -or $stat.values.Count -ne 37){throw "STAT_DWORD_LEDGER_INCOMPLETE:$($fixture.id)"}
 $actualResources=@($rdef.resources|ForEach-Object{$_.name})
 $actualVariables=@($rdef.variables|ForEach-Object{$_.name})
 $actualInputs=@($isgn.records|ForEach-Object{$_.semantic_name})
 $actualOutputs=@($osgn.records|ForEach-Object{$_.semantic_name})
 if(($actualResources -join '|') -ne ($fixture.resources -join '|')){throw "RDEF_EXPECTED_RESOURCES:$($fixture.id):$($actualResources -join ',')"}
 if(($actualVariables -join '|') -ne ($fixture.variables -join '|')){throw "RDEF_EXPECTED_VARIABLES:$($fixture.id):$($actualVariables -join ',')"}
 if(($actualInputs -join '|') -ne ($fixture.input -join '|')){throw "SIGNATURE_EXPECTED_INPUTS:$($fixture.id)"}
 if(($actualOutputs -join '|') -ne ($fixture.output -join '|')){throw "SIGNATURE_EXPECTED_OUTPUTS:$($fixture.id)"}
 if($fixture.variables.Count -gt 0){
  $frame=$rdef.cbuffers|Where-Object{$_.name -eq 'Frame'}|Select-Object -First 1
  if($null -eq $frame -or $frame.size -ne 96 -or $frame.variable_count -ne 3){throw "FRAME_CBUFFER_LAYOUT:$($fixture.id)"}
  $expectedVars=@(@{name='WVP';start=0;size=64;class=2;rows=4;cols=4},@{name='Tint';start=64;size=16;class=1;rows=1;cols=4},@{name='UseTexture';start=80;size=16;class=1;rows=1;cols=4})
  foreach($ev in $expectedVars){
   $v=$rdef.variables|Where-Object{$_.name -eq $ev.name}|Select-Object -First 1
   if($null -eq $v){throw "FRAME_VARIABLE_MISSING:$($fixture.id):$($ev.name)"}
   $t=$rdef.types|Where-Object{$_.offset -eq $v.type_offset}|Select-Object -First 1
   if($null -eq $t -or $v.start_offset -ne $ev.start -or $v.size -ne $ev.size -or $t.class -ne $ev.class -or $t.rows -ne $ev.rows -or $t.columns -ne $ev.cols -or $t.type -ne 3){throw "FRAME_VARIABLE_TYPE_LAYOUT:$($fixture.id):$($ev.name)"}
  }
 }
 $allRows=New-Object 'System.Collections.Generic.List[string]'
 foreach($row in $rdef.canonical_rows){$allRows.Add($row)}
 foreach($row in $isgn.canonical_rows){$allRows.Add($row)}
 foreach($row in $osgn.canonical_rows){$allRows.Add($row)}
 foreach($row in $stat.canonical_rows){$allRows.Add($row)}
 $fixtureResults.Add([pscustomobject]@{case_id=$fixture.id;bytes=$container.Length;container_sha256=(Get-Sha256File $binPath);rdef=$rdef;isgn=$isgn;osgn=$osgn;stat=$stat;canonical_rows=$allRows.ToArray()})
}
$report=[ordered]@{
 schema='sharnou-rea6-2-0b-primary-report/1'
 status='PASS_REA6_2_0B_PRIMARY'
 disposition='PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW'
 engine_repository='Sharnou/Sharnou-Engine'
 engine_gate_head=$EngineHead
 accepted_engine_product_base='2d96f2525d7d57cb4ba0a141af34af666472c701'
 phaseA_input_report_sha256=(Sha-File (Join-Path $root 'REA6.2-0A-PrimaryReport.json'))
 fixture_count=$fixtureResults.Count
 fixtures=$fixtureResults.ToArray()
 parser_limits=@('Only the exact three frozen SM5.0 RDEF/ISGN/OSGN/STAT payloads are accepted.','RD11 record widths and the five observed container chunks are exact-profile data.','Unknown/reserved RDEF DWORDs, signature unused fields, STAT words 22/26/27 and all raw values are retained.','No SM5.1, DXIL, OSG5/ISG1 signature records, tessellation, geometry, compute, or other resource/type variants are accepted or claimed.','No SHEX instruction or operand semantics decoded; deferred to issue #53.','No HLSL parser, semantic analysis, typed IR, DXBC emitter, D3DCompiler invocation, D3D11 shader creation or rendering.')
}
$reportPath=Join-Path $outDir 'PrimaryReport.json'
$report|ConvertTo-Json -Depth 60|Set-Content $reportPath -Encoding UTF8
$readme=@"
REA6.2-0B RDEF, signature and STAT primary decoder.
Input phase A report: $($report.phaseA_input_report_sha256)
Decoded fixtures: $($fixtureResults.Count)
RDEF, ISGN and OSGN records were decoded with bounded offsets. STAT is recorded as a 37-DWORD ledger; unknown positions 22, 26 and 27 are preserved without semantic inference.
Only the frozen three SM5.0 specimens are in scope. SHEX instruction decoding is deferred to phase 0C.
"@
[IO.File]::WriteAllText((Join-Path $outDir 'README.txt'),$readme,[Text.Encoding]::UTF8)
[IO.File]::Copy($PSCommandPath,(Join-Path $root 'Invoke-Rea62B.ps1'),$true)
$reviewSource=Join-Path $PSScriptRoot 'Inspect-Rea62BPackage.ps1'
if(-not(Test-Path $reviewSource -PathType Leaf)){throw 'PHASE_B_INDEPENDENT_REVIEWER_MISSING'}
[IO.File]::Copy($reviewSource,(Join-Path $root 'Inspect-Rea62BPackage.ps1'),$true)
$matrixSource=Join-Path $PSScriptRoot 'REA6.2-0B-Qualification-Matrix.json'
if(-not(Test-Path $matrixSource -PathType Leaf)){throw 'PHASE_B_MATRIX_MISSING'}
[IO.File]::Copy($matrixSource,(Join-Path $root 'REA6.2-0B-Qualification-Matrix.json'),$true)
$manifestRows=New-Object 'System.Collections.Generic.List[string]'
Get-ChildItem $root -File -Recurse|Sort-Object FullName|ForEach-Object{
 $relative=$_.FullName.Substring($root.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
 $sha=Sha-File $_.FullName
 $manifestRows.Add($sha+[string][char]9+$_.Length+[string][char]9+$relative)
}
[IO.File]::WriteAllLines((Join-Path $root 'evidence-manifest.tsv'),$manifestRows,[Text.Encoding]::UTF8)
Write-Host ("REA6.2-0B primary decode PASS; fixtures={0}; failure=0" -f $fixtureResults.Count)
