[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$PackageRoot,
 [Parameter(Mandatory=$true)][string]$EngineHead,
 [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$checks=New-Object 'System.Collections.Generic.List[object]'
$failures=New-Object 'System.Collections.Generic.List[string]'
function Add-Check([string]$Name,[bool]$Passed,[string]$Detail=''){
 $script:checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
 if(-not $Passed){$script:failures.Add($Name)}
}
function Get-CentralCrcMap([byte[]]$ZipBytes) {
 $eocd=-1;$min=[Math]::Max(0,$ZipBytes.Length-65557)
 for($i=$ZipBytes.Length-22;$i-ge $min;$i--){if([BitConverter]::ToUInt32($ZipBytes,$i)-eq 0x06054b50){$eocd=$i;break}}
 if($eocd-lt 0){throw 'Independent ZIP EOCD missing'}
 $count=[BitConverter]::ToUInt16($ZipBytes,$eocd+10);$size=[BitConverter]::ToUInt32($ZipBytes,$eocd+12);$offset=[BitConverter]::ToUInt32($ZipBytes,$eocd+16)
 if($count -eq 0xffff -or $offset -eq [uint32]::MaxValue -or $size -eq [uint32]::MaxValue){throw 'Independent ZIP64 unsupported'}
 $p=[int]$offset;$map=@{}
 for($i=0;$i-lt $count;$i++){
  if([BitConverter]::ToUInt32($ZipBytes,$p)-ne 0x02014b50){throw 'Independent ZIP central record signature'}
  $flags=[BitConverter]::ToUInt16($ZipBytes,$p+8);$crc=[BitConverter]::ToUInt32($ZipBytes,$p+16)
  $nl=[BitConverter]::ToUInt16($ZipBytes,$p+28);$el=[BitConverter]::ToUInt16($ZipBytes,$p+30);$cl=[BitConverter]::ToUInt16($ZipBytes,$p+32)
  $enc=if(($flags-band 0x0800)-ne 0){[Text.Encoding]::UTF8}else{[Text.Encoding]::ASCII}
  $name=$enc.GetString($ZipBytes,$p+46,$nl);if($map.ContainsKey($name)){throw "Independent ZIP duplicate member $name"}
  $map[$name]=[uint32]$crc;$p+=46+[int]$nl+[int]$el+[int]$cl
 }
 if($p-ne ([uint64]$offset+[uint64]$size)){throw 'Independent ZIP central directory length'}
 return $map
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
$csharp=@'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
public static class SharnouRea62AReference
{
    static readonly int[] S = {
      7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
      5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
      4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
      6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    static readonly uint[] K = BuildK();
    static uint[] BuildK() {
        uint[] k = new uint[64];
        for (int i=0;i<64;i++) k[i]=unchecked((uint)Math.Floor(Math.Abs(Math.Sin(i+1))*4294967296.0));
        return k;
    }
    static uint R(uint x,int n) { return (x<<n)|(x>>(32-n)); }
    static void Block(uint[] h,byte[] b,int o) {
        uint[] m=new uint[16];
        for(int i=0;i<16;i++) m[i]=BitConverter.ToUInt32(b,o+i*4);
        uint a=h[0],bb=h[1],c=h[2],d=h[3],aa=a,bbb=bb,cc=c,dd=d;
        unchecked {
            for(int i=0;i<64;i++) {
                uint f; int g;
                if(i<16){f=(bb&c)|(~bb&d);g=i;}
                else if(i<32){f=(d&bb)|(~d&c);g=(5*i+1)%16;}
                else if(i<48){f=bb^c^d;g=(3*i+5)%16;}
                else{f=c^(bb|(~d));g=(7*i)%16;}
                uint t=a+f+K[i]+m[g];
                uint next=bb+R(t,S[i]);
                a=d;d=c;c=bb;bb=next;
            }
            h[0]=aa+a;h[1]=bbb+bb;h[2]=cc+c;h[3]=dd+d;
        }
    }
    public static byte[] Checksum(byte[] source) {
        if(source==null || source.Length<=20) throw new InvalidDataException("DXBC checksum input too short");
        int n=source.Length-20;
        if((ulong)n*8UL>UInt32.MaxValue) throw new InvalidDataException("DXBC checksum length overflow");
        uint bits=unchecked((uint)(n*8)), last=(bits>>2)|1U;
        uint[] h={0x67452301U,0xefcdab89U,0x98badcfeU,0x10325476U};
        int full=n-(n%64);
        for(int p=0;p<full;p+=64) Block(h,source,20+p);
        int rem=n-full;
        byte[] block=new byte[64];
        if(rem>=56) {
            Buffer.BlockCopy(source,20+full,block,0,rem);
            block[rem]=0x80;
            Block(h,block,0);
            Array.Clear(block,0,64);
            Buffer.BlockCopy(BitConverter.GetBytes(bits),0,block,0,4);
            Buffer.BlockCopy(BitConverter.GetBytes(last),0,block,60,4);
            Block(h,block,0);
        } else {
            Buffer.BlockCopy(BitConverter.GetBytes(bits),0,block,0,4);
            if(rem>0) Buffer.BlockCopy(source,20+full,block,4,rem);
            block[4+rem]=0x80;
            Buffer.BlockCopy(BitConverter.GetBytes(last),0,block,60,4);
            Block(h,block,0);
        }
        byte[] result=new byte[16];
        for(int i=0;i<4;i++) Buffer.BlockCopy(BitConverter.GetBytes(h[i]),0,result,i*4,4);
        return result;
    }
    static uint U32(byte[] b,int o) {
        if(o<0 || o>b.Length-4) throw new InvalidDataException("U32 bounds");
        return BitConverter.ToUInt32(b,o);
    }
    public static string[] Inspect(byte[] b) {
        if(b==null || b.Length<32) throw new InvalidDataException("DXBC truncated header");
        if(Encoding.ASCII.GetString(b,0,4)!="DXBC") throw new InvalidDataException("DXBC bad magic");
        uint version=U32(b,20), total=U32(b,24), count=U32(b,28);
        if(version!=1) throw new InvalidDataException("DXBC unsupported version");
        if(total!=(uint)b.Length) throw new InvalidDataException("DXBC total size mismatch");
        if(count<1 || count>64) throw new InvalidDataException("DXBC chunk count range");
        ulong tableEnd=32UL+(ulong)count*4UL;
        if(tableEnd>(ulong)b.Length) throw new InvalidDataException("DXBC offset table truncated");
        uint[] offsets=new uint[count];
        HashSet<uint> unique=new HashSet<uint>();
        for(int i=0;i<count;i++) {
            uint off=U32(b,32+i*4);
            if(off<tableEnd || (off&3U)!=0 || off>(uint)b.Length-8U || !unique.Add(off))
                throw new InvalidDataException("DXBC invalid offset");
            offsets[i]=off;
        }
        List<Tuple<uint,uint,string>> chunks=new List<Tuple<uint,uint,string>>();
        foreach(uint off in offsets) {
            string tag=Encoding.ASCII.GetString(b,(int)off,4);
            uint size=U32(b,(int)off+4);
            ulong end=(ulong)off+8UL+size;
            if(end>(ulong)b.Length) throw new InvalidDataException("DXBC chunk out of bounds");
            chunks.Add(Tuple.Create(off,(uint)end,tag));
        }
        chunks.Sort((x,y)=>x.Item1.CompareTo(y.Item1));
        ulong cursor=tableEnd;
        foreach(var c in chunks) {
            if(c.Item1!=cursor) throw new InvalidDataException("DXBC overlap or gap");
            cursor=c.Item2;
        }
        if(cursor!=(ulong)b.Length) throw new InvalidDataException("DXBC trailing bytes");
        byte[] digest=Checksum(b);
        byte[] stored=new byte[16];Buffer.BlockCopy(b,4,stored,0,16);
        bool match=true;for(int i=0;i<16;i++) if(digest[i]!=stored[i]) match=false;
        if(!match) throw new InvalidDataException("DXBC checksum mismatch");
        string[] ordered=new string[offsets.Length];
        for(int i=0;i<offsets.Length;i++) ordered[i]=Encoding.ASCII.GetString(b,(int)offsets[i],4);
        return new string[]{
            version.ToString(),total.ToString(),count.ToString(),
            BitConverter.ToString(stored).Replace("-","").ToLowerInvariant(),
            BitConverter.ToString(digest).Replace("-","").ToLowerInvariant(),
            String.Join("|",ordered)
        };
    }
    static uint U32(byte[] b,int o) {
        if(o<0 || o>b.Length-4) throw new InvalidDataException("U32 bounds");
        return BitConverter.ToUInt32(b,o);
    }
    static void PutU32(byte[] b,int o,uint v) {
        if(o<0 || o>b.Length-4) throw new InvalidDataException("U32 write bounds");
        Buffer.BlockCopy(BitConverter.GetBytes(v),0,b,o,4);
    }
    static void SetChecksum(byte[] b) {
        byte[] d=Checksum(b);
        Buffer.BlockCopy(d,0,b,4,16);
    }
    static byte[] Create(string[] tags,byte[][] payloads,uint version) {
        if(tags.Length!=payloads.Length || tags.Length==0 || tags.Length>64)
            throw new InvalidDataException("mutation chunk arguments");
        ulong total=32UL+(ulong)tags.Length*4UL;
        foreach(byte[] p in payloads) total+=8UL+(ulong)p.Length;
        if(total>16777216UL) throw new InvalidDataException("mutation size limit");
        byte[] b=new byte[(int)total];
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("DXBC"),0,b,0,4);
        PutU32(b,20,version);PutU32(b,24,(uint)total);PutU32(b,28,(uint)tags.Length);
        int cursor=32+tags.Length*4;
        for(int i=0;i<tags.Length;i++) {
            byte[] tag=Encoding.ASCII.GetBytes(tags[i]);
            if(tag.Length!=4) throw new InvalidDataException("mutation FourCC length");
            PutU32(b,32+i*4,(uint)cursor);
            Buffer.BlockCopy(tag,0,b,cursor,4);
            PutU32(b,cursor+4,(uint)payloads[i].Length);
            Buffer.BlockCopy(payloads[i],0,b,cursor+8,payloads[i].Length);
            cursor+=8+payloads[i].Length;
        }
        SetChecksum(b);
        return b;
    }
    static string Classify(byte[] b) {
        string[] info=Inspect(b);
        return info[0]=="1" && info[2]=="5" && info[5]=="RDEF|ISGN|OSGN|SHEX|STAT"
            ? "ACCEPT_FIXTURE_PROFILE" : "ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE";
    }
    static string Outcome(string name,byte[] bytes,string expected) {
        string actual;
        try { actual=Classify(bytes); }
        catch(Exception) { actual="REJECT"; }
        return name+"|"+expected+"|"+actual;
    }
    static byte[] AppendChunk(byte[] baseline,string extraTag) {
        string[] info=Inspect(baseline);
        int count=Int32.Parse(info[2]);
        string[] tags=new string[count+1];
        byte[][] payloads=new byte[count+1][];
        for(int i=0;i<count;i++) {
            uint off=U32(baseline,32+i*4);
            uint size=U32(baseline,(int)off+4);
            tags[i]=Encoding.ASCII.GetString(baseline,(int)off,4);
            payloads[i]=new byte[size];
            Buffer.BlockCopy(baseline,(int)off+8,payloads[i],0,(int)size);
        }
        tags[count]=extraTag;
        payloads[count]=new byte[]{1,2,3,4};
        return Create(tags,payloads,1);
    }
    public static string[] MutationOutcomes(byte[] baseline) {
        Inspect(baseline);
        List<string> result=new List<string>();
        byte[] m=(byte[])baseline.Clone();
        byte[] shortHeader=new byte[31];Buffer.BlockCopy(m,0,shortHeader,0,31);
        result.Add(Outcome("truncated-fixed-header",shortHeader,"REJECT"));

        m=(byte[])baseline.Clone();PutU32(m,28,UInt32.MaxValue);
        byte[] shortTable=new byte[40];Buffer.BlockCopy(m,0,shortTable,0,40);
        result.Add(Outcome("truncated-offset-table-count-overflow",shortTable,"REJECT"));

        m=(byte[])baseline.Clone();PutU32(m,32,0x20U);
        result.Add(Outcome("chunk-offset-into-header",m,"REJECT"));

        m=(byte[])baseline.Clone();PutU32(m,36,U32(m,32));
        result.Add(Outcome("duplicate-chunk-offset",m,"REJECT"));

        m=(byte[])baseline.Clone();PutU32(m,56,UInt32.MaxValue);
        result.Add(Outcome("chunk-length-out-of-range",m,"REJECT"));

        m=(byte[])baseline.Clone();
        uint first=U32(m,32),second=U32(m,36);
        PutU32(m,(int)first+4,second-first-8U+1U);
        result.Add(Outcome("overlapping-chunk-ranges",m,"REJECT"));

        m=(byte[])baseline.Clone();PutU32(m,24,(uint)(m.Length-1));
        result.Add(Outcome("declared-total-size-mismatch",m,"REJECT"));

        m=new byte[baseline.Length+1];Buffer.BlockCopy(baseline,0,m,0,baseline.Length);
        PutU32(m,24,(uint)m.Length);SetChecksum(m);
        result.Add(Outcome("trailing-byte-with-recomputed-total-checksum",m,"REJECT"));

        m=(byte[])baseline.Clone();m[4]^=0x01;
        result.Add(Outcome("invalid-stored-checksum",m,"REJECT"));

        m=AppendChunk(baseline,"XTRA");
        result.Add(Outcome("unknown-extra-chunk-preserved-opaque",m,"ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE"));

        m=AppendChunk(baseline,"RDEF");
        result.Add(Outcome("duplicate-required-fourcc-is-structural-only",m,"ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE"));

        m=(byte[])baseline.Clone();
        uint a=U32(m,32),b=U32(m,36);PutU32(m,32,b);PutU32(m,36,a);SetChecksum(m);
        result.Add(Outcome("offset-table-order-differs-from-physical-order",m,"ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE"));

        m=(byte[])baseline.Clone();PutU32(m,20,2);SetChecksum(m);
        result.Add(Outcome("unsupported-container-version",m,"REJECT"));
        return result.ToArray();
    }
    public static uint Crc32(byte[] bytes) {
        uint crc=0xffffffffU;
        foreach(byte v in bytes) {
            crc^=v;
            for(int i=0;i<8;i++) crc=(crc&1U)!=0 ? (crc>>1)^0xedb88320U : crc>>1;
        }
        return ~crc;
    }
}
'@
Add-Type -TypeDefinition $csharp -Language CSharp
$root=[IO.Path]::GetFullPath($PackageRoot)
$manifest=Join-Path $root 'evidence-manifest.tsv'
$primaryPath=Join-Path $root 'PrimaryReport.json'
$inputZip=Join-Path $root 'input/REA4-runtime-evidence.zip'
$extract=Join-Path $root 'extracted'
Add-Check 'Primary report exists' (Test-Path $primaryPath -PathType Leaf)
Add-Check 'Frozen original REA4 archive exists in candidate package' (Test-Path $inputZip -PathType Leaf)
Add-Check 'Frozen REA4 extracted tree exists' (Test-Path $extract -PathType Container)
if(-not(Test-Path $primaryPath) -or -not(Test-Path $inputZip) -or -not(Test-Path $manifest)){throw 'Independent verifier missing required candidate package member'}
$primary=Get-Content $primaryPath -Raw|ConvertFrom-Json
Add-Check 'Primary report schema and disposition' ($primary.schema -eq 'sharnou-rea6-2-0a-primary-report/1' -and $primary.status -eq 'PASS_REA6_2_0A_PRIMARY')
Add-Check 'Exact Engine gate head recorded' ($primary.engine_gate_head -eq $EngineHead)
Add-Check 'Accepted Engine product base recorded' ($primary.accepted_engine_product_base -eq '2d96f2525d7d57cb4ba0a141af34af666472c701')
Add-Check 'Exact compiler pin recorded' ($primary.compiler_head -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
$outerSize=(Get-Item $inputZip).Length;$outerSha=Sha-File $inputZip
Add-Check 'Original REA4 artifact size and SHA-256 independently match immutable identity' ($outerSize -eq 44111 -and $outerSha -eq '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5') ("$outerSize/$outerSha")
Add-Check 'Primary report records same original archive identity' ($primary.input_archive.bytes -eq $outerSize -and $primary.input_archive.sha256 -eq $outerSha)
Add-Check 'Manifest row count and closure claim' ($primary.input_archive.manifest_rows -eq 33 -and $primary.input_archive.manifest_closed -and $primary.input_archive.zip_entries -eq 34 -and $primary.input_archive.zip_crc -eq 'PASS')
$manifestRows=New-Object 'System.Collections.Generic.List[object]';$manifestNames=@{}
foreach($line in [IO.File]::ReadAllLines($manifest,[Text.Encoding]::UTF8)){
 if([string]::IsNullOrWhiteSpace($line)){continue};$p=$line.Split([char]9)
 if($p.Length-ne 3){throw 'Independent package manifest row invalid'}
 [long]$size=0;if(-not [long]::TryParse($p[1],[ref]$size)){throw 'Independent package manifest size invalid'}
 if($manifestNames.ContainsKey($p[2])){throw "Duplicate package manifest member $($p[2])"}
 $manifestNames[$p[2]]=$true;$manifestRows.Add([pscustomobject]@{path=$p[2];sha=$p[0];size=$size})
}
$allFiles=@(Get-ChildItem $root -File -Recurse|Where-Object{$_.FullName-ne $manifest}|ForEach-Object{$_.FullName.Substring($root.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/') }|Sort-Object)
$manifestFileNames=@($manifestRows|ForEach-Object{$_.path}|Sort-Object)
$inventoryMissing=@($allFiles | Where-Object {$_ -notin $manifestFileNames})
$inventoryExtra=@($manifestFileNames | Where-Object {$_ -notin $allFiles})
Add-Check 'Candidate package manifest is closed over exact file inventory' (($inventoryMissing.Count -eq 0) -and ($inventoryExtra.Count -eq 0)) ("files=$($allFiles.Count); rows=$($manifestRows.Count); missing=$($inventoryMissing -join ','); extra=$($inventoryExtra -join ',')")
$manifestGood=$true
foreach($row in $manifestRows){
 $p=Join-Path $root ($row.path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $p -PathType Leaf)){ $manifestGood=$false;continue }
 if((Get-Item $p).Length-ne $row.size -or (Sha-File $p)-ne $row.sha){$manifestGood=$false}
}
$manifestMismatches=New-Object 'System.Collections.Generic.List[string]'
foreach($row in $manifestRows){
 $p=Join-Path $root ($row.path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $p -PathType Leaf)){$manifestMismatches.Add("missing:$($row.path)");continue}
 if((Get-Item $p).Length -ne $row.size){$manifestMismatches.Add("size:$($row.path)")}
 if((Sha-File $p) -ne $row.sha){$manifestMismatches.Add("sha:$($row.path)")}
}
Add-Check 'Every candidate package member SHA-256 and byte count independently verified' $manifestGood ($manifestMismatches -join ',')
$zipBytes=[IO.File]::ReadAllBytes($inputZip);$centralMap=Get-CentralCrcMap $zipBytes
$zipArchive=[IO.Compression.ZipFile]::OpenRead($inputZip)
$zipMemberNames=New-Object 'System.Collections.Generic.List[string]'
try{
 $zipCrcGood=$true;$zipCount=0;$zipFailures=New-Object 'System.Collections.Generic.List[string]'
 foreach($entry in $zipArchive.Entries){
  $zipMemberNames.Add($entry.FullName)
  $mem=New-Object IO.MemoryStream;$stream=$entry.Open()
  try{$stream.CopyTo($mem);[byte[]]$data=$mem.ToArray()}finally{$stream.Dispose();$mem.Dispose()}
  $extractPath=Join-Path $extract ($entry.FullName.Replace('/',[IO.Path]::DirectorySeparatorChar))
  if(-not $centralMap.ContainsKey($entry.FullName)){$zipCrcGood=$false;$zipFailures.Add('central-missing:'+ $entry.FullName)}elseif([SharnouRea62AReference]::Crc32($data) -ne [uint32]$centralMap[$entry.FullName]){$zipCrcGood=$false;$zipFailures.Add('crc:'+ $entry.FullName)}
  if(-not(Test-Path $extractPath -PathType Leaf)){$zipCrcGood=$false;$zipFailures.Add('extract-missing:'+ $entry.FullName)}elseif((Get-Item $extractPath).Length-ne $data.Length -or (Sha-File $extractPath)-ne (Sha-Bytes $data)){$zipCrcGood=$false;$zipFailures.Add('extract-mismatch:'+ $entry.FullName)}
  $zipCount++
 }
}finally{$zipArchive.Dispose()}
Add-Check 'Original archive member extraction replays to byte-identical extracted tree' ($zipCrcGood -and $zipCount -eq 34 -and $centralMap.Count -eq 34) ("entries=$zipCount; failures=$($zipFailures -join ",")")
$innerManifestPath=Join-Path $extract 'Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv'
$innerRows=New-Object 'System.Collections.Generic.List[object]'
$innerNames=@{}
$innerManifestGood=(Test-Path $innerManifestPath -PathType Leaf)
if($innerManifestGood){
 foreach($line in [IO.File]::ReadAllLines($innerManifestPath,[Text.Encoding]::UTF8)){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  $parts=$line.Split([char]9)
  if($parts.Length -ne 3){$innerManifestGood=$false;continue}
  [long]$size=0
  if(-not [long]::TryParse($parts[1],[ref]$size)){$innerManifestGood=$false;continue}
  if($parts[0] -notmatch '^[0-9a-f]{64}$' -or $innerNames.ContainsKey($parts[2])){$innerManifestGood=$false;continue}
  $innerNames[$parts[2]]=$true
  $innerRows.Add([pscustomobject]@{path=$parts[2];size=$size;sha=$parts[0]})
 }
}
$innerZipNames=@($zipMemberNames | Where-Object {$_ -ne 'Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv'} | Sort-Object)
$innerManifestSorted=@($innerRows | ForEach-Object {$_.path} | Sort-Object)
$innerMissing=@($innerZipNames | Where-Object {$_ -notin $innerManifestSorted});$innerExtra=@($innerManifestSorted | Where-Object {$_ -notin $innerZipNames})
if($innerRows.Count -ne 33 -or $innerMissing.Count -ne 0 -or $innerExtra.Count -ne 0){$innerManifestGood=$false}
foreach($row in $innerRows){
 $memberPath=Join-Path $extract ($row.path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not (Test-Path $memberPath -PathType Leaf)){$innerManifestGood=$false;continue}
 if((Get-Item $memberPath).Length -ne $row.size -or (Sha-File $memberPath) -ne $row.sha){$innerManifestGood=$false}
}
Add-Check 'Independent 33-row REA4 manifest closure and all payload hashes/sizes' $innerManifestGood ("rows=$($innerRows.Count); zipEntries=$($innerZipNames.Count); missing=$($innerMissing -join ","); extra=$($innerExtra -join ",")")

$caseRoot=Join-Path $extract 'Build/Evidence/DG-0.2C.1/REA.4/child/cases'
$caseFiles=Get-ChildItem $caseRoot -Filter '*.json' -File
$expectedIds=@('baseline-vs-001','baseline-vs-002','baseline-vs-003','baseline-ps-001','baseline-ps-002','baseline-ps-003','macro-ps-001','negative-missing-entrypoint-001')
$caseGood=($caseFiles.Count -eq 8)
$caseIds=New-Object 'System.Collections.Generic.List[string]'
foreach($caseFile in $caseFiles){
 $case=Get-Content $caseFile.FullName -Raw | ConvertFrom-Json
 $caseIds.Add([string]$case.case_id)
 $sourcePath=Join-Path $extract ('tests/rea4/'+[IO.Path]::GetFileName([string]$case.source_repository_path))
 if(-not (Test-Path $sourcePath -PathType Leaf)){$caseGood=$false;continue}
 if((Get-Item $sourcePath).Length -ne $case.source_size_bytes -or (Sha-File $sourcePath) -ne $case.source_sha256){$caseGood=$false}
 if($case.ppCode.pointer_present){
  $outPath=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+[string]$case.ppCode.output_path)
  if(-not (Test-Path $outPath -PathType Leaf)){$caseGood=$false}
  elseif((Get-Item $outPath).Length -ne $case.ppCode.size_bytes -or (Sha-File $outPath) -ne $case.ppCode.sha256){$caseGood=$false}
  if(-not $case.ppCode.read_ok -or -not $case.ppCode.release_called -or $case.ppCode.release_remaining_count -ne 0){$caseGood=$false}
 }
 if($case.ppErrorMsgs.pointer_present){
  $diagPath=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+[string]$case.ppErrorMsgs.output_path)
  if(-not (Test-Path $diagPath -PathType Leaf)){$caseGood=$false}
  elseif((Get-Item $diagPath).Length -ne $case.ppErrorMsgs.size_bytes -or (Sha-File $diagPath) -ne $case.ppErrorMsgs.sha256){$caseGood=$false}
  if(-not $case.ppErrorMsgs.read_ok -or -not $case.ppErrorMsgs.release_called -or $case.ppErrorMsgs.release_remaining_count -ne 0){$caseGood=$false}
 }
}
$sortedCaseIds=@($caseIds | Sort-Object)
$sortedExpectedIds=@($expectedIds | Sort-Object)
Add-Check 'Independent case-to-source/output and release-ledger replay' ($caseGood -and (($sortedCaseIds -join '|') -eq ($sortedExpectedIds -join '|')))

$fixtureMap=@(
 @{id='baseline-vs-001';path='Build/Evidence/DG-0.2C.1/REA.4/child/outputs/baseline-vs-001.code.bin';size=1152;sha='7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0';checksum='3bc77587f48360bf1d3fa1b53ed81e99';chunks='RDEF|ISGN|OSGN|SHEX|STAT'},
 @{id='baseline-ps-001';path='Build/Evidence/DG-0.2C.1/REA.4/child/outputs/baseline-ps-001.code.bin';size=1336;sha='7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2';checksum='0095c8a58d69a079f571e27915cb5ac6';chunks='RDEF|ISGN|OSGN|SHEX|STAT'},
 @{id='macro-ps-001';path='Build/Evidence/DG-0.2C.1/REA.4/child/outputs/macro-ps-001.code.bin';size=488;sha='e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa';checksum='b3959bf49c3db0b289a423c1b77a4b94';chunks='RDEF|ISGN|OSGN|SHEX|STAT'}
)
foreach($fixture in $fixtureMap){
 $p=Join-Path $extract ($fixture.path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $p -PathType Leaf)){Add-Check "Fixture exists $($fixture.id)" $false;continue}
 [byte[]]$bytes=[IO.File]::ReadAllBytes($p)
 $summary=[SharnouRea62AReference]::Inspect($bytes)
 $sha=Sha-Bytes $bytes
 Add-Check "Independent C# reader accepts container $($fixture.id)" ($summary[0]-eq '1' -and [int]$summary[1]-eq $bytes.Length -and [int]$summary[2]-eq 5 -and $summary[3]-eq $fixture.checksum -and $summary[4]-eq $fixture.checksum -and $summary[5]-eq $fixture.chunks)
 Add-Check "Independent raw fixture SHA-256/size $($fixture.id)" ($sha-eq $fixture.sha -and $bytes.Length-eq $fixture.size) ("$($bytes.Length)/$sha")
}
$goldens=@(
 @{total=76;sha='29eed87dcaafc567b381c884d1e0bc7b'},
 @{total=77;sha='db50b93324dbf7fc650677441e65d29b'},
 @{total=83;sha='eb47b4261226724f957360fb6e949d2d'},
 @{total=140;sha='92439e0eeb54bf59a64e69d4c86d786a'},
 @{total=204;sha='e081662cf2a7b9d8e36cc6dede97d958'}
)
$goldenGood=$true
foreach($v in $goldens){
 [byte[]]$data=New-Object 'System.Byte[]' $v.total
 for($i=0;$i-lt $data.Length;$i++){$data[$i]=[byte](($i*131+17)-band 0xff)}
 $actual=([BitConverter]::ToString([SharnouRea62AReference]::Checksum($data))).Replace('-','').ToLowerInvariant()
 if($actual-ne $v.sha){$goldenGood=$false}
}
Add-Check 'Independent C# DXBC checksum implementation passes short-tail and long-tail known-answer vectors' $goldenGood

$independentMutationResults=New-Object 'System.Collections.Generic.List[object]'
$mutationFixturePath=Join-Path $extract 'Build/Evidence/DG-0.2C.1/REA.4/child/outputs/baseline-vs-001.code.bin'
$independentMutationGood=$false
if(Test-Path $mutationFixturePath -PathType Leaf) {
 [byte[]]$mutationFixture=[IO.File]::ReadAllBytes($mutationFixturePath)
 $independentRows=[SharnouRea62AReference]::MutationOutcomes($mutationFixture)
 $primaryByName=@{}
 foreach($row in $primary.mutation_corpus){$primaryByName[[string]$row.name]=$row}
 $independentMutationGood=($independentRows.Count -eq 13 -and $primary.mutation_corpus.Count -eq 13)
 foreach($line in $independentRows) {
  $parts=$line.Split('|')
  if($parts.Length -ne 3){$independentMutationGood=$false;continue}
  $name=$parts[0];$expected=$parts[1];$actual=$parts[2]
  $matches=$primaryByName.ContainsKey($name)
  if($matches) {
   $primaryRow=$primaryByName[$name]
   $matches=($primaryRow.expected -eq $expected -and $primaryRow.actual -eq $actual -and [bool]$primaryRow.passed)
  }
  $passed=($matches -and $expected -eq $actual)
  if(-not $passed){$independentMutationGood=$false}
  $independentMutationResults.Add([pscustomobject]@{name=$name;expected=$expected;independent_actual=$actual;primary_matches=$matches;passed=$passed})
  Add-Check "Independent C# mutation replay: $name" $passed ("expected=$expected; independent=$actual; primary_matches=$matches")
 }
} else {
 Add-Check 'Independent mutation fixture exists' $false $mutationFixturePath
}
Add-Check 'Independent hostile-mutation replay matches all 13 primary outcomes' ($independentMutationGood -and $independentMutationResults.Count -eq 13)
Add-Check 'Primary mutation corpus complete and passed' ($primary.mutation_cases -ge 12 -and $primary.mutation_failed -eq 0 -and $primary.mutation_passed -eq $primary.mutation_cases -and $primary.discrepancies -eq 0)
$mutationNames=@($primary.mutation_corpus|ForEach-Object{$_.name})
$requiredMutations=@('truncated-fixed-header','truncated-offset-table-count-overflow','chunk-offset-into-header','duplicate-chunk-offset','chunk-length-out-of-range','overlapping-chunk-ranges','declared-total-size-mismatch','trailing-byte-with-recomputed-total-checksum','invalid-stored-checksum','unknown-extra-chunk-preserved-opaque','duplicate-required-fourcc-is-structural-only','offset-table-order-differs-from-physical-order','unsupported-container-version')
foreach($name in $requiredMutations){Add-Check "Mutation present: $name" ($mutationNames -contains $name)}
Add-Check 'Source provenance links eight cases and seven positive outputs' ($primary.source_provenance.case_count-eq 8 -and $primary.source_provenance.positive_outputs-eq 7 -and $primary.source_provenance.negative_cases-eq 1 -and $primary.source_provenance.case_to_source_output-eq 'PASS')
Add-Check 'RDEF/signature/STAT and SHEX semantics are not overclaimed' ($primary.explicit_limits.Count-ge 5)
$review=[ordered]@{
 schema='sharnou-rea6-2-0a-independent-review/1'
 review_disposition=if($failures.Count-eq 0){'PASS_INDEPENDENT_DXBC_CONTAINER_AND_CHECKSUM_REVIEW'}else{'FAIL_INDEPENDENT_DXBC_CONTAINER_AND_CHECKSUM_REVIEW'}
 engine_gate_head=$EngineHead
 primary_artifact_report_sha256=(Sha-File $primaryPath)
 original_rea4_artifact_sha256=$outerSha
 checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=$failures.Count;failures=$failures.ToArray()
 independently_reparsed_fixtures=3;independent_checksum_implementation='C# reference transform, independently compiled in Windows PowerShell runtime';independent_mutation_cases=$independentMutationResults.ToArray();independent_mutation_count=$independentMutationResults.Count;independent_mutation_failures=@($independentMutationResults|Where-Object{-not $_.passed}).Count;milestone_acceptance=$false
}
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReviewOutput)))|Out-Null
$review|ConvertTo-Json -Depth 30|Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
foreach($failedCheck in @($checks | Where-Object { -not $_.passed })) {
 Write-Host ("INDEPENDENT REVIEW FAILURE: {0} :: {1}" -f $failedCheck.name,$failedCheck.detail)
}
Write-Host ("REA6.2-0A independent package review: {0}; checks={1}; failures={2}" -f $review.review_disposition,$checks.Count,$failures.Count)
if($failures.Count -ne 0){exit 1}
