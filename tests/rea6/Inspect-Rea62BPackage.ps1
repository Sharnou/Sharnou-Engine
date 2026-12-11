[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$PackageRoot,
 [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead,
 [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentCulture=$culture
[Threading.Thread]::CurrentThread.CurrentUICulture=$culture

function Sha-File([string]$Path){
 $s=[Security.Cryptography.SHA256]::Create();$f=[IO.File]::OpenRead($Path)
 try{return ([BitConverter]::ToString($s.ComputeHash($f))).Replace('-','').ToLowerInvariant()}
 finally{$f.Dispose();$s.Dispose()}
}
function Verify-Manifest([string]$Root,[string]$ManifestName){
 $manifest=Join-Path $Root $ManifestName
 if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw "MANIFEST_MISSING:$ManifestName"}
 $map=@{}
 foreach($line in [IO.File]::ReadAllLines($manifest,[Text.Encoding]::UTF8)){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  $p=$line.Split([char]9)
  if($p.Length -ne 3 -or $p[0] -notmatch '^[0-9a-f]{64}$'){throw "MANIFEST_ROW_SHAPE:$ManifestName"}
  [long]$size=0
  if(-not [long]::TryParse($p[1],[ref]$size) -or $size -lt 0){throw "MANIFEST_SIZE:$ManifestName"}
  $rel=$p[2].Replace('\','/')
  if($rel.StartsWith('/') -or $rel -match '(^|/)\.\.(/|$)' -or $map.ContainsKey($rel)){throw "MANIFEST_PATH:$rel"}
  $map[$rel]=[pscustomobject]@{sha=$p[0];size=$size}
 }
 $fullRoot=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
 $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse|Where-Object{
  $rel=$_.FullName.Substring($fullRoot.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
  $rel -ne $ManifestName
 }|ForEach-Object{$_.FullName.Substring($fullRoot.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')})
 if((@($actual|Sort-Object -CaseSensitive)-join '|') -ne (@($map.Keys|Sort-Object -CaseSensitive)-join '|')){throw "MANIFEST_CLOSURE:$ManifestName"}
 foreach($rel in $map.Keys){
  $path=Join-Path $Root ($rel.Replace('/',[IO.Path]::DirectorySeparatorChar))
  if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "MANIFEST_FILE_MISSING:$rel"}
  if((Get-Item -LiteralPath $path).Length -ne $map[$rel].size -or (Sha-File $path) -ne $map[$rel].sha){throw "MANIFEST_FILE_IDENTITY:$rel"}
 }
 return $map.Count
}

$referenceSource=@'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

public static class SharnouRea62BReference
{
    static string N(uint v) { return v.ToString(CultureInfo.InvariantCulture); }
    static string N(int v) { return v.ToString(CultureInfo.InvariantCulture); }
    static string N(ushort v) { return v.ToString(CultureInfo.InvariantCulture); }
    static string N(byte v) { return v.ToString(CultureInfo.InvariantCulture); }

    static uint U32(byte[] b, int o, string label) {
        if (o < 0 || (ulong)o + 4UL > (ulong)b.Length) throw new InvalidDataException("BOUNDS:" + label);
        return BitConverter.ToUInt32(b, o);
    }
    static ushort U16(byte[] b, int o, string label) {
        if (o < 0 || (ulong)o + 2UL > (ulong)b.Length) throw new InvalidDataException("BOUNDS:" + label);
        return BitConverter.ToUInt16(b, o);
    }
    static int I32(byte[] b, int o, string label) {
        if (o < 0 || (ulong)o + 4UL > (ulong)b.Length) throw new InvalidDataException("BOUNDS:" + label);
        return BitConverter.ToInt32(b, o);
    }
    static void Range(byte[] b, ulong o, ulong n, string label) {
        if (o > (ulong)b.Length || n > (ulong)b.Length - o) throw new InvalidDataException("BOUNDS:" + label);
    }
    sealed class Region {
        public ulong Start, End;
        public string Label;
        public Region(ulong s, ulong e, string l) { Start=s; End=e; Label=l; }
    }
    static void AddRegion(List<Region> regions, byte[] b, ulong o, ulong n, string label) {
        if (n == 0) return;
        Range(b,o,n,label);
        ulong end=o+n;
        foreach (Region prior in regions) {
            if (o < prior.End && prior.Start < end)
                throw new InvalidDataException("RDEF_OVERLAPPING_REGIONS:" + label + ":" + prior.Label);
        }
        regions.Add(new Region(o,end,label));
    }
    sealed class Str {
        public string Value;
        public ulong Start, End;
    }
    static Str AsciiZ(byte[] b, uint off, string label, uint minimumOffset=60) {
        if (off < minimumOffset || off >= b.Length) throw new InvalidDataException("STRING_OFFSET:" + label);
        int p=(int)off, limit=Math.Min(b.Length,p+512);
        while (p < limit && b[p] != 0) {
            if (b[p] > 0x7f) throw new InvalidDataException("STRING_NON_ASCII:" + label);
            p++;
        }
        if (p >= limit) throw new InvalidDataException("STRING_TERMINATOR:" + label);
        return new Str { Value=Encoding.ASCII.GetString(b,(int)off,p-(int)off), Start=off, End=(ulong)p+1UL };
    }
    static void AssertStrings(List<Str> strings, List<Region> regions) {
        foreach (Str s in strings)
            foreach (Region r in regions)
                if (s.Start < r.End && r.Start < s.End)
                    throw new InvalidDataException("STRING_OVERLAPS_RECORD:" + s.Start + ":" + r.Label);
    }
    static string Hex2(byte a, byte b) {
        return a.ToString("x2",CultureInfo.InvariantCulture) + b.ToString("x2",CultureInfo.InvariantCulture);
    }

    static Dictionary<string,byte[]> ParseContainer(byte[] b) {
        if (b == null || b.Length < 52 || Encoding.ASCII.GetString(b,0,4) != "DXBC")
            throw new InvalidDataException("CONTAINER_IDENTITY");
        if (U32(b,20,"version") != 1 || U32(b,24,"total") != (uint)b.Length)
            throw new InvalidDataException("CONTAINER_HEADER_PROFILE");
        uint count=U32(b,28,"count");
        if (count != 5) throw new InvalidDataException("CONTAINER_COUNT");
        ulong tableEnd=32UL+(ulong)count*4UL;
        Range(b,32,(ulong)count*4UL,"table");
        var chunks=new List<Tuple<string,uint,uint>>();
        var offsets=new HashSet<uint>();
        var tags=new HashSet<string>(StringComparer.Ordinal);
        for (int i=0;i<(int)count;i++) {
            uint off=U32(b,32+i*4,"offset");
            if ((ulong)off<tableEnd || (off&3U)!=0 || !offsets.Add(off))
                throw new InvalidDataException("CONTAINER_OFFSET");
            Range(b,off,8,"chunkHeader");
            string tag=Encoding.ASCII.GetString(b,(int)off,4);
            if (!tags.Add(tag)) throw new InvalidDataException("CONTAINER_DUPLICATE_FOURCC");
            uint size=U32(b,(int)off+4,"chunkSize");
            ulong end=(ulong)off+8UL+(ulong)size;
            Range(b,(ulong)off+8UL,size,"chunkPayload");
            chunks.Add(Tuple.Create(tag,off,size));
            if (end > (ulong)b.Length) throw new InvalidDataException("CONTAINER_CHUNK_END");
        }
        string[] wanted={"RDEF","ISGN","OSGN","SHEX","STAT"};
        if (!wanted.OrderBy(x=>x,StringComparer.Ordinal).SequenceEqual(tags.OrderBy(x=>x,StringComparer.Ordinal)))
            throw new InvalidDataException("CONTAINER_REQUIRED_CHUNKS");
        ulong cursor=tableEnd;
        foreach (var ch in chunks.OrderBy(x=>x.Item2)) {
            if ((ulong)ch.Item2 != cursor) throw new InvalidDataException("CONTAINER_GAP_OR_OVERLAP");
            cursor=(ulong)ch.Item2+8UL+(ulong)ch.Item3;
        }
        if (cursor!=(ulong)b.Length) throw new InvalidDataException("CONTAINER_UNACCOUNTED_BYTES");
        var result=new Dictionary<string,byte[]>(StringComparer.Ordinal);
        foreach (var ch in chunks) {
            byte[] payload=new byte[(int)ch.Item3];
            if (payload.Length>0) Buffer.BlockCopy(b,(int)ch.Item2+8,payload,0,payload.Length);
            result.Add(ch.Item1,payload);
        }
        return result;
    }

    sealed class TypeState { public int State; }
    static void ReadType(byte[] d, uint off, int depth, Dictionary<uint,TypeState> seen,
        List<object> types, List<object> members, List<string> rows,
        List<Region> regions, List<Str> strings) {
        if (depth>16) throw new InvalidDataException("TYPE_DEPTH_LIMIT");
        if (off<60 || (off&3U)!=0) throw new InvalidDataException("TYPE_OFFSET_INVALID");
        TypeState state;
        if (seen.TryGetValue(off,out state)) {
            if (state.State==1) throw new InvalidDataException("TYPE_REFERENCE_CYCLE");
            if (state.State==2) return;
        }
        Range(d,off,36,"typeRecord");
        AddRegion(regions,d,off,36,"type[" + N(off) + "]");
        seen[off]=new TypeState{State=1};
        ushort klass=U16(d,(int)off,"class"), type=U16(d,(int)off+2,"type");
        ushort r=U16(d,(int)off+4,"rows"), c=U16(d,(int)off+6,"columns");
        ushort elements=U16(d,(int)off+8,"elements"), memberCount=U16(d,(int)off+10,"memberCount");
        uint memberOff=U32(d,(int)off+12,"memberOffset");
        uint[] raw=new uint[4];
        for(int i=0;i<4;i++) raw[i]=U32(d,(int)off+16+i*4,"typeRaw");
        uint nameOff=U32(d,(int)off+32,"nameOffset");
        string name="";
        if(nameOff!=0) { Str s=AsciiZ(d,nameOff,"typeName"); name=s.Value; strings.Add(s); }
        if(memberCount>128) throw new InvalidDataException("TYPE_MEMBER_COUNT");
        if(memberCount>0) {
            if(memberOff<60 || (memberOff&3U)!=0) throw new InvalidDataException("TYPE_MEMBER_OFFSET");
            AddRegion(regions,d,memberOff,(ulong)memberCount*12UL,"members[" + N(off) + "]");
        } else if(memberOff!=0) throw new InvalidDataException("TYPE_MEMBER_OFFSET_WITH_ZERO_COUNT");
        types.Add(new { offset=off, klass=klass, type=type, rows=r, columns=c, elements=elements,
            member_count=memberCount, member_offset=memberOff, unknown=raw, name_offset=nameOff, name=name });
        rows.Add("T|" + N(off) + "|" + N(klass) + "|" + N(type) + "|" + N(r) + "|" + N(c) +
            "|" + N(elements) + "|" + N(memberCount) + "|" + N(memberOff) + "|" +
            String.Join(",",raw.Select(x=>N(x))) + "|" + N(nameOff) + "|" + name);
        for(int i=0;i<memberCount;i++) {
            int p=checked((int)((ulong)memberOff+(ulong)i*12UL));
            uint mn=U32(d,p,"memberName"), mt=U32(d,p+4,"memberType"), mo=U32(d,p+8,"memberOffset");
            Str ns=AsciiZ(d,mn,"memberName"); strings.Add(ns);
            if(mo>1048576U) throw new InvalidDataException("TYPE_MEMBER_OFFSET_LIMIT");
            members.Add(new { parent_type_offset=off,index=i,name_offset=mn,name=ns.Value,type_offset=mt,member_offset=mo });
            rows.Add("M|" + N(off) + "|" + N(i) + "|" + N(mn) + "|" + ns.Value + "|" + N(mt) + "|" + N(mo));
            ReadType(d,mt,depth+1,seen,types,members,rows,regions,strings);
        }
        seen[off].State=2;
    }

    static List<string> ParseRdef(byte[] d) {
        if (d.Length<60) throw new InvalidDataException("RDEF_HEADER_TRUNCATED");
        uint cbCount=U32(d,0,"cbCount"), cbOff=U32(d,4,"cbOff");
        uint resourceCount=U32(d,8,"resourceCount"), resourceOff=U32(d,12,"resourceOff");
        if (cbCount>64 || resourceCount>128) throw new InvalidDataException("RDEF_TABLE_COUNT");
        ushort target=U16(d,16,"target"), stage=U16(d,18,"stage");
        uint flags=U32(d,20,"flags"), creatorOff=U32(d,24,"creator");
        string rd11=Encoding.ASCII.GetString(d,28,4);
        uint headerSize=U32(d,32,"headerSize"), cbStride=U32(d,36,"cbStride");
        uint resourceStride=U32(d,40,"resourceStride"), variableStride=U32(d,44,"variableStride");
        uint typeStride=U32(d,48,"typeStride"), memberStride=U32(d,52,"memberStride");
        uint reserved=U32(d,56,"reserved");
        if (rd11!="RD11" || headerSize!=60 || cbStride!=24 || resourceStride!=32 ||
            variableStride!=40 || typeStride!=36 || memberStride!=12)
            throw new InvalidDataException("RDEF_RD11_PROFILE");
        if (creatorOff==0 || target!=0x0500 || (stage!=0xfffe && stage!=0xffff))
            throw new InvalidDataException("RDEF_TARGET_PROFILE");
        var ranges=new List<Region>();
        var strings=new List<Str>();
        AddRegion(ranges,d,0,60,"header");
        if(resourceCount>0) {
            if(resourceOff<60 || (resourceOff&3U)!=0) throw new InvalidDataException("RDEF_RESOURCE_ALIGNMENT");
            AddRegion(ranges,d,resourceOff,(ulong)resourceCount*resourceStride,"resourceTable");
        } else if(resourceOff!=0) {
            // RD11 may preserve a nonzero aligned offset when the descriptor count is zero.
            // No table bytes are read; retain the raw offset and validate it is bounded.
            if ((resourceOff & 3U) != 0 || resourceOff >= d.Length)
                throw new InvalidDataException("RDEF_RESOURCE_OFFSET_WITH_ZERO_COUNT_INVALID");
        }
        if(cbCount>0) {
            if(cbOff<60 || (cbOff&3U)!=0) throw new InvalidDataException("RDEF_CBUFFER_ALIGNMENT");
            AddRegion(ranges,d,cbOff,(ulong)cbCount*cbStride,"cbufferTable");
        } else if(cbOff!=0) throw new InvalidDataException("RDEF_CBUFFER_OFFSET_WITH_ZERO_COUNT");
        Str creator=AsciiZ(d,creatorOff,"creator"); strings.Add(creator);
        var rows=new List<string>();
        var types=new List<object>(); var members=new List<object>();
        var resources=new List<object>(); var cbuffers=new List<object>(); var variables=new List<object>();
        var seen=new Dictionary<uint,TypeState>();
        rows.Add("H|" + N(target) + "|" + N(stage) + "|" + N(flags) + "|" + N(creatorOff) + "|" +
            creator.Value + "|" + rd11 + "|" + N(headerSize) + "|" + N(cbStride) + "|" +
            N(resourceStride) + "|" + N(variableStride) + "|" + N(typeStride) + "|" +
            N(memberStride) + "|" + N(reserved));
        for(int i=0;i<resourceCount;i++) {
            int p=checked((int)((ulong)resourceOff+(ulong)i*resourceStride));
            uint no=U32(d,p,"resourceName"), typ=U32(d,p+4,"resourceType"), ret=U32(d,p+8,"resourceReturn");
            uint dim=U32(d,p+12,"resourceDimension"); int samples=I32(d,p+16,"resourceSamples");
            uint bind=U32(d,p+20,"resourceBind"), bindCount=U32(d,p+24,"resourceBindCount"), f=U32(d,p+28,"resourceFlags");
            Str name=AsciiZ(d,no,"resourceName"); strings.Add(name);
            resources.Add(new { index=i,record_offset=p,name_offset=no,name=name.Value,type=typ,return_type=ret,
                dimension=dim,sample_count=samples,bind_point=bind,bind_count=bindCount,flags=f });
            rows.Add("R|" + N(i) + "|" + N(no) + "|" + name.Value + "|" + N(typ) + "|" + N(ret) +
                "|" + N(dim) + "|" + N(samples) + "|" + N(bind) + "|" + N(bindCount) + "|" + N(f));
        }
        for(int i=0;i<cbCount;i++) {
            int p=checked((int)((ulong)cbOff+(ulong)i*cbStride));
            uint no=U32(d,p,"cbName"), varCount=U32(d,p+4,"varCount"), varOff=U32(d,p+8,"varOff");
            uint cbSize=U32(d,p+12,"cbSize"), cbFlags=U32(d,p+16,"cbFlags"), cbType=U32(d,p+20,"cbType");
            if(varCount>1024) throw new InvalidDataException("RDEF_VARIABLE_COUNT");
            if(varCount>0) {
                if(varOff<60 || (varOff&3U)!=0) throw new InvalidDataException("RDEF_VARIABLE_ALIGNMENT");
                AddRegion(ranges,d,varOff,(ulong)varCount*variableStride,"variables[" + N((uint)i) + "]");
            } else if(varOff!=0) throw new InvalidDataException("RDEF_VARIABLE_OFFSET_WITH_ZERO_COUNT");
            Str cbName=AsciiZ(d,no,"cbName"); strings.Add(cbName);
            cbuffers.Add(new { index=i,record_offset=p,name_offset=no,name=cbName.Value,variable_count=varCount,
                variable_offset=varOff,size=cbSize,flags=cbFlags,type=cbType });
            rows.Add("C|" + N(i) + "|" + N(no) + "|" + cbName.Value + "|" + N(varCount) + "|" +
                N(varOff) + "|" + N(cbSize) + "|" + N(cbFlags) + "|" + N(cbType));
            if(cbType!=0) ReadType(d,cbType,0,seen,types,members,rows,ranges,strings);
            var varRanges=new List<Tuple<uint,ulong,string>>();
            for(int j=0;j<varCount;j++) {
                int q=checked((int)((ulong)varOff+(ulong)j*variableStride));
                uint vno=U32(d,q,"varName"), start=U32(d,q+4,"varStart"), size=U32(d,q+8,"varSize");
                uint vflags=U32(d,q+12,"varFlags"), typeOff=U32(d,q+16,"varType"), defaultOff=U32(d,q+20,"varDefault");
                uint[] raw=new uint[4]; for(int k=0;k<4;k++) raw[k]=U32(d,q+24+k*4,"varRaw");
                Str vn=AsciiZ(d,vno,"varName"); strings.Add(vn);
                if((ulong)start+(ulong)size>(ulong)cbSize) throw new InvalidDataException("VARIABLE_OUTSIDE_CBUFFER");
                if(defaultOff!=0) Range(d,defaultOff,size,"variableDefault");
                varRanges.Add(Tuple.Create(start,(ulong)start+(ulong)size,vn.Value));
                variables.Add(new { cbuffer_index=i,index=j,record_offset=q,name_offset=vno,name=vn.Value,
                    start_offset=start,size=size,flags=vflags,type_offset=typeOff,default_value_offset=defaultOff,unknown=raw });
                rows.Add("V|" + N(i) + "|" + N(j) + "|" + N(vno) + "|" + vn.Value + "|" + N(start) +
                    "|" + N(size) + "|" + N(vflags) + "|" + N(typeOff) + "|" + N(defaultOff) + "|" + String.Join(",",raw.Select(x=>N(x))));
                ReadType(d,typeOff,0,seen,types,members,rows,ranges,strings);
            }
            var sorted=varRanges.OrderBy(x=>x.Item1).ToList();
            for(int k=1;k<sorted.Count;k++)
                if(sorted[k].Item1 < sorted[k-1].Item2) throw new InvalidDataException("CBUFFER_VARIABLE_OVERLAP");
        }
        AssertStrings(strings,ranges);
        return rows;
    }

    static List<string> ParseSignature(byte[] d,string tag) {
        if(d.Length<8) throw new InvalidDataException("SIGNATURE_HEADER_TRUNCATED");
        uint count=U32(d,0,"signatureCount"), unknown=U32(d,4,"signatureUnknown");
        if(count>64) throw new InvalidDataException("SIGNATURE_COUNT");
        ulong end=8UL+(ulong)count*24UL; Range(d,8,(ulong)count*24UL,"signatureRecords");
        var rows=new List<string>(); var ranges=new List<Region>(); var strings=new List<Str>();
        if(count>0) AddRegion(ranges,d,8,(ulong)count*24UL,tag+"records");
        rows.Add("SG|" + tag + "|" + N(count) + "|" + N(unknown) + "|24");
        for(int i=0;i<count;i++) {
            int p=8+i*24;
            uint no=U32(d,p,"sigName"), si=U32(d,p+4,"sigSemanticIndex"), sv=U32(d,p+8,"sigSystemValue");
            uint ct=U32(d,p+12,"sigComponentType"), reg=U32(d,p+16,"sigRegister");
            byte mask=d[p+20], rw=d[p+21];
            if(no<end) throw new InvalidDataException("SIGNATURE_STRING_OVERLAPS_RECORDS");
            Str name=AsciiZ(d,no,"signatureName",(uint)end); strings.Add(name);
            string tail=Hex2(d[p+22],d[p+23]);
            rows.Add("S|" + tag + "|" + N(i) + "|" + N(no) + "|" + name.Value + "|" + N(si) +
                "|" + N(sv) + "|" + N(ct) + "|" + N(reg) + "|" + N(mask) + "|" + N(rw) + "|" + tail);
        }
        AssertStrings(strings,ranges);
        return rows;
    }

    static readonly string[] StatNames = {
        "instruction_count","temp_count","def_count","dcl_count","float_count","int_count","uint_count",
        "static_flow_control_count","dynamic_flow_control_count","macro_instruction_count","temp_array_count",
        "array_instruction_count","cut_count","emit_count","sample_count","load_count","sample_compare_count",
        "sample_bias_count","sample_grad_count","mov_count","movc_count","type_conversion_count","bitwise_count",
        "input_primitive","gs_output_topology","gs_max_output_vertex_count","gather_count","lod_count",
        "sample_frequency","gs_instance_count","control_point_count","hs_output_primitive","hs_partitioning",
        "tessellator_domain","barrier_count","atomic_count","store_count"
    };
    static List<string> ParseStat(byte[] d) {
        if(d.Length!=148) throw new InvalidDataException("STAT_SIZE_NOT_148");
        var rows=new List<string>();
        for(int i=0;i<37;i++) {
            uint v=U32(d,i*4,"stat");
            string raw=BitConverter.ToString(BitConverter.GetBytes(v)).Replace("-","").ToLowerInvariant();
            rows.Add("ST|" + N(i) + "|" + N(i*4) + "|" + StatNames[i] + "|" + N(v) + "|" + raw);
        }
        return rows;
    }
    public static string[] Parse(byte[] container) {
        Dictionary<string,byte[]> c=ParseContainer(container);
        List<string> rows=new List<string>();
        rows.AddRange(ParseRdef(c["RDEF"]));
        rows.AddRange(ParseSignature(c["ISGN"],"ISGN"));
        rows.AddRange(ParseSignature(c["OSGN"],"OSGN"));
        rows.AddRange(ParseStat(c["STAT"]));
        return rows.ToArray();
    }

    static void Put16(byte[] b,int o,ushort v) { Buffer.BlockCopy(BitConverter.GetBytes(v),0,b,o,2); }
    static void Put32(byte[] b,int o,uint v) { Buffer.BlockCopy(BitConverter.GetBytes(v),0,b,o,4); }
    static void MustReject(string name,Action action,string prefix,List<string> outcomes) {
        try { action(); }
        catch(Exception e) {
            if(!e.Message.StartsWith(prefix,StringComparison.Ordinal))
                throw new InvalidDataException("MUTATION_WRONG_ERROR:" + name + ":" + e.Message);
            outcomes.Add(name + "|" + prefix + "|" + e.Message);
            return;
        }
        throw new InvalidDataException("MUTATION_ACCEPTED:" + name);
    }
    static byte[] CycleRdef() {
        byte[] d=new byte[200];
        Put32(d,0,1);Put32(d,4,60);Put32(d,8,0);Put32(d,12,0);
        Put16(d,16,0x0500);Put16(d,18,0xfffe);Put32(d,20,0);Put32(d,24,172);
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("RD11"),0,d,28,4);
        Put32(d,32,60);Put32(d,36,24);Put32(d,40,32);Put32(d,44,40);Put32(d,48,36);Put32(d,52,12);Put32(d,56,0);
        Put32(d,60,180);Put32(d,64,1);Put32(d,68,84);Put32(d,72,4);Put32(d,76,0);Put32(d,80,0);
        Put32(d,84,186);Put32(d,88,0);Put32(d,92,4);Put32(d,96,0);Put32(d,100,124);
        Put32(d,104,0);Put32(d,108,0);Put32(d,112,0);Put32(d,116,0);Put32(d,120,0);
        Put16(d,124,5);Put16(d,126,3);Put16(d,128,1);Put16(d,130,1);Put16(d,132,0);Put16(d,134,1);
        Put32(d,136,160);Put32(d,140,0);Put32(d,144,0);Put32(d,148,0);Put32(d,152,0);Put32(d,156,188);
        Put32(d,160,195);Put32(d,164,124);Put32(d,168,0);
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("Creator"),0,d,172,7);d[179]=0;
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("Frame"),0,d,180,5);d[185]=0;
        d[186]=(byte)'x';d[187]=0;
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("struct"),0,d,188,6);d[194]=0;
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("self"),0,d,195,4);d[199]=0;
        return d;
    }
    public static string[] MutationReplay(byte[] baselineRdef,byte[] baselineSig,byte[] baselineStat) {
        var outc=new List<string>();
        byte[] m=(byte[])baselineRdef.Clone();Array.Resize(ref m,59);
        MustReject("rdef-truncated-header",()=>ParseRdef(m),"RDEF_HEADER_TRUNCATED",outc);
        m=(byte[])baselineRdef.Clone();Put32(m,8,UInt32.MaxValue);
        MustReject("rdef-resource-count-overflow",()=>ParseRdef(m),"RDEF_TABLE_COUNT",outc);
        m=(byte[])baselineRdef.Clone();Put32(m,12,UInt32.MaxValue);
        MustReject("rdef-resource-table-hostile-offset",()=>ParseRdef(m),"RDEF_RESOURCE_ALIGNMENT",outc);
        m=(byte[])baselineRdef.Clone();Put32(m,0,UInt32.MaxValue);
        MustReject("rdef-cbuffer-count-overflow",()=>ParseRdef(m),"RDEF_TABLE_COUNT",outc);
        byte[] cyc=CycleRdef();
        MustReject("rdef-recursive-type-cycle",()=>ParseRdef(cyc),"TYPE_REFERENCE_CYCLE",outc);
        m=(byte[])baselineSig.Clone();Array.Resize(ref m,31);
        MustReject("signature-truncated-record-table",()=>ParseSignature(m,"ISGN"),"BOUNDS",outc);
        m=(byte[])baselineSig.Clone();Put32(m,8,UInt32.MaxValue);
        MustReject("signature-hostile-name-offset",()=>ParseSignature(m,"ISGN"),"STRING_OFFSET",outc);
        m=(byte[])baselineSig.Clone();Put32(m,8,8);
        MustReject("signature-name-overlaps-record-table",()=>ParseSignature(m,"ISGN"),"SIGNATURE_STRING_OVERLAPS_RECORDS",outc);
        m=(byte[])baselineStat.Clone();Array.Resize(ref m,147);
        MustReject("stat-truncated-payload",()=>ParseStat(m),"STAT_SIZE_NOT_148",outc);
        m=(byte[])baselineStat.Clone();Array.Resize(ref m,149);
        MustReject("stat-extra-byte-payload",()=>ParseStat(m),"STAT_SIZE_NOT_148",outc);
        return outc.ToArray();
    }
}
'@

Add-Type -TypeDefinition $referenceSource -Language CSharp
$root=[IO.Path]::GetFullPath($PackageRoot)
$phaseA=Join-Path $root 'phaseA'
$phaseB=Join-Path $root 'phaseB'
if(-not(Test-Path -LiteralPath $phaseA -PathType Container) -or -not(Test-Path -LiteralPath $phaseB -PathType Container)){throw 'PACKAGE_PHASE_DIRECTORIES_MISSING'}
$packageRows=Verify-Manifest $root 'evidence-manifest.tsv'
$phaseARows=Verify-Manifest $phaseA 'evidence-manifest.tsv'
$aReportPath=Join-Path $phaseA 'PrimaryReport.json'
$aReport=Get-Content -LiteralPath $aReportPath -Raw|ConvertFrom-Json
if($aReport.schema -ne 'sharnou-rea6-2-0a-primary-report/1' -or
   $aReport.status -ne 'PASS_REA6_2_0A_PRIMARY' -or
   $aReport.engine_gate_head -ne '0c2196176b0d85e4d3d68d5ee86feea78a2971a0' -or
   $aReport.accepted_engine_product_base -ne '2d96f2525d7d57cb4ba0a141af34af666472c701' -or
   $aReport.compiler_head -ne '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67' -or
   $aReport.input_archive.artifact_id -ne 16123193446 -or
   $aReport.input_archive.sha256 -ne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){throw 'PHASE_A_REPORT_IDENTITY'}
$outerA=Join-Path $root 'phaseA-outer-artifact.zip'
$innerA=Join-Path $phaseA 'input/REA4-runtime-evidence.zip'
if(-not(Test-Path -LiteralPath $outerA -PathType Leaf) -or (Get-Item -LiteralPath $outerA).Length -ne 105260 -or (Sha-File $outerA) -ne '57c8cd4ceb779396e51c5fca7602b73a2415bf1a2ba05658f793cc58d2a30a33'){throw 'PHASE_A_OUTER_ARCHIVE_IDENTITY'}
if(-not(Test-Path -LiteralPath $innerA -PathType Leaf) -or (Get-Item -LiteralPath $innerA).Length -ne 44111 -or (Sha-File $innerA) -ne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){throw 'PHASE_A_INNER_ARCHIVE_IDENTITY'}
$bReportPath=Join-Path $phaseB 'PrimaryReport.json'
$bReport=Get-Content -LiteralPath $bReportPath -Raw|ConvertFrom-Json
if($bReport.schema -ne 'sharnou-rea6-2-0b-primary-report/1' -or
   $bReport.status -ne 'PASS_REA6_2_0B_PRIMARY' -or
   $bReport.disposition -ne 'PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW' -or
   $bReport.engine_gate_head -ne $EngineHead -or
   $bReport.accepted_phase_a_gate_head -ne '0c2196176b0d85e4d3d68d5ee86feea78a2971a0' -or
   $bReport.phase_a_artifact.artifact_id -ne 16428164852 -or
   $bReport.fixture_count -ne 3 -or $bReport.mutation_cases -ne 10 -or
   $bReport.mutation_passed -ne 10 -or $bReport.mutation_failed -ne 0){throw 'PRIMARY_REPORT_IDENTITY_OR_STATUS'}
if($bReport.phase_a_artifact.phase_a_report_sha256 -ne (Sha-File $aReportPath)){throw 'PRIMARY_PHASE_A_REPORT_BINDING'}
if(@($bReport.mutation_results|Where-Object{-not $_.passed}).Count -ne 0){throw 'PRIMARY_MUTATION_FAILURES'}

$fixtures=@(
 @{id='baseline-vs-001';file='baseline-vs-001.code.bin';bytes=1152;sha='7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0';stat=@(7,1,0,6,4,0,0,1,0,0,0,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)},
 @{id='baseline-ps-001';file='baseline-ps-001.code.bin';bytes=1336;sha='7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2';stat=@(16,2,0,3,8,0,0,2,1,0,0,0,0,0,1,0,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)},
 @{id='macro-ps-001';file='macro-ps-001.code.bin';bytes=488;sha='e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa';stat=@(2,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)}
)
$checks=New-Object 'System.Collections.Generic.List[object]'
$canonicalMatch=0
$reviewMutationResults=$null
$firstRdef=$null;$firstSig=$null;$firstStat=$null
foreach($fixture in $fixtures){
 $binPath=Join-Path $phaseA ('extracted/Build/Evidence/DG-0.2C.1/REA.4/child/outputs/'+$fixture.file)
 if(-not(Test-Path -LiteralPath $binPath -PathType Leaf)){throw "FIXTURE_MISSING:$($fixture.id)"}
 $bytes=[IO.File]::ReadAllBytes($binPath)
 $sha=Sha-File $binPath
 if($bytes.Length -ne $fixture.bytes -or $sha -ne $fixture.sha){throw "FIXTURE_IDENTITY:$($fixture.id)"}
 $decodedRows=[SharnouRea62BReference]::Parse($bytes)
 $primaryFixture=@($bReport.fixtures|Where-Object{$_.case_id -eq $fixture.id})
 if($primaryFixture.Count -ne 1){throw "PRIMARY_FIXTURE_CARDINALITY:$($fixture.id)"}
 $reported=@($primaryFixture[0].canonical_rows)
 if(($decodedRows -join [Environment]::NewLine) -ne ($reported -join [Environment]::NewLine)){throw "PRIMARY_INDEPENDENT_DECODE_DISCREPANCY:$($fixture.id)"}
 $canonicalMatch++
 $statRows=@($decodedRows|Where-Object{$_ -like 'ST|*'})
 $values=@()
 foreach($row in $statRows){$parts=$row.Split('|');$values+=[uint32]$parts[4]}
 if(($values -join '|') -ne ($fixture.stat -join '|')){throw "INDEPENDENT_STAT_KNOWN_ANSWER:$($fixture.id)"}
 $checks.Add([pscustomobject]@{name="fixture-$($fixture.id)-digest";passed=$true;detail="$($bytes.Length) bytes; SHA-256 $sha"})
 $checks.Add([pscustomobject]@{name="fixture-$($fixture.id)-independent-decode";passed=$true;detail="$($decodedRows.Count) canonical fields/records reconciled"})
 if($fixture.id -eq 'baseline-vs-001'){
  $offsets=@();for($i=0;$i -lt 5;$i++){$offsets+= [BitConverter]::ToUInt32($bytes,32+$i*4)}
  foreach($off in $offsets){
   $tag=[Text.Encoding]::ASCII.GetString($bytes,[int]$off,4)
   $size=[BitConverter]::ToUInt32($bytes,[int]$off+4)
   if($tag -eq 'RDEF'){$firstRdef=New-Object byte[] ([int]$size);[Array]::Copy($bytes,[int]$off+8,$firstRdef,0,[int]$size)}
   if($tag -eq 'ISGN'){$firstSig=New-Object byte[] ([int]$size);[Array]::Copy($bytes,[int]$off+8,$firstSig,0,[int]$size)}
   if($tag -eq 'STAT'){$firstStat=New-Object byte[] ([int]$size);[Array]::Copy($bytes,[int]$off+8,$firstStat,0,[int]$size)}
  }
 }
}
if($canonicalMatch -ne 3){throw 'INDEPENDENT_FIXTURE_COUNT'}
$reviewMutationResults=[SharnouRea62BReference]::MutationReplay($firstRdef,$firstSig,$firstStat)
if($reviewMutationResults.Count -ne 10){throw 'INDEPENDENT_MUTATION_COUNT'}
$checks.Add([pscustomobject]@{name='independent-structure-mutations';passed=$true;detail='10/10 malformed RDEF/signature/STAT inputs rejected at expected error categories'})
$checks.Add([pscustomobject]@{name='phaseA-manifest-closure';passed=$true;detail="$phaseARows payload files and SHA-256/byte-count rows independently verified"})
$checks.Add([pscustomobject]@{name='phaseA-outer-artifact-identity';passed=$true;detail='Immutable artifact 16428164852 outer ZIP size and SHA-256 independently verified'})
$checks.Add([pscustomobject]@{name='phaseA-inner-archive-identity';passed=$true;detail='Immutable REA.4 archive size and SHA-256 independently verified'})
$checks.Add([pscustomobject]@{name='phaseB-manifest-closure';passed=$true;detail="$packageRows payload files and SHA-256/byte-count rows independently verified"})
$review=[ordered]@{
 schema='sharnou-rea6-2-0b-independent-report/1'
 review_disposition='PASS_INDEPENDENT_REA6_2_0B_REFLECTION_REVIEW'
 engine_gate_head=$EngineHead
 accepted_engine_product_base='2d96f2525d7d57cb4ba0a141af34af666472c701'
 accepted_phase_a_gate_head='0c2196176b0d85e4d3d68d5ee86feea78a2971a0'
 phase_a_artifact_id=16428164852
 primary_report_sha256=(Sha-File $bReportPath)
 primary_manifest_entries=$packageRows
 phase_a_manifest_entries=$phaseARows
 fixture_count=$canonicalMatch
 fixture_sha256=@($fixtures|ForEach-Object{[pscustomobject]@{case_id=$_.id;sha256=$_.sha;bytes=$_.bytes}})
 decoded_field_discrepancies=0
 mutation_cases=$reviewMutationResults.Count
 mutation_results=$reviewMutationResults
 check_count=$checks.Count
 failed=0
 checks=$checks.ToArray()
 independent_implementation='Separate C# byte reader and structural decoder compiled at runtime under PowerShell 7; no imports or calls into primary PowerShell parser functions.'
}
$outDir=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReviewOutput))
[IO.Directory]::CreateDirectory($outDir)|Out-Null
$review|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
$manifestPath=Join-Path $outDir 'evidence-manifest.tsv'
$manifestFullPath=[IO.Path]::GetFullPath($manifestPath)
$reviewFullPath=[IO.Path]::GetFullPath($ReviewOutput)
$manifestRows=New-Object 'System.Collections.Generic.List[string]'
Get-ChildItem -LiteralPath $outDir -File -Recurse|Where-Object{$_.FullName -ne $manifestFullPath}|Sort-Object FullName|ForEach-Object{
 $rel=$_.FullName.Substring($outDir.TrimEnd([IO.Path]::DirectorySeparatorChar).Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
 $manifestRows.Add((Sha-File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$rel)
}
$reviewRelative=$reviewFullPath.Substring($outDir.TrimEnd([IO.Path]::DirectorySeparatorChar).Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
if($manifestRows.Count -ne 1 -or $manifestRows[0].Split([char]9)[2] -ne $reviewRelative){throw 'INDEPENDENT_REVIEW_MANIFEST_CARDINALITY_OR_PATH'}
$reviewParts=$manifestRows[0].Split([char]9)
if($reviewParts.Length -ne 3 -or [long]$reviewParts[1] -ne (Get-Item -LiteralPath $reviewFullPath).Length -or $reviewParts[0] -ne (Sha-File $reviewFullPath)){throw 'INDEPENDENT_REVIEW_MANIFEST_IDENTITY'}
[IO.File]::WriteAllLines($manifestPath,$manifestRows,[Text.Encoding]::UTF8)
$writtenRows=@([IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::UTF8)|Where-Object{-not [string]::IsNullOrWhiteSpace($_)})
if($writtenRows.Count -ne 1 -or $writtenRows[0] -ne $manifestRows[0]){throw 'INDEPENDENT_REVIEW_MANIFEST_READBACK'}
$payloadFiles=@(Get-ChildItem -LiteralPath $outDir -File -Recurse|Where-Object{$_.FullName -ne $manifestFullPath})
if($payloadFiles.Count -ne 1 -or [IO.Path]::GetFullPath($payloadFiles[0].FullName) -ne $reviewFullPath){throw 'INDEPENDENT_REVIEW_PACKAGE_EXTRA_OR_MISSING_FILE'}
Write-Host ("REA6.2-0B independent review PASS; checks={0}; fixtures={1}; mutations={2}; packageManifestRows={3}" -f $checks.Count,$canonicalMatch,$reviewMutationResults.Count,$writtenRows.Count)