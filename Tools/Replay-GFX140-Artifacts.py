#!/usr/bin/env python3
"""Stdlib-only independent ZIP, manifest and PE32+ replay for GFX-140."""
import argparse, hashlib, io, json, pathlib, re, struct, zipfile
EXPECTED = {
 "b2-primary":("github-actions-artifact-16584075204.zip","8fe71de9e4031a37363e04590847b234c577b99b9eb1eb5aa24b98d791ebe3a5"),
 "b2-independent":("github-actions-artifact-16584555232.zip","50ed8ebbcff67b2726c4e512e4742c195caa4d5afb79ca99d00f822f51c13d28"),
 "b2-final":("github-actions-artifact-16584045316.zip","070ebc930e7ff43c54792f33c2fe2734b401774ce908c0cb6b99afca387b3ba3"),
 "b3-primary":("github-actions-artifact-16584978338.zip","75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460"),
 "b3-independent":("github-actions-artifact-16584392474.zip","0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa"),
 "b3-final":("github-actions-artifact-16583098684.zip","9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3"),
 "a4":("github-actions-artifact-16586988885.zip","7051b9661d24095582fef51260dd0112177a35ae5e2c96100897c920f98b9a2d")}
def H(b): return hashlib.sha256(b).hexdigest()
def U16(b,o): return struct.unpack_from("<H",b,o)[0]
def U32(b,o): return struct.unpack_from("<I",b,o)[0]
def zstr(b,o):
 e=b.find(b"\0",o,min(len(b),o+4096))
 if e<0: raise ValueError("unterminated PE string")
 return b[o:e].decode("ascii","replace")
def pe(b):
 if b[:2]!=b"MZ": raise ValueError("MZ missing")
 p=U32(b,0x3c)
 if b[p:p+4]!=b"PE\0\0": raise ValueError("PE signature missing")
 machine=U16(b,p+4); ns=U16(b,p+6); osz=U16(b,p+20); o=p+24
 magic=U16(b,o)
 if magic!=0x20b: raise ValueError("image is not PE32+")
 nd=U32(b,o+108); d=o+112; sb=o+osz; ss=[]
 for i in range(ns):
  q=sb+i*40; ss.append((U32(b,q+12),max(U32(b,q+8),U32(b,q+16)),U32(b,q+20),b[q:q+8].split(b"\0")[0].decode("ascii","replace")))
 def off(r):
  for va,span,raw,name in ss:
   if va<=r<va+span: return raw+r-va
  raise ValueError("unmapped RVA %x"%r)
 def directory(i): return struct.unpack_from("<II",b,d+i*8) if nd>i else (0,0)
 imports=[]; dlls=[]; rva,size=directory(1); desc=0
 if rva:
  q=off(rva)
  while True:
   oft,ts,fc,nr,ft=struct.unpack_from("<IIIII",b,q+desc*20)
   if not (oft or ts or fc or nr or ft): break
   desc+=1; dll=zstr(b,off(nr)); dlls.append(dll); t=off(oft or ft); j=0
   while True:
    v=struct.unpack_from("<Q",b,t+j*8)[0]
    if not v: break
    imports.append(dll+"!"+("ordinal_%d"%(v&65535) if v>>63 else zstr(b,off(v)+2))); j+=1
    if j>4096: raise ValueError("thunk overflow")
   if desc>128: raise ValueError("descriptor overflow")
 exports=[]; er,es=directory(0)
 if er:
  q=off(er); n=U32(b,q+24); nr=U32(b,q+32)
  for i in range(n): exports.append(zstr(b,off(U32(b,off(nr)+i*4))))
 return {"machine":machine,"magic":magic,"sections":[x[3] for x in ss],"descriptors":desc,"imports":sorted(imports),"dlls":sorted(set(dlls)),"exports":sorted(exports),"exception":directory(3),"delay":directory(13),"clr":directory(14)}
def main():
 a=argparse.ArgumentParser(); a.add_argument("--root",required=True); a.add_argument("--out",required=True); x=a.parse_args(); root=pathlib.Path(x.root)
 zdata={}; out={"schema":"sharnou-gfx-140-independent-replay/1","archives":{},"claims":{}}
 for k,(fn,want) in EXPECTED.items():
  raw=(root/fn).read_bytes()
  if H(raw)!=want: raise SystemExit(k+" archive SHA-256 mismatch")
  with zipfile.ZipFile(io.BytesIO(raw)) as z:
   if z.testzip(): raise SystemExit(k+" ZIP CRC failure")
   names=z.namelist()
   if len(names)!=len(set(names)): raise SystemExit(k+" duplicate ZIP entries")
   data={n:z.read(n) for n in names}
  if k=="a4":
   expected_a4_entries={"a4-typed-native-imports-evidence.json","TypedNativeImports.exe.nc3b3a.json","TypedNativeImports.exe","TypedNativeImports.exe.unwind-linkmap.json","TypedNativeImports.exe.unwindinfo.bin","TypedNativeImports.exe.unwindinfo.json"}
   if set(data)!=expected_a4_entries: raise SystemExit("A4 archive file-set mismatch")
  rec={"file":fn,"bytes":len(raw),"sha256":H(raw),"crc":"PASS","entries":len(data),"names":sorted(names)}
  if k in ("b2-primary","b3-primary"):
   m=json.loads(data["evidence-manifest.json"]); expected={f["path"] for f in m["files"]}|{"evidence-manifest.json"}
   if set(names)!=expected: raise SystemExit(k+" manifest closure mismatch")
   for f in m["files"]:
    b=data[f["path"]]
    if len(b)!=f["bytes"] or H(b)!=f["sha256"]: raise SystemExit(k+" manifest payload mismatch: "+f["path"])
   rec["manifest_payloads"]=len(m["files"]); rec["engine_head"]=m["engine_head"]; rec["compiler_head"]=m["compiler_head"]
  if k=="b2-primary":
   rec["pe"]={"NativeHostProbe.exe":pe(data["NativeHostProbe.exe"])}
   rec["primary_report"]=json.loads(data["PrimaryReport.json"])
  if k=="b3-primary":
   rec["pe"]={"Stage0BuiltinProbe.dll":pe(data["Stage0BuiltinProbe.dll"]),"Stage0ExeBuiltinProbe.exe":pe(data["Stage0ExeBuiltinProbe.exe"])}
   rec["primary_report"]=json.loads(data["PrimaryReport.json"])
  if k=="a4":
   rec["pe"]={"TypedNativeImports.exe":pe(data["TypedNativeImports.exe"])}
   rec["evidence"]=json.loads(data["a4-typed-native-imports-evidence.json"])
   if H(data["TypedNativeImports.exe"])!=rec["evidence"]["executable_sha256"]: raise SystemExit("A4 PE digest mismatch")
   if rec["evidence"]["source_head_sha"]!="d6436064489b72dd973598776ac8b8d4b222b5bb": raise SystemExit("A4 source-head identity mismatch")
   if rec["evidence"]["runtime_exit_code"]!=0: raise SystemExit("A4 recorded runtime did not exit zero")
   if sorted(rec["pe"]["TypedNativeImports.exe"]["imports"])!=sorted(rec["evidence"]["final_import_identities"]): raise SystemExit("A4 parsed import identities differ from evidence JSON")
  zdata[k]=data; out["archives"][k]=rec
 b2=json.loads(zdata["b2-primary"]["PrimaryReport.json"]); b2i=json.loads(zdata["b2-independent"]["IndependentReport.json"]); b2f=json.loads(zdata["b2-final"]["FinalReconciliation.json"])
 b3=json.loads(zdata["b3-primary"]["PrimaryReport.json"]); b3i=json.loads(zdata["b3-independent"]["IndependentReport.json"]); b3f=json.loads(zdata["b3-final"]["FinalReconciliation.json"])
 p2=out["archives"]["b2-primary"]["pe"]["NativeHostProbe.exe"]; pd=out["archives"]["b3-primary"]["pe"]["Stage0BuiltinProbe.dll"]; pe3=out["archives"]["b3-primary"]["pe"]["Stage0ExeBuiltinProbe.exe"]; pa=out["archives"]["a4"]["pe"]["TypedNativeImports.exe"]
 def source_builtins(archive, path):
  source=zdata[archive][path].decode("utf-8")
  return sorted(set(re.findall(r"\b(sh_[A-Za-z0-9_]+)\s*\(",source)))
 b2_source="source/NativeHostProbe.sharnou"
 b3_dll_source="source/Stage0BuiltinProbe.sharnou"
 b3_exe_source="source/Stage0ExeBuiltinProbe.sharnou"
 b2_builtins=source_builtins("b2-primary",b2_source)
 b3_dll_builtins=source_builtins("b3-primary",b3_dll_source)
 b3_exe_builtins=source_builtins("b3-primary",b3_exe_source)
 expected_b2={"sh_file_exists","sh_file_size","sh_asset_read_count","sh_asset_read_byte","sh_window_probe","sh_thread_sync_probe","sh_d3d11_render_demo"}
 expected_b3_dll={"sh_string_length","sh_string_is_null","sh_string_equal","sh_memory_fill","sh_memory_byte_at","sh_span_read_u8","sh_span_read_u8_at","sh_span_write_u8"}
 expected_b3_exe={"sh_log","sh_window_pump_once"}
 expected_all=expected_b2|expected_b3_dll|expected_b3_exe
 builtin_test_map=[]
 for label,path,names in (("B2",b2_source,b2_builtins),("B3-DLL",b3_dll_source,b3_dll_builtins),("B3-EXE",b3_exe_source,b3_exe_builtins)):
  for name in names: builtin_test_map.append({"builtin":name,"fixture":label,"source_path":path})
 out["builtin_test_map"]=sorted(builtin_test_map,key=lambda x:x["builtin"])
 out["claims"]={
  "B2_primary_independent_final_binary_hashes_match":b2["executable"]["sha256"]==b2i["executable"]["sha256"]==b2f["executable"]["sha256"],
  "B2_manifest_digest_bound":b2i["primary_manifest_sha256"]==H(zdata["b2-primary"]["evidence-manifest.json"]),
  "B2_PE_AMD64_PE32plus_8_descriptors_25_imports":p2["machine"]==0x8664 and p2["magic"]==0x20b and p2["descriptors"]==8 and len(p2["imports"])==25 and p2["exception"][1]==12,
  "B2_runtime_exit_zero_no_geometry":b2["runtime"]["exit_code"]==0 and b2["runtime"]["geometry_draw"] is False,
  "B3_manifest_digest_bound":b3i["primary_manifest_sha256"]==H(zdata["b3-primary"]["evidence-manifest.json"]),
  "B3_primary_report_digest_bound":b3i["primary_report_sha256"]==H(zdata["b3-primary"]["PrimaryReport.json"]),
  "B3_DLL_hash_reconciled":b3["dll"]["sha256"]==b3i["dll"]["sha256"]==b3f["dll"]["sha256"],
  "B3_EXE_hash_reconciled":b3["executable"]["sha256"]==b3i["executable"]["sha256"]==b3f["executable"]["sha256"],
  "B3_DLL_PE_25_exports_zero_imports_exception_300":pd["machine"]==0x8664 and len(pd["exports"])==25 and len(pd["imports"])==0 and pd["exception"][1]==300,
  "B3_EXE_PE_25_imports_exception_12":pe3["machine"]==0x8664 and len(pe3["imports"])==25 and pe3["exception"][1]==12,
  "B3_final_binds_independent_report":b3f["independent_report_sha256"]==H(zdata["b3-independent"]["IndependentReport.json"]),
  "B3_30_DLL_assertions_plus_2_separate_EXE_checks":b3["passed"]==30 and b3["failed"]==0 and b3["test_count"]==30 and b3["executable_builtin_checks"]==2,
  "A4_original_workflow_artifact_digest_7051":out["archives"]["a4"]["sha256"]=="7051b9661d24095582fef51260dd0112177a35ae5e2c96100897c920f98b9a2d",
  "B2_source_maps_exact_seven_builtins":set(b2_builtins)==expected_b2 and len(b2_builtins)==7,
  "B3_DLL_source_maps_exact_eight_builtins":set(b3_dll_builtins)==expected_b3_dll and len(b3_dll_builtins)==8,
  "B3_EXE_source_maps_exact_two_builtins":set(b3_exe_builtins)==expected_b3_exe and len(b3_exe_builtins)==2,
  "all_seventeen_fixed_builtins_have_exactly_one_fixture_mapping":len(builtin_test_map)==17 and {x["builtin"] for x in builtin_test_map}==expected_all and len({x["builtin"] for x in builtin_test_map})==17,
  "A4_separate_candidate_9_descriptors_29_imports":out["archives"]["a4"]["evidence"]["source_head_sha"]=="d6436064489b72dd973598776ac8b8d4b222b5bb" and pa["machine"]==0x8664 and pa["descriptors"]==9 and len(pa["imports"])==29}
 if not all(out["claims"].values()): raise SystemExit("replay claims failed: "+json.dumps(out["claims"]))
 out["summary"]={"archives_checked":7,"all_zip_crc":"PASS","B2_manifest_files":11,"B3_manifest_files":19,"B2_imports":len(p2["imports"]),"B3_DLL_exports":len(pd["exports"]),"B3_EXE_imports":len(pe3["imports"]),"A4_imports":len(pa["imports"]),"fixed_builtins_mapped":len(builtin_test_map),"B2_source_builtins":len(b2_builtins),"B3_DLL_source_builtins":len(b3_dll_builtins),"B3_EXE_source_builtins":len(b3_exe_builtins)}
 pathlib.Path(x.out).write_text(json.dumps(out,indent=2)+"\n",encoding="utf-8")
 print(json.dumps(out["summary"],indent=2)); print("CLAIMS="+json.dumps(out["claims"],sort_keys=True))
if __name__=="__main__": main()
