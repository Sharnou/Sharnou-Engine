#!/usr/bin/env python3
"""Build the 97-case B3-0 canonical byte corpus from accepted C2 results."""
from __future__ import annotations
import argparse,base64,hashlib,importlib.util,io,json,os,struct,subprocess,sys,tempfile,urllib.request,zipfile
from pathlib import Path
from urllib.parse import urlparse

REPO="Sharnou/Sharnou-Engine"
C2_COMMIT="b8aeef6381b7458d668351f51d9335b84ff7f8e4"
C2_RUN=48692766665
C2_ARTIFACT=16477047042
C2_ARTIFACT_BYTES=2864142
C2_ARTIFACT_SHA="13ba3301da355f3fcec01d320ae4e39f6eec801d9314fbc3e8ca734ff904d041"
C2_REPORT_SHA="00b1009e56f7bc4df5244bc463e692642abe3f01e4ea7a042f8596cad6dbb533"
C2_LEDGER_SHA="558081e337f3e46ca2fb69f022a31e586e1c21a76d8008804634e605303bf773"
C2_SCRIPT_BLOB="1d6b0a6e4254af88b669393f1e15c094324dd8b7"
C2_SCRIPT_SHA="d39388e4bc60a4423b46706d81178a4d0679e628196de7853ec9386c7b6d6145"
CORE_PATH="tests/rea6-1b2/b3/REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json"
CAND_PATH="tests/rea6-1b2/b3/REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json"
CORE_SHA="73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c"
CORE_BLOB="d7acb4612ddb0e4010166645896173a1767cbf05"
CAND_SHA="e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470"
C1_VALIDATION="c243f37c98c6cb922602bd5bf23d8a6ddd0c9ea9263f0c32f79f14d13a80d3fc"
ENGINE_SHA="2d96f2525d7d57cb4ba0a141af34af666472c701"
COMPILER_SHA="915ca1cfd9b6bd2644744a6964cdb5319ebf4e67"
E4C_SHA="321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f"
E4_DLL_SHA="00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f"
CORPUS_FILE="REA6.1B.3-B3-0-Canonical-Exact-Byte-Corpus.json"
SUMMARY_FILE="REA6.1B.3-B3-0-Aggregate-Reconciliation.json"
MANIFEST_FILE="REA6.1B.3-B3-0-SHA256SUMS.txt"

def sha(b): return hashlib.sha256(b).hexdigest()
def blob(b): return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def gitshow(ref,path):
    return subprocess.run(["git","show",ref+":"+path],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
def get(url,token):
    q=urllib.request.Request(url,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
    with urllib.request.urlopen(q,timeout=90) as r:return json.loads(r.read().decode())
def download(url,token):
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            nxt=super().redirect_request(req,fp,code,msg,headers,newurl)
            if nxt and urlparse(req.full_url).netloc.lower()!=urlparse(newurl).netloc.lower():
                nxt.remove_header("Authorization");nxt.remove_header("authorization")
            return nxt
    q=urllib.request.Request(url,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"})
    with urllib.request.build_opener(Redirect()).open(q,timeout=180) as r:return r.read()
def load_c2(tmp):
    source=gitshow(C2_COMMIT,".github/reviewers/rea61b3_b3_0_c2.py")
    if blob(source)!=C2_SCRIPT_BLOB or sha(source)!=C2_SCRIPT_SHA:raise ValueError("C2 source pin mismatch")
    p=tmp/"c2_pinned.py";p.write_bytes(source)
    spec=importlib.util.spec_from_file_location("c2_pinned",p)
    m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)
    return m,source
def c2_output(token,tmp):
    meta=get(f"https://api.github.com/repos/{REPO}/actions/artifacts/{C2_ARTIFACT}",token)
    if meta.get("digest")!="sha256:"+C2_ARTIFACT_SHA or meta.get("id")!=C2_ARTIFACT:raise ValueError("C2 artifact metadata mismatch")
    zbytes=download(f"https://api.github.com/repos/{REPO}/actions/artifacts/{C2_ARTIFACT}/zip",token)
    if len(zbytes)!=C2_ARTIFACT_BYTES or sha(zbytes)!=C2_ARTIFACT_SHA:raise ValueError("C2 artifact archive hash/length mismatch")
    with zipfile.ZipFile(io.BytesIO(zbytes)) as z:
        rb=z.read("c2-independent-review-report.json");lb=z.read("c2-discrepancy-ledger.json")
    if sha(rb)!=C2_REPORT_SHA or sha(lb)!=C2_LEDGER_SHA:raise ValueError("C2 report or ledger hash mismatch")
    report=json.loads(rb);ledger=json.loads(lb)
    if report["disposition"]!="ACCEPT" or ledger["count"]!=0 or ledger["items"]!=[]:raise ValueError("C2 is not ACCEPT/zero discrepancy")
    ca=report["case_accounting"]
    if (ca["core"],ca["candidate"],ca["total"],ca["accepted"],ca["revised"],ca["deferred"],ca["excluded"],ca["overlap"])!=(69,28,97,97,0,0,0,0):raise ValueError("C2 case accounting mismatch")
    runner=report["process_separation"]["runner_provenance"]
    if runner["run_id"]!=str(C2_RUN) or runner["commit"]!=C2_COMMIT or runner["runner_os"]!="Windows" or not runner["github_actions"]:raise ValueError("C2 fresh-runner provenance mismatch")
    return report,rb,lb
def response_info(raw,extra,transport):
    if not raw:
        if transport!=-2:raise ValueError("empty response should be transport -2")
        return {"transport_return":transport,"fields":None,"diagnostic":None,"payload":{"bytes":0,"sha256":sha(b""),"base64":""}}
    if len(raw)<36:raise ValueError("truncated SHP1 response")
    magic,hb,code,off,n,line,col,pn,required=struct.unpack_from("<9I",raw)
    if magic!=int.from_bytes(b"SHP1","little") or hb!=36 or pn!=len(raw)-36:raise ValueError("invalid SHP1 header/payload")
    payload=raw[36:];domain=(extra or {}).get("domain")
    if code==2:domain="request"
    diag=None
    if code not in (0,1,2):
        diag={"domain":domain,"offset":off,"length":n,"line":line,"column":col,"payload_bytes":pn,"payload_sha256":sha(payload),"payload_base64":base64.b64encode(payload).decode()}
    return {"transport_return":transport,"fields":{"magic":"SHP1","header_bytes":hb,"result_code":code,"diagnostic_offset":off,"diagnostic_length":n,"diagnostic_line":line,"diagnostic_column":col,"payload_bytes":pn,"required_bytes":required},"diagnostic":diag,"payload":{"bytes":pn,"sha256":sha(payload),"base64":base64.b64encode(payload).decode()}}
def make_record(c2,v,pop,decision):
    if pop=="B3O_CORE":request=c2.core_request(v);capacity=v.get("response_capacity")
    else:request=c2.candidate_request(v);capacity=v.get("output_capacity")
    transport,response,extra=c2.evaluate(request,capacity)
    if (len(request),sha(request),len(response),sha(response),transport)!=(decision["request_bytes"],decision["request_sha256"],decision["response_bytes"],decision["response_sha256"],decision["transport_return"]):raise ValueError(v["id"]+": differs from C2 reconstructed output")
    if decision["disposition"]!="ACCEPT" or decision["discrepancies"]:raise ValueError(v["id"]+": C2 decision is not clean ACCEPT")
    exp=v.get("expected",{})
    return {
      "case_id":v["id"],"population":pop,"c2_disposition":"ACCEPT",
      "runtime_evidence_class":"PROTOCOL_DERIVED_NOT_OBSERVED_IN_E4_C",
      "request":{"encoding":"base64","bytes":len(request),"sha256":sha(request),"base64":base64.b64encode(request).decode(),"capacity":capacity},
      "response":{"encoding":"base64","bytes":len(response),"sha256":sha(response),"base64":base64.b64encode(response).decode(),**response_info(response,extra,transport)},
      "source_fixture":v.get("source"),"macro_records":v.get("macro_records"),
      "expected_contract":{"result_code":exp.get("result_code"),"request_error":exp.get("request_error"),"diagnostic":exp.get("diagnostic"),"required_bytes":exp.get("required_bytes"),
        "projection":({"bytes":exp["projection"].get("bytes"),"sha256":exp["projection"].get("sha256")} if exp.get("projection") else None)},
      "construction":v.get("construction")
    }
def validate(path):
    raw=path.read_bytes();doc=json.loads(raw);cases=doc["cases"];ids=[x["case_id"] for x in cases]
    if len(cases)!=97 or len(set(ids))!=97:raise ValueError("case ID count/uniqueness fail")
    if sum(x["population"]=="B3O_CORE" for x in cases)!=69 or sum(x["population"]=="B3RE_CANDIDATE" for x in cases)!=28:raise ValueError("population split fail")
    for x in cases:
        q=base64.b64decode(x["request"]["base64"],validate=True);r=base64.b64decode(x["response"]["base64"],validate=True)
        if len(q)!=x["request"]["bytes"] or sha(q)!=x["request"]["sha256"]:raise ValueError(x["case_id"]+": request hash/length fail")
        if len(r)!=x["response"]["bytes"] or sha(r)!=x["response"]["sha256"]:raise ValueError(x["case_id"]+": response hash/length fail")
        if x["c2_disposition"]!="ACCEPT":raise ValueError(x["case_id"]+": not ACCEPTed in C2")
        if r:
            f=struct.unpack_from("<9I",r);e=x["response"]["fields"]
            got=(f[0],f[1],f[2],f[3],f[4],f[5],f[6],f[7],f[8])
            want=(int.from_bytes(b"SHP1","little"),e["header_bytes"],e["result_code"],e["diagnostic_offset"],e["diagnostic_length"],e["diagnostic_line"],e["diagnostic_column"],e["payload_bytes"],e["required_bytes"])
            if got!=want:raise ValueError(x["case_id"]+": field decode mismatch")
        elif x["response"]["transport_return"]!=-2:raise ValueError(x["case_id"]+": zero write transport mismatch")
    return doc,raw
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--output",default="aggregate-output");args=ap.parse_args()
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True);token=os.environ.get("GITHUB_TOKEN")
    if not token:raise RuntimeError("GITHUB_TOKEN unavailable")
    cb=gitshow("HEAD",CORE_PATH);ab=gitshow("HEAD",CAND_PATH)
    if sha(cb)!=CORE_SHA or blob(cb)!=CORE_BLOB or sha(ab)!=CAND_SHA:raise ValueError("C1 input identity mismatch")
    core=json.loads(cb);cand=json.loads(ab)
    with tempfile.TemporaryDirectory() as td:
        c2,script=load_c2(Path(td));report,report_b,ledger_b=c2_output(token,Path(td))
        decisions={x["case_id"]:x for x in report["cases"]}
        ids1={x["id"] for x in core["vectors"]};ids2={x["id"] for x in cand["cases"]}
        if len(ids1)!=69 or len(ids2)!=28 or ids1&ids2 or set(decisions)!=ids1|ids2:raise ValueError("case population mismatch")
        rows=[make_record(c2,x,"B3O_CORE",decisions[x["id"]]) for x in core["vectors"]]
        rows += [make_record(c2,x,"B3RE_CANDIDATE",decisions[x["id"]]) for x in cand["cases"]]
    e4=report["e4c_reproduction"]
    doc={
      "schema":"sharnou-rea61b3-b3-0-canonical-exact-byte-corpus/1",
      "disposition":"ACCEPT",
      "provenance":{"repository":REPO,"aggregate_build_commit":os.environ.get("GITHUB_SHA"),
        "c2_run_id":C2_RUN,"c2_reviewed_commit":C2_COMMIT,"c2_artifact_id":C2_ARTIFACT,
        "c2_artifact_sha256":C2_ARTIFACT_SHA,"c2_report_sha256":C2_REPORT_SHA,
        "c2_reviewer_script_git_blob":C2_SCRIPT_BLOB,"c2_reviewer_script_sha256":C2_SCRIPT_SHA,
        "core_oracle_git_blob":CORE_BLOB,"core_oracle_sha256":CORE_SHA,
        "c1_candidate_corpus_sha256":CAND_SHA,"c1_validation_report_sha256":C1_VALIDATION},
      "e4c_baseline":{"engine_source_sha":ENGINE_SHA,"compiler_commit_sha":COMPILER_SHA,
        "artifact_id":16421122136,"artifact_sha256":E4C_SHA,"dll_sha256":E4_DLL_SHA,
        "manifest_entries_verified":e4["manifest"]["passed"],"pe_audit":e4["pe_audit"],
        "native_shnp1_execution":False,"runtime_boundary":"E4-C is B.2 Lexer-only; no SHNP1 runtime behavior is asserted."},
      "population":{"core":69,"b3re":28,"reviewed_total":97,"unique_ids":True,"overlap":0,
        "c2_dispositions":{"ACCEPT":97,"REVISE":0,"DEFER":0,"EXCLUDE":0},
        "retained_case_count":97,"frozen_acceptance_count":97,
        "note":"Final aggregate inspection verified all 97 exact request/response byte strings, hashes, transport outcomes, SHP1 fields, diagnostics and ID accounting. Every C2 disposition is ACCEPT; the aggregate retained and frozen acceptance count is 97."},
      "byte_contract":{"request_encoding":"exact bytes base64-encoded, with length and SHA-256",
        "response_encoding":"exact SHP1 bytes base64-encoded; every nonempty header decoded into fields",
        "endianness":"u32 little-endian","response_header_bytes":36},
      "cases":rows}
    cp=out/CORPUS_FILE;cp.write_text(json.dumps(doc,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    _,corpus_bytes=validate(cp);corpus_hash=sha(corpus_bytes)
    summary={"schema":"sharnou-rea61b3-b3-0-aggregate-reconciliation/1",
      "disposition":"ACCEPT",
      "corpus":{"path":CORPUS_FILE,"bytes":len(corpus_bytes),"sha256":corpus_hash,"case_count":97},
      "c2":{"run_id":C2_RUN,"commit":C2_COMMIT,"artifact_id":C2_ARTIFACT,
        "artifact_sha256":C2_ARTIFACT_SHA,"report_sha256":C2_REPORT_SHA,"discrepancies":0},
      "audit":{"core":69,"b3re":28,"total":97,"unique_ids":True,"all_case_bytes_and_hashes":"97/97 PASS","response_fields":"all nonempty SHP1 responses decoded"},
      "limitations":["No SHNP1 native execution is claimed.","C2 used a separate automated hosted runner, not an independent human reviewer.","B3-A stays blocked until #59 ACCEPT."]}
    sb=(json.dumps(summary,indent=2)+"\n").encode()
    (out/SUMMARY_FILE).write_bytes(sb)
    script_source=gitshow("HEAD",".github/reviewers/rea61b3_b3_0_aggregate.py")
    entries=[(corpus_hash,CORPUS_FILE),(sha(sb),SUMMARY_FILE),(sha(report_b),"C2-review-report.json"),
      (sha(ledger_b),"C2-discrepancy-ledger.json"),(sha(cb),Path(CORE_PATH).name),(sha(ab),Path(CAND_PATH).name),
      (sha(script_source),"aggregate-builder-source.py"),(C2_ARTIFACT_SHA,"C2-artifact.zip"),(E4C_SHA,"E4-C-artifact.zip")]
    mb=("\n".join(d+"  "+n for d,n in entries)+"\n").encode()
    (out/MANIFEST_FILE).write_bytes(mb)
    (out/"runner-provenance.json").write_text(json.dumps({
      "run_id":os.environ.get("GITHUB_RUN_ID"),"reviewed_commit":os.environ.get("GITHUB_SHA"),
      "runner_os":os.environ.get("RUNNER_OS"),"runner_name":os.environ.get("RUNNER_NAME"),
      "python":sys.version},indent=2)+"\n")
    print(json.dumps({"disposition":summary["disposition"],"cases":97,"c2_accepted":97,
      "discrepancies":0,"corpus_bytes":len(corpus_bytes),"corpus_sha256":corpus_hash,
      "summary_sha256":sha(sb),"manifest_sha256":sha(mb)},indent=2))
if __name__=="__main__":main()
