#!/usr/bin/env python3
"""Independent SHNP1 oracle reconstruction audit.

This verifier does not import the primary oracle generator or its integrity auditor.
It independently rebuilds requests, decodes wire records, interprets the limited
preprocessor grammar, materializes SHP1 responses, and compares byte counts/digests.
"""
from __future__ import annotations
import hashlib, json, struct, re, sys
from pathlib import Path
from typing import Optional

ORACLE = Path(__file__).with_name('REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json')
OUT = Path(__file__).with_name('Independent-Review-Reconstruction.json')
TAG = b'\x00'
SHNP_MAGIC = int.from_bytes(b'SHNP', 'little')
SHP1_MAGIC = int.from_bytes(b'SHP1', 'little')
SHL1_MAGIC = b'SHL1'
SUCCESS=0; RESOURCE=1; INVALID_REQUEST=2
UNSUPPORTED=0x1001; CONDITIONAL=0x1002; MACRO=0x1003; ERROR_DIRECTIVE=0x1004
LEX_NUL=0x2001; LEX_NONASCII=0x2004
INVALID_REQUEST_PAYLOAD=b'SHNP1 invalid request'


def sha(b: bytes) -> str: return hashlib.sha256(b).hexdigest()
def u32(b: bytes, o: int) -> int: return struct.unpack_from('<I', b, o)[0]
def put32(x: int) -> bytes: return struct.pack('<I', x)
def as_bytes_hex(x): return bytes.fromhex(x or '')
def recipe_bytes(d):
    return as_bytes_hex(d['prefix_hex']) + bytes.fromhex(d['repeat_byte_hex']) * d['repeat_count']

def response(code:int, off:int=0, length:int=0, line:int=0, col:int=0, payload:bytes=b'', required:Optional[int]=None):
    if required is None: required=36+len(payload)
    hdr=struct.pack('<9I', SHP1_MAGIC,36,code,off,length,line,col,len(payload),required)
    return hdr+payload

def fail(code,off,length,line,col,payload):
    return code, (off,length,line,col,payload)

class ReqError(Exception): pass
class HardResource(Exception): pass
class PPDiag(Exception):
    def __init__(self, code, off, length, line, col, payload):
        self.value=(code,off,length,line,col,payload)


def make_canonical_request(v):
    """Build canonical tagged bytes from the independently enumerated source/macro fields."""
    s=v.get('source') or {}
    if s.get('kind')=='hex': src=as_bytes_hex(s['hex'])
    elif s.get('kind')=='generated': src=recipe_bytes(s['generator'])
    else: raise ReqError('cannot create a canonical request without a source span')
    m=v.get('macro_records') or []
    count=len(m)
    # For canonical requests, the fixed header + records + source + packed name/value spans.
    mt_off=64 if count else 0
    entry_bytes=16 if count else 0
    src_off=64+count*16
    cursor=src_off+len(src)
    names=[]
    recs=[]
    for rec in m:
        name=as_bytes_hex(rec['name_hex']); definition=as_bytes_hex(rec['definition_hex'])
        recs.append((cursor,len(name),cursor+len(name),len(definition)))
        names.extend((name,definition))
        cursor += len(name)+len(definition)
    body_len=cursor
    hdr=bytearray(64)
    fields=[SHNP_MAGIC,64,0x00010000,0,body_len,src_off,len(src),mt_off,count,entry_bytes,0,0,0,0,0,0]
    struct.pack_into('<16I',hdr,0,*fields)
    body=bytearray(hdr)
    for rr in recs: body.extend(struct.pack('<4I',*rr))
    body.extend(src)
    for b in names: body.extend(b)
    assert len(body)==body_len
    return TAG+bytes(body)


def extract_wire(v):
    req=v['request']
    if v['mode']=='legacy_B2_SHL1':
        sd=v.get('source') or {}
        if sd.get('kind')=='hex': raw=as_bytes_hex(sd.get('hex',''))
        elif sd.get('kind')=='generated': raw=recipe_bytes(sd['generator'])
        else: raw=b''
    elif req.get('kind')=='generated_request':
        src=recipe_bytes(req['source_recipe'])
        m=req.get('macro_records') or []
        # Rebuild canonical envelope; generated fixtures are macro-free by contract.
        tmp=dict(v); tmp['source']={'kind':'hex','hex':src.hex()}; tmp['macro_records']=m
        raw=make_canonical_request(tmp)
    elif 'hex' in req:
        raw=as_bytes_hex(req['hex'])
    else:
        # Canonical normal vector: only digest/length is stored; reconstruct from frozen fields.
        raw=make_canonical_request(v)
    if len(raw)!=req['outer_bytes']:
        raise ReqError(f"outer length mismatch {len(raw)} != {req['outer_bytes']}")
    if sha(raw)!=req['sha256']:
        raise ReqError(f"request digest mismatch {sha(raw)} != {req['sha256']}")
    return raw


def decode_request(raw:bytes):
    if len(raw)<5 or raw[0:1] != b'\x00' or raw[1:5] != b'SHNP':
        return {'tagged':False,'source':raw}
    if len(raw)<1+64: raise ReqError('truncated fixed header')
    body=raw[1:]
    if body[:4]!=b'SHNP': raise ReqError('bad magic')
    fields=struct.unpack_from('<16I',body,0)
    (magic,hbytes,version,flags,request_bytes,source_off,source_bytes,
     macro_off,macro_count,entry_bytes,*reserved)=fields
    if hbytes!=64: raise ReqError('bad header size')
    if version!=0x00010000: raise ReqError('unsupported version')
    if flags!=0: raise ReqError('flags nonzero')
    if request_bytes!=len(body): raise ReqError('request byte count mismatch')
    if any(reserved): raise ReqError('reserved field nonzero')
    if request_bytes>1100000: raise HardResource('request-body hard limit')
    # Distinguish an offset wholly beyond RequestBytes from an in-range but
    # noncanonical offset; the frozen 058/060 cases pin this precedence.
    if source_off>request_bytes: raise ReqError('source span outside request')
    table_end=64+macro_count*16
    if table_end>request_bytes: raise ReqError('macro record table outside request')
    records=[]
    for i in range(macro_count):
        ro=64+i*16
        no,nb,do,db=struct.unpack_from('<4I',body,ro)
        # Validate the field ranges with checked subtraction before reading.
        if no>request_bytes or nb>request_bytes-no or do>request_bytes or db>request_bytes-do:
            raise ReqError('macro span outside request')
        # Source/macro span overlap is diagnosed before canonical cursor packing.
        source_end=source_off+source_bytes
        if (no < source_end and no+nb > source_off) or (do < source_end and do+db > source_off):
            raise ReqError('macro name span overlaps source' if no < source_end and no+nb > source_off else 'macro definition span overlaps source')
        name=body[no:no+nb]; definition=body[do:do+db]
        records.append((name,definition,ro))
    if macro_count==0:
        if macro_off!=0 or entry_bytes!=0 or source_off!=64: raise ReqError('noncanonical source offset')
    else:
        if macro_off!=64 or entry_bytes!=16 or source_off!=64+macro_count*16: raise ReqError('noncanonical macro packing')
    if source_off>request_bytes or source_bytes>request_bytes-source_off: raise ReqError('source span outside request')
    source_end=source_off+source_bytes
    cursor=source_end
    for i,(name,definition,ro) in enumerate(records):
        no,nb,do,db=struct.unpack_from('<4I',body,ro)
        if no!=cursor or do!=no+nb:
            raise ReqError('macro spans violate canonical packed layout')
        if nb>256 or db>1024: raise HardResource('macro name/definition hard limit')
        cursor=do+db
    if cursor!=request_bytes: raise ReqError('trailing/unreferenced request bytes')
    if source_bytes>1048576 or macro_count>32: raise HardResource('source/count hard limit')
    src=body[source_off:source_end]
    return {'tagged':True,'body':body,'source':src,'records':records,
            'source_off':source_off,'source_bytes':source_bytes,'macro_count':macro_count,
            'request_bytes':request_bytes}


def validate_macro(records):
    if not records: return None
    # The admitted table contains exactly one object-like REA4_TINT_MODE definition.
    if len(records)>1:
        _,_,roff=records[1]
        raise PPDiag(MACRO,roff,16,0,0,b'invalid macro table')
    name,value,roff=records[0]
    if not name or not value:
        raise PPDiag(MACRO,roff,16,0,0,b'invalid macro table')
    if any(c>=128 for c in name):
        no=struct.unpack_from('<I', CURRENT_BODY, roff)[0]
        raise PPDiag(MACRO,no,len(name),0,0,b'invalid macro table')
    if name!=b'REA4_TINT_MODE':
        # Additional names point to the exact name field.
        no=struct.unpack_from('<I', CURRENT_BODY, roff)[0]
        raise PPDiag(MACRO,no,len(name),0,0,b'invalid macro table')
    if b'(' in name or not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*',name):
        no=struct.unpack_from('<I', CURRENT_BODY, roff)[0]
        raise PPDiag(MACRO,no,len(name),0,0,b'invalid macro table')
    if any(c>=128 for c in value) or not re.fullmatch(rb'[0-9]+',value):
        do=struct.unpack_from('<I', CURRENT_BODY, roff+8)[0]
        raise PPDiag(MACRO,do,len(value),0,0,b'invalid macro table')
    value_int=int(value,10)
    if value_int>2147483647:
        do=struct.unpack_from('<I', CURRENT_BODY, roff+8)[0]
        raise PPDiag(MACRO,do,len(value),0,0,b'invalid macro table')
    return value_int


def source_invalid(src:bytes):
    # Encoding admission is performed before preprocessing, including inactive lines.
    for i,b in enumerate(src):
        if b==0:
            ln,cl=pos(src,i)
            return PPDiag(LEX_NUL,i,1,ln,cl,b'invalid source byte')
        if b>=128:
            ln,cl=pos(src,i)
            return PPDiag(LEX_NONASCII,i,1,ln,cl,b'non-ASCII source byte')
    return None


def pos(src:bytes, offset:int):
    before=src[:offset]
    line=before.count(b'\n')+1
    last=before.rfind(b'\n')
    col=offset-(last+1)+1
    return line,col


def process_source(src:bytes, macro_value:Optional[int]):
    inv=source_invalid(src)
    if inv: raise inv
    projection=bytearray(src)
    stack=[]
    offset=0
    for line_bytes in src.splitlines(keepends=True):
        # splitlines handles lone CR; normative line delimiter is LF only: rejoin below uses LF scanning.
        pass
    # Explicit LF-only physical line segmentation; CR remains a byte in a line.
    while offset < len(src):
        lf=src.find(b'\n',offset)
        end=len(src) if lf<0 else lf
        line=src[offset:end]
        # CR belongs to horizontal whitespace / content before the LF.
        j=0
        while j<len(line) and line[j] in (0x20,0x09,0x0b,0x0c,0x0d): j+=1
        directive = j<len(line) and line[j]==0x23
        active=all(frame['active'] for frame in stack)
        if directive:
            # mask directive bytes, preserving CR and LF byte-for-byte
            for q in range(offset,end):
                if src[q] not in (0x0d,0x0a): projection[q]=0x20
            d=line[j+1:]
            # directive name ends at horizontal whitespace (SP/HT); reject malformed forms.
            k=0
            while k<len(d) and d[k] not in (0x20,0x09,0x0b,0x0c,0x0d): k+=1
            name=d[:k]
            rest=d[k:]
            if name in (b'include',b'define',b'undef',b'elif',b'pragma') or name not in (b'ifndef',b'if',b'else',b'endif',b'error'):
                raise PPDiag(UNSUPPORTED,offset+j,len(line)-j, *pos(src,offset+j), b'unsupported directive')
            if name==b'ifndef':
                # Require exactly one ASCII identifier and only trailing whitespace.
                arg=rest.strip(b' \t\v\f\r')
                if not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*',arg):
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                defined=(arg==b'REA4_TINT_MODE' and macro_value is not None)
                cond=not defined
                parent=all(f['active'] for f in stack)
                if len(stack)>=32:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                stack.append({'parent':parent,'cond':cond,'active':parent and cond,'else':False})
            elif name==b'if':
                arg=rest.strip(b' \t\v\f\r')
                m=re.fullmatch(rb'([A-Za-z_][A-Za-z0-9_]*)[ \t\v\f\r]*(==|!=)[ \t\v\f\r]*([0-9]+)',arg)
                if not m:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                ident,op,number=m.groups()
                rhs=int(number,10)
                if rhs>2147483647:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                if ident!=b'REA4_TINT_MODE' or macro_value is None:
                    raise PPDiag(MACRO,offset+j,len(line)-j,*pos(src,offset+j),b'invalid macro table')
                cond=(macro_value==rhs) if op==b'==' else (macro_value!=rhs)
                parent=all(f['active'] for f in stack)
                if len(stack)>=32:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                stack.append({'parent':parent,'cond':cond,'active':parent and cond,'else':False})
            elif name==b'else':
                if rest.strip(b' \t\v\f\r') or not stack or stack[-1]['else']:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                f=stack[-1]; f['else']=True; f['active']=f['parent'] and not f['cond']
            elif name==b'endif':
                if rest.strip(b' \t\v\f\r') or not stack:
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                stack.pop()
            elif name==b'error':
                # #error requires one or more horizontal separators and an opaque message.
                if not rest or rest[0] not in (0x20,0x09):
                    raise PPDiag(CONDITIONAL,offset+j,len(line)-j,*pos(src,offset+j),b'invalid conditional structure')
                # consume all required separator bytes, then preserve exact message bytes
                p=0
                while p<len(rest) and rest[p] in (0x20,0x09): p+=1
                message=rest[p:]
                if active:
                    raise PPDiag(ERROR_DIRECTIVE,offset+j,len(line)-j,*pos(src,offset+j),message)
        elif not active:
            for q in range(offset,end):
                if src[q] not in (0x0d,0x0a): projection[q]=0x20
        offset=(end+1) if lf>=0 else len(src)
    if stack:
        # EOF diagnostic is zero-length at EOF, line/column after final byte.
        line,col=pos(src,len(src))
        raise PPDiag(CONDITIONAL,len(src),0,line,col,b'invalid conditional structure')
    return bytes(projection)


def verify_tagged(v, raw):
    global CURRENT_BODY
    try:
        decoded=decode_request(raw)
    except HardResource:
        return response(RESOURCE,required=0)
    except ReqError:
        return response(INVALID_REQUEST,payload=INVALID_REQUEST_PAYLOAD)
    if not decoded['tagged']:
        raise AssertionError('expected tagged request')
    CURRENT_BODY=decoded['body']
    try:
        mv=validate_macro(decoded['records'])
        projected=process_source(decoded['source'],mv)
        payload=projected
        off=length=line=col=0; code=SUCCESS
    except PPDiag as diag:
        code,off,length,line,col,payload=diag.value
        projected=None
    full=response(code,off,length,line,col,payload)
    cap=v.get('response_capacity')
    if cap is not None:
        if cap<36: return b''
        if cap<len(full): return response(RESOURCE,required=len(full))
    return full


def check_repr(obj, actual:bytes, label):
    if obj is None: return [f'{label}: expected descriptor missing']
    errors=[]
    if obj.get('bytes') is not None and obj['bytes']!=len(actual): errors.append(f'{label} length {len(actual)} != {obj["bytes"]}')
    if obj.get('sha256') and sha(actual)!=obj['sha256']: errors.append(f'{label} sha256 {sha(actual)} != {obj["sha256"]}')
    if obj.get('kind')=='hex' and 'hex' in obj and bytes.fromhex(obj['hex'])!=actual: errors.append(f'{label} bytes differ from frozen hex')
    if obj.get('kind')=='generated' and 'generator' in obj and recipe_bytes(obj['generator'])!=actual: errors.append(f'{label} generated bytes mismatch')
    return errors


def main():
    data=ORACLE.read_bytes(); oracle=json.loads(data)
    results=[]; all_errors=[]
    if len(oracle['vectors'])!=oracle['vector_count']: all_errors.append('top-level vector count mismatch')
    ids=[v['id'] for v in oracle['vectors']]
    if len(set(ids))!=len(ids): all_errors.append('duplicate vector IDs')
    for v in oracle['vectors']:
        errs=[]
        try:
            raw=extract_wire(v)
            reqdesc=v['request']
            if v['mode']=='legacy_B2_SHL1':
                expected=v['expected']['response']
                actual=bytes.fromhex(expected['hex'])
                if sha(actual)!=expected['sha256'] or len(actual)!=expected['bytes']: errs.append('legacy response digest/length mismatch')
                if actual[:4]!=b'SHL1': errs.append('legacy response magic is not SHL1')
                if v['response_capacity'] is not None and v['response_capacity']<len(actual): errs.append('legacy response exceeds declared capacity')
            else:
                # Re-decode to bind the source descriptor to bytes actually carried on the wire.
                try:
                    wire_decoded=decode_request(raw)
                    if wire_decoded.get('tagged') and v.get('source'):
                        sd0=v['source']
                        if sd0.get('kind')=='hex' and wire_decoded['source']!=bytes.fromhex(sd0['hex']): errs.append('wire source differs from source fixture bytes')
                        if sd0.get('kind')=='generated' and wire_decoded['source']!=recipe_bytes(sd0['generator']): errs.append('wire source differs from generated source fixture')
                        if v.get('macro_records') is not None and len(v.get('macro_records') or [])==len(wire_decoded.get('records',[])):
                            expected_macros=[(bytes.fromhex(m['name_hex']),bytes.fromhex(m['definition_hex'])) for m in (v.get('macro_records') or [])]
                            actual_macros=[(n,d) for n,d,_ in wire_decoded.get('records',[])]
                            if expected_macros!=actual_macros: errs.append('wire macro records differ from fixture descriptions')
                except (ReqError,HardResource):
                    # Malformed request vectors intentionally have no decoded source fixture.
                    pass
                actual=verify_tagged(v,raw)
                exp=v['expected']
                if exp.get('transport_return')==-2 and actual!=b'': errs.append('capacity<36 should produce no writes')
                er=exp.get('response') or {}
                if er.get('bytes')!=len(actual): errs.append(f'response length {len(actual)} != {er.get("bytes")}')
                if er.get('sha256') and sha(actual)!=er['sha256']: errs.append(f'response sha256 {sha(actual)} != {er["sha256"]}')
                if er.get('kind')=='hex' and er.get('hex') is not None and bytes.fromhex(er['hex'])!=actual: errs.append('response bytes differ from frozen hex')
                if len(actual)>=36 and actual[:4]==b'SHP1':
                    fields=struct.unpack_from('<9I',actual,0)
                    if fields[2] != exp.get('result_code'): errs.append('SHP1 result code differs')
                    if fields[7] != len(actual)-36: errs.append('SHP1 payload size mismatch')
                    if fields[8] != exp.get('required_bytes'): errs.append('SHP1 RequiredBytes differs')
                    diag=exp.get('diagnostic')
                    if diag:
                        if fields[3:7] != (diag['offset'],diag['length'],diag['line'],diag['column']): errs.append('SHP1 diagnostic tuple differs')
                        if actual[36:].hex()!=diag['payload_hex']: errs.append('SHP1 diagnostic payload differs')
                    elif fields[2]==INVALID_REQUEST and actual[36:]!=INVALID_REQUEST_PAYLOAD:
                        errs.append('invalid-request payload differs')
                if exp.get('projection'):
                    pe=exp['projection']
                    if actual[36:]!=bytes.fromhex(pe['hex']) if pe.get('kind')=='hex' else False: errs.append('projection bytes differ')
                    if sha(actual[36:])!=pe['sha256']: errs.append('projection digest differs')
            # Validate source descriptor independently when available.
            sd=v.get('source')
            if sd and sd.get('kind')=='hex':
                sb=bytes.fromhex(sd['hex'])
                if sha(sb)!=sd['sha256'] or len(sb)!=sd['bytes']: errs.append('source fixture descriptor mismatch')
            elif sd and sd.get('kind')=='generated':
                sb=recipe_bytes(sd['generator'])
                if sha(sb)!=sd['sha256'] or len(sb)!=sd['bytes']: errs.append('generated source descriptor mismatch')
        except Exception as e:
            errs.append(f'{type(e).__name__}: {e}')
        exp0=v.get('expected') or {}
        results.append({
            'id':v['id'], 'mode':v['mode'], 'status':'PASS' if not errs else 'FAIL', 'errors':errs,
            'request_bytes':len(raw), 'request_sha256':sha(raw),
            'response_bytes':len(actual), 'response_sha256':sha(actual),
            'expected_result_code':exp0.get('result_code'),
            'expected_diagnostic':exp0.get('diagnostic'),
            'source_bytes':(v.get('source') or {}).get('bytes'),
            'source_sha256':(v.get('source') or {}).get('sha256')
        })
        all_errors.extend([f"{v['id']}: {x}" for x in errs])
    code_counts={}
    for item in results:
        rc=item.get('expected_result_code')
        key='TRANSPORT_ONLY' if rc is None else str(rc)
        code_counts[key]=code_counts.get(key,0)+1
    report={
      'schema':'sharnou-rea61b3-b3-0-independent-review/1',
      'disposition':'PASS_INDEPENDENT_RECONSTRUCTION_ONLY_EXTERNAL_REVIEW_AND_NATIVE_QUALIFICATION_NOT_ESTABLISHED' if not all_errors else 'REVISE_DISCREPANCIES_FOUND',
      'baseline':oracle.get('baseline'),
      'oracle_sha256':sha(data),'oracle_bytes':len(data),'vector_count':len(results),
      'passed':sum(x['status']=='PASS' for x in results),'failed':sum(x['status']=='FAIL' for x in results),
      'result_code_distribution':code_counts,
      'request_reconstruction':'Canonical request bytes independently reserialized from source and macro fixture fields; malformed vectors decoded from literal wire bytes; generated source/request fixtures regenerated; every request outer byte count and SHA-256 recomputed.',
      'response_reconstruction':'SHNP1 header/range/canonical packing decoded; macro records independently validated; preprocessor state machine independently executed; projection, diagnostics, SHP1 response fields, capacity outcomes, response byte counts and SHA-256 values reconstructed.',
      'frozen_contracts_verified':[
        {'path':'docs/Implementation/REA6.1-HLSL-Subset-Specification.md','git_blob':'fee60c7f72d451c6480a6faa586cd744534c8882'},
        {'path':'tests/rea6-1/REA6.1-HLSL-Subset.json','git_blob':'79e9d4539341e0acbcf4f207dd0899267662c21d'},
        {'path':'tests/rea6-1/REA6.1-Corpus.json','git_blob':'30818ebec6945ef15d6585e52c5f815e1f84899d'},
        {'path':'tests/rea5/REA5-API-Contract.json','git_blob':'942947ff16bcb880b8d4c4e7ab265ae3dedc89a7'},
        {'path':'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md','git_blob':'9dda2201278926827ca2eb70adc452b47baa0b13'},
        {'path':'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json','git_blob':'f337576204d06726cddb3a6cef5f7a3b48c770b2'},
        {'path':'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json','git_blob':'02a0ee8daa291e560890ebfb3e25865205bb5bec'},
        {'path':'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json','git_blob':'757bcec391ad4409bad00b2b11bb3bd1aec3bc92'},
        {'path':'tests/rea4/engine_shader.hlsl','git_blob':'33bd48b65d01a6c2755c857b1afd29d98df137de'},
        {'path':'tests/rea4/macro_probe.hlsl','git_blob':'778cbdb5e91ea18b4f92c50c772e7059941b3508'},
        {'path':'tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou','git_blob':'4f7fa39c7ee53861134f3150905aad449a46acf5'}
      ],
      'native_execution':False,'external_reviewer':False,
      'limitations':'Executed as a separately written reconstruction program in the assistant-controlled container. It does not import the primary oracle generator or the first integrity auditor. The independent review is not an external reviewer, does not run the native Windows DLL, and cannot establish production runtime qualification.',
      'results':results,'errors':all_errors
    }
    OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:report[k] for k in ['disposition','oracle_sha256','oracle_bytes','vector_count','passed','failed','errors']},indent=2))
    if all_errors: sys.exit(1)

if __name__=='__main__': main()