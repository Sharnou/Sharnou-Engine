#!/usr/bin/env python3
"""Fresh-runner C2 oracle + E4-C artifact review; Python standard library only.

This file does not import the primary generator, C1 verifier, or prior
assistant-side reconstruction. It rebuilds request bytes, evaluates the
normative preprocessing subset, serializes SHP1 responses, verifies every
core/candidate row, downloads the immutable E4-C artifact, and parses PE32+.
"""
from __future__ import annotations
import argparse, csv, hashlib, io, json, os, platform, re, struct, sys, subprocess
import urllib.request, zipfile
from pathlib import Path

REPO = "Sharnou/Sharnou-Engine"
ENGINE_SOURCE = "2d96f2525d7d57cb4ba0a141af34af666472c701"
COMPILER_COMMIT = "915ca1cfd9b6bd2644744a6964cdb5319ebf4e67"
CORE_BLOB = "d7acb4612ddb0e4010166645896173a1767cbf05"
CORE_SHA = "73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c"
CORPUS_SHA = "e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470"
E4_ARTIFACT_ID = 16421122136
E4_ARTIFACT_SHA = "321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f"
E4_DLL_SHA = "00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f"
E4_SOURCE_SHA = "9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed"
E4_FINAL_ZIP_SHA = "e45726640fd3358c4741f22a5fdcfccec8036609bac3f0196f91ce489a106af9"
SHNP = int.from_bytes(b"SHNP", "little")
SHP1 = int.from_bytes(b"SHP1", "little")
SUCCESS, RESOURCE, INVALID = 0, 1, 2
UNSUPPORTED, CONDITIONAL, MACRO, PP_ERROR = 0x1001, 0x1002, 0x1003, 0x1004
LEX_NUL, LEX_NONASCII = 0x2001, 0x2004
INVALID_PAYLOAD = b"SHNP1 invalid request"
FIXED = {
    UNSUPPORTED: b"unsupported directive",
    CONDITIONAL: b"invalid conditional structure",
    MACRO: b"invalid macro table",
    LEX_NUL: b"invalid source byte",
    LEX_NONASCII: b"non-ASCII source byte",
}
HWS = (0x20, 0x09, 0x0B, 0x0C, 0x0D)
PRESERVE = (0x0D, 0x0A)

class StructuralError(Exception): pass
class HardLimit(Exception): pass
class Diagnostic(Exception):
    def __init__(self, code, off, length, line, col, payload, domain="source"):
        self.code, self.off, self.length = code, off, length
        self.line, self.col, self.payload, self.domain = line, col, payload, domain

def sha(data): return hashlib.sha256(data).hexdigest()
sha256 = sha
def git_blob(data): return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
def git_file(path):
    result = subprocess.run(
        ["git", "show", "HEAD:" + path],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return result.stdout
def pos(src, off):
    before = src[:off]
    last = before.rfind(b"\n")
    return before.count(b"\n") + 1, off - last

def gen_bytes(recipe):
    prefix = bytes.fromhex(recipe.get("prefix_hex", ""))
    unit = bytes.fromhex(recipe.get("repeat_byte_hex", ""))
    count = recipe.get("repeat_count", -1)
    if len(unit) != 1 or not isinstance(count, int) or count < 0:
        raise ValueError("invalid generated-byte recipe")
    return prefix + unit * count

def make_request(source, macros):
    count = len(macros)
    table = 64 if count else 0
    stride = 16 if count else 0
    source_off = 64 + count * 16
    cursor = source_off + len(source)
    records, spans = [], []
    for item in macros:
        name = bytes.fromhex(item["name_hex"])
        definition = bytes.fromhex(item["definition_hex"])
        records.append((cursor, len(name), cursor + len(name), len(definition)))
        spans.extend((name, definition))
        cursor += len(name) + len(definition)
    header = struct.pack("<16I", SHNP, 64, 0x10000, 0, cursor, source_off,
                         len(source), table, count, stride, 0, 0, 0, 0, 0, 0)
    body = bytearray(header)
    for record in records:
        body.extend(struct.pack("<4I", *record))
    body.extend(source)
    for span in spans:
        body.extend(span)
    return b"\0" + bytes(body)

def core_request(v):
    request = v["request"]
    if request.get("kind") == "generated_request":
        return make_request(gen_bytes(request["source_recipe"]), request.get("macro_records", []))
    if "hex" in request:
        return bytes.fromhex(request["hex"])
    srcdesc = v.get("source") or {}
    if srcdesc.get("kind") == "hex":
        src = bytes.fromhex(srcdesc.get("hex", ""))
    elif srcdesc.get("kind") == "generated":
        src = gen_bytes(srcdesc["generator"])
    else:
        raise ValueError("missing reconstructible source description")
    return make_request(src, v.get("macro_records") or [])

def candidate_request(case):
    enc = case["request"]["encoding"]
    if enc["kind"] == "hex":
        return bytes.fromhex(enc["hex"])
    if enc["kind"] != "segments":
        raise ValueError("unknown candidate request encoding")
    chunks = []
    for part in enc["segments"]:
        if part["kind"] == "hex":
            chunks.append(bytes.fromhex(part["hex"]))
        elif part["kind"] == "repeat_byte":
            unit = bytes.fromhex(part["byte_hex"])
            if len(unit) != 1:
                raise ValueError("repeat_byte must be exactly one byte")
            chunks.append(unit * part["count"])
        else:
            raise ValueError("unknown deterministic byte segment")
    return b"".join(chunks)

def sh_message(code, off=0, length=0, line=0, col=0, payload=b"", required=None):
    required = 36 + len(payload) if required is None else required
    return struct.pack("<9I", SHP1, 36, code, off, length, line, col,
                       len(payload), required) + payload

def raise_diag(code, off, length, line, col, payload=None, domain="source"):
    raise Diagnostic(code, off, length, line, col,
                     FIXED.get(code, b"") if payload is None else payload, domain)

def parse_request(raw):
    if len(raw) < 5 or raw[:1] != b"\0" or raw[1:5] != b"SHNP":
        raise StructuralError("tagged discriminator/magic mismatch")
    body = raw[1:]
    if len(body) > 1_100_000:
        raise HardLimit("request body ceiling")
    if len(body) < 64:
        raise StructuralError("truncated SHNP1 header")
    fields = struct.unpack_from("<16I", body, 0)
    magic, hb, version, flags, reqbytes, so, sb, mo, mc, stride, *reserved = fields
    if magic != SHNP or hb != 64 or version != 0x10000 or flags != 0:
        raise StructuralError("header identity/size/version/flags invalid")
    if reqbytes != len(body) or any(reserved):
        raise StructuralError("request byte count or reserved field invalid")
    if so > reqbytes:
        raise StructuralError("SourceOffset exceeds RequestBytes")
    table_end = 64 + mc * 16
    if table_end > reqbytes:
        raise StructuralError("macro table exceeds RequestBytes")
    source_end = so + sb
    records = []
    for i in range(mc):
        ro = 64 + i * 16
        no, nb, do, db = struct.unpack_from("<4I", body, ro)
        if no > reqbytes or nb > reqbytes - no:
            raise StructuralError("macro name range outside request")
        if do > reqbytes or db > reqbytes - do:
            raise StructuralError("macro definition range outside request")
        if no < source_end and no + nb > so:
            raise StructuralError("macro name overlaps source")
        if do < source_end and do + db > so:
            raise StructuralError("macro definition overlaps source")
        records.append({
            "record": ro, "name_offset": no, "name_bytes": nb,
            "definition_offset": do, "definition_bytes": db,
            "name": body[no:no+nb], "definition": body[do:do+db],
        })
    if mc == 0:
        if mo != 0 or stride != 0 or so != 64:
            raise StructuralError("noncanonical empty macro table")
    elif mo != 64 or stride != 16 or so != table_end:
        raise StructuralError("noncanonical macro table geometry")
    if so > reqbytes or sb > reqbytes - so:
        raise StructuralError("source span outside request")
    cursor = source_end
    for rec in records:
        if rec["name_offset"] != cursor:
            raise StructuralError("macro name cursor mismatch")
        if rec["definition_offset"] != rec["name_offset"] + rec["name_bytes"]:
            raise StructuralError("macro definition cursor mismatch")
        cursor = rec["definition_offset"] + rec["definition_bytes"]
    if cursor != reqbytes:
        raise StructuralError("unreferenced/trailing request bytes")
    if mc > 32 or sb > 1_048_576:
        raise HardLimit("macro count/source size ceiling")
    if any(r["name_bytes"] > 256 or r["definition_bytes"] > 1024 for r in records):
        raise HardLimit("macro name/definition size ceiling")
    return {"body": body, "source": body[so:so+sb], "records": records}

def macro_value(layout):
    recs = layout["records"]
    if not recs:
        return None
    if len(recs) > 1:
        raise_diag(MACRO, recs[1]["record"], 16, 0, 0, domain="request")
    rec = recs[0]
    name, value = rec["name"], rec["definition"]
    if not name or not value:
        raise_diag(MACRO, rec["record"], 16, 0, 0, domain="request")
    try:
        name.decode("ascii")
    except UnicodeDecodeError:
        raise_diag(MACRO, rec["name_offset"], rec["name_bytes"], 0, 0, domain="request")
    if name != b"REA4_TINT_MODE" or not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", name):
        raise_diag(MACRO, rec["name_offset"], rec["name_bytes"], 0, 0, domain="request")
    if any(b > 127 for b in value) or not re.fullmatch(rb"[0-9]+", value):
        raise_diag(MACRO, rec["definition_offset"], rec["definition_bytes"], 0, 0, domain="request")
    value_int = int(value, 10)
    if value_int > 2_147_483_647:
        raise_diag(MACRO, rec["definition_offset"], rec["definition_bytes"], 0, 0, domain="request")
    return value_int

def validate_source(source):
    for i, byte in enumerate(source):
        if byte == 0:
            line, col = pos(source, i)
            raise_diag(LEX_NUL, i, 1, line, col)
        if byte >= 128:
            line, col = pos(source, i)
            raise_diag(LEX_NONASCII, i, 1, line, col)

def project_source(source, macro):
    validate_source(source)
    projected = bytearray(source)
    frames = []
    cursor = 0
    while cursor < len(source):
        lf = source.find(b"\n", cursor)
        end = len(source) if lf < 0 else lf
        line_bytes = source[cursor:end]
        first = 0
        while first < len(line_bytes) and line_bytes[first] in HWS:
            first += 1
        directive = first < len(line_bytes) and line_bytes[first] == 35
        active = all(frame["active"] for frame in frames)
        if directive:
            for i in range(cursor, end):
                if source[i] not in PRESERVE:
                    projected[i] = 32
            operand = line_bytes[first+1:]
            n = 0
            while n < len(operand) and operand[n] not in HWS:
                n += 1
            name, rest = operand[:n], operand[n:]
            hash_off = cursor + first
            span_len = end - hash_off
            def cond():
                line, col = pos(source, hash_off)
                raise_diag(CONDITIONAL, hash_off, span_len, line, col)
            def missing():
                line, col = pos(source, hash_off)
                raise_diag(MACRO, hash_off, span_len, line, col)
            if name not in (b"ifndef", b"if", b"else", b"endif", b"error"):
                line, col = pos(source, hash_off)
                raise_diag(UNSUPPORTED, hash_off, span_len, line, col)
            if name == b"ifndef":
                ident = rest.strip(bytes(HWS))
                if not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", ident):
                    cond()
                test = not (ident == b"REA4_TINT_MODE" and macro is not None)
                if len(frames) >= 32:
                    cond()
                frames.append({"parent": active, "test": test,
                               "active": active and test, "else": False})
            elif name == b"if":
                expr = rest.strip(bytes(HWS))
                m = re.fullmatch(rb"([A-Za-z_][A-Za-z0-9_]*)[ \t\v\f\r]*(==|!=)[ \t\v\f\r]*([0-9]+)", expr)
                if not m:
                    cond()
                ident, op, decimal = m.groups()
                rhs = int(decimal, 10)
                if rhs > 2_147_483_647:
                    cond()
                if ident != b"REA4_TINT_MODE" or macro is None:
                    missing()
                test = macro == rhs if op == b"==" else macro != rhs
                if len(frames) >= 32:
                    cond()
                frames.append({"parent": active, "test": test,
                               "active": active and test, "else": False})
            elif name == b"else":
                if rest.strip(bytes(HWS)) or not frames or frames[-1]["else"]:
                    cond()
                f = frames[-1]
                f["else"] = True
                f["active"] = f["parent"] and not f["test"]
            elif name == b"endif":
                if rest.strip(bytes(HWS)) or not frames:
                    cond()
                frames.pop()
            elif name == b"error":
                if not rest or rest[0] not in (32, 9):
                    cond()
                sep = 0
                while sep < len(rest) and rest[sep] in (32, 9):
                    sep += 1
                message = rest[sep:]
                if not message:
                    cond()
                if active:
                    line, col = pos(source, hash_off)
                    raise_diag(PP_ERROR, hash_off, span_len, line, col, message)
        elif not active:
            for i in range(cursor, end):
                if source[i] not in PRESERVE:
                    projected[i] = 32
        cursor = end + 1 if lf >= 0 else len(source)
    if frames:
        line, col = pos(source, len(source))
        raise_diag(CONDITIONAL, len(source), 0, line, col)
    return bytes(projected)

def evaluate(raw, capacity):
    if capacity is not None and capacity < 36:
        return -2, b"", None
    try:
        layout = parse_request(raw)
    except HardLimit:
        return 0, sh_message(RESOURCE, required=0), None
    except StructuralError:
        return 0, sh_message(INVALID, payload=INVALID_PAYLOAD), None
    try:
        macro = macro_value(layout)
        projected = project_source(layout["source"], macro)
        code, off, length, line, col = SUCCESS, 0, 0, 0, 0
        payload, domain = projected, None
    except Diagnostic as d:
        code, off, length, line, col = d.code, d.off, d.length, d.line, d.col
        payload, domain, projected = d.payload, d.domain, None
    full = sh_message(code, off, length, line, col, payload)
    needed = len(full)
    if capacity is not None and capacity < needed:
        return 0, sh_message(RESOURCE, required=needed), {
            "domain": domain, "projected": None, "semantic_code": code,
        }
    return 0, full, {"domain": domain, "projected": projected, "semantic_code": code}

def response_view(raw):
    if not raw:
        return {"transport_return": -2}
    if len(raw) < 36:
        raise ValueError("SHP1 response shorter than fixed header")
    fields = struct.unpack_from("<9I", raw)
    if fields[0] != SHP1 or fields[1] != 36 or fields[7] != len(raw) - 36:
        raise ValueError("invalid SHP1 header/payload length")
    return {"transport_return": 0, "result_code": fields[2], "offset": fields[3],
            "length": fields[4], "line": fields[5], "column": fields[6],
            "payload_bytes": fields[7], "required_bytes": fields[8],
            "payload": raw[36:], "bytes": len(raw), "sha256": sha256(raw)}

def verify_expected(case_id, actual, transport, expected, extra):
    errors = []
    er = expected["response"]
    if transport != expected.get("transport_return", transport):
        errors.append("transport return mismatch")
    if len(actual) != er.get("bytes"):
        errors.append("response byte count mismatch")
    if er.get("sha256") and sha256(actual) != er["sha256"]:
        errors.append("response SHA-256 mismatch")
    if er.get("hex") is not None and actual != bytes.fromhex(er["hex"]):
        errors.append("exact response bytes mismatch")
    if not actual:
        if er.get("kind") != "none":
            errors.append("unexpected no-write result")
        return errors
    view = response_view(actual)
    if expected.get("result_code") is not None and view["result_code"] != expected["result_code"]:
        errors.append("ResultCode mismatch")
    if expected.get("required_bytes") is not None and view["required_bytes"] != expected["required_bytes"]:
        errors.append("RequiredBytes mismatch")
    diag = expected.get("diagnostic")
    if diag:
        off = diag.get("offset", diag.get("byte_offset"))
        length = diag.get("length", diag.get("byte_length"))
        if (view["offset"], view["length"], view["line"], view["column"]) != (
            off, length, diag["line"], diag["column"]
        ):
            errors.append("diagnostic tuple mismatch")
        if diag.get("payload_hex") and view["payload"].hex() != diag["payload_hex"]:
            errors.append("diagnostic payload mismatch")
        if diag.get("domain") and diag["domain"] != (extra or {}).get("domain"):
            errors.append("diagnostic domain mismatch")
    if expected.get("projection"):
        projection = (extra or {}).get("projected")
        desc = expected["projection"]
        if projection is None:
            errors.append("expected successful projection missing")
        else:
            if len(projection) != desc["bytes"] or sha256(projection) != desc["sha256"]:
                errors.append("projection length/SHA-256 mismatch")
            if desc.get("hex") is not None and projection != bytes.fromhex(desc["hex"]):
                errors.append("projection exact bytes mismatch")
    return errors

def verify_core(core):
    output, issues, ids = [], [], set()
    if core.get("vector_count") != 69 or len(core.get("vectors", [])) != 69:
        issues.append("core vector count is not 69")
    for v in core["vectors"]:
        case_id, local = v["id"], []
        if case_id in ids:
            local.append("duplicate core ID")
        ids.add(case_id)
        raw, response, transport, extra = b"", b"", -999, None
        try:
            raw = core_request(v)
            if len(raw) != v["request"]["outer_bytes"]:
                local.append("request length mismatch")
            if sha256(raw) != v["request"]["sha256"]:
                local.append("request SHA-256 mismatch")
            sd = v.get("source")
            if sd:
                src = bytes.fromhex(sd.get("hex", "")) if sd.get("kind") == "hex" else gen_bytes(sd["generator"])
                if len(src) != sd["bytes"] or sha256(src) != sd["sha256"]:
                    local.append("source descriptor mismatch")
            transport, response, extra = evaluate(raw, v.get("response_capacity"))
            local.extend(verify_expected(case_id, response, transport, v["expected"], extra))
        except Exception as exc:
            local.append(f"{type(exc).__name__}: {exc}")
        output.append({
            "case_id": case_id, "population": "B3O_CORE",
            "disposition": "ACCEPT" if not local else "REVISE",
            "runtime_classification": "PROTOCOL_DERIVED_NOT_OBSERVED_IN_E4_C",
            "request_bytes": len(raw), "request_sha256": sha256(raw),
            "response_bytes": len(response), "response_sha256": sha256(response),
            "transport_return": transport, "discrepancies": local,
        })
        issues.extend(f"{case_id}: {item}" for item in local)
    if len(ids) != 69:
        issues.append("core vector IDs are not unique")
    return output, issues, ids

def verify_candidates(corpus, core_ids):
    output, issues, ids = [], [], set()
    if len(corpus.get("cases", [])) != 28:
        issues.append("candidate count is not 28")
    for case in corpus["cases"]:
        case_id, local = case["id"], []
        if case_id in ids or case_id in core_ids:
            local.append("duplicate or cross-population ID")
        ids.add(case_id)
        raw, response, transport, extra = b"", b"", -999, None
        try:
            raw = candidate_request(case)
            req = case["request"]
            if len(raw) != req["outer_bytes"] or len(raw) - 1 != req["body_bytes"]:
                local.append("request length/body length mismatch")
            if sha256(raw) != req["sha256"]:
                local.append("request SHA-256 mismatch")
            if len(raw) >= 5 and raw[:1] == b"\0" and raw[1:5] == b"SHNP":
                try:
                    parse_request(raw)
                    classification = "VALID_CANONICAL"
                except HardLimit:
                    classification = "RESOURCE_LIMIT"
                except StructuralError:
                    classification = "INVALID_REQUEST"
                declared = req.get("structure", {}).get("classification")
                if declared and declared != classification:
                    local.append(f"request structural classification {classification} != {declared}")
            transport, response, extra = evaluate(raw, case.get("output_capacity"))
            exp = case["expected"]
            if exp.get("response", {}).get("bytes") != len(response):
                local.append("candidate expected response length mismatch")
            if exp.get("response", {}).get("sha256") != sha256(response):
                local.append("candidate expected response SHA-256 mismatch")
            if exp.get("response", {}).get("hex") is not None and bytes.fromhex(exp["response"]["hex"]) != response:
                local.append("candidate exact expected response mismatch")
            view = response_view(response) if response else {"transport_return": -2}
            if view.get("result_code") != exp["result_code"]:
                local.append("candidate ResultCode mismatch")
            if view.get("payload_bytes") != exp["payload_bytes"]:
                local.append("candidate PayloadBytes mismatch")
            if view.get("required_bytes") != exp["required_bytes"]:
                local.append("candidate RequiredBytes mismatch")
            diag = exp.get("diagnostic")
            if diag and (view.get("offset"), view.get("length"), view.get("line"), view.get("column")) != (
                diag["byte_offset"], diag["byte_length"], diag["line"], diag["column"]
            ):
                local.append("candidate diagnostic tuple mismatch")
            if not diag and response and any((view["offset"], view["length"], view["line"], view["column"])):
                local.append("candidate zero-diagnostic tuple mismatch")
        except Exception as exc:
            local.append(f"{type(exc).__name__}: {exc}")
        output.append({
            "case_id": case_id, "population": "B3RE_CANDIDATE",
            "disposition": "ACCEPT" if not local else "REVISE",
            "runtime_classification": "PROTOCOL_DERIVED_NOT_OBSERVED_IN_E4_C",
            "request_bytes": len(raw), "request_sha256": sha256(raw),
            "response_bytes": len(response), "response_sha256": sha256(response),
            "transport_return": transport,
            "diagnostic_domain": (extra or {}).get("domain"),
            "discrepancies": local,
        })
        issues.extend(f"{case_id}: {item}" for item in local)
    if len(ids) != 28:
        issues.append("candidate IDs are not unique")
    return output, issues

def api_get(url, token=None):
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=90) as res:
        return json.loads(res.read().decode("utf-8"))

def download(url, token):
    from urllib.parse import urlparse
    class StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
            if redirected and urlparse(req.full_url).netloc.lower() != urlparse(newurl).netloc.lower():
                redirected.remove_header("Authorization")
                redirected.remove_header("authorization")
            return redirected
    req = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    opener = urllib.request.build_opener(StripAuthOnCrossHostRedirect())
    with opener.open(req, timeout=180) as res:
        return res.read()

def zip_suffix(zf, suffix):
    key = suffix.replace("\\", "/").lower()
    found = [n for n in zf.namelist() if n.replace("\\", "/").lower().endswith(key)]
    if len(found) != 1:
        raise ValueError(f"zip suffix {suffix!r} matched {len(found)} entries")
    return found[0], zf.read(found[0])

def verify_manifest(outer):
    manifest_name, manifest_data = zip_suffix(outer, "e4c-evidence-manifest.tsv")
    records = []
    for row in csv.reader(io.StringIO(manifest_data.decode("utf-8-sig")), delimiter="\t"):
        if not row:
            continue
        digest = next((x.strip().lower() for x in row if re.fullmatch(r"[0-9a-fA-F]{64}", x.strip())), None)
        size = next((int(x.strip()) for x in row if x.strip().isdigit()), None)
        path = next((x.strip() for x in row if x.strip() and not x.strip().isdigit()
                     and not re.fullmatch(r"[0-9a-fA-F]{64}", x.strip())), None)
        if digest and size is not None and path:
            records.append((path, size, digest))
    if len(records) != 9:
        raise ValueError(f"expected nine E4-C manifest rows, got {len(records)}")
    results = []
    for path, size, digest in records:
        base = path.rsplit("/", 1)[-1].lower()
        names = [n for n in outer.namelist() if n.rsplit("/", 1)[-1].lower() == base]
        if len(names) != 1:
            raise ValueError(f"manifest member {path} matched {len(names)} archive entries")
        data = outer.read(names[0])
        ok = len(data) == size and sha256(data) == digest
        results.append({"path": path, "archive_path": names[0], "bytes": len(data),
                        "sha256": sha256(data), "expected_bytes": size,
                        "expected_sha256": digest, "result": "PASS" if ok else "FAIL"})
    return {"manifest_path": manifest_name, "entry_count": len(results),
            "passed": sum(x["result"] == "PASS" for x in results),
            "failed": sum(x["result"] == "FAIL" for x in results), "entries": results}

def pe_rva(data, sections, rva):
    for sec in sections:
        start = sec["va"]
        extent = max(sec["virtual_size"], sec["raw_size"])
        if start <= rva < start + extent:
            offset = sec["raw"] + rva - start
            if 0 <= offset < len(data):
                return offset
    raise ValueError(f"unmapped PE RVA 0x{rva:x}")

def pe_cstr(data, offset):
    end = data.find(b"\0", offset)
    if end < 0:
        raise ValueError("unterminated PE export name")
    return data[offset:end].decode("ascii")

def inspect_pe(data):
    if len(data) < 256 or data[:2] != b"MZ":
        raise ValueError("missing DOS header")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe+4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    coff = pe + 4
    machine, nsec, _, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise ValueError("not PE32+")
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    ndirs = struct.unpack_from("<I", data, opt + 108)[0]
    dirs = [struct.unpack_from("<II", data, opt + 112 + i * 8) for i in range(min(ndirs, 16))]
    dirs += [(0, 0)] * (16 - len(dirs))
    sec_at = opt + opt_size
    sections = []
    for i in range(nsec):
        p = sec_at + 40 * i
        name = data[p:p+8].split(b"\0", 1)[0].decode("ascii")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, p+8)
        sections.append({"name": name, "virtual_size": vs, "va": va, "raw_size": rs, "raw": rp})
    er, es = dirs[0]
    exports = []
    if er and es:
        p = pe_rva(data, sections, er)
        nf, nn = struct.unpack_from("<II", data, p+20)
        funcs_rva, names_rva, ords_rva = struct.unpack_from("<III", data, p+28)
        funcs, names, ords = (pe_rva(data, sections, x) for x in (funcs_rva, names_rva, ords_rva))
        for i in range(nn):
            nrva = struct.unpack_from("<I", data, names + 4*i)[0]
            name = pe_cstr(data, pe_rva(data, sections, nrva))
            ordinal = struct.unpack_from("<H", data, ords + 2*i)[0]
            if ordinal >= nf:
                raise ValueError("export ordinal outside function table")
            frva = struct.unpack_from("<I", data, funcs + 4*ordinal)[0]
            exports.append({"name": name, "ordinal_index": ordinal, "rva": frva})
    sec_map = {s["name"]: s for s in sections}
    idata = sec_map.get(".idata")
    idata_data = data[idata["raw"]:idata["raw"]+idata["raw_size"]] if idata else b""
    dirs_map = {name: dirs[idx] for name, idx in {
        "export":0, "import":1, "exception":3, "tls":9, "bound_import":11,
        "iat":12, "delay_import":13, "clr":14
    }.items()}
    exc_size = dirs[3][1]
    entry_offset = pe_rva(data, sections, entry)
    entry_bytes = data[entry_offset:entry_offset+9]
    checks = [
        machine == 0x8664, bool(characteristics & 0x2000), nsec == 7,
        len(exports) == 1 and exports[0]["name"] == "Lexer",
        len(exports) == 1 and exports[0]["rva"] == 0x1076E,
        all(v == (0,0) for k,v in dirs_map.items() if k not in ("export","exception")),
        exc_size == 156 and exc_size % 12 == 0 and exc_size // 12 == 13,
        bool(idata) and len(idata_data) == 512 and not any(idata_data),
        sha256(idata_data) == "076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",
        entry == 0x11C1E and entry_bytes == bytes.fromhex("b801000000c331c0c3"),
    ]
    return {
        "result": "PASS" if all(checks) else "FAIL",
        "checks_passed": sum(checks), "checks_total": len(checks),
        "machine": machine, "pe32_plus": magic == 0x20B,
        "image_is_dll": bool(characteristics & 0x2000),
        "section_count": nsec, "sections": [s["name"] for s in sections],
        "exports": exports, "directories": {k: {"rva":v[0], "size":v[1]} for k,v in dirs_map.items()},
        "exception_directory_size": exc_size, "runtime_function_count": exc_size // 12,
        "idata_raw_bytes": len(idata_data), "idata_all_zero": not any(idata_data),
        "idata_sha256": sha256(idata_data), "entrypoint_rva": entry,
        "entrypoint_bytes": entry_bytes.hex(),
    }

def verify_e4c(outdir, token):
    meta = api_get(f"https://api.github.com/repos/{REPO}/actions/artifacts/{E4_ARTIFACT_ID}", token)
    if meta.get("id") != E4_ARTIFACT_ID or meta.get("digest") != "sha256:" + E4_ARTIFACT_SHA:
        raise ValueError("Actions artifact metadata identity mismatch")
    archive = download(f"https://api.github.com/repos/{REPO}/actions/artifacts/{E4_ARTIFACT_ID}/zip", token)
    if len(archive) != 2_214_417 or sha256(archive) != E4_ARTIFACT_SHA:
        raise ValueError("downloaded E4-C outer ZIP hash/length mismatch")
    (outdir / "e4c-actions-artifact.zip").write_bytes(archive)
    outer = zipfile.ZipFile(io.BytesIO(archive))
    manifest = verify_manifest(outer)
    if manifest["failed"] or manifest["passed"] != 9:
        raise ValueError("one or more inner E4-C manifest entries mismatch")
    final_name, final_data = zip_suffix(outer, "REA6.1B.2-E4-C-Final-Acceptance.zip")
    if len(final_data) != 646_052 or sha256(final_data) != E4_FINAL_ZIP_SHA:
        raise ValueError("E4-C final acceptance ZIP identity mismatch")
    (outdir / "e4c-final-acceptance.zip").write_bytes(final_data)
    primary_name, primary_data = zip_suffix(outer, "E4A-Primary-Candidate.zip")
    if len(primary_data) != 503_047 or sha256(primary_data) != "ec79724f1c8d64e3ffe1e6f3ae38d9087f4ee286b5dff0829cf4a3b7032667d2":
        raise ValueError("E4-A primary candidate ZIP identity mismatch")
    primary = zipfile.ZipFile(io.BytesIO(primary_data))
    dll_name, dll = zip_suffix(primary, "Sharnou.dll")
    if len(dll) != 73_216 or sha256(dll) != E4_DLL_SHA:
        raise ValueError("accepted Sharnou.dll identity mismatch")
    pe = inspect_pe(dll)
    if pe["result"] != "PASS":
        raise ValueError("PE/import/IAT/TLS/CLR/unwind boundary failed")
    source_name, source = zip_suffix(primary, "source/Sharnou-E4A-Lexer.sharnou")
    if len(source) != 123_871 or sha256(source) != E4_SOURCE_SHA:
        raise ValueError("source length/SHA-256 mismatch")
    if git_blob(source) != "4f7fa39c7ee53861134f3150905aad449a46acf5":
        raise ValueError("source Git blob mismatch")
    independent_name, independent_data = zip_suffix(outer, "E4-B-independent.zip")
    if len(independent_data) != 919_061 or sha256(independent_data) != "a702e389b8a4bb70f16af6dd85b59987c27eb5f51024853448138b2cb222a8fb":
        raise ValueError("E4-B independently downloaded artifact identity mismatch")
    independent_zip = zipfile.ZipFile(io.BytesIO(independent_data))
    independent_dll_name, independent_dll = zip_suffix(independent_zip, "Sharnou.dll")
    if len(independent_dll) != len(dll) or sha256(independent_dll) != E4_DLL_SHA:
        raise ValueError("independent E4-B DLL copy differs from accepted E4-A DLL")
    compiler = api_get(f"https://api.github.com/repos/Sharnou/Sharnou-Compiler/commits/{COMPILER_COMMIT}", token)
    engine = api_get(f"https://api.github.com/repos/{REPO}/commits/{ENGINE_SOURCE}", token)
    if compiler.get("sha") != COMPILER_COMMIT or engine.get("sha") != ENGINE_SOURCE:
        raise ValueError("Engine/Compiler pin does not resolve")
    return {
        "artifact_id": E4_ARTIFACT_ID, "outer_bytes": len(archive),
        "outer_sha256": sha256(archive), "manifest": manifest,
        "final_acceptance_zip": {"path": final_name, "bytes": len(final_data), "sha256": sha256(final_data)},
        "source": {"path": source_name, "bytes": len(source), "sha256": sha256(source), "git_blob": git_blob(source)},
        "primary_product_archive": {"path": primary_name, "bytes": len(primary_data), "sha256": sha256(primary_data)},
        "dll": {"path": dll_name, "bytes": len(dll), "sha256": sha256(dll)},
        "independent_artifact": {"path": independent_name, "bytes": len(independent_data), "sha256": sha256(independent_data),
                                 "dll_path": independent_dll_name, "dll_sha256": sha256(independent_dll)},
        "pe_audit": pe, "engine_source_commit": ENGINE_SOURCE,
        "compiler_commit": COMPILER_COMMIT, "native_dll_calls": 0,
        "shnp1_runtime_observed": False,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--output", default="review-output")
    args = ap.parse_args()
    root, out = Path(args.root).resolve(), Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("GITHUB_TOKEN is required for read-only Actions artifact retrieval")
    core_path = "tests/rea6-1b2/b3/REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json"
    corpus_path = "tests/rea6-1b2/b3/REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json"
    worksheet_path = "tests/rea6-1b2/b3/REA6.1B.3-B3-0-RE-C2-Case-Adjudication-Worksheet.json"
    # Read exact Git object bytes. This avoids Windows working-tree EOL conversion.
    core_bytes, corpus_bytes, worksheet_bytes = (
        git_file(core_path), git_file(corpus_path), git_file(worksheet_path)
    )
    core, corpus, worksheet = json.loads(core_bytes), json.loads(corpus_bytes), json.loads(worksheet_bytes)
    inputs = {
        "core_bytes": len(core_bytes), "core_git_blob": git_blob(core_bytes), "core_sha256": sha256(core_bytes),
        "corpus_bytes": len(corpus_bytes), "corpus_git_blob": git_blob(corpus_bytes), "corpus_sha256": sha256(corpus_bytes),
        "worksheet_bytes": len(worksheet_bytes), "worksheet_git_blob": git_blob(worksheet_bytes),
        "worksheet_sha256": sha256(worksheet_bytes),
    }
    errors = []
    if inputs["core_bytes"] != 114_537 or inputs["core_git_blob"] != CORE_BLOB or inputs["core_sha256"] != CORE_SHA:
        errors.append("69-case core oracle immutable identity mismatch")
    if inputs["corpus_sha256"] != CORPUS_SHA or inputs["corpus_bytes"] != 69_795:
        errors.append("28-case candidate corpus immutable identity mismatch")
    if worksheet.get("population", {}).get("core_count") != 69 or worksheet.get("population", {}).get("b3re_candidate_count") != 28:
        errors.append("worksheet population mismatch")
    if len(worksheet.get("cases", [])) != 97 or len(core.get("vectors", [])) != 69 or len(corpus.get("cases", [])) != 28:
        errors.append("97-case review population accounting mismatch")
    core_rows, core_errors, core_ids = verify_core(core)
    candidate_rows, candidate_errors = verify_candidates(corpus, core_ids)
    candidate_ids = {x["id"] for x in corpus["cases"]}
    if len(candidate_ids) != 28 or core_ids.intersection(candidate_ids):
        errors.append("duplicate/cross-population case IDs")
    errors.extend(core_errors)
    errors.extend(candidate_errors)
    try:
        e4c = verify_e4c(out, token)
    except Exception as exc:
        e4c = {}
        errors.append(f"E4-C artifact reproduction failed: {type(exc).__name__}: {exc}")
    rows = core_rows + candidate_rows
    if len(rows) != 97:
        errors.append("adjudication worksheet population not fully covered")
    accepted = sum(x["disposition"] == "ACCEPT" for x in rows)
    revised = sum(x["disposition"] == "REVISE" for x in rows)
    env = {
        "github_actions": os.environ.get("GITHUB_ACTIONS") == "true",
        "runner_os": os.environ.get("RUNNER_OS"), "runner_name": os.environ.get("RUNNER_NAME"),
        "repository": os.environ.get("GITHUB_REPOSITORY"), "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "job": os.environ.get("GITHUB_JOB"),
        "commit": os.environ.get("GITHUB_SHA"), "ref": os.environ.get("GITHUB_REF"),
        "python": sys.version, "platform": platform.platform(),
    }
    if not env["github_actions"] or env["runner_os"] != "Windows":
        errors.append("review did not execute on the expected isolated Windows Actions runner")
    report = {
        "schema": "sharnou-rea61b3-b3-0-re-c2-independent-review/1",
        "disposition": "ACCEPT" if not errors and accepted == 97 and revised == 0 else "REVISE",
        "scope": "C2 case/oracle and E4-C artifact evidence only; no production/native SHNP1 qualification",
        "process_separation": {
            "execution_model": "fresh GitHub-hosted Windows 2022 runner process",
            "workspace": "ephemeral checkout, separate from C1 authoring/replay workspace",
            "runner_provenance": env,
            "review_implementation": "new standard-library-only parser/evaluator/PE parser; does not import primary oracle, C1 verifier or prior assistant reconstruction",
        },
        "inputs": inputs,
        "pins": {"engine_source": ENGINE_SOURCE, "compiler_commit": COMPILER_COMMIT,
                 "e4c_artifact_id": E4_ARTIFACT_ID, "e4c_artifact_sha256": E4_ARTIFACT_SHA,
                 "e4c_dll_sha256": E4_DLL_SHA, "e4c_source_sha256": E4_SOURCE_SHA},
        "e4c_reproduction": e4c,
        "case_accounting": {"core": len(core_rows), "candidate": len(candidate_rows),
                            "total": len(rows), "accepted": accepted, "revised": revised,
                            "deferred": 0, "excluded": 0,
                            "core_ids_unique": len(core_ids) == 69,
                            "candidate_ids_unique": len(candidate_ids) == 28,
                            "overlap": len(core_ids.intersection(candidate_ids))},
        "review_method": {
            "request": "reconstruct canonical core requests from source/macro records; preserve malformed literals; independently concatenate B3RE hex and repeat-byte segments",
            "response": "checked-range envelope parser, macro admission, byte-oriented conditional evaluator, projection, capacity handling and SHP1 serializer",
            "candidate_semantics": "evaluate each of the 28 cases, including inactive malformed #error, [0-9]+ leading-zero decimals, checked integer bounds, LF-only lines, CR whitespace and TAB byte columns",
            "product": "fresh Actions artifact download; outer ZIP digest; nine inner manifest rows; source hash/Git blob; compiler and Engine commit resolution; PE32+ export/import/unwind parse",
            "runtime_boundary": "E4-C is B.2 Lexer-only; no SHNP1 runtime result is inferred",
            "reproducible_command": "python .github/reviewers/rea61b3_b3_0_c2.py --root . --output review-output",
        },
        "cases": rows,
        "discrepancy_ledger": errors,
        "limitations": [
            "This is an independent automated reviewer process on a fresh hosted runner, not a claim of an independent human reviewer.",
            "No native SHNP1 implementation is present in the accepted E4-C DLL; SHNP1 results remain protocol-derived expectations.",
            "No Sharnou compiler invocation or native DLL call is performed."
        ],
    }
    (out / "c2-independent-review-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "c2-discrepancy-ledger.json").write_text(json.dumps({
        "schema": "sharnou-c2-discrepancy-ledger/1", "count": len(errors), "items": errors
    }, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"disposition": report["disposition"], "core": len(core_rows),
                      "candidate": len(candidate_rows), "accepted": accepted,
                      "revised": revised, "discrepancies": len(errors),
                      "e4c_manifest_passed": e4c.get("manifest", {}).get("passed"),
                      "e4c_pe_result": e4c.get("pe_audit", {}).get("result")}, indent=2))
    return 0 if report["disposition"] == "ACCEPT" else 2

if __name__ == "__main__":
    sys.exit(main())
