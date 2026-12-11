/*
 * B3-0-RE-C1 canonical exact-byte corpus verifier.
 * Portable ECMAScript: no Node APIs, package dependencies, or native DLL access.
 * Call verifyB3RECorpus(parsedCorpus, parsedCoreOracle).
 */
function verifyB3RECorpus(corpus, core) {
    "use strict";

    const RESULT_CODES = Object.freeze({
        SHP_SUCCESS: 0,
        SHP_RESOURCE_OR_CAPACITY: 1,
        SHP_INVALID_REQUEST: 2,
        SHN_PP_UNSUPPORTED_DIRECTIVE: 4097,
        SHN_PP_CONDITIONAL_STRUCTURE: 4098,
        SHN_PP_MACRO_TABLE: 4099,
        SHN_PP_ERROR_DIRECTIVE: 4100,
        SHN_LEX_INVALID_CHARACTER: 8193,
        SHN_LEX_NON_ASCII_SOURCE: 8196
    });

    function fromHex(hex) {
        if (typeof hex !== "string" || (hex.length % 2) !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
            throw new Error("Malformed hex byte string.");
        }
        const bytes = new Uint8Array(hex.length / 2);
        for (let i = 0; i < bytes.length; i++) {
            bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    function toHex(bytes) {
        return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    }

    function ascii(bytes) {
        return Array.from(bytes, b => String.fromCharCode(b)).join("");
    }

    function u32(bytes, offset) {
        if (offset < 0 || offset + 4 > bytes.length) throw new Error("u32 read outside byte array.");
        return (bytes[offset] |
            (bytes[offset + 1] << 8) |
            (bytes[offset + 2] << 16) |
            (bytes[offset + 3] << 24)) >>> 0;
    }

    function sha256(bytes) {
        const K = [
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        ];
        const rotr = (x, n) => (x >>> n) | (x << (32 - n));
        const byteLength = bytes.length;
        const bitLength = byteLength * 8;
        const paddedLength = Math.ceil((byteLength + 9) / 64) * 64;
        const padded = new Uint8Array(paddedLength);
        padded.set(bytes);
        padded[byteLength] = 0x80;
        const view = new DataView(padded.buffer);
        view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000), false);
        view.setUint32(paddedLength - 4, bitLength >>> 0, false);

        let H = [
            0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
        ];
        const W = new Uint32Array(64);
        for (let block = 0; block < paddedLength; block += 64) {
            for (let i = 0; i < 16; i++) W[i] = view.getUint32(block + i * 4, false);
            for (let i = 16; i < 64; i++) {
                const x = W[i - 15], y = W[i - 2];
                const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
                const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
                W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
            }
            let [a,b,c,d,e,f,g,h] = H;
            for (let i = 0; i < 64; i++) {
                const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const ch = (e & f) ^ (~e & g);
                const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
                const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) >>> 0;
                h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
            }
            H = H.map((v, i) => (v + [a,b,c,d,e,f,g,h][i]) >>> 0);
        }
        return H.map(x => x.toString(16).padStart(8, "0")).join("");
    }

    function expandEncoding(encoding) {
        if (encoding.kind === "hex") return fromHex(encoding.hex);
        if (encoding.kind !== "segments" || !Array.isArray(encoding.segments)) {
            throw new Error("Unsupported request byte encoding.");
        }
        const chunks = [];
        let length = 0;
        for (const segment of encoding.segments) {
            let part;
            if (segment.kind === "hex") {
                part = fromHex(segment.hex);
            } else if (segment.kind === "repeat_byte") {
                if (!Number.isSafeInteger(segment.count) || segment.count < 0 ||
                    !/^[0-9a-f]{2}$/i.test(segment.byte_hex)) {
                    throw new Error("Invalid repeat-byte segment.");
                }
                part = new Uint8Array(segment.count);
                part.fill(Number.parseInt(segment.byte_hex, 16));
            } else {
                throw new Error("Unsupported segment kind: " + segment.kind);
            }
            length += part.length;
            if (!Number.isSafeInteger(length)) throw new Error("Expanded request length overflow.");
            chunks.push(part);
        }
        const result = new Uint8Array(length);
        let offset = 0;
        for (const chunk of chunks) {
            result.set(chunk, offset);
            offset += chunk.length;
        }
        return result;
    }

    function analyzeRequest(bytes) {
        const bodyBytes = bytes.length - 1;
        const invalid = reason => ({ classification: "INVALID_REQUEST", reason, body_bytes: bodyBytes, header: null, macro_records: [] });
        if (bodyBytes > 1100000) {
            return { classification: "RESOURCE_LIMIT", reason: "body ceiling", body_bytes: bodyBytes, header: null, macro_records: [] };
        }
        if (bodyBytes < 64 || bytes.length < 65) return invalid("short body");

        const h = {
            magic: ascii(bytes.slice(1, 5)),
            header_bytes: u32(bytes, 5),
            abi_version: u32(bytes, 9),
            flags: u32(bytes, 13),
            request_bytes: u32(bytes, 17),
            source_offset: u32(bytes, 21),
            source_bytes: u32(bytes, 25),
            macro_table_offset: u32(bytes, 29),
            macro_count: u32(bytes, 33),
            macro_entry_bytes: u32(bytes, 37),
            reserved: Array.from({ length: 6 }, (_, i) => u32(bytes, 41 + i * 4))
        };
        const headerFaults = [];
        if (h.magic !== "SHNP") headerFaults.push("magic");
        if (h.header_bytes !== 64) headerFaults.push("HeaderBytes");
        if (h.abi_version !== 0x00010000) headerFaults.push("AbiVersion");
        if (h.flags !== 0) headerFaults.push("Flags");
        if (h.request_bytes !== bodyBytes) headerFaults.push("RequestBytes");
        if (h.reserved.some(value => value !== 0)) headerFaults.push("reserved");
        if (h.source_offset > bodyBytes) headerFaults.push("SourceOffset range");
        if (headerFaults.length) return { ...invalid(headerFaults.join(",")), header: h };

        if (h.macro_count > 32 || h.source_bytes > 1048576) {
            return { classification: "RESOURCE_LIMIT", reason: "structural maximum", body_bytes: bodyBytes, header: h, macro_records: [] };
        }

        const faults = [];
        if (h.macro_count === 0) {
            if (h.macro_table_offset !== 0 || h.macro_entry_bytes !== 0 || h.source_offset !== 64) {
                faults.push("empty table offsets/stride");
            }
        } else if (h.macro_table_offset !== 64 || h.macro_entry_bytes !== 16 ||
                   h.source_offset !== 64 + h.macro_count * 16) {
            faults.push("table canonical offset/stride");
        }

        const tableBytes = h.macro_count * h.macro_entry_bytes;
        const tableEnd = h.macro_table_offset + tableBytes;
        const sourceEnd = h.source_offset + h.source_bytes;
        if (!Number.isSafeInteger(tableEnd) || tableEnd > 0xffffffff || tableEnd > bodyBytes) faults.push("table range");
        if (!Number.isSafeInteger(sourceEnd) || sourceEnd > 0xffffffff || sourceEnd > bodyBytes) faults.push("source range");

        const records = [];
        if (!faults.length) {
            let cursor = sourceEnd;
            for (let index = 0; index < h.macro_count; index++) {
                const at = 1 + h.macro_table_offset + index * 16;
                const record = {
                    name_offset: u32(bytes, at),
                    name_bytes: u32(bytes, at + 4),
                    definition_offset: u32(bytes, at + 8),
                    definition_bytes: u32(bytes, at + 12)
                };
                const nameEnd = record.name_offset + record.name_bytes;
                const definitionEnd = record.definition_offset + record.definition_bytes;
                if (!Number.isSafeInteger(nameEnd) || !Number.isSafeInteger(definitionEnd) ||
                    nameEnd > 0xffffffff || definitionEnd > 0xffffffff ||
                    nameEnd > bodyBytes || definitionEnd > bodyBytes ||
                    nameEnd < record.name_offset || definitionEnd < record.definition_offset) {
                    faults.push("record span");
                    break;
                }
                if (record.name_offset !== cursor || record.definition_offset !== nameEnd) {
                    faults.push("record canonical cursor");
                    break;
                }
                cursor = definitionEnd;
                records.push(record);
            }
            if (!faults.length && cursor !== bodyBytes) faults.push("trailing/unreferenced bytes");
        }
        return {
            classification: faults.length ? "INVALID_REQUEST" : "VALID_CANONICAL",
            reason: faults.join(","),
            body_bytes: bodyBytes,
            header: h,
            macro_records: records
        };
    }

    if (!corpus || corpus.schema !== "sharnou-rea61b3-b3-0-b3re-exact-byte-corpus/1") {
        throw new Error("Unexpected B3RE corpus schema.");
    }
    if (!core || core.vector_count !== 69 || !Array.isArray(core.vectors) || core.vectors.length !== 69) {
        throw new Error("Existing tagged core must contain exactly 69 vectors.");
    }
    if (!Array.isArray(corpus.cases) || corpus.cases.length !== 28) {
        throw new Error("B3RE candidate corpus must contain exactly 28 cases.");
    }
    const shaSelfTest = sha256(new Uint8Array([0x61, 0x62, 0x63]));
    if (shaSelfTest !== "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        throw new Error("SHA-256 implementation self-test failed.");
    }

    const coreIds = new Set();
    for (const vector of core.vectors) {
        if (coreIds.has(vector.id)) throw new Error("Duplicate core ID: " + vector.id);
        coreIds.add(vector.id);
    }
    const candidateIds = new Set();
    const resultRows = [];
    const layoutCounts = { INVALID_REQUEST: 0, VALID_CANONICAL: 0, RESOURCE_LIMIT: 0 };

    for (const item of corpus.cases) {
        if (candidateIds.has(item.id)) throw new Error("Duplicate B3RE ID: " + item.id);
        candidateIds.add(item.id);
        if (coreIds.has(item.id)) throw new Error("B3RE/core ID collision: " + item.id);
        if (item.disposition !== "CANDIDATE_RETAINED_PENDING_C2" || item.freeze_eligible !== false) {
            throw new Error("Candidate was incorrectly marked frozen/accepted: " + item.id);
        }
        const req = expandEncoding(item.request.encoding);
        const rsp = fromHex(item.expected.response.hex);
        const requestHash = sha256(req);
        const responseHash = sha256(rsp);
        if (req.length !== item.request.outer_bytes || requestHash !== item.request.sha256) {
            throw new Error("Request length/hash mismatch: " + item.id);
        }
        if (rsp.length !== item.expected.response.bytes || responseHash !== item.expected.response.sha256) {
            throw new Error("Response length/hash mismatch: " + item.id);
        }
        if (req.length < 65 || req[0] !== 0 || ascii(req.slice(1, 5)) !== "SHNP") {
            throw new Error("Invalid SHNP discriminator/magic: " + item.id);
        }
        const requestBytes = u32(req, 17);
        if (requestBytes !== req.length - 1 || requestBytes !== item.request.body_request_bytes) {
            throw new Error("RequestBytes/outer-count mismatch: " + item.id);
        }
        const layout = analyzeRequest(req);
        if (layout.classification !== item.request.structure.classification ||
            layout.reason !== item.request.structure.reason ||
            layout.body_bytes !== item.request.structure.body_bytes ||
            JSON.stringify(layout.header) !== JSON.stringify(item.request.structure.header) ||
            JSON.stringify(layout.macro_records) !== JSON.stringify(item.request.structure.macro_records)) {
            throw new Error("Request structure manifest mismatch: " + item.id);
        }
        layoutCounts[layout.classification]++;

        if (rsp.length < 36 || ascii(rsp.slice(0, 4)) !== "SHP1" || u32(rsp, 4) !== 36) {
            throw new Error("Invalid SHP1 response header: " + item.id);
        }
        const actual = {
            code: u32(rsp, 8),
            diagnostic: {
                byte_offset: u32(rsp, 12),
                byte_length: u32(rsp, 16),
                line: u32(rsp, 20),
                column: u32(rsp, 24)
            },
            payload_bytes: u32(rsp, 28),
            required_bytes: u32(rsp, 32)
        };
        const expected = item.expected;
        if (!Object.prototype.hasOwnProperty.call(RESULT_CODES, expected.result) ||
            RESULT_CODES[expected.result] !== expected.result_code ||
            actual.code !== expected.result_code ||
            actual.diagnostic.byte_offset !== expected.diagnostic.byte_offset ||
            actual.diagnostic.byte_length !== expected.diagnostic.byte_length ||
            actual.diagnostic.line !== expected.diagnostic.line ||
            actual.diagnostic.column !== expected.diagnostic.column ||
            actual.payload_bytes !== expected.payload_bytes ||
            actual.required_bytes !== expected.required_bytes) {
            throw new Error("SHP1 decoded-field mismatch: " + item.id);
        }
        if (rsp.length !== 36 + actual.payload_bytes) throw new Error("SHP1 payload length mismatch: " + item.id);
        if (actual.code === RESULT_CODES.SHP_RESOURCE_OR_CAPACITY) {
            if (actual.required_bytes !== 0) throw new Error("Hard-limit response must have RequiredBytes=0: " + item.id);
        } else if (actual.required_bytes !== rsp.length) {
            throw new Error("RequiredBytes does not equal complete response length: " + item.id);
        }
        if (!Number.isSafeInteger(item.output_capacity) || item.output_capacity < rsp.length || item.output_capacity < 36) {
            throw new Error("Response capacity insufficient: " + item.id);
        }
        resultRows.push({
            id: item.id,
            request_bytes: req.length,
            request_sha256: requestHash,
            request_layout: layout.classification,
            response_bytes: rsp.length,
            response_sha256: responseHash,
            result: expected.result,
            status: "PASS"
        });
    }

    for (let n = 1; n <= 28; n++) {
        const expectedId = "B3RE-" + String(n).padStart(3, "0");
        if (!candidateIds.has(expectedId)) throw new Error("Missing candidate ID: " + expectedId);
    }
    if (candidateIds.size !== 28) throw new Error("Candidate population is not exactly 28.");
    const overlaps = Array.from(candidateIds).filter(id => coreIds.has(id));
    if (overlaps.length !== 0) throw new Error("Nonzero core/B3RE ID overlap.");

    const b3re026 = corpus.cases.find(item => item.id === "B3RE-026");
    if (!b3re026 || b3re026.expected.result !== "SHN_PP_CONDITIONAL_STRUCTURE" ||
        b3re026.disposition !== "CANDIDATE_RETAINED_PENDING_C2") {
        throw new Error("B3RE-026 disposition does not match the documented normative resolution.");
    }

    return {
        schema: "sharnou-rea61b3-b3-0-b3re-corpus-validation/1",
        disposition: "AUTHOR_SOURCE_REPLAY_PASS_PENDING_SEPARATE_C2_REVIEW",
        sha256_self_test: "PASS",
        core_case_count: coreIds.size,
        b3re_case_count: candidateIds.size,
        combined_proposed_candidate_count: coreIds.size + candidateIds.size,
        frozen_acceptance_count: null,
        core_id_overlap_count: overlaps.length,
        request_layout_counts: layoutCounts,
        request_hash_and_length_checks: "28/28 PASS",
        response_hash_and_length_checks: "28/28 PASS",
        request_body_count_and_layout_checks: "28/28 PASS",
        response_field_and_capacity_checks: "28/28 PASS",
        results: resultRows,
        limitations: "This verifier validates candidate fixture construction, byte integrity, structural request layout, SHP1 encoding, lengths, diagnostics and IDs. It does not prove candidate semantic expectations or execute a native SHNP1 implementation. A separate C2 reviewer must independently assess those items."
    };
}
