# REA6.1B.2-E3.5 — Production Token Serialization and E1 Response-Envelope Integration

**Milestone:** DG-0.2C.1-REA6.1B.2-E3.5  
**Disposition:** READY FOR IMPLEMENTATION — NOT IMPLEMENTED, NOT EXECUTED, NOT ACCEPTED.  
**Predecessor:** E3.4 ACCEPT, including the exact-head B/C/D aggregate audit.  
**Implementation rule:** E3.5 is the sole next authorized E3 substage. No E3.5 source, native output or qualification is inferred from this specification or its derived golden corpus.

## 1. Purpose

E3.1 through E3.4 established and qualified the bounded byte scanner behavior in internal evidence-event form. E1 separately froze the production native response-envelope v1 contract. E3.5 is the integration boundary that joins those accepted scanner stages to the actual production wire format:

1. the exact B.2 24-byte token-record layout;
2. the frozen E1 36-byte response header;
3. the E1 transport return codes and diagnostic mapping;
4. full-response size preflight and the two-pass commit protocol;
5. the single public native export with the existing two-counted-String/four-slot Win64 ABI.

E3.5 does not add lexical syntax or change the accepted scanner semantics. It must project the accepted scanner event stream into the frozen B.2 token vocabulary and E1 transport envelope without changing the original input bytes, lexical spans, line/column positions, diagnostic selection or diagnostic spans.

## 2. Frozen prerequisites and evidence identities

### E3.4 accepted boundary

The accepted E3.4 aggregate workflow is run 48154964389 on D audit source head 5eed994db4438884a4b8e33f05e2f1f0539fc526. Both workflow jobs passed: the exact-head aggregate audit and the separate downloaded-package qualification.

- D Actions artifact ID: 16212461451.
- D outer artifact SHA-256: 1f88958c056bdc29eb47815363be720faf97a16a30f26b282630b3f800636bec.
- D inner review ZIP SHA-256: fe22ce3374b2920c41ff1e409c0877845d702aa550928f8b26bb06105dba61c2.
- D report: 192/192 checks, zero failures.
- Pairwise primary/independent native replay: 162 rows, zero mismatches; 324 total invocations.
- E3.4 inputs: 81 named cases, 80 unique raw byte sequences, nine registered event migrations; unchanged E3.2/E3.3/E3.4 goldens 19/20/33.
- Compiler regressions: 93/93 in both execution lanes.
- Native E3.4 DLL: SharnouRea61B2E34PunctuationOperatorsDirectives.dll, 27,136 bytes, SHA-256 d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739.

The E3.4 evidence-only event ABI is not the production token ABI. It uses six u32 fields in this order: event_kind, source_byte_offset, source_byte_length, line, column, diagnostic_id. E3.5 must not copy the diagnostic_id field into the production flags field or publish evidence-event kind values as production token IDs.

### Frozen E1 contract

- Specification: docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md, blob 4ade25b5eb85c73da2054852eb9e110bdb67b305.
- Machine-readable contract: tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json, blob 757bcec391ad4409bad00b2b11bb3bd1aec3bc92.
- E1 is ACCEPTED / FROZEN. E3.5 may consume it but must not revise its fields, magic, status semantics, return values, limits, precedence or golden vectors.
- Accepted Compiler pin: Sharnou/Sharnou-Compiler at 2ab1ff8b90d4329e3b784ea023d3b3f8179e4794.

### Frozen production token contract

- B.2 specification: docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md, blob 9dda2201278926827ca2eb70adc452b47baa0b13.
- B.2 machine-readable contract: tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json, blob f337576204d06726cddb3a6cef5f7a3b48c770b2.
- The accepted E3.2, E3.3 and E3.4 event corpora are immutable. Their exact blob pins are recorded in the E3.5 production projection corpus.

### E3.5 derived projection corpus

Frozen derived goldens:
tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json, blob df8936c9ac6c9cff0d479753247c07bc4154202c.

The corpus has 81 named rows and 80 unique raw inputs. It is derived from the accepted E3.2/E3.3/E3.4 event corpora, the accepted nine-transition overlay register, the production token map below and the frozen E1 envelope contract. It is test data only; it does not constitute E3.5 source implementation or runtime evidence.

The exact E3.5 implementation starting Engine head is pinned in the E3.5 tracking issue to the commit containing this specification and the derived projection corpus. It must not be inferred from an unpinned working tree.

## 3. Public native ABI and export boundary

The one public export must be exactly:

    int32 Lexer(String input_source, String output_response)

The two counted String parameters consume all four Win64 integer argument slots, in this order:

1. input source pointer;
2. input source byte length;
3. caller-owned response pointer;
4. output response byte capacity.

There are no additional arguments. Input is a counted byte span, never NUL-terminated. The input pointer is borrowed for the call only and must never be retained. The caller-owned output span must never be retained. Source bytes must remain unchanged for the complete call.

A zero-length input is valid only with a non-null source pointer. It succeeds with exactly one EOF record at offset 0, line 1, column 1.

The emitted artifact must be an actual AMD64 PE32+ DLL. The public export set must contain exactly one executable-backed, non-forwarded export named Lexer. Normal import, delay-import and CLR import directories must be absent. The independent PE audit must parse the actual downloaded DLL, not rely only on sidecar declarations. All emitted AMD64 runtime-function and unwind records must be decoded and bound to actual PE bytes.

## 4. Production 24-byte token record

Every production token record is exactly 24 bytes: six consecutive unsigned 32-bit little-endian fields, in this order:

| Offset | Field | Required value |
|---:|---|---|
| 0 | kind | Frozen B.2 token kind ID |
| 4 | flags | Exactly zero |
| 8 | source_byte_offset | Zero-based source byte offset |
| 12 | source_byte_length | Exact byte length |
| 16 | line | One-based logical line |
| 20 | column | One-based byte column |

Records are source ordered, non-overlapping and unpadded. No NUL terminator, alignment padding, private event field or trailing bytes are permitted. Exactly one EOF record appears at the end of a successful stream. EOF uses kind 0, zero byte length, offset equal to the exact counted source length, and the one-based position immediately after the last consumed byte.

The production token digest is SHA-256 over the concatenated 24-byte records including EOF. It excludes the 36-byte header.

### 4.1 Exact event-to-token projection

The mapping is fixed. No implementation may publish intermediate event IDs directly.

| E3 event kind | Internal event | Production outcome |
|---:|---|---|
| 1 | Identifier | Token kind 1 Identifier |
| 2 | WhitespaceRun | Omit; no token record |
| 3 | LineComment | Omit; no token record |
| 4 | BlockComment | Omit; no token record |
| 5 | EOF | Token kind 0 EOF |
| 6 | OutOfScopeStop | Forbidden after E3.4 acceptance and its nine overlays |
| 7 | Diagnostic | Emit E1 status 1 header only; zero token records |
| 8 | DecimalInteger | Token kind 2 DecimalInteger |
| 9 | DecimalFloat | Token kind 3 DecimalFloat |
| 10 | LeftParen | Token kind 4 |
| 11 | RightParen | Token kind 5 |
| 12 | LeftBrace | Token kind 6 |
| 13 | RightBrace | Token kind 7 |
| 14 | LeftBracket | Token kind 8 |
| 15 | RightBracket | Token kind 9 |
| 16 | Comma | Token kind 10 |
| 17 | Colon | Token kind 11 |
| 18 | Semicolon | Token kind 12 |
| 19 | Dot | Token kind 13 |
| 20 | Assign | Token kind 14 |
| 21 | MultiplyAssign | Token kind 15 |
| 22 | Multiply | Token kind 16 |
| 23 | Greater | Token kind 17 |
| 24 | Minus | Token kind 18 |
| 25 | UnsupportedOperator | Token kind 19 |
| 26 | PreprocessorHash | Token kind 20 |
| 27 | PreprocessorDirective | Token kind 21 |
| 28 | PreprocessorBody | Token kind 22 |

The token kind IDs and names above must also match the immutable B.2 contract JSON. Flags remain zero for all 23 token kinds. There are no keyword-specific records and no string-literal token.

### 4.2 Diagnostic ID translation

E3 event diagnostic IDs and E1 header diagnostic kinds deliberately use different numeric order for some diagnostics. The mapping is mandatory:

| E3 event diagnostic_id | Diagnostic | E1 header diagnostic_kind |
|---:|---|---:|
| 1 | SHN_LEX_INVALID_CHARACTER | 1 |
| 2 | SHN_LEX_NON_ASCII_SOURCE | 4 |
| 3 | SHN_LEX_UNTERMINATED_COMMENT | 3 |
| 4 | SHN_LEX_INVALID_NUMBER | 2 |

A diagnostic response contains no token records, token_count zero, and preserves the exact first diagnostic byte offset, length, line and column. The status-1 header diagnostic_kind uses the E1 value in the right-hand column, not the E3 event diagnostic_id.

Whitespace and comments do not become tokens. A diagnostic after any prior scanned token still produces status 1 with zero records; no partial token prefix is exposed.

## 5. Frozen 36-byte E1 response header

The header is nine consecutive u32 little-endian fields, exactly 36 bytes. Magic is 0x314C4853, serialized as ASCII SHL1.

| Offset | Field | Required semantics |
|---:|---|---|
| 0 | magic | 0x314C4853 |
| 4 | header_size_bytes | Exactly 36 |
| 8 | status | 0 success; 1 lexical diagnostic; 2 resource/capacity failure |
| 12 | token_count | Exact 24-byte record count; exactly one EOF on success; zero on status 1 or 2 |
| 16 | diagnostic_kind | 0 none; 1 invalid character; 2 invalid number; 3 unterminated comment; 4 non-ASCII source |
| 20 | diagnostic_byte_offset | Zero-based; zero without diagnostic |
| 24 | diagnostic_byte_length | Exact diagnostic byte length; zero without diagnostic |
| 28 | diagnostic_line | One-based; zero without diagnostic |
| 32 | diagnostic_column | One-based byte column; zero without diagnostic |

The header magic, version, fields, status meanings, diagnostic mappings and four frozen E1 golden headers are immutable. A protocol change requires a separate contract version, not a local E3.5 reinterpretation.

## 6. Transport return values and validation precedence

| Return | Meaning | Output guarantee |
|---:|---|---|
| 0 | Complete response committed; inspect header.status | A complete status-0, status-1 or status-2 response exists |
| -1 | Input or output pointer is null | No output writes |
| -2 | Non-null output capacity is below 36 bytes | No output writes |
| -3 | Unexpected bounded write failure | Response is uncommitted; caller discards the entire span |

The order is frozen:

1. Validate both pointers. If either is null, return -1 without writing, even when output capacity is also below 36.
2. Validate output capacity. If less than 36, return -2 without reading source and without writing.
3. Check source byte length. More than 1,048,576 bytes produces status 2 with an all-zero diagnostic section and no records.
4. Run read-only lexical pass 1 and select the first lexical diagnostic, if any.
5. A lexical diagnostic produces status 1, token_count zero, no token records, and the exact E1 diagnostic mapping/span.
6. Enforce the 100,000-record ceiling including EOF and checked response-length arithmetic. A limit or arithmetic failure produces status 2, token_count zero, no records and zero diagnostic fields.
7. If the complete success response will not fit but at least the 36-byte header fits, produce status 2 only. Do not write a partial record or status-0 header.
8. For success, rescan immutable source, write every token record, then write the status-0 header last as the commit record.
9. If a bounded store unexpectedly fails, return -3. The caller discards the entire output span and must not inspect it as a response.

Transport return 0 does not by itself mean lexical success. The host may consume token records only when the transport return is zero and header.status is zero.

## 7. Two-pass production serializer

Pass 1 is read-only and must process the complete counted source to determine the first lexical diagnostic or exact successful token count. It must not write any response byte. It must validate the accepted source bytes and reuse the exact E3.1-E3.4 scanner rules.

Preflight must check:
- source length <= 1,048,576 bytes;
- token count including EOF <= 100,000;
- checked token_count * 24;
- checked 36 + token_count * 24;
- response length <= 4,194,304 bytes;
- full output capacity before beginning any record write.

Pass 2 must re-scan the same immutable source, apply the fixed event-to-token projection, omit whitespace/comments, and write exactly the preflighted records. The completed success header is written last. A mismatch between the pass-1 count and pass-2 count is an implementation failure and cannot be committed as success.

No partial token stream is valid on lexical, resource, capacity or unexpected write failure.

## 8. Resource limits and exact boundary cases

| Limit | Frozen value |
|---|---:|
| Maximum source bytes | 1,048,576 |
| Maximum token records including EOF | 100,000 |
| Token record bytes | 24 |
| Maximum token record payload | 2,400,000 |
| Maximum response payload | 4,194,304 |
| Header bytes | 36 |

E3.5 must qualify both sides of the boundaries:
- source exactly 1 MiB: accepted as input when lexically valid and within token limit;
- source 1 MiB + 1: status 2 before lexical scanning;
- exactly 100,000 records including EOF: permitted;
- 100,001 records including EOF: status 2;
- output capacity 35 and 36;
- exact success response capacity and one byte less;
- diagnostic response capacity 36 and 35;
- null input and null output independently, plus both null;
- null pointer plus undersized output capacity to prove -1 precedence;
- zero-length non-null input;
- source immutability and output guard/tail preservation.

The 100,000-record success test and 100,001-record resource test must be constructed within the 1 MiB source limit. The runner must calculate expected record counts from the actual generated source, not trust a test label.

The 4 MiB response ceiling remains independently checked with overflow-safe arithmetic even though the 100,000-record ceiling currently keeps the maximum valid response below that ceiling.

## 9. Frozen E3.5 projected lexical corpus

The frozen projection JSON contains all 81 accepted E3 case identities:
- 24 E3.2 rows;
- 24 E3.3 rows;
- 33 E3.4 rows;
- 80 unique raw byte sequences, retaining both named rows for the repeated 0x2E input.

It applies the accepted E3.4 nine-transition overlay register before production projection: one previously accepted E3.2-to-E3.3 numeric transition, four E3.2-to-E3.4 transitions and four E3.3-to-E3.4 transitions. The preserved event-golden counts remain 19/20/33.

For each row the projection file freezes raw bytes, status, token count, exact header bytes, exact concatenated token-record bytes, record SHA-256, full response length and response SHA-256. Diagnostic rows freeze only the status-1 header and have zero record bytes.

Each of the 81 rows executes two modes:
- Exact response capacity: success rows must return a complete status-0 response; diagnostic rows must return a complete status-1 36-byte response.
- One-byte-short mode: success rows use full response length minus one and must return 0 with status 2 and header only; diagnostic rows use capacity 35 and must return -2 with every output byte unchanged.

This produces 162 primary native invocations and 162 independent downloaded-DLL replays. All allocations must be fresh and mutually disjoint within each execution lane; every source and output pointer must exceed 4 GiB. The runner must verify input immutability, guard sentinels, full-record preflight and untouched output tail for every applicable row.

The projection corpus is a derived frozen oracle, not permission to rewrite the underlying E3.2/E3.3/E3.4 inputs. Each reviewer must independently validate the source corpus blobs and recompute the event-to-token projection from original event records plus the nine accepted overlays. A reviewer must not accept primary-generated token bytes or response hashes as its expected values.

## 10. Primary implementation and qualification — E3.5-A

The primary implementation must add, without altering accepted E3.2/E3.3/E3.4 source fixtures or their corpora:

- native source fixture: tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Lexer-Response.sharnou;
- primary Windows runner: tests/rea6-1b2/e3-5/Run-Rea61B2E35ProductionResponse.ps1;
- primary qualification workflow: .github/workflows/dg-0-2c1-rea6-1b2-e3-5-production-response.yml.

The runner must pin the exact E3.5 starting Engine head and accepted Compiler commit; revalidate the E1 JSON, E1 document, B.2 contract, E3.2/E3.3/E3.4 corpus blobs and projection-corpus blob; rerun inherited Compiler regressions 93/93; compile the actual Sharnou fixture; inspect the emitted DLL; invoke the public Lexer export natively; and package a closed SHA-256/byte-size manifest.

E3.5-A primary acceptance requires:
1. the exact one-export Lexer(String,String) ABI and four Win64 argument slots;
2. the exact E1 header and B.2 production token bytes;
3. all 81 projected rows in exact and one-byte-short modes;
4. all four frozen E1 header goldens;
5. all null-pointer, header-capacity, source-length, token-count and checked-length boundary tests;
6. source immutability, output guard/tail checks, fresh mutually disjoint >4-GiB pointers;
7. exact 93/93 inherited Compiler regressions;
8. actual AMD64 PE32+ export/import/unwind inspection;
9. a closed manifest with every payload hash and byte size verified.

A source-only, compile-only, event-only, primary-only, host-emulated or uninspected-artifact result is not acceptance.

## 11. Independent downloaded-package qualification — E3.5-B

The independent reviewer must run on a separate Windows Server 2022 AMD64 job. It must download the exact immutable E3.5-A artifact by workflow run and artifact ID, not use a shared build directory.

Reviewer assets:
- tests/rea6-1b2/e3-5/Inspect-Rea61B2E35DownloadedPackage.ps1;
- a separate E3.5-B workflow job or workflow with independent permissions and download path.

The reviewer must:
1. verify outer and nested ZIP CRCs, names, normalized paths, closed manifest rows, SHA-256 and byte sizes;
2. independently confirm the E3.5 source head, accepted Compiler pin and all frozen document/corpus blobs;
3. independently reconstruct all nine event overlays and all 81 production token/response goldens from source corpora;
4. independently parse the downloaded DLL PE headers, export table, normal/delay/CLR import directories, .pdata, .xdata and all actual UNWIND_INFO bytes;
5. load the downloaded DLL and replay the 162-call exact/short projection matrix against that downloaded binary;
6. independently execute the E1 transport/null/limit boundary matrix;
7. compare every return value, header byte, token record byte, token digest, response length, pointer, sentinel, input-preservation and output-tail result against independently reconstructed expectations.

The reviewer must record zero unexplained primary/reviewer mismatches. Any mismatch, missing member, stale artifact, source-pin change, incomplete replay or failed independent check is REVISE/DEFER.

## 12. E3.5-C exact-head aggregate acceptance

E3.5-C is the final subgate. It must download and independently inspect the immutable E3.5-A and E3.5-B artifacts, verify that both refer to the same E3.5 candidate source head and Compiler pin, reconcile all 81 named rows and the 162 case/mode pairs, reconcile all transport-boundary tests, compare PE/unwind facts, and verify both closed package manifests.

Only E3.5-C may set e3_5_accepted=true and authorize E3 aggregate qualification. A green workflow label, primary report flag, owner declaration or artifact filename is not acceptance evidence.

E3.5 must remain NOT ACCEPTED until E3.5-A, E3.5-B and E3.5-C all pass against exact immutable outputs with zero unexplained mismatches and the final downloaded aggregate package is independently inspected.

## 13. Explicit exclusions

E3.5 does not implement:
- preprocessor execution, include resolution, macro expansion, conditional evaluation or directive validation;
- grammar parsing, parser/AST, semantic analysis, type checking or typed IR;
- DXBC, SM5, D3D11, rendering or final Engine executable import-table qualification;
- token kinds beyond frozen B.2 IDs 0–22;
- any changes to E1 envelope v1, the 22-vector B.2 lexical corpus, the 26 parser corpus, or the accepted REA6.1 source fixtures.

No arrays, general heap, recursion, bitwise operations, shifts, new Compiler language feature, external compiler, assembler, linker, SDK, C++ wrapper or third-party toolchain may be introduced into the Sharnou-native implementation to make the milestone pass. Keep SharnouRbxAbi.dll byte-for-byte unchanged. Do not delegate to D3DCompiler_47.dll or another platform compiler.

No PR, merge, release or default-branch promotion is authorized.

## 14. Downstream milestone boundaries

- E3.5 is the sole next authorized E3 substage after E3.4 ACCEPT.
- E3 aggregate remains NOT ACCEPTED until E3.5-C passes and all five E3 substages are qualified.
- E4 integrated 22-vector lexer qualification remains blocked until E3 aggregate ACCEPT.
- B.3–B.6 and REA6.2 remain downstream-blocked.
- E3.5 acceptance does not by itself accept the integrated B.2 lexer, the 22 lexical vectors, the parser corpus, the graphics compiler or the final Sharnou Engine executable.
