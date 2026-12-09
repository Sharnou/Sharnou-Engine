## Final superseding disposition — 2026-12-09

**E3.5-A ACCEPT · E3.5-B ACCEPT · E3.5-C ACCEPT · E3.5-D ACCEPT · E3.5 overall ACCEPTED.** This section supersedes the stale initial header below.

- D tested Engine head: `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8`; exact acceptance-record head after two documentation-only commits: `a65d6308f27fd5cf06a7bbd34fa812b4f8591458`.
- D Windows workflow: [48317961851](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48317961851); primary job `148352400777` SUCCESS; separate independent downloaded-package job `148352766818` SUCCESS.
- Native reconciliation: B 221 + C 221 = **442 calls**, **221 one-to-one pairs**, zero mismatches, zero duplicates, zero missing; all 81 projection outputs checked.
- Aggregate artifact `16292233294`; independent reviewer artifact `16292026930`. The separate reviewer downloaded the exact D artifact, reopened original B/C packages and independently recomputed the pairs. The 21-entry D manifest and separate 5-entry review manifest passed CRC, closed-path, SHA-256 and size checks.
- D aggregate inner SHA-256: `20e9180ff1e6cd9757a06e18a671ad63fa9f39eac13cf0778f6d56007b47be17`; D independent review ZIP SHA-256: `d877caf919a92f61baf26df559eabb950f4c432af65bfcaa02f9cc786cfbeedf`; downloaded acceptance JSON SHA-256: `88d2d80026753116c0704b3ff3ee461735ce99e88a5275da7ba12ae44f0e9def`.
- The accepted Compiler pin for E3.5 is `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; it incorporates the separately qualified additive `sh_string_is_null` capability. E3.1–E3.4 remain pinned to `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.
- E3.5 acceptance does not accept E3 aggregate, the integrated B.2 lexer, or E4. Current flags: `e3_5_accepted=true`, `e3_aggregate_accepted=false`, `b2_aggregate_accepted=false`, `e4_authorized=false`.

**Next sequential milestone:** E3 aggregate acceptance, READY FOR IMPLEMENTATION / NOT EXECUTED. It revalidates all five accepted E3 stage evidence sets and their exact ancestry/compiler pins; it performs no production rebuild or new native call. E4 remains blocked pending E3 aggregate ACCEPT and a separate E4 gate.

---

# REA6.1B.2-E3.5 — Production Token Serialization and Native Response-Envelope Integration

**Disposition:** E3.4 ACCEPT; E3.5-A ACCEPTED for compile/PE/source-shape only; E3.5-B READY FOR IMPLEMENTATION, NOT EXECUTED.  
**Parent program:** DG-0.2C.1 / REA6.1B.2 native byte lexer.  
**Sole next authorized E3.5 subgate:** E3.5-B primary 221-call native qualification.  
**Tracking issue:** [#29](https://github.com/Sharnou/Sharnou-Engine/issues/29). B: [#32](https://github.com/Sharnou/Sharnou-Engine/issues/32); C: [#33](https://github.com/Sharnou/Sharnou-Engine/issues/33); D: [#34](https://github.com/Sharnou/Sharnou-Engine/issues/34).  
**E3.5 scope:** production 24-byte B.2 token-record serialization, frozen E1 SHL1 response-envelope integration, and exact-head native qualification.  
**Exact accepted E3.4 starting Engine head for E3.5:** `5eed994db4438884a4b8e33f05e2f1f0539fc526`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

## 1. E3.4 requalification prerequisite — ACCEPT

Before opening E3.5, the exact accepted E3.4-D output was rechecked against the live repository and the downloaded artifact.

- E3.4-D workflow run [48154964389](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48154964389) completed **SUCCESS** at exact head `5eed994db4438884a4b8e33f05e2f1f0539fc526`.
- Both jobs passed: immutable B/C aggregate audit and separate downloaded D package qualification.
- Actions artifact ID: `16212461451`; outer artifact SHA-256: `1f88958c056bdc29eb47815363be720faf97a16a30f26b282630b3f800636bec`.
- Inner aggregate review ZIP SHA-256: `fe22ce3374b2920c41ff1e409c0877845d702aa550928f8b26bb06105dba61c2`.
- Independent local reinspection repeated outer/inner ZIP CRC checks, all 9 payload SHA-256/byte-size manifest rows and closed-set coverage. The 192 recorded aggregate checks were all PASS.
- E3.4 replay reconciliation remains 81 named cases, 80 unique raw inputs, 9 registered overlays, 324 total native calls (162 primary + 162 independent), zero pairwise mismatches, Compiler 93/93 in each lane, and 10 PE runtime-function/unwind records.
- E3.4-D retained the narrow stage boundary: integrated B.2 22-vector execution=false; B.2 aggregate accepted=false; E3 aggregate accepted=false; E4 authorized=false.

**E3.4 disposition after recheck: ACCEPT.** The accepted E3.4 starting head and frozen inputs are not changed by E3.5. No E3.4 implementation files, primary/reviewer packages or E1 contract artifacts may be silently rewritten as part of E3.5.

## 2. Purpose

E3.1–E3.4 qualified the native lexical scanner using evidence-only event records. E1 separately froze the production response envelope and its transport contract. E3.5 joins these already-qualified pieces:

1. Reuse the accepted E3.4 lexical semantics and source-byte ownership.
2. Project lexical events to the normative B.2 token-kind namespace.
3. Skip whitespace and comments rather than exposing them as production tokens.
4. Serialize every successful token as the exact six-u32, 24-byte B.2 record.
5. Return those records behind the frozen 36-byte SHL1 response header.
6. Return the first lexical diagnostic in the frozen header fields with no token records.
7. Enforce bounded input, token-count, response-size and output-capacity rules without exposing a partial successful token stream.
8. Execute the full frozen 22-vector B.2 corpus through the native export, then independently qualify the downloaded DLL.

The production result is an SHL1 response. It is not the E3.4 evidence event array, a raw event digest, a host-generated simulation, or a sidecar-only token stream.

## 3. Immutable inputs and exact pins

E3.5 must fail closed if any input identity differs.

| Input | Exact identity |
|---|---|
| E3.5 exact starting Engine head | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| E3.4-D accepted workflow | run `48154964389`; artifact `16212461451` |
| E3.4-D outer artifact SHA-256 | `1f88958c056bdc29eb47815363be720faf97a16a30f26b282630b3f800636bec` |
| E3.4-D inner package SHA-256 | `fe22ce3374b2920c41ff1e409c0877845d702aa550928f8b26bb06105dba61c2` |
| Compiler | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| B.2 lexer specification blob | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 machine-readable token contract blob | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 22-vector corpus blob | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| Frozen E1 response-envelope specification blob | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| Frozen E1 response-envelope JSON blob | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |
| E1 accepted validation run | `48032523273`; primary 59/59, independent reviewer 96/96 |
| E3.4 primary fixture source blob | `cc94978942cbfafafb12200e66ca13df3c3e8283` |
| E3.4 primary native DLL | 27,136 bytes; SHA-256 `d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739` |
| Derived E3.5 production-response golden corpus | `tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json`; 81 rows; blob `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| Original full-source fixture: engine_shader.hlsl | 603 bytes; SHA-256 `fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1` |
| Original full-source fixture: macro_probe.hlsl | 357 bytes; SHA-256 `4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f` |

E3.5 implementation may add its own new source, runner, reviewer and evidence files under `tests/rea6-1b2/e3-5/`. It must not edit the pinned B.2 contract/corpus, E1 envelope spec/JSON, accepted E3.1–E3.4 input corpora or the frozen E3.4 primary fixture to make a new test pass.

The exact E3.5 starting head remains `5eed994db4438884a4b8e33f05e2f1f0539fc526` even after the E3.5 specification and test matrix are committed as descendants.

## 4. Native ABI and transport — E1 is normative

The only public native call has the frozen two-counted-String signature:

`int32 Lexer(String input_source, String output_response)`

The two String values consume all four Win64 integer argument slots in this exact order:
1. input pointer;
2. input byte length;
3. output pointer;
4. output capacity.

No fifth argument, NUL terminator, retained pointer, caller-independent allocator or operating-system API is introduced. Input bytes are borrowed and immutable for the whole call. Output storage is caller-owned and bounded. Empty input uses a **non-null** input pointer with length zero. Both pointers must be non-null.

| Return | Meaning | Required write behavior |
|---:|---|---|
| 0 | A complete response was committed; host must inspect header.status. | Status 0, 1 or 2 is a valid complete response. |
| -1 | Input or output pointer is null. | No output byte may be written. |
| -2 | Output pointer is non-null but capacity is below 36 bytes. | No output byte may be written. |
| -3 | Unexpected bounded store failure. | No valid response is committed; caller discards the entire output span. |

Pointer validation precedes capacity validation. Null input or output wins over a small capacity. Only after pointer and minimum-header-capacity checks may the implementation read source bytes.

### 4.1 Exact SHL1 header

The header is exactly 36 bytes: nine consecutive u32 little-endian fields.

| Byte offset | Field | Required value/meaning |
|---:|---|---|
| 0 | magic | u32 `0x314C4853`; bytes `53 48 4C 31` = `SHL1` |
| 4 | header_size_bytes | 36 |
| 8 | status | 0 success; 1 lexical diagnostic; 2 resource/capacity failure |
| 12 | token_count | Number of 24-byte records including final EOF; zero on status 1 or 2 |
| 16 | diagnostic_kind | 0 none; 1 invalid character; 2 invalid number; 3 unterminated comment; 4 non-ASCII source |
| 20 | diagnostic_byte_offset | Zero-based offset; zero without a lexical diagnostic |
| 24 | diagnostic_byte_length | Diagnostic source-byte length; zero without a lexical diagnostic |
| 28 | diagnostic_line | One-based logical line; zero without a lexical diagnostic |
| 32 | diagnostic_column | One-based byte column; zero without a lexical diagnostic |

The header has no reserved padding or extra version field. A future wire-version change requires a new magic/version contract; do not modify SHL1.

### 4.2 Status semantics

**Status 0 — SUCCESS**
- All token records are present.
- token_count is at least one.
- Exactly one EOF is the final record.
- All diagnostic fields are zero.
- Exact response byte length is checked `36 + token_count * 24`.

**Status 1 — LEXICAL_DIAGNOSTIC**
- No token records; token_count is zero.
- Header reports the first lexical diagnostic in source order.
- Exact response length is 36 bytes.
- Diagnostic fields are nonzero/exact according to the frozen diagnostic span rules.

**Status 2 — RESOURCE_OR_CAPACITY_FAILURE**
- No token records; token_count is zero.
- All diagnostic fields are zero.
- Exact response length is 36 bytes.
- Causes: source exceeds 1 MiB; records including EOF exceed 100,000; checked size arithmetic/response bounds fail; or capacity is at least 36 but below the complete success-response size.
- No partial token records are permitted. No status-0 header may be committed.

If capacity is below 36, return -2 with no writes; do not attempt to emit status 2. If capacity is 36 or larger but below the complete successful response length, return 0 with a complete status-2 header and no record bytes.

### 4.3 Limits

| Limit | Frozen value |
|---|---:|
| Maximum source bytes | 1,048,576 |
| Maximum token records including EOF | 100,000 |
| Token record size | 24 bytes |
| Maximum token record payload | 2,400,000 bytes |
| Maximum response payload | 4,194,304 bytes |
| Header size | 36 bytes |

All additions and multiplications are checked before the output pass. Token-count includes EOF. Do not write records until the full response length is known and the caller's capacity can hold it.

## 5. Production token-record schema

Token records start at response offset 36. Each record is exactly six consecutive u32 little-endian fields, 24 bytes total:

`kind, flags, source_byte_offset, source_byte_length, line, column`

`flags` is always zero in version 1. Source offset is zero-based; line and byte-column are one-based. All source spans are raw byte ranges, monotonic and non-overlapping. Whitespace and comments are not records. Offsets still include their skipped source bytes. No record padding, digest field or trailing terminator is appended.

The normative B.2 token kinds are:

| B.2 ID | Token name |
|---:|---|
| 0 | EOF |
| 1 | Identifier |
| 2 | DecimalInteger |
| 3 | DecimalFloat |
| 4 | LeftParen |
| 5 | RightParen |
| 6 | LeftBrace |
| 7 | RightBrace |
| 8 | LeftBracket |
| 9 | RightBracket |
| 10 | Comma |
| 11 | Colon |
| 12 | Semicolon |
| 13 | Dot |
| 14 | Assign |
| 15 | MultiplyAssign |
| 16 | Multiply |
| 17 | Greater |
| 18 | Minus |
| 19 | UnsupportedOperator |
| 20 | PreprocessorHash |
| 21 | PreprocessorDirective |
| 22 | PreprocessorBody |

Exactly one EOF record is required on success: kind 0, flags 0, offset equal to the counted input length, length 0, and the E3.1 cursor's exact final one-based line/byte-column.

The token SHA-256 is computed over the concatenated 24-byte token records including EOF. The 36-byte response header is excluded. The digest is evidence/host-computed metadata; it is not added to the SHL1 header or token records.

## 6. Normative event-to-token projection

E3.4 evidence events and B.2 production tokens are different schemas even though both currently occupy 24 bytes. E3.5 must never copy an E3.4 evidence event as a production token.

The only accepted projection is:

| E3.4 evidence event | E3.5 production behavior |
|---|---|
| 1 Identifier | emit token kind 1 |
| 2 WhitespaceRun | skip; no token record |
| 3 LineComment | skip; no token record |
| 4 BlockComment | skip; no token record |
| 5 EOF | emit token kind 0 |
| 6 OutOfScopeStop | prohibited after the accepted E3.4 transition register; must not become a success token |
| 7 Diagnostic | emit status-1 header only; no token records |
| 8 DecimalInteger | emit token kind 2 |
| 9 DecimalFloat | emit token kind 3 |
| 10–28 | emit token kind = event_kind - 6, preserving the exact source span and position |

For event kind 7, interpret the symbolic diagnostic, not the E3.4 diagnostic integer as an SHL1 integer. The frozen remapping is:

| E3.4 event diagnostic ID | Symbolic diagnostic | SHL1 diagnostic_kind |
|---:|---|---:|
| 1 | SHN_LEX_INVALID_CHARACTER | 1 |
| 2 | SHN_LEX_NON_ASCII_SOURCE | 4 |
| 3 | SHN_LEX_UNTERMINATED_COMMENT | 3 |
| 4 | SHN_LEX_INVALID_NUMBER | 2 |

This explicit remapping is mandatory: E3.4's evidence diagnostic IDs 2 and 4 do not share the E1 header's numeric order. The E1 header must contain the exact symbolic diagnostic's frozen SHL1 number, source offset, source length, line and byte-column.

After the accepted E3.2→E3.3 and eight E3.4 ownership transitions are applied, none of the 81 E3.4 qualification rows may terminate in an unresolved OutOfScopeStop. The evidence event 7 itself is not serialized as a token; it commits status 1 only.

## 7. Frozen qualification matrix

E3.5 uses two independent, non-overlapping evidence populations.

### 7.1 Normative B.2 corpus — 22 cases

Use the immutable `tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json` exactly as pinned.

- 10 token-success cases: `L001_ENGINE_HLSL` through `L010_DIRECTIVE_INDENTED`.
- 12 lexical-rejection cases: `E001_UNTERMINATED_BLOCK_COMMENT` through `E012_UNKNOWN_CHARACTER`.
- Preserve the two original HLSL source files and exact bytes: engine_shader.hlsl (603 bytes) and macro_probe.hlsl (357 bytes).
- For all ten success cases, match exact token_count_including_eof and token_record_sha256, require one final EOF, verify every record field and exact response length.
- For all twelve rejection cases, match the exact symbolic diagnostic, offset, length, line and byte-column; status 1; token_count zero; exactly 36 response bytes; no token record present.
- Recompute token-record SHA-256 independently from the downloaded response bytes; do not trust a digest emitted by the DLL or primary runner.

Each vector receives two output-capacity modes:
1. Exact capacity: exact complete response length (status 0: 36 + records; status 1: 36).
2. One byte short: exact complete response length minus one. This must be status 2 for a successful vector when the capacity remains at least 36; it must be -2/no writes for a diagnostic vector whose full response is 36 bytes.

### 7.2 Cross-stage E3.1–E3.4 projection — 81 named rows

Reconstruct the accepted 81-row queue from the immutable E3.2 (24), E3.3 (24) and E3.4 (33) corpora and the exact nine-transition register accepted by E3.4-D. This is a production-output regression lane, not a replacement for the 22 normative B.2 vectors.

- Preserve all 81 case names and the intentional duplicate raw input `2e` under two named cases.
- Verify each original raw source and original expected event stream before applying any transition.
- Require exactly one accepted E3.2→E3.3 transition, four E3.2→E3.4 transitions and four E3.3→E3.4 transitions.
- Require unchanged golden partitions 19 E3.2, 20 E3.3 and 33 E3.4 rows.
- Use the frozen derived production-response golden corpus `tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json` (blob `df8936c9ac6c9cff0d479753247c07bc4154202c`). It contains the exact projected SHL1 header fields/bytes, token-record bytes, token count, token-record SHA-256, complete response length/hash and one-byte-short expectation for all 81 rows. The file explicitly declares itself derived golden data, not implementation evidence.
- Independently reconstruct all expected production outputs from the original E3.2/E3.3/E3.4 source corpora, accepted overlays and Section 6 projection. Compare the independently derived bytes to the 81-row production-response golden file, then compare actual native output to those same bytes. A corpus file hash or report flag alone is insufficient.
- The production-response goldens contain 54 SUCCESS rows and 27 LEXICAL_DIAGNOSTIC rows; the success rows contain 267 token records including EOF. All 81 raw inputs are independently compared to the source corpora; unique raw-input count remains 80.
- Recompute token-record SHA-256 and complete response SHA-256 independently. Diagnostics must be compared as exact 36-byte headers; success cases compare every 24-byte record and the exact response bytes.

Each row receives exact-response-capacity and one-byte-short modes. The success/diagnostic behavior is identical to Section 7.1. This is 162 primary and 162 independent calls.

### 7.3 Fixed transport/resource boundary matrix — 15 named tests

The following 15 named tests are mandatory on both the primary DLL and the independently downloaded DLL:

| ID | Test | Required result |
|---|---|---|
| T01 | null input pointer, valid output | return -1; no output writes |
| T02 | valid input pointer, null output pointer | return -1 |
| T03 | both pointers null | return -1; null precedence |
| T04 | non-null pointers, output capacity 0 | return -2; no writes |
| T05 | non-null pointers, output capacity 35 | return -2; no writes |
| T06 | empty input, non-null pointer, exact 60-byte capacity | status 0; one EOF record at (offset 0, length 0, line 1, column 1) |
| T07 | non-empty valid input, output capacity 36 | status 2; header only |
| T08 | same valid input, exact full response capacity | status 0; exact records |
| T09 | same valid input, full response capacity minus one | status 2; header only; all bytes after byte 35 untouched |
| T10 | lexical diagnostic input, capacity 36 | status 1; exact diagnostic header only |
| T11 | same diagnostic input, capacity 35 | return -2; no writes |
| T12 | exactly 1 MiB of ASCII whitespace | status 0; one EOF; exact source boundary accepted |
| T13 | 1 MiB plus one whitespace byte | status 2; resource failure; no tokens |
| T14 | 99,999 one-byte identifiers separated by spaces (100,000 records including EOF) | status 0; exact token-count/response bytes |
| T15 | 100,000 one-byte identifiers separated by spaces (100,001 records including EOF) | status 2; resource failure; no tokens |

The 15 named tests are in addition to the 22×2 and 81×2 matrices. Expected invocation count is therefore **221 calls per lane**: 44 normative-vector calls + 162 cross-stage projection calls + 15 boundary calls. Aggregate reconciliation is **442 native invocations** across the primary and independent lanes. If a test is split into multiple native calls, the additional calls must be registered, reported and compared; they do not replace any of the 221 required lane calls.

## 8. Bounded algorithm and runtime invariants

The implementation must preserve the E1 two-pass commit discipline:

1. Call the qualified `sh_string_is_null` builtin for both counted String arguments before any capacity check or byte-span operation. If either pointer is null, return -1 without writes. This check is pointer-only; never infer nullness from a zero byte length.
2. Validate the minimum 36-byte output header capacity; return -2 if too small, without writes.
3. Validate source-size limit and the entire counted source without writing output.
4. Count the exact production token records, including the one EOF, and determine the first lexical diagnostic.
5. Check token-count limit, checked multiplication/addition and exact full response length.
6. If lexical failure, write only status-1 header with exact first diagnostic.
7. If resource/capacity failure, write only status-2 header with all diagnostic fields zero.
8. If success, write every complete token record into the preflighted span and write the status-0 header last as the commit record.

Never write a partial 24-byte record. Never write an optimistic success header before all records are complete. Caller must consume token records only when transport return is zero and header.status is zero. On -3, caller discards the entire output span.

Every valid native invocation must use fresh input and output allocations above 4 GiB. Within each lane, all input/output addresses must be mutually disjoint; pointers are never retained. Source bytes remain unchanged. External sentinels and unused output tail bytes remain intact. For status 1/2, the response is exactly 36 bytes and output bytes after the header remain untouched. For -1/-2, no output byte changes. The two large record-count boundaries verify bounded counting, full-capacity preflight and no partial success.

No arrays, general heap, recursion, bitwise/shift operations, stack-probe dependencies or unsupported source-language extensions are added. Use bounded scalar state and the already-qualified Sharnou LE-u32 store capability. Do not call OS APIs from the native scanner.

## 9. PE, export, imports and unwind qualification

E3.5 must emit and test the actual new production DLL using the pinned Sharnou Compiler. A test-side serializer or host-produced response is not sufficient.

The primary and independent jobs must inspect the actual PE bytes:
- AMD64 PE32+ DLL.
- Exactly one named, executable-backed, non-forwarded export: `SharnouRea61B2LexerResponseV1`.
- Exact two-counted-String / four-slot Win64 ABI; no extra arguments.
- No normal imports, delay imports or CLR directory.
- Independently parse all section ranges, export tables, exception directory, .pdata rows, .xdata bytes, and every referenced UNWIND_INFO record.
- Validate all actual unwind entries and their stack operations against linked sidecars; do not assume E3.4's 10-record count or previous DLL hash for the new build.
- Preserve the actual export/import table as the dependency authority. Any newly introduced import is a qualification failure unless the frozen spec is explicitly revised before implementation; no implicit OS/runtime dependency is accepted.
- The independently downloaded reviewer must inspect the same DLL SHA-256 as the primary candidate, not rebuild a substitute.

Re-run the four pinned Compiler regression suites: 26 + 33 + 11 + 23 = **93/93** in both the primary and independent Windows jobs.

## 10. Frozen implementation and evidence paths

Use these exact names for E3.5 implementation outputs; do not create competing candidate paths:

| Purpose | Frozen path/name |
|---|---|
| New native production source | §tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou§ |
| A compile/PE runner | §tests/rea6-1b2/e3-5/Run-Rea61B2E35FixtureCompile.ps1§ |
| B primary native runner | §tests/rea6-1b2/e3-5/Run-Rea61B2E35PrimaryNative.ps1§ |
| C independent package reviewer | §tests/rea6-1b2/e3-5/Inspect-Rea61B2E35DownloadedPackage.ps1§ |
| D aggregate auditor | §tests/rea6-1b2/e3-5/Audit-Rea61B2E35AggregateAcceptance.ps1§ |
| A workflow | §.github/workflows/dg-0-2c1-rea6-1b2-e3-5a-native-fixture.yml§ |
| B workflow | §.github/workflows/dg-0-2c1-rea6-1b2-e3-5b-primary.yml§ |
| C workflow | §.github/workflows/dg-0-2c1-rea6-1b2-e3-5c-independent.yml§ |
| D workflow | §.github/workflows/dg-0-2c1-rea6-1b2-e3-5d-aggregate.yml§ |
| Emitted DLL | §SharnouRea61B2LexerResponseV1.dll§ |
| Export | §SharnouRea61B2LexerResponseV1§ |
| B candidate package | §REA6.1B.2-E3.5-Candidate.zip§ |
| C independent review package | §REA6.1B.2-E3.5-Independent-Review.zip§ |
| D aggregate review package | §REA6.1B.2-E3.5-Aggregate-Review.zip§ |

A/B/C/D run as separate Windows Server 2022 AMD64 qualification lanes. B downloads and invokes the exact A-qualified DLL artifact; C downloads B's exact immutable candidate artifact and independently replays it; D downloads B and C and reconciles both populations. No local workspace copy substitutes for a downloaded candidate. Record each exact source head and artifact ID. Each later workflow head must descend from its predecessor and the E3.4 baseline; do not require different sequential runs to have identical head SHAs, and never float a run or artifact.

## 11. Ordered E3.5 subgates

These are sequential subgates of one milestone. None is a separate overall acceptance.

### E3.5-A — Production response implementation and compile boundary
Create the production native source and exact-head build/PE/unwind qualification. The output must use the frozen E1 ABI/header and B.2 token records. A may ACCEPT source/compile/PE scope only; it does not accept runtime vector behavior.

### E3.5-B — Primary exact-head native qualification
On Windows Server 2022 AMD64, download the exact A-qualified production DLL artifact, verify its identity, and run the 221-call matrix against those exact DLL bytes. Do not rebuild or substitute the DLL. Run Compiler 93/93, validate all response bytes and token digests, verify pointer/guard invariants and create a closed candidate package.

### E3.5-C — Independent downloaded-package qualification
A separate Windows Server 2022 AMD64 job must download the exact B artifact, rehash every manifest payload, independently parse the downloaded DLL, rebuild the expected token projections from frozen corpora, and replay all 221 calls against the downloaded DLL. No primary-generated output table is treated as the oracle.

### E3.5-D — Exact-head aggregate acceptance
Download the immutable E3.5-B candidate and E3.5-C reviewer artifacts. Reconcile all 221 primary rows against all 221 independent rows, 22 corpus vectors, 81 cross-stage rows, 15 boundary tests, all token bytes/digests, diagnostics, header fields, PE/unwind records, imports/exports, Compiler regression totals and closed manifests. E3.5-D alone may set `e3_5_accepted=true`.

## 12. E3.5 ACCEPT criteria

E3.5 overall is ACCEPT only when all requirements pass on the same frozen source/build identities:

1. E3.5-A source/compile/PE boundary is qualified.
2. All 22 normative B.2 vectors pass with exact status, token_count, records, final EOF or diagnostic header.
3. All 81 E3.1–E3.4 rows project to the exact B.2 token/diagnostic output with the frozen nine transitions and unchanged partitions.
4. All 15 transport/resource tests pass, including null-pointer precedence, no-write -1/-2, exact 1-MiB boundary, 100,000-record boundary, and status-2 header-only preflight.
5. Primary native matrix passes 221/221; independent downloaded-DLL matrix passes 221/221.
6. Every valid call uses fresh >4-GiB disjoint pointers and preserves input bytes, external sentinels and output tail bytes.
7. Both Compiler lanes pass 93/93.
8. Primary/independent comparison has **442 total invocations and zero unexplained mismatches**.
9. Actual downloaded DLL import/export/PE/unwind facts match the primary bytes and independent parsing.
10. Primary and reviewer artifact manifests are closed, CRC-checked, SHA-256 and size-verified; aggregate D artifact is downloaded and independently revalidated.
11. No evidence is missing, stale, incomplete, contradictory or owner-attestation-only.

Any failure is REVISE or DEFER. A plan, source diff, successful compile, green primary job, self-reported digest, local host simulation or uninspected artifact is never acceptance.

## 13. Explicit exclusions

E3.5 does **not** implement preprocessing execution, conditional stack, macro expansion, include/path resolution, directive validation, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer or final Engine executable integration. It does not modify the accepted E1 envelope contract, B.2 lexical contract/corpus, accepted E3.4 input sources or Compiler baseline. It does not advance E3 aggregate or E4 automatically.

No PR, merge, release, default-branch promotion, Compiler promotion, third-party toolchain, compiler wrapper, SDK or runtime DLL dependency is authorized. The actual emitted PE import table governs the dependency assessment.

## 14. Downstream progression

- **E3.5:** sole next authorized E3 milestone after E3.4 ACCEPT.
- **E3 aggregate:** remains NOT ACCEPTED until the complete ordered E3.1–E3.5 qualification record is reviewed.
- **E4:** remains BLOCKED until E3 aggregate ACCEPT.
- Integrated B.2 acceptance may be recorded only from E3.5's independently qualified production response output; it is not inferred from E3.4.
- B.3–B.6 and REA6.2 remain separately gated.
- No PR, merge, release or default-branch promotion.

