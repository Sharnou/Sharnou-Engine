# REA6.1B.3 B3-0 — Backward-Compatible SHNP1 Request / SHP1 Response Interface

**Disposition: DESIGN CANDIDATE — B3-0 NOT YET ACCEPTED.**  
**Purpose:** replace the unqualified REA5 SHNQ1 assumption with a concrete additive protocol that uses the already accepted E4-C export and calling convention.  
**Scope:** protocol and oracle definition only. This document does not implement preprocessing, change production code, run native calls, authorize B3-A, or relax the E4-C product boundary.

## 1. Exact baseline inspected

| Item | Exact identity |
|---|---|
| Engine source base | `2d96f2525d7d57cb4ba0a141af34af666472c701` |
| Accepted compiler pin | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Accepted E4-C artifact | `16421122136` |
| E4-C outer SHA-256 | `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f` |
| Product DLL | `Sharnou.dll`, 73,216 bytes |
| Product DLL SHA-256 | `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f` |
| Actual export | one export: `Lexer` |
| Actual export ABI | `int32 Lexer(String input_source, String output_response)` |
| Accepted E4 source path | `tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou` |
| Accepted E4 source blob | `4f7fa39c7ee53861134f3150905aad449a46acf5` |
| Accepted E4 source SHA-256 | `9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed` |
| E4-C product import count | zero |
| E4-C PE boundary | zero normal/delay/bound imports; zero Import/IAT/TLS/CLR directories; no TLS callbacks; inert entrypoint; 13 unwind records |

The current accepted export is the B.2 byte lexer. Its accepted response is SHL1 (36-byte header plus 24-byte token records). The inspected E4 source observes both String pointers before reading either length, preserves caller input, retains no caller pointer, and uses only the accepted Sharnou span/string builtins. The accepted compiler commit and its recursive tree contain no SHNQ1/HLSL-preprocessor implementation.

The REA5 `SHNQ1` request and `SHNR1` response remain `DESIGN_CANDIDATE_NOT_QUALIFIED`. This proposal does **not** claim that they exist, does not call them, and does not introduce the proposed `ShnCompileHlslV1` or capabilities exports.

## 2. Compatibility decision

Use an **additive tagged request mode on the existing two-String export**:

- Keep the export name `Lexer`, its exact `int32 Lexer(String input_source, String output_response)` signature, Win64 GP-slot order, pointer ownership, and borrowed-for-call-only lifetime.
- Keep the legacy raw-source path byte-for-byte compatible: every request that does not have the exact new tag is sent through the existing B.2 path and returns the existing SHL1 response.

**Required insertion point in the exact E4-C export:** first call `sh_string_is_null` for both String arguments, combine the null outcomes, and return `-1` without writes if either is null. Next read only the output String length and return `-2` with no input reads/writes when capacity is below 36. Only after those inherited checks may the implementation read the input String length and inspect the discriminator. If the exact five-byte SHNP prefix is present, route to the SHNP parser **before** the existing B.2 `source_length > 1,048,576` rejection. SHNP's request-body ceiling is 1,100,000 bytes (outer counted input including the one-byte discriminator is at most 1,100,001); SHNP then applies its own source-span ceiling of 1,048,576 bytes. If the exact prefix is absent, continue through the accepted B.2 source-length validation and remaining SHL1 path without changing its order or behavior. Do not inspect any input byte for a null pointer or before the output-capacity check. The 71-vector exact-source-limit case intentionally has an outer SHNP request larger than 1 MiB; it is only valid if dispatch precedes the legacy raw-source size check.
- Reserve the byte prefix `00 53 48 4E 50` (NUL followed by ASCII `SHNP`) as the tagged B3 request discriminator. Valid B.2 source is ASCII and rejects NUL; therefore no previously valid B.2 source can collide with this discriminator.
- A tagged request returns the new `SHP1` response. It never returns SHL1. A non-tagged request never returns SHP1.
- A successful SHNP1 call returns a same-length masked source projection. The caller then passes that projection to the **same** `Lexer` export through the unchanged legacy raw-source mode and receives the frozen SHL1 token response. This is a two-call phase boundary, not a new export and not a new DLL.

This is backward-compatible with every previously valid B.2 input and preserves the accepted call ABI, export count/name, SHL1 format, token-record layout, E4 compiler pin, zero-import rule, and no-sidecar runtime profile. The only newly interpreted prefix was already invalid under B.2 because its first source byte is NUL. B3-A must prove the legacy SHL1 path is byte-identical across the entire accepted B.2 regression corpus.

**No new export, calling-convention change, extra argument, DLL, wrapper, CRT, D3DCompiler, third-party preprocessor, OS loader path, sidecar, direct syscall, or PEB/TEB lookup is permitted.** If implementation cannot fit this additive mode inside the current ABI and dependency boundary, B3-A must DEFER; it must not widen the boundary.

## 3. SHNP1 request wire format

The actual `input_source` counted byte span is:

`0x00 || SHNP1_BODY`

The first byte is the reserved NUL discriminator. The body begins at outer input offset 1. All offsets below are relative to the first body byte, not the outer String pointer. The counted input is not NUL-terminated.

### 3.1 64-byte fixed header

All fields are unsigned 32-bit little-endian values in the following order:

| Offset | Field | Required value / meaning |
|---:|---|---|
| 0 | Magic | `0x504E4853`, bytes `SHNP` |
| 4 | HeaderBytes | 64 |
| 8 | AbiVersion | `0x00010000` |
| 12 | Flags | 0 |
| 16 | RequestBytes | exact body byte count; equals outer input length minus 1 |
| 20 | SourceOffset | body-relative source offset; >=64 |
| 24 | SourceBytes | 0..1,048,576 |
| 28 | MacroTableOffset | 0 iff MacroCount is 0; otherwise body-relative 4-byte-aligned offset |
| 32 | MacroCount | 0..32 structural maximum |
| 36 | MacroEntryBytes | 0 iff MacroCount is 0; otherwise exactly 16 |
| 40 | Reserved0 | 0 |
| 44 | Reserved1 | 0 |
| 48 | Reserved2 | 0 |
| 52 | Reserved3 | 0 |
| 56 | Reserved4 | 0 |
| 60 | Reserved5 | 0 |

The exact request-body maximum is 1,100,000 bytes; total outer counted input maximum is 1,100,001 bytes including the discriminator. Source maximum is 1 MiB. Because a successful SHP1 payload is no larger than the source and a diagnostic payload is a source-line/message span, the reachable SHP1 response maximum under this V1 contract is 1,048,576 + 36 = 1,048,612 bytes; the wider inherited 4 MiB response ceiling is not needed for B3. These are design ceilings, not claims about current runtime behavior.

### 3.2 Macro records

Each macro record is exactly 16 bytes, four consecutive little-endian u32 fields:

| Record offset | Field |
|---:|---|
| 0 | NameOffset |
| 4 | NameBytes |
| 8 | DefinitionOffset |
| 12 | DefinitionBytes |

Offsets are body-relative. There are no terminators. Every record and every name/definition span must be fully within RequestBytes. The canonical packed layout above defines exact order and cursor progression. Checked addition/multiplication is mandatory before every range read.

Structural maximums are 32 records, 256 name bytes and 1,024 definition bytes. The request has one canonical packed layout: when MacroCount is zero, MacroTableOffset and MacroEntryBytes are zero and SourceOffset is exactly 64; otherwise MacroTableOffset is exactly 64, MacroEntryBytes is 16, and SourceOffset is exactly 64 + MacroCount * 16. Macro name/definition spans follow the complete source span in record order: for each record, NameOffset equals the current cursor, DefinitionOffset equals NameOffset + NameBytes, and the cursor advances to DefinitionOffset + DefinitionBytes. RequestBytes equals the final cursor. No gaps, overlap, padding, unreferenced bytes or trailing bytes are admitted. This makes the request representation canonical and permits independent re-serialization. **B.3 semantic admission is narrower:** zero records or exactly one object-like record named `REA4_TINT_MODE`. More than one record, any additional/duplicate name, empty name/value, function-like spelling, non-ASCII name/value, or unsupported value encoding returns `SHN_PP_MACRO_TABLE`. The only successful macro-probe value is ASCII decimal `7`. Other valid decimal values are accepted as macro records and allow the frozen source's own #error path to produce `SHN_PP_ERROR_DIRECTIVE` when the condition fails.

Names use the REA6.1 ASCII identifier grammar. Definitions use ASCII decimal digits `[0-9]+`, parsed with checked signed-32-bit range (0 through 2,147,483,647). No textual macro expansion occurs. A name is defined only when the one admitted `REA4_TINT_MODE` record is present. An identifier absent from the macro table is undefined; therefore `#ifndef IDENT` evaluates **true** for an absent identifier and does not create an implicit definition. When `REA4_TINT_MODE` is present, `#ifndef REA4_TINT_MODE` evaluates false. A `#if IDENT ==/!= DECIMAL_INTEGER` expression requires the identifier to be present; an absent identifier returns source-domain `SHN_PP_MACRO_TABLE` rather than being treated as zero.

## 4. SHP1 response wire format

The output is a 36-byte fixed header followed by one optional counted payload. All fields are u32 little-endian:

| Offset | Field | Meaning |
|---:|---|---|
| 0 | Magic | `0x31504853`, bytes `SHP1` |
| 4 | HeaderBytes | 36 |
| 8 | ResultCode | result/diagnostic code below |
| 12 | DiagnosticOffset | zero-based offset in the diagnostic domain |
| 16 | DiagnosticLength | diagnostic span length |
| 20 | DiagnosticLine | 1-based source line; zero for request-domain errors |
| 24 | DiagnosticColumn | 1-based source byte column; zero for request-domain errors |
| 28 | PayloadBytes | bytes immediately after the 36-byte header |
| 32 | RequiredBytes | exact complete response size required |

Result codes:

| Value | Meaning |
|---:|---|
| `0x00000000` | SHP_SUCCESS — payload is the projected source |
| `0x00000001` | SHP_RESOURCE_OR_CAPACITY — no payload; RequiredBytes is the full response size needed, or zero for a hard request/source limit |
| `0x00000002` | SHP_INVALID_REQUEST — payload is a deterministic ASCII request error |
| `0x00001001` | SHN_PP_UNSUPPORTED_DIRECTIVE |
| `0x00001002` | SHN_PP_CONDITIONAL_STRUCTURE |
| `0x00001003` | SHN_PP_MACRO_TABLE |
| `0x00001004` | SHN_PP_ERROR_DIRECTIVE |
| `0x00002001` | SHN_LEX_INVALID_CHARACTER (NUL in source) |
| `0x00002004` | SHN_LEX_NON_ASCII_SOURCE |

On success, DiagnosticOffset/Length/Line/Column are zero, PayloadBytes equals SourceBytes, RequiredBytes equals 36 + SourceBytes, and the body is exactly the projected source. Fixed diagnostic payloads are exact ASCII: `unsupported directive`, `invalid conditional structure`, `invalid macro table`, `invalid source byte`, or `non-ASCII source byte`; SHN_PP_ERROR_DIRECTIVE instead carries the exact opaque message bytes.

On a source diagnostic, the tuple addresses the original source byte span. Macro-table failures are explicitly separated by domain: (a) malformed request macro records use body-relative SHNP1_BODY offsets and line/column zero; an empty name or definition points to the whole 16-byte record, an invalid/unsupported name points to the exact name span, an invalid/non-decimal/overflowing definition points to the exact definition span, and a second or otherwise disallowed record points to that complete 16-byte record; (b) a missing identifier referenced by a source #if is a source-domain SHN_PP_MACRO_TABLE diagnostic whose span is the full directive line and whose line/column are source positions. For request-structure errors, the result is SHP_INVALID_REQUEST, the diagnostic tuple is all zero, and the body is exactly the fixed ASCII string `SHNP1 invalid request` (21 bytes). For `#error`, the diagnostic tuple spans the complete directive line from `#` through the byte before LF, including when the final directive line has no LF. The directive requires one or more horizontal separator bytes (SP or HT) followed by a non-empty message. The maximal initial SP/HT run after the directive name is syntax and is removed; every remaining message byte is opaque and copied exactly, including internal whitespace and tabs. A missing separator or empty message is malformed directive syntax and returns `SHN_PP_CONDITIONAL_STRUCTURE`, even beneath an inactive parent.

No payload is NUL-terminated. There is no alignment padding or partial projection.

### 4.1 Capacity and transport behavior

- Required null-pointer precedence is unchanged: either null String pointer returns -1 and writes nothing.
- Output capacity below 36 returns -2 and writes nothing for both legacy and tagged modes.
- For a complete SHNP1 response that does not fit, return 0 and commit only an SHP1 header with ResultCode=1, PayloadBytes=0, and RequiredBytes equal to the exact complete response size. The caller retries the identical immutable request with a larger response span.
- For a hard request/source limit failure, commit only the 36-byte SHP1 header with ResultCode=1, zero diagnostic fields, PayloadBytes=0 and RequiredBytes=0.
- Write the complete payload first and the SHP1 header last as the commit record. A bounded write failure returns -3; the caller discards the entire response span.
- The legacy path retains the accepted SHL1 -1/-2/-3 and success/status semantics without modification.

## 5. Preprocessing and projection semantics

B3 performs preprocessing only. It does not parse HLSL, emit tokens, generate DXBC, create a D3D11 shader, or render.

1. Validate the entire source byte span for NUL, BOM and non-ASCII before applying inactive-region masking. An invalid byte is never hidden by an inactive conditional.
2. Recognize a directive only when '#' is the first non-whitespace byte of a logical line. For directive-prefix recognition, SP, HT, VT, FF and CR are whitespace; LF ends the logical line. A hash following any non-whitespace byte on that line is not a directive.
3. Process exactly `#ifndef IDENT`, `#if IDENT == DECIMAL_INTEGER`, `#if IDENT != DECIMAL_INTEGER`, `#else`, `#endif` and `#error message...`. For `#error`, SP and HT are the required horizontal separators; the message must contain at least one byte after the initial separator run.
4. Unsupported directives (#include, #define, #undef, #elif, #pragma and every unknown directive) fail closed even in an inactive branch.
5. Conditional nesting is structurally parsed while the parent is inactive. Maximum depth is 32; depth 33 fails. One #else per frame; stray/duplicate #else, stray #endif, malformed condition and unbalanced EOF return SHN_PP_CONDITIONAL_STRUCTURE.
6. An active syntactically valid `#error` returns `SHN_PP_ERROR_DIRECTIVE` with the exact opaque message bytes. A syntactically valid inactive `#error` is suppressed. Malformed `#error` syntax (missing SP/HT separator or empty message) remains a `SHN_PP_CONDITIONAL_STRUCTURE` error in active and inactive branches.
7. A valid external macro table contains zero records or at most one `REA4_TINT_MODE` object-like integer definition. An identifier absent from the table is undefined, so `#ifndef IDENT` evaluates true; a present `REA4_TINT_MODE` makes `#ifndef REA4_TINT_MODE` false. No implicit definitions or source-text `#define` expansion occur. A missing identifier used by `#if` is `SHN_PP_MACRO_TABLE`, even when the comparison is nested under an inactive parent. Decimal comparison operands outside 0..2,147,483,647 are malformed conditions (`SHN_PP_CONDITIONAL_STRUCTURE`); a macro definition outside that range is an invalid macro record (`SHN_PP_MACRO_TABLE`). Leading zeroes are allowed because the normative integer spelling is `[0-9]+`.
8. Directive lines are masked. Inactive non-directive lines are masked. Each masked byte becomes ASCII SP except CR and LF, which are preserved exactly. Active non-directive bytes are copied exactly.
9. Projection length equals SourceBytes. Every projected byte index maps to the same original source byte index (identity source map). Caller source memory remains immutable. No origin table or source rewrite is needed.
10. The caller then invokes legacy Lexer on the exact projection bytes. This is the only path that creates SHL1 token records; B.2 remains the owner of lexical token semantics and diagnostic mapping.

Directive parsing and conditional state are completed before the projection is committed. Inactive non-directive text is not sent to B.2 lexical classification. Non-ASCII/NUL validation and unsupported-directive validation remain active across inactive branches as stated above.

## 6. Deterministic validation precedence

1. Observe both required pointers before reading either String length. Null => -1, no writes.
2. Read output capacity. Capacity <36 => -2, no source-byte reads or writes.
3. Determine exact tagged prefix only when input length is at least five bytes. Non-tagged input enters the existing B.2 implementation unchanged.
4. For tagged input, apply the 1,100,000-byte SHNP body ceiling, then validate the fixed 64-byte header identity, header size, ABI version, flags, exact `RequestBytes`, and zero reserved words. All range arithmetic uses checked operations or a wider-than-u32 intermediate; no wrapped range may reach a read.
5. Reject `SourceOffset > RequestBytes` as `SHP_INVALID_REQUEST`. Validate the complete macro-record table range with checked `MacroCount * 16` arithmetic. Validate each macro name/definition span and reject any out-of-request span or source overlap before checking canonical cursor equality. Then require the exact empty/non-empty table offsets/stride, `SourceOffset == 64 + MacroCount * 16` (or 64 for zero records), contiguous source/name/definition packing, and `RequestBytes == final cursor`; reject unreferenced trailing bytes. Validate the complete `SourceOffset + SourceBytes` range with checked arithmetic. Malformed ranges/overflow/canonical-layout failures return `SHP_INVALID_REQUEST`. Only after structural layout is valid do macro-count/name/definition and embedded-source ceilings apply; hard count/size limits return `SHP_RESOURCE_OR_CAPACITY`.
6. Validate macro record shape and semantic admission. Macro-table failures precede source diagnostics. Empty name/definition points to the complete 16-byte record; invalid/unsupported name points to the name span; invalid/non-decimal/overflowing definition points to the definition span; a second or otherwise disallowed record points to that record. A missing identifier referenced by a source `#if` is a source-domain diagnostic spanning the complete directive line.
7. Validate the complete source byte span for BOM/NUL/non-ASCII. First invalid source byte wins.
8. Scan directive lines in source order. First unsupported/malformed/active-error diagnostic wins; all conditional nesting rules are enforced. SP, HT, VT, FF and CR are directive whitespace, LF alone terminates a logical line, and CR does not terminate a line. Source diagnostic columns are one-based byte columns: TAB counts as one byte, not a visual tab stop. Directive recognition is based on the first non-whitespace byte on the logical line.
9. Determine exact payload/response length with checked arithmetic and capacity preflight. No output bytes are written before this step.
10. Write the entire projection or complete diagnostic text, then commit the 36-byte SHP1 header last.

If a future implementation cannot preserve this precedence or exact legacy behavior, it must not silently redefine the wire contract.

## 7. Required independent oracle and frozen tests

The machine-readable companion matrix must bind each vector to exact input bytes, macro records, expected ResultCode, diagnostic domain/tuple/message bytes, projection bytes and SHA-256 where applicable. It must include at least:

- all inherited P001–P004 and N001–N006 B.3-owned cases;
- the four integer truth outcomes (==7 true, ==8 false, !=7 false, !=8 true);
- defined/undefined #ifndef;
- exact depth 32 and rejected depth 33;
- valid nested conditionals beneath an inactive parent;
- one/duplicate/stray #else, stray/missing #endif, EOF balancing;
- active/inactive #error and exact message bytes;
- malformed/missing/extra condition operands;
- unsupported and unknown directives in active and inactive branches;
- indented directives, hash after prior non-whitespace bytes, LF/CRLF/CR position cases;
- source NUL/non-ASCII/BOM while inside an inactive region;
- missing/wrong/duplicate/extra/empty/function-like/non-ASCII macro records;
- count, name, definition, source and request boundaries; span overlap/out-of-range; checked arithmetic; output capacity at 35/36/exact/one-short;
- legacy B.2 mode dispatch and byte-identical SHL1 regression controls.

The independent reviewer must reconstruct each expected byte/output without importing, loading, dot-sourcing or trusting B3-A code or the primary oracle. A validator that merely checks JSON schema or hashes fixtures is not runtime qualification and cannot accept B3-A.

## 8. B3-A implementation constraints and gates

B3-A, only after B3-0 ACCEPT and its separate authorization, must:
- branch from the exact E4-C Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`, not from the planning branch;
- retain Compiler pin `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`;
- implement the SHNP1 mode in the existing Lexer export without changing the export name, signature, argument count/order, String ownership or pointer lifetime;
- prove all legacy B.2 SHL1 responses remain byte-identical;
- run every frozen B3-0 vector against the actual downloaded native DLL and preserve the exact E4-C PE/import/IAT/TLS/CLR/unwind/no-sidecar boundary;
- produce a closed manifest, native-call ledger, full diagnostics/projection bytes, SHA-256 values and discrepancy ledger.

B3-0 ACCEPT does not implement B.3, dispatch B3-A, or grant B3-A authorization. B3-A must not begin before B3-0 ACCEPT and its separate authorization. B3-B and B3-C stay separately gated; only B3-C may accept the B.3 aggregate. B.4 still requires its own gate and authorization.

## 9. Current disposition

This is a concrete protocol candidate supported by the actual E4-C ABI and source inspection. **It is not yet accepted.** The 69 tagged core vectors exist as a candidate oracle; the new 28-case RE delta is proposed only. B3-0 still requires separate review of the accepted E4-C source/PE boundary, exact-byte definitions, protocol semantics and complete candidate coverage. No production source, DLL, ABI, export, dependency or accepted B.2 contract has been changed.


## 10. Dispatch ordering, exact-byte oracle correction and review status

The first independent reconstruction attempt exposed a fixture defect in the primary oracle for a non-ASCII macro definition: it located the diagnostic on the macro name rather than on the invalid definition span. The oracle has been corrected to follow the field-level diagnostic rule in §4. The empty-name and empty-definition diagnostics deliberately point to the containing 16-byte record because no non-empty offending span exists. This correction changes the oracle SHA-256 and is reflected in its regenerated manifest.

The existing E4-C export performs its B.2 1 MiB source-length check after null-pointer and output-capacity checks. The tagged dispatch must be inserted after those shared transport checks but before that legacy B.2 size check; the SHNP request has its own larger outer-envelope bound and independent 1 MiB embedded source bound. This is necessary for the exact-source-limit vector, whose complete SHNP envelope is larger than 1 MiB. Non-tagged requests continue into the old B.2 branch at the original size-check point. The exact-byte matrix now contains 71 vectors. Two different reconstruction programs were executed as separate processes: one verifies canonical request serialization plus SHP1 response hashes; the second independently decodes the packed request, re-derives preprocessing output/diagnostics and reconstructs the response without importing the first generator or auditor. Both report zero failures. They are same-environment checks, not an external reviewer or native runtime execution. **B3-0 therefore remains DEFER pending a genuine separate independent reviewer of the frozen matrix and the protocol document.**


## 11. Independent reverse-engineering reassessment — 2026-12-11

The previously stated B3G-001..B3G-028 supplement and its 4,433,875-byte generated artifact are **withdrawn from the current B3-0 acceptance basis**. Do not use that earlier supplement hash, verifier, or claimed 97-case total as frozen qualification evidence. The repository was restored to pre-update commit `ed5ded0d25534433ee742932fddd0f281e1805b9` before this reassessment.

A new source-and-binary reverse-engineering pass was performed against the exact accepted E4-C baseline. Its report and fresh 28-case delta are recorded in:

`docs/Implementation/REA6.1B.3-B3-0-Independent-Reverse-Engineering.md (SHA-256 `bfca7cf0474387d179d1d0be7f02ea4033d97a907d1a3e2ddcc634c777788ae0`; 40,651 bytes)`

The new cases use the distinct IDs B3RE-001 through B3RE-028. Their byte requests and candidate SHP1 responses have deterministic lengths and SHA-256 identities. The source/header and structural mutation recipes are included in the report. They have no ID overlap with the existing 69 tagged core vector IDs.

### Findings established from the accepted product

- The accepted product is AMD64 PE32+ `Sharnou.dll`, 73,216 bytes, SHA-256 `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`.
- It exposes only `Lexer` at RVA `0x1076e`, with ABI `int32 Lexer(String input_source, String output_response)`.
- The actual source at `tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou` has blob `4f7fa39c7ee53861134f3150905aad449a46acf5` and SHA-256 `9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed`.
- Source-level control flow observes both pointer-null states, returns `-1` for either null pointer, checks output capacity `>=36` and returns `-2` before reading input length, then applies the legacy B.2 1 MiB limit.
- The accepted export runs lexical preflight, diagnostic handling or a second emit pass; it commits the SHL1 success header after token emission.
- The binary has zero normal/delay/bound imports, zero Import/IAT/TLS/CLR directories, no TLS callbacks, an inert entrypoint per the PE audit, and 13 runtime-function records.
- The source contains no SHNP, SHP1, SHN_PP, REA4_TINT_MODE, SHNQ1, or SHNR1 implementation. Its `preprocessor_mode` is a lexer scanner state: it reads a directive identifier and then the remaining line; it does not implement the proposed macro table, conditional stack or source projection.

These are static source/PE observations. No native DLL call was executed. Therefore the current E4-C product does **not** demonstrate SHNP1 behavior; SHNP1 remains a future Sharnou-native B3-A production change after B3-0 ACCEPT.

### Status of the fresh 28-case delta

The B3RE-001..028 inputs and expected response bytes are protocol-derived candidates. Their hashes demonstrate deterministic local serialization only. They are not results observed from a native SHNP1 implementation, not external review, and not acceptance. The existing 69-case tagged core remains unchanged; the two legacy B.2 controls remain excluded. Do not describe the candidate delta plus core as a frozen 97-case acceptance population until the independent reviewer has adjudicated the complete set.

### Native implementation rule

All production implementation and the primary product-facing qualification harness for Sharnou projects must be authored in Sharnou-native source and built through the pinned Sharnou Compiler. Python/JavaScript/C/C++ or generated wrappers may not replace the production implementation or be shipped as runtime dependencies. Analysis scripts used outside the product are not implementation evidence. The native B3-A work remains blocked until B3-0 ACCEPT.

**Current disposition: B3-0 DEFER. B3-A remains explicitly authorized but blocked until B3-0 ACCEPT.** No B3-A production source, compiler invocation, DLL call, or workflow dispatch was performed in this reassessment.
