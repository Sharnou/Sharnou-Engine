# REA6.1B.2-E3.1 — Byte Cursor and Position-State Native Qualification

**Final disposition:** ACCEPT — exact-head primary native execution and independent downloaded-package replay both passed.  
**Authorization:** ACCEPTED SUBSTAGE; E3.2 is now the sole next authorized substage.  
**Implementation scope:** cursor primitives and source-position accounting only.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.  
**Accepted input contract:** B.2 `REA6.1B.2-Lexer-Contract.json`, unchanged.  
**Parent acceptance:** E2 Windows run [48055254016](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48055254016), exact Engine head `db6a1449385e15cbc30aa09fb0932890dbc47e04`.

The E3.1 execution baseline was frozen at starting head `771317844a00c7bf5ed5a9f263f0e2515878db2f`; exact-head execution completed at `f20592142fdd41b87259a206e4520851196650db`. The accepted Compiler pin remains fixed. The acceptance evidence below applies only to that bounded E3.1 contract.

## 1. Objective and strict boundary

Implement and qualify a bounded byte cursor over one borrowed counted source String. The cursor tracks:
- zero-based source byte offset;
- one-based logical line;
- one-based byte column.

This substage proves raw byte access and position progression required by later lexer stages. It does not classify identifiers, numbers, punctuation, operators, whitespace, comments or directives. It does not emit token records, produce lexical diagnostics, or execute any of the 22 lexical corpus vectors.

## 2. Normative cursor semantics

Initialization for every source span is:
- offset = 0;
- line = 1;
- column = 1.

The source is a pointer/length pair. The pointer is borrowed for the duration of the exported call only. No pointer is retained, copied into persistent state, or mutated. The implementation must use bounded indexed reads through the already-qualified `sh_span_read_u8_at` capability.

**Peek**:
- If offset is less than the counted length, return the byte at offset without changing offset, line or column.
- If offset equals the counted length, return the EOF sentinel `-1` without reading memory.
- Repeated peeks must be idempotent.

**Advance**:
- If offset is at the counted length, return EOF and leave all cursor fields unchanged.
- Otherwise read exactly one byte, increment offset by one, and update position:
  - byte LF (`0x0A`): increment line by one and set column to one;
  - every other byte: increment column by one.
- CR, TAB, VT, FF and SP therefore each advance one byte column. CR does not increment line; CRLF increments the line only when LF is consumed.
- No normalization, newline folding, tab-stop expansion or source rewrite is permitted.

At EOF, the cursor position is the one-based position immediately after the final consumed byte. For empty input, EOF is offset 0, line 1, column 1.

The cursor performs raw byte traversal only. ASCII/BOM/NUL validation and lexical treatment of trivia are owned by later E3 stages and must not be smuggled into E3.1.

## 3. Native probe and deterministic evidence

Use one Sharnou-native exported function with exactly two counted String parameters (input and caller-owned output), retaining the two-String/four-slot Win64 ABI. Internal helpers may model cursor initialization, peek and advance, but must not be exported.

The evidence-only cursor trace uses fixed 16-byte records consisting of four consecutive u32 little-endian fields:
1. observed byte value (EOF represented as `0xFFFFFFFF`);
2. cursor byte offset;
3. one-based line;
4. one-based byte column.

Trace event semantics are fixed:
- A **Peek** event records the returned byte and the cursor state at the time of the call. Peek does not mutate the cursor.
- An **Advance** event records the byte observed at the current offset and the cursor state after the operation. For a byte, this is the post-consumption state; for EOF, the state is unchanged.
- Records are emitted in the exact native call order. Repeated peeks and repeated EOF attempts produce repeated identical rows when their observed value and cursor state are identical; those rows must not be deduplicated.
- The test driver owns the call sequence, so the event order plus the stated semantics determine whether each record is a Peek or Advance result without extending the four-field evidence record.

This trace is evidence only; it is not the B.2 token-record ABI and does not create a new production token format. Reuse the accepted native LE-u32 serializer capability. Serialize each u32 field as four little-endian byte stores through the bounded `sh_span_write_u8` intrinsic. Do not use CLR/PowerShell serialization, raw unbounded writes, a new Compiler language feature, or an external toolchain.

Before the first byte of each record is written, preflight the complete 16-byte record against the output capacity with checked arithmetic. Exact-capacity output must succeed; one-byte-short output must fail without reporting success or overwriting the sentinel. Source bytes must remain unchanged. The 1 MiB maximum-input case records bounded checkpoints/final state rather than emitting a 16-byte record for every source byte, so its evidence output itself remains bounded.

## 4. Required cursor cases

At minimum, the native fixture must cover:

1. Empty input: initial state and repeated EOF Peek/Advance are stable at (offset 0, line 1, column 1).
2. Single ASCII byte: Peek is non-mutating; Advance consumes exactly one byte; EOF is positioned after it.
3. LF-only and repeated-LF inputs: each LF increments line and resets column to one.
4. CR, CRLF and LF sequences: CR advances one column; only LF increments line; CRLF is not normalized or double-counted.
5. TAB, VT, FF and SP: each advances exactly one byte column.
6. Mixed ASCII bytes and line endings: every intermediate offset/line/column snapshot matches an independently constructed reference trace.
7. EOF boundaries: no read at offset == length; repeated EOF operations do not mutate state or read the sentinel.
8. Maximum source bound: consume a 1,048,576-byte counted input without overflow; verify final offset and line/column state with bounded output.
9. Pointer/ownership boundary: actual input and output pointers exceed 4 GiB; source remains byte-for-byte unchanged; output sentinel remains intact.

Comments and comment-like byte sequences are treated as ordinary bytes in E3.1. Their skipping and position behavior are qualified by E3.2, not here.

## 5. PE, regression and independent replay acceptance

E3.1 ACCEPT requires one exact-head Windows Server 2022 AMD64 execution and a separate independent Windows job that downloads and replays the emitted DLL. Both jobs must pin the exact Engine head, accepted B.2 contract/corpus blobs and the Compiler commit above.

Required evidence:
- inherited Compiler regressions exactly 93/93;
- emitted AMD64 PE32+ DLL with exact one-export/two-String ABI, executable-backed non-forwarded export and independently decoded unwind metadata;
- no normal, delay or CLR import directories and no unapproved runtime dependency;
- actual native cursor execution covering every required case;
- exact input immutability, bounds, positions, trace bytes, capacity returns and sentinels;
- closed SHA-256/size evidence manifest;
- independent downloaded-package closure, PE inspection and native DLL replay;
- zero unexplained primary/independent output mismatches.

Compile-only evidence, host emulation, source inspection, a primary-only pass or an uninspected artifact is insufficient.


## Final qualification evidence — ACCEPT

Windows Server 2022 AMD64 workflow [run 48060298756](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48060298756) completed successfully on exact Engine head `f20592142fdd41b87259a206e4520851196650db`, rooted at the accepted E3.1 starting head `771317844a00c7bf5ed5a9f263f0e2515878db2f), using Compiler pin `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

| Qualification item | Result |
|---|---:|
| Exact-head Windows primary checks | **31/31 PASS** |
| Independent downloaded-package checks | **34/34 PASS** |
| Inherited Compiler regressions | **93/93 PASS** |
| Native cursor cases | **10 cases × 2 capacities = 20/20 PASS** |
| Independent downloaded-DLL replays | **20/20 PASS** |
| Closed candidate manifest | **18/18 payload members rehashed and size-verified** |
| Unexplained primary/reviewer mismatches | **0** |

Actual native cursor DLL:
- AMD64 PE32+ DLL, **15,872 bytes**.
- SHA-256: `22886da2c9c43f83dffbfe0597efac720c66cd21625a48f4da5ea6d0d08b7591`.
- Exactly one named export, executable-backed and non-forwarded.
- Complete normal-import, delay-import and CLR data-directory entries are empty.
- Seven PE sections; three AMD64 runtime-function entries independently decoded.
- Exported-frame decoded stack allocation: **12,888 bytes**.

All 20 primary calls and all 20 independent calls used fresh input/output allocations above 4 GiB. The calls verified exact trace bytes/return values, borrowed-source immutability, and unchanged `0xA5` guard bytes. The one-byte-short runs returned `-2`, preserved the incomplete trailing record area, and did not overwrite the guard.

The 1 MiB case produced an **832-byte bounded trace**. Both primary and independent replay verified final position `offset=1,048,576; line=257; column=1`. The reviewer also rechecked the downloaded candidate's 18/18 closed manifest, source pins, PE export/import/unwind structures, and native replay equality.

Artifact evidence:
- Candidate outer artifact SHA-256: `86d1bf0f0b4c9cf0359d3951897cae9721eca401b7f9593ffe49b754bb1a397a`.
- Candidate inner ZIP SHA-256: `0c8d13a7ef992e93a101a47362b2e3bfa76a3f26ec617319e07d04640e6b8bb6`.
- Independent review artifact SHA-256: `ad1add29a7655524513fd515039c849715913c26a9e3ba1012a1724b7aea41cf`.

**E3.1 is ACCEPTED as raw byte-cursor and source-position qualification only.** The accepted primary and independent reports both record `cursor_implemented=true`, `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`. No identifier, number, comment, operator, directive or production-token behavior is accepted by E3.1.

## 6. Stop conditions and exclusions

If a required cursor operation cannot be expressed with the pinned Compiler, stop with REVISE/DEFER and isolate the smallest prerequisite. Do not add language features as part of this substage.

No identifiers, numeric scanning, comment handling, whitespace skipping, operator/punctuation recognition, directive handling, token serialization, response-envelope production, preprocessing, parser, AST, semantic analysis, DXBC, SM5, D3D11 or renderer work. No arrays, general heap, recursion, bitwise/shift features, external compiler/assembler/linker, wrappers or SDKs. Keep `SharnouRbxAbi.dll` unchanged. No PR, merge, release or default-branch promotion.

## 7. Sequential authorization after E3.1

- E3.1 ACCEPTED. E3.2 is now the sole next authorized substage.
- E3.2 ACCEPT -> E3.3 becomes eligible; E3.3 is not authorized before that acceptance.
- E3.3 ACCEPT -> E3.4 becomes eligible.
- E3.4 ACCEPT -> E3.5 becomes eligible.
- E3 aggregate ACCEPT only after all five substages qualify on their recorded exact heads and compatible frozen inputs.
- E4 remains blocked until E3 aggregate ACCEPT. B.3–B.6 and REA6.2 remain downstream-blocked.
