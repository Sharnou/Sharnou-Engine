# REA6.1B.2 Phase 0 — Native response-envelope and LE-u32 serializer feasibility

## Status

**GENERATED — EXECUTION PENDING.** This is the first gated substage of the existing B.2 native byte-lexer implementation issue. It is not a native lexer implementation and does not qualify the response envelope yet.

The exact accepted Compiler input is `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`. The Phase 0 workflow pins that commit and the B.2 implementation branch's exact Engine head.

## Why this gate exists

The accepted lexical contract specifies each token as a 24-byte record consisting of six little-endian u32 fields. It does not, by itself, establish a transport header or prove that the pinned Sharnou language can serialize u32 values to caller-owned output without relying on unverified operators or a host-side serializer.

Static inspection of the exact pinned Stage 0 source identifies:
- `sh_span_read_u8_at(String, Integer)`, a bounded general span read, in the intrinsic dispatch and registration around Stage0 lines 869–900 and 1811–1813.
- `sh_span_write_u8(String, Integer, Integer)`, a capacity-bounded byte write, around lines 901–942 and 1813.
- signed integer addition, subtraction, multiplication and division in the expression parser/lowering around lines 246–263 and 1360–1410.
- `String` values consume two Win64 integer-register argument slots (pointer and byte length); two `String` arguments use all four first-argument slots. A helper with one `String` and two integer arguments also uses four slots.

This static review does **not** prove native serialization; the native probe and independent replay must do that.

## Proposed response envelope — not frozen

| Offset | Field | Width | Proposed value / semantics |
| ---: | --- | ---: | --- |
| 0 | magic | u32 | `0x314C4853` (bytes `SHL1`) |
| 4 | header_size | u32 | 36 |
| 8 | status | u32 | 0 success; 1 lexical diagnostic; 2 resource/capacity failure |
| 12 | token_count | u32 | includes exactly one EOF on success; zero on failure |
| 16 | diagnostic_kind | u32 | 0 none; 1 invalid character; 2 invalid number; 3 unterminated comment; 4 non-ASCII source |
| 20 | diagnostic_byte_offset | u32 | zero-based byte offset |
| 24 | diagnostic_byte_length | u32 | byte length |
| 28 | diagnostic_line | u32 | one-based line |
| 32 | diagnostic_column | u32 | one-based byte column |

Token records would begin at offset 36. Each remains the already-accepted 24-byte record. The SHA-256 golden digest applies to concatenated token records, excluding the 36-byte header.

The probe appends an extra `0x7FFFFFFF` test word at output offset 36. This extra word is solely to exercise the highest positive signed 32-bit value; it is not part of the proposed final response envelope.

The proposed transport failure for a null output pointer or capacity below 36, and all status/count consistency rules, remain design candidates until tested and explicitly frozen after independent review.

## Phase 0 probe

The committed fixture:
`tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou`

It exposes exactly one native export with two counted `String` parameters. A non-exported Sharnou helper serializes each u32 into four bytes using only:
1. signed division by 256,
2. multiplication by 256,
3. subtraction, and
4. four bounded `sh_span_write_u8` calls.

No modulo, bitwise, shift, unsigned arithmetic, arrays, general allocator, C/C++ wrapper, CLR serializer, PowerShell-generated target bytes, MSVC, Clang, MSBuild, CMake, MinGW, external assembler, or external linker is used.

The exact-capacity test writes a 40-byte vector: the proposed 36-byte header-shaped pattern followed by `0x7FFFFFFF`. The Engine HLSL source is passed as the input String; its first byte is observed through the bounded-read intrinsic. A 41st host sentinel byte must remain intact.

The one-byte-short test declares capacity 39 while the host allocation physically contains byte 39 as a sentinel. The 40th byte write must fail without changing that sentinel. This tests bounded single-byte writes; it does not claim atomic all-or-nothing output behavior.

## Acceptance requirements for Phase 0

Both jobs in `.github/workflows/dg-0-2c1-rea6-1b2-serializer-probe.yml` must pass on the same exact Engine commit:
- Windows Server 2022 AMD64 primary run;
- accepted Compiler commit and source-blob identity checks;
- inherited Compiler regression suites: 26 + 33 + 11 + 23 = 93/93;
- native compile and Sharnou PE verifier;
- independent raw PE32+ / AMD64 / export / executable-section / import-directory review;
- independent LoadLibrary/GetProcAddress call through the downloaded artifact;
- exact byte-for-byte 40-byte serialization replay;
- exact-capacity and one-byte-short sentinel checks;
- closed ZIP manifest with every member's SHA-256 and length revalidated.

A primary pass without the separate downloaded-package reviewer is not acceptance.

## Explicit exclusions

Phase 0 does not implement or qualify the lexer, the 22 lexical vectors, the original 26 parser vectors, preprocessing, parsing, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer integration, the Engine executable, or its import table. It does not change `SharnouRbxAbi.dll`.

B.3 and all later stages remain blocked. The response envelope remains **PROPOSED / NOT FROZEN** until Phase 0 has an exact-head primary pass and independent downloaded-artifact pass, followed by review of the actual candidate outputs.
