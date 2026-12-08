# REA6.1B.2-I — Sharnou-Native Byte Lexer Implementation Plan

**State:** implementation milestone ready for gated execution; implementation not started.  
**Accepted specification head:** see issue #20 and the pinned B.2 specification branch.  
**Accepted Compiler:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

## 1. Phase 0: freeze the native result envelope before scanner code

The B.2 specification fixes the 24-byte token record. This implementation plan proposes a small response envelope so the host can distinguish success, lexical diagnostics and resource failures without a partial token stream.

Proposed 36-byte header: nine u32 little-endian fields in order:
1. `magic = 0x314C4853` (bytes `SHL1`)
2. `header_size = 36`
3. `status` (signed two's-complement int32)
4. `token_count`
5. `diagnostic_kind` (0 none, 1 invalid character, 2 invalid number, 3 unterminated comment, 4 non-ASCII)
6. `diagnostic_byte_offset`
7. `diagnostic_byte_length`
8. `diagnostic_line`
9. `diagnostic_column`

Token records begin at output offset 36. The token digest remains SHA-256 over only the concatenated token records, excluding this header.

Status proposal:
- `0`: lexical success; `token_count` includes exactly one EOF token.
- `1`: lexical diagnostic; token_count is zero and the diagnostic fields identify the first failure.
- `2`: bounded resource/input/output failure; token_count and diagnostic fields are zero.
- If output is null or output capacity is below 36 bytes, return a negative transport HRESULT without modifying any output bytes.

This header is a B.2 implementation integration contract, not a change to the accepted lexical token ABI. It must be reviewed and frozen before scanner implementation begins.

## 2. Sharnou compiler capability gate

Before scanner implementation, build a disposable native arithmetic/serialization probe using only the exact accepted Compiler pin. Prove source-backed behavior required to serialize arbitrary nonnegative int32 offsets/lengths/line/columns/kinds to four little-endian bytes and to compute checked response offsets/capacities.

Do not assume division, remainder, shifts, bitwise operations or unsigned arithmetic. If they are absent, stop and create a separately qualified Sharnou Compiler prerequisite for a bounded native little-endian u32 store. Do not use PowerShell/CLR to serialize the target DLL output, and do not add a C++ or external-toolchain wrapper.

## 3. Scanner implementation sequence

Only after Phase 0 passes:
- implement a byte cursor with zero-based offset and one-based line/byte-column;
- implement whitespace, line/block comments and deterministic comment errors;
- implement identifiers and decimal integer/float scanning with invalid continuation diagnostics;
- implement punctuation and longest-match supported/unsupported operators;
- implement opaque preprocessor hash/directive/body grouping, with no preprocessing execution;
- serialize the accepted 24-byte token records to the caller-owned bounded response span;
- use a two-pass design: scan/validate/count first, then verify the entire required output capacity, then write the records. On any failure, commit a header with token_count zero.

The scanner must not allocate unbounded arrays, retain source pointers, append NUL terminators or depend on a CLR/PowerShell runtime.

## 4. Acceptance

All 22 accepted lexical vectors must match exactly: ten token-success record counts and SHA-256 digests, plus twelve diagnostic codes and source positions. Also test empty input, one-byte source, 1 MiB limit and one byte over, maximum token count and one over, exact output capacity and one byte short, null/zero-length spans, >4-GiB pointers, checked arithmetic boundaries and no partial-success header.

Qualification must use the exact Engine and Compiler pins, Windows Server 2022 AMD64, actual emitted DLL bytes, native host invocation, inherited Compiler regressions and an independent reviewer that downloads the artifact, reparses the PE, recomputes every manifest row and replays every vector.

Passing the primary Windows job alone is not ACCEPT.

## 5. Exclusions

No B.3 preprocessor execution, B.4 parser, B.5 semantics, B.6 26-vector integration, typed IR, DXBC, SM5, D3D11 creation, rendering or Engine executable changes. Preserve the accepted REA6.1 sources and `SharnouRbxAbi.dll` unchanged. No external toolchain or D3DCompiler_47.dll delegation.
