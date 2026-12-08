# REA6.1B.2 — Native response-envelope contract v1

## Disposition and scope

**E1 ACCEPTED / FROZEN — response-envelope specification only.** The accepted version-1 contract is pinned in the accompanying JSON and the `acceptance_evidence` record. No lexer implementation is included.

This document defines the transport envelope between the host and the B.2 Sharnou-native byte lexer. It does not change accepted lexical rules, token IDs, token field order, source positions or the 22-vector corpus.

The preceding Phase 0 serializer feasibility gate is ACCEPTED at Windows Server 2022 AMD64 workflow run 47986973844. The actual native DLL proved the two-counted-String four-slot ABI, >4-GiB pointers, LE-u32 serialization, exact 40-byte writes and one-byte-short bounded-write behavior; its independent downloaded-package reviewer passed 83/83 checks. This is serializer evidence only; it did not implement a lexer.

**E1 DISPOSITION: ACCEPTED / FROZEN.** Exact-head Windows validation and separate downloaded-package review passed at workflow run [48032523273](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48032523273). The primary validator passed 59/59 checks; the independent reviewer passed 96/96 checks. The downloaded candidate outer artifact SHA-256 is `2582a4850829c816e8866dcc6f11558bf81fea10a5578877d6613df153f439ab`; the inner candidate ZIP SHA-256 is `a003b16317d9bfacab90f7b1160fc9cc158dec0c7729e616e0892d459faba3c5`; all 12 closed-manifest rows were independently recomputed and matched. The independent review artifact SHA-256 is `efa4b6a91207aa83cd8f7db8cbae77ed98556925227060c1d102aea3c6e08335`.

This ACCEPT freezes only the native response transport contract. Scanner implementation remains blocked until the next source-backed scanner capability feasibility gate passes.

## 1. Native call ABI

The export signature is `int32 Lexer(String input_source, String output_response)`. Each counted String is pointer plus byte length/capacity. Two Strings consume all four Win64 integer argument slots. There is no fifth argument, NUL-termination requirement, retained pointer, allocator-owned output or OS API dependency.

Both pointers must be non-null. Empty source is represented by a non-null input pointer and length zero; success returns exactly one EOF at offset 0, line 1, column 1. The caller must keep source bytes immutable for the complete call.

| Return | Meaning | Output guarantee |
|---:|---|---|
| `0` | Complete response committed; inspect header.status. | Status 0, 1 or 2 is valid. |
| `-1` | Input or output pointer is null. | No output writes. |
| `-2` | Output pointer non-null, capacity below 36 bytes. | No output writes. |
| `-3` | Unexpected bounded write failure. | No response committed; caller discards entire output span. |

Pointer validation precedes capacity validation. A non-null zero-capacity output returns -2; a null output returns -1.

## 2. Fixed 36-byte response header

The header is nine consecutive 32-bit little-endian fields. Magic `0x314C4853` serializes as ASCII bytes `SHL1`.

| Offset | Field | Contract |
|---:|---|---|
| 0 | magic | `0x314C4853` (`SHL1`). |
| 4 | header_size_bytes | Exactly 36. |
| 8 | status | 0 success; 1 lexical diagnostic; 2 resource/capacity failure. |
| 12 | token_count | Count of 24-byte records; exactly one final EOF on status 0; zero on all failures. |
| 16 | diagnostic_kind | 0 none; 1 invalid character; 2 invalid number; 3 unterminated comment; 4 non-ASCII source. |
| 20 | diagnostic_byte_offset | Zero-based byte offset; zero without lexical diagnostic. |
| 24 | diagnostic_byte_length | Diagnostic span length; zero without lexical diagnostic. |
| 28 | diagnostic_line | One-based logical line; zero without lexical diagnostic. |
| 32 | diagnostic_column | One-based byte column; zero without lexical diagnostic. |

The header has no padding and is exactly 36 bytes. A protocol-version change must use a new magic/version contract.

## 3. Token records and exact length

Token records start at offset 36. Each remains exactly 24 bytes: six u32 little-endian fields in order `kind`, `flags`, `source_byte_offset`, `source_byte_length`, `line`, `column`. B.2 flags are zero.

For success, exact response length is checked `36 + token_count * 24`. Token SHA-256 is over concatenated token records only; header excluded. No padding or trailing terminator is allowed.

## 4. Status and diagnostic semantics

**Status 0 — SUCCESS.** Full token stream is present, contains at least one record and ends with exactly one EOF. All diagnostic fields are zero. Valid response length is `36 + token_count * 24`.

**Status 1 — LEXICAL_DIAGNOSTIC.** No token records; token_count zero. Diagnostic kind maps exactly: 1 `SHN_LEX_INVALID_CHARACTER`; 2 `SHN_LEX_INVALID_NUMBER`; 3 `SHN_LEX_UNTERMINATED_COMMENT`; 4 `SHN_LEX_NON_ASCII_SOURCE`. Header positions match the accepted lexer contract. Valid response length 36.

Diagnostic spans: invalid character is first offending byte (length 1); invalid number spans numeric spelling plus contiguous identifier continuation; unterminated block comment spans opening slash through EOF; non-ASCII source is first non-ASCII byte only (length 1), including BOM at offset 0.

**Status 2 — RESOURCE_OR_CAPACITY_FAILURE.** No token records; token_count and all diagnostic fields zero. Causes include source >1 MiB, >100,000 records including EOF, checked arithmetic/response limit failure, or capacity that can hold the header but not the full successful response. Valid response length 36.

When output capacity is at least 36 but smaller than the complete success response, emit only status 2. Never write partial records or a status-0 header.

## 5. Limits

| Limit | Value |
|---|---:|
| Source | 1,048,576 bytes |
| Records including EOF | 100,000 |
| Token record | 24 bytes |
| Maximum record payload | 2,400,000 bytes |
| Maximum response payload | 4,194,304 bytes |

All multiplication/addition in `36 + token_count * 24` is checked before pass 2.

## 6. Two-pass commit protocol

1. **Pass 1 — read-only:** validate/count the entire source, identify the first lexical diagnostic or exact successful token count. No output writes.
2. **Preflight:** enforce source/token limits, checked arithmetic and complete output capacity.
3. **Failure:** lexical errors emit status 1, zero records and exact diagnostic. Resource/capacity failures with at least 36 output bytes emit status 2, zero records and zero diagnostic fields.
4. **Success:** re-scan immutable source, write every record, then write status-0 header last as the commit record.

If any bounded store fails unexpectedly, return -3 and require the caller to discard the entire span. The host consumes records only when return is zero and header.status is zero.

## 7. Golden header vectors

The accompanying JSON contains four exact 36-byte wire vectors: successful empty source with one EOF; invalid character at byte zero; source too large; and capacity too short for complete records. The two resource vectors intentionally share the same status-2 header.

## 8. Qualification boundary

The E1 gate validates the contract schema, the four 36-byte goldens, diagnostic mapping to the accepted lexical corpus, frozen source/blob pins, prior Phase 0 provenance and closed-manifest packaging. Its independent Windows job downloads and re-checks the package.

E1 does not emit a lexer DLL or execute the 22 lexical vectors. Native scanner implementation and all 22 runtime replays remain the next separately gated B.2 stage. B.3 and later milestones remain blocked.
