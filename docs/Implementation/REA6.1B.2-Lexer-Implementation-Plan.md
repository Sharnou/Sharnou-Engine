# REA6.1B.2-I — Sharnou-Native Byte Lexer Implementation Plan

**State:** B.2 IN PROGRESS; Phase 0 serializer feasibility ACCEPTED; native lexer not implemented.
**Accepted Compiler:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

## 1. Completed prerequisite — Phase 0 serializer feasibility

Windows Server 2022 AMD64 run [47986973844](https://github.com/Sharnou/Sharnou-Engine/actions/runs/47986973844) passed exact-head primary and independent downloaded-package jobs. Inherited Compiler suites passed 93/93; independent reviewer passed 83/83. The 7,680-byte native probe DLL SHA-256 is `2678de31d2cd9e8e9033bf9a04fb7b01f6c084ca354140c42affa6ae6b7d82e7`. It proved the four-slot two-String ABI, >4-GiB pointers, LE-u32 serialization, exact 40-byte output and one-byte-short sentinel boundary.

This is serializer feasibility only. It did not freeze the response contract or implement a scanner.

## 2. E1 — response-envelope contract freeze (sole next gate)

Freeze `REA6.1B.2-Native-Response-Envelope-v1.md` and `tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json` through exact-head validation and an independent Windows downloaded-package review.

Required content: the two-counted-String/four-slot ABI; transport returns -1/-2/-3 and no-write semantics; valid response return 0 with header status 0/1/2; nine u32 LE header fields; diagnostic mapping/span semantics; zero token_count on all non-success responses; exact response lengths; 1 MiB, 100,000-record and 4 MiB bounds; checked arithmetic; two-pass scanning, complete capacity preflight and status-0 header committed last.

E1 ACCEPT requires four recomputed 36-byte wire goldens, exact accepted lexical contract/corpus and source/blob pins, Phase 0 provenance, a closed manifest, exact-head Windows validation and a separate downloaded-package reviewer. Any mismatch is REVISE; incomplete evidence is DEFER.

Scanner source must not start before E1 is ACCEPTED.

## 3. E2 — source-backed lexer implementation feasibility (after E1)

Inspect and test only further Sharnou capabilities required by a bounded scanner. Do not assume arrays, mutable aggregate state, bitwise/remainder operations, recursion, arbitrary control flow or general heap unless exact Compiler source and native execution prove them. If a capability is missing, separately qualify the minimal Compiler prerequisite.

## 4. E3 — staged native scanner components (after E1/E2)

1. Byte cursor and line/column transitions for LF, CR, HT, VT, FF and SP.
2. ASCII validation, identifiers, whitespace and line/block comments.
3. Decimal integer/float grammar, invalid suffixes and exact diagnostic spans.
4. Punctuation and longest-match supported/unsupported operators.
5. Opaque preprocessor hash/directive/body grouping without preprocessing execution.
6. Exact 24-byte token-record serialization and digest.
7. Two-pass full-capacity preflight and failure-header commit behavior.

Keep these as independently testable subcomponents; do not implement an unreviewed monolithic scanner.

## 5. E4 — integrated B.2 native lexer qualification

All 10 positive vectors must match exact token counts and record SHA-256; all 12 negative vectors must match exact diagnostic code, offset, length, line and column. Add empty input, 1 MiB/1 MiB+1, token ceiling/ceiling+1, exact/short capacity, null pointers, >4-GiB pointers, checked-arithmetic limits and no-partial-success tests.

Acceptance requires exact-head Windows Server 2022 AMD64, accepted Engine/Compiler pins, inherited suites 93/93, actual AMD64 PE32+ DLL inspection, native invocation, closed SHA-256 manifest and a separate Windows reviewer that downloads, reparses and replays every vector against the downloaded DLL.

## 6. Scope and blockers

No preprocessing execution, parser, AST, type checker, typed IR, DXBC, SM5, D3D11, rendering, Engine executable or import-table work. Preserve accepted REA6.1/REA.4 inputs and `SharnouRbxAbi.dll` unchanged. No D3DCompiler_47.dll delegation, external toolchain, C++ wrapper, PR, merge or release.

B.3 remains blocked until integrated B.2 lexer ACCEPT; B.4 waits for B.3; B.5 waits for B.4; B.6 waits for B.5; REA6.2 waits for B.6.
