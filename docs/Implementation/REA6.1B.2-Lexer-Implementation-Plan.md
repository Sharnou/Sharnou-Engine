# REA6.1B.2-I — Sharnou-Native Byte Lexer Implementation Plan

**Overall B.2 state:** IN PROGRESS — NOT ACCEPTED.
**Accepted prerequisites:** B.2 lexer specification/corpus; Phase 0 native serializer feasibility; E1 response-envelope contract freeze.
**Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

## Completed prerequisite gates

### Phase 0 — native LE-u32 serializer feasibility: ACCEPT

Windows Server 2022 AMD64 run [47986973844](https://github.com/Sharnou/Sharnou-Engine/actions/runs/47986973844) passed primary and independent downloaded-package jobs. Inherited Compiler suites passed 93/93; independent review passed 83/83. The 7,680-byte native probe DLL SHA-256 was `2678de31d2cd9e8e9033bf9a04fb7b01f6c084ca354140c42affa6ae6b7d82e7`. The native test proved the two-counted-String four-slot ABI, >4-GiB input/output pointers, four-byte LE stores, exact 40-byte vector and one-byte-short capacity sentinel.

### E1 — native response-envelope v1: ACCEPT / FROZEN

Windows Server 2022 AMD64 run [48032523273](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48032523273) passed both jobs. The primary validator passed 59/59 checks. The independent Windows downloaded-package reviewer passed 96/96 checks. Candidate outer artifact SHA-256: `2582a4850829c816e8866dcc6f11558bf81fea10a5578877d6613df153f439ab`. Inner candidate ZIP SHA-256: `a003b16317d9bfacab90f7b1160fc9cc158dec0c7729e616e0892d459faba3c5`; its 12/12 closed-manifest rows were independently verified. Independent review artifact SHA-256: `efa4b6a91207aa83cd8f7db8cbae77ed98556925227060c1d102aea3c6e08335`.

The frozen 36-byte SHL1 header and transport contract is in `REA6.1B.2-Native-Response-Envelope-v1.md` and `REA6.1B.2-Response-Envelope-v1.json`. It fixes the two-String/four-slot ABI, transport returns -1/-2/-3, status 0/1/2, diagnostic mapping, 24-byte token record placement, resource ceilings, two-pass scan, full-capacity preflight and header-last success commit.

These acceptances do not establish a lexer. No lexical vector has been executed by a Sharnou lexer.

## E2 — bounded scanner capability feasibility (SOLE NEXT AUTHORIZED MILESTONE)

Objective: prove that the exact accepted Compiler supports the scalar-state/control-flow/helper-call profile required by a bounded native scanner, without arrays, general allocation, recursion or language extensions.

Required exact-head native probe coverage:
1. Mutable integer locals and fixed-type String locals/assignments.
2. At least 48 independent scalar local slots, with deterministic value propagation and stack-frame validation.
3. `if/else`, nested lexical blocks, `while`, loop-counter updates and all six integer comparisons (`<`, `>`, `<=`, `>=`, `==`, `!=`).
4. Checked signed integer add/subtract/multiply/divide within valid range; division by zero and overflow remain fail-closed.
5. `sh_string_length`, `sh_span_read_u8_at`, and `sh_span_write_u8` on caller-owned spans.
6. Helper calls using `String + Integer` and `String + Integer + Integer` argument shapes, including nested helper calls. The latter consumes exactly four Win64 GP argument slots.
7. Export remains exactly two counted String parameters; no fifth argument.
8. Runtime execution against the actual emitted AMD64 PE32+ DLL, with source/output pointers above 4 GiB, exact output bytes, one-short bounded-write behavior, sentinels and return-value checks.
9. Inherited Compiler suites remain 93/93; the downloaded DLL and candidate manifest are independently inspected and replayed.

Capability exclusions must be explicit: no arrays, no general heap, no recursion, no modulo, no bitwise operations, no shifts, no compound assignment, no break/continue and no nested-function return. The scanner design must use supported scalar-state patterns only; if any required capability fails, E2 is REVISE/DEFER and the smallest necessary Compiler prerequisite is separately gated.

E2 ACCEPT does not implement scanning or execute the 22 lexical corpus. It only qualifies the bounded language/runtime profile needed for E3.

## E3 — staged scanner implementation (BLOCKED until E2 ACCEPT)

- E3.1 byte cursor, counted source access and line/byte-column state.
- E3.2 ASCII validation, whitespace, identifiers and comment handling.
- E3.3 decimal integer/float scanning and exact malformed-number diagnostics.
- E3.4 punctuation, longest-match operators and opaque preprocessor directive/body tokens.
- E3.5 exact 24-byte token serialization and the E1 frozen response header.

Each substage must have exact small input/output fixtures and native runtime evidence before the next substage proceeds. No preprocessor execution is allowed.

## E4 — integrated B.2 native lexer qualification (BLOCKED until E3 ACCEPT)

Match all 10 positive token counts and SHA-256 digests and all 12 negative diagnostic tuples. Add empty input, max source and max+1, token count ceiling and ceiling+1, exact and one-byte-short output capacity, null pointers, >4-GiB pointers, checked arithmetic, CR/LF/TAB edges, comments, and no-partial-success failure behavior.

Acceptance requires exact-head Windows Server 2022 AMD64, accepted Engine/Compiler pins, inherited Compiler suites 93/93, actual emitted PE32+ DLL inspection, native invocation, closed SHA-256 manifest and a separate Windows reviewer that downloads the artifact, recomputes every manifest row and replays all 22 vectors against the downloaded DLL.

## Scope and downstream blockers

No preprocessing execution, grammar parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, rendering, Engine executable or final import-table work. Keep accepted REA6.1 and original HLSL bytes unchanged. Keep `SharnouRbxAbi.dll` unchanged. No D3DCompiler_47.dll delegation or external toolchain.

B.3 remains blocked until complete B.2 lexer ACCEPT; B.4 waits for B.3; B.5 waits for B.4; B.6 waits for B.5; REA6.2 waits for B.6.
