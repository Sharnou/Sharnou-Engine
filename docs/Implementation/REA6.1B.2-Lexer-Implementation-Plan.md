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

**Current disposition:** READY FOR EXACT-HEAD WINDOWS EXECUTION — NOT QUALIFIED.  
**Starting Engine head:** `8835b9f61b41fbcb85bd062d4bc8e51d260a3f74`.  
**Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

The objective is to prove that the exact accepted Compiler supports the bounded scalar-state, control-flow, counted-span and helper-call profile needed by a native scanner. This is feasibility only; it is not scanner implementation and does not execute any accepted lexical vector.

### Committed E2 implementation assets

- Native Sharnou source fixture: `tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou`.
- Primary exact-head Windows runner: `tests/rea6-1b2/e2/Run-Rea61B2E2CapabilityProbe.ps1`.
- Independent downloaded-package reviewer: `tests/rea6-1b2/e2/Inspect-Rea61B2E2DownloadedPackage.ps1`.
- Execution workflow: `.github/workflows/dg-0-2c1-rea6-1b2-e2-capability.yml`.
- Test and acceptance protocol: `REA6.1B.2-E2-Bounded-Scanner-Capability-Feasibility.md`.

These files are an implementation candidate and execution harness only. No native pass or acceptance is inferred from their presence. The workflow must execute on Windows Server 2022 AMD64 at the exact pushed Engine head and pin the Compiler at the SHA above.

### Required native coverage

1. Exactly one exported function with exactly two counted String parameters, preserving four Win64 GP argument slots.
2. At least 48 simultaneously live, independently initialized integer locals. All must be mutated and copied into deterministic output so every local is observable.
3. Integer local mutation and fixed-type String initialization/reassignment.
4. Nested `if/else`, nested lexical scopes, nested conditional outcomes, a `while` loop and loop-counter updates.
5. All six comparisons (`<`, `>`, `<=`, `>=`, `==`, `!=`) over runtime values, with cases covering less-than, greater-than and equality.
6. Bounded signed add/subtract/multiply/divide. Division is guarded; the test matrix includes a zero-divisor path which must not execute division. No overflow or undefined operation is intentionally triggered.
7. `sh_string_length`, `sh_span_read_u8_at`, and `sh_span_write_u8` over caller-owned counted spans.
8. Internal helper calls with `String + Integer` and `String + Integer + Integer` parameters, including nested helper-to-helper calls. The three-parameter helper consumes four Win64 GP slots when the String pointer/length pair is counted separately.
9. Actual DLL invocation through the two-counted-String/four-slot ABI with source/output pointers above 4 GiB. Three distinct input vectors each run with exact 66-byte output capacity and one-byte-short 65-byte capacity. Verify all output bytes, return values, input immutability and output sentinels.
10. Actual emitted AMD64 PE32+ DLL audit: exact export set, executable-backed export RVA, no forwarder, complete normal/delay/CLR import-directory boundary, and decoded AMD64 `.pdata/.xdata` unwind metadata for the exported frame.
11. Inherited Compiler regressions exactly 93/93 and a separate Windows reviewer that downloads the candidate, rehashes the closed manifest, independently parses the downloaded DLL and replays all six native cases.

The output layout and exact expected values for the three vectors are specified in `REA6.1B.2-E2-Bounded-Scanner-Capability-Feasibility.md`. A compile-only result, source example, primary-only test or uninspected package is insufficient.

### Sequential internal evidence gates

These are sub-gates within E2, not permission to begin E3:

- **E2.1 — Source/ABI shape:** exact one-export/two-String ABI; 48 live scalar locals; helper signatures; source-level exclusions.
- **E2.2 — Compiler regression and emission:** accepted Compiler identities, 93/93 inherited suites and actual native DLL emission.
- **E2.3 — PE/native execution:** export/import/unwind audit and six high-address exact/one-short native invocations.
- **E2.4 — Independent package review:** full downloaded ZIP closure, independent PE analysis and native replay against the downloaded DLL.

E2 aggregate ACCEPT requires all four gates to pass on the same exact Engine head, with zero unexplained primary/independent mismatches.

### Explicit exclusions and stop conditions

No arrays, general heap allocation, recursion, modulo/remainder, bitwise operations, shifts, compound assignment, `break`, `continue` or nested-function return. Do not add Compiler language features to make the probe pass. If a required positive capability fails, stop with REVISE/DEFER and isolate the smallest required Compiler prerequisite as a separate, independently gated item.

E2 does not implement a scanner, execute any of the 22 lexical vectors, accept aggregate B.2, or authorize B.3 onward. No preprocessor execution, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer, Engine executable or final import-table work. Do not delegate to D3DCompiler_47.dll or use an external compiler, assembler, linker, wrapper, SDK or third-party toolchain. Keep `SharnouRbxAbi.dll` unchanged. No PR, merge, release or default-branch promotion.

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
