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

## E2 — bounded scanner capability feasibility: ACCEPT

**Final disposition:** ACCEPT — exact-head Windows primary execution and independent downloaded-package replay both passed.  
**Starting Engine head:** `8835b9f61b41fbcb85bd062d4bc8e51d260a3f74`.  
**Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

The objective is to prove that the exact accepted Compiler supports the bounded scalar-state, control-flow, counted-span and helper-call profile needed by a native scanner. This is feasibility only; it is not scanner implementation and does not execute any accepted lexical vector.


### E2 final qualification evidence — ACCEPT

Windows Server 2022 AMD64 workflow [run 48055254016](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48055254016) completed successfully on exact Engine head `db6a1449385e15cbc30aa09fb0932890dbc47e04`, rooted at accepted E2 starting head `8835b9f61b41fbcb85bd062d4bc8e51d260a3f74`, with Compiler pin `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

- Primary exact-head Windows job: **23/23 checks, 0 failures**.
- Independent downloaded-package Windows job: **30/30 checks, 0 failures**.
- Inherited Compiler regressions: **93/93** (PE exports 26/26, PE host invocation 33/33, String pointer/length ABI 11/11, Stage7A 23/23).
- Actual emitted DLL: AMD64 PE32+, 23,040 bytes, SHA-256 `4947f22bf68aab3ab73141517c2bf6d761cbeecde3f564456f429bc2ef029c73`.
- Export boundary: exactly one named executable-backed export, no forwarder; normal-import, delay-import and CLR directories are all absent.
- Unwind: four runtime-function entries independently decoded; exported-frame allocation is 14,840 bytes and exceeds the 192-byte live-local lower bound.
- Native replay: all six primary cases and all six independent downloaded-DLL replays passed. Input and output pointers exceeded 4 GiB; exact 66-byte output and one-byte-short 65-byte output behaved as specified; all sentinels remained `0xA5`; primary and independent return values/output hashes matched.
- Candidate outer artifact SHA-256: `c9d8f98e9efcc8ee810d8e1e213961939964bae9e0b7a225eb48922ec511ff68`.
- Candidate inner ZIP SHA-256: `9443ed5289eabd199a94f4daff38b00d492f709254c4efb76fc3473b554269dd`.
- Independent review artifact SHA-256: `f85409121a2ea56b16cde814c7f62d7290a9535b65972a600479166df84ad9eb`.
- Downloaded candidate manifest: **17/17 non-manifest payload members** independently rehashed and size-verified; exact closure, no duplicate or unsafe paths.
- Accepted E2 fixture Git blob: `5e50bf924993736ffb0988b87c3db43412f7369c`.

Earlier failed attempts identified and corrected E2 harness/test defects before the accepted run: explicit native interop argument typing, a nested-helper test offset inconsistent with its own expected vector, PowerShell helper-name recursion shadowing external `git`, and malformed `[BitConverter]` invocation syntax. These changes did not change the accepted Compiler pin or add language features.

**Boundary:** E2 proves bounded capability feasibility only. It did not implement the scanner and did not execute any lexical corpus vector. Primary and independent reports record `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`.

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

These sequential E2 evidence gates all passed on the same exact Engine head:

- **E2.1 — Source/ABI shape:** exact one-export/two-String ABI; 48 live scalar locals; helper signatures; source-level exclusions.
- **E2.2 — Compiler regression and emission:** accepted Compiler identities, 93/93 inherited suites and actual native DLL emission.
- **E2.3 — PE/native execution:** export/import/unwind audit and six high-address exact/one-short native invocations.
- **E2.4 — Independent package review:** full downloaded ZIP closure, independent PE analysis and native replay against the downloaded DLL.

E2 aggregate is ACCEPTED: all four gates passed on the same exact Engine head, with zero unexplained primary/independent mismatches.

### Explicit exclusions and stop conditions

No arrays, general heap allocation, recursion, modulo/remainder, bitwise operations, shifts, compound assignment, `break`, `continue` or nested-function return. Do not add Compiler language features to make the probe pass. If a required positive capability fails, stop with REVISE/DEFER and isolate the smallest required Compiler prerequisite as a separate, independently gated item.

E2 does not implement a scanner, execute any of the 22 lexical vectors, accept aggregate B.2, or authorize B.3 onward. No preprocessor execution, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer, Engine executable or final import-table work. Do not delegate to D3DCompiler_47.dll or use an external compiler, assembler, linker, wrapper, SDK or third-party toolchain. Keep `SharnouRbxAbi.dll` unchanged. No PR, merge, release or default-branch promotion.

## E3 — staged scanner implementation (E3.2 SOLE NEXT; E3.1 ACCEPTED)

**E3.1 is ACCEPTED. E3.2 is now the sole next authorized substage.** E3 aggregate is not accepted.

### E3.1 — byte cursor and position state: ACCEPT
Windows Server 2022 AMD64 workflow [run 48060298756](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48060298756) passed on exact Engine head `f20592142fdd41b87259a206e4520851196650db`, rooted at E3.1 starting head `771317844a00c7bf5ed5a9f263f0e2515878db2f`, Compiler pin `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

- Primary native Windows qualification: **31/31 checks**.
- Independent downloaded-package Windows review: **34/34 checks**.
- Inherited Compiler regression suites: **93/93**.
- Ten raw-byte cases, exact and one-byte-short: **20/20 primary calls and 20/20 independent downloaded-DLL replays**.
- Closed candidate manifest: **18/18 payload members independently rehashed and sized**.
- Actual DLL: AMD64 PE32+, 15,872 bytes, SHA-256 `22886da2c9c43f83dffbfe0597efac720c66cd21625a48f4da5ea6d0d08b7591`; seven PE sections; exact one executable-backed non-forwarded export; normal/delay/CLR imports absent; three independently decoded unwind entries; exported frame allocation 12,888 bytes.
- Candidate outer artifact SHA-256: `86d1bf0f0b4c9cf0359d3951897cae9721eca401b7f9593ffe49b754bb1a397a`.
- Candidate inner ZIP SHA-256: `0c8d13a7ef992e93a101a47362b2e3bfa76a3f26ec617319e07d04640e6b8bb6`.
- Independent review artifact SHA-256: `ad1add29a7655524513fd515039c849715913c26a9e3ba1012a1724b7aea41cf`.

The 1 MiB maximum case produced an 832-byte bounded trace and independently matched final state `offset=1,048,576; line=257; column=1`. All native calls used fresh pointers above 4 GiB, preserved source bytes and `0xA5` sentinels, and primary/reviewer traces matched exactly.

After the E3.1 acceptance documentation and final specification blob were pinned, a further exact-head consistency run [48062004876](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48062004876) passed on `8352d08d56091f43c0dfce242fa0c796fd77dd8c`: primary 31/31, independent review 34/34, inherited Compiler regressions 93/93. Candidate artifact SHA-256 `b9291d26d8c57679dc77a1878dffcb0b56ae48f7aae1c502d0a8d0370bbfbd5b`; independent review artifact SHA-256 `78fb53ace6f0c77005d50dc1d69534bb33f55cbd2a5da844a8ec44128382a81a`.

**Boundary:** E3.1 accepts only raw byte Peek/Advance and source-position progression. It does not implement ASCII validation, whitespace/comment handling, identifiers, numbers, punctuation/operators, directives, production token records, or any of the 22 lexical vectors. Both evidence reports record `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`.

### E3.2 — ASCII validation, trivia, identifiers and comments: ACCEPT

Tracking issue: [#24](https://github.com/Sharnou/Sharnou-Engine/issues/24) — CLOSED / ACCEPT.  
Exact implementation Engine head: `1720142eb42ff966b57b4e73d7e47f4823a80849`.  
Frozen specification: `docs/Implementation/REA6.1B.2-E3.2-ASCII-Identifiers-Comments.md`, blob `4e6315852ec342d4849aa8ec9ace9bc5622ca15e`.  
Frozen case corpus: `tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json`, blob `cc3582e27c454570530cf370e472b001343bc017`.  
Accepted Compiler pin: `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

#### E3.2 exact-head acceptance evidence

Windows Server 2022 AMD64 workflow [run 48066435670](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48066435670) completed both jobs successfully on exact Engine head `1720142eb42ff966b57b4e73d7e47f4823a80849`:
- Primary native candidate: **34/34 PASS**, zero failures.
- Independent downloaded-package review: **34/34 PASS**, zero failures.
- Inherited Compiler regression suites: **93/93 PASS**.
- All 24 frozen E3.2 case streams passed in both exact-capacity and one-byte-short modes: **48/48 primary native calls**.
- Independent replay against the separately downloaded DLL: **48/48 calls PASS**, with 48 unique input and 48 unique output allocations, all pointers above 4 GiB, source spans unchanged, and guard sentinels preserved.
- Closed candidate manifest: **18/18 payload members** independently rehashed and size-verified; 19 ZIP members including the manifest itself.
- Independent reviewer verified downloaded ZIP closure, every manifest row, source/spec/corpus/compiler pins, exact export, import directories, unwind records, LoadLibraryW, GetProcAddress, and equality of every downloaded-DLL replay with primary return/output evidence.

Actual native DLL:
- File: `SharnouRea61B2E32AsciiComments.dll`.
- Size: **18,432 bytes**.
- SHA-256: `c4fee44d92c879e7cda3be07eb52749fc000d8b3646df8a37ba53de172959521`.
- PE: AMD64 PE32+ DLL, 7 sections, exactly one named executable-backed non-forwarded export.
- Normal-import, delay-import and CLR directories are empty.
- Six runtime-function records were independently decoded; exported frame allocation: **15,496 bytes**.

Artifact integrity:
- Candidate inner ZIP SHA-256: `b0829b421683877d70248799d1a8ece6b3b078cff689b957979052dd4ec11db5`.
- Uploaded primary Actions artifact digest: `30275f4ef9625679a70d9c179e39285a1510ef83a51e2933d59693d67b4dfc11`.
- Independent review artifact digest: `eb8ed6c5fd9b2262167d97dc262bd0f24f07d043fdcade94eb207f2a22afdfde`.

The same exact Engine head was also reconfirmed for accepted prerequisites:
- E2 [run 48066435522](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48066435522): primary **23/23**, independent **30/30**, Compiler regressions 93/93.
- E3.1 [run 48066435457](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48066435457): primary **31/31**, independent **34/34**, Compiler regressions 93/93; 20 primary plus 20 independent downloaded-DLL cursor calls.

**E3.2 disposition: ACCEPT — only the bounded ASCII/source validation, whitespace/trivia, identifier and line/block comment behavior described by its frozen specification.** The candidate report explicitly records `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`. This acceptance does not establish numeric scanning, punctuation/operators/directives, production token records, the integrated 22-vector lexer, E3 aggregate, E4, or B.2 aggregate acceptance.

### E3.3 — decimal integer/float recognition and invalid-number diagnostics: SOLE NEXT AUTHORIZED SUBSTAGE

Tracking issue: [#25](https://github.com/Sharnou/Sharnou-Engine/issues/25) — OPEN; exact baseline and immutable input hashes are pinned there.  
Specification: `docs/Implementation/REA6.1B.2-E3.3-Decimal-Numbers.md`.  
New numeric case corpus: `tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json`, blob `8d6351773aeee31c3b46d8fecc97785fce149d46`.  
E3.2 carry-forward corpus: `tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json`, blob `cc3582e27c454570530cf370e472b001343bc017`.  
Exact E3.3 starting Engine head is pinned in issue #25 to `8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229`, the commit containing the clarified E3.3 specification and numeric case corpus. The earlier proposed head `092a0157a6b2c360beaee1a96fafd5f5dd6e3645` is superseded because the expected-event scope transition needed to be frozen explicitly.

E3.3 adds only `[0-9]+` DecimalInteger, `\.[0-9]+` and `[0-9]+\.[0-9]*` DecimalFloat, and terminal `SHN_LEX_INVALID_NUMBER` diagnostics when a numeric spelling is immediately followed by a maximal identifier-continuation run. Dot punctuation and unary Minus remain E3.4 scope. It replays all 24 accepted E3.2 regression cases plus 24 new numeric cases in exact/one-byte-short mode: **96 primary native calls and 96 independent downloaded-DLL calls**.

**Carry-forward scope transition:** the E3.2 input case `out_of_scope_number` (`identifier 17`) was intentionally an `OutOfScopeStop` at offset 11 in E3.2. E3.3 now owns the numeric suffix, so its expected stream becomes Identifier, WhitespaceRun, DecimalInteger, EOF at offsets `0/10/11/13`. The raw-byte case remains unchanged; all other 23 E3.2 event goldens remain unchanged. Both primary and independent reviewers must implement this one explicit overlay and verify the exact original bytes before replay.

**First exact-head execution outcome:** run [48075963376](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48075963376) compiled and linked a native E3.3 AMD64 DLL but did not qualify E3.3. The first mismatch was the inherited `out_of_scope_number` expectation: the native E3.3 scanner correctly advanced beyond the E3.2 stop and required a DecimalInteger plus EOF, while the runner still supplied E3.2's former OOS trace. This exposed a specification/test-transition omission. The E3.2 implementation remains accepted; the correction is to the E3.3 expected-event overlay, not to E3.2 behavior. The run is REVISE, not ACCEPT.

**E3.3 implementation and Windows execution are NOT YET DONE.** Its specification/corpus generation is not implementation or qualification evidence. E3.4 and E3.5 remain blocked pending immediate predecessor acceptance. E3 aggregate, E4, B.3–B.6 and REA6.2 remain blocked/downstream. B.2 aggregate remains NOT ACCEPTED.

#### E3.3 implementation candidate and Windows qualification harness — NATIVE EXECUTION PENDING

The first E3.3 Sharnou-native classifier extension and its primary/independent Windows qualification harness are assembled against the pinned specification, input corpora and Compiler identity. These files are candidate implementation assets only; no native compilation, PE qualification or DLL replay is accepted until the Windows workflow completes.

- Sharnou-native numeric fixture: `tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou` (blob `ce2dd6fe1f3916a230b5946febdfa154f2b728c7`).
- Primary Windows runner: `tests/rea6-1b2/e3-3/Run-Rea61B2E33DecimalNumbers.ps1`.
- Independent downloaded-package reviewer: `tests/rea6-1b2/e3-3/Inspect-Rea61B2E33DownloadedPackage.ps1`.
- Windows workflow: `.github/workflows/dg-0-2c1-rea6-1b2-e3-3-decimal-numbers.yml`.

The harness replays all 24 accepted E3.2 cases plus all 24 E3.3 numeric cases, in exact and one-byte-short capacity modes: 96 primary native calls and 96 independent calls against the downloaded DLL. It also reruns the 93/93 accepted Compiler regressions, inspects actual AMD64 PE32+ export/import/unwind structures, validates source/Compiler/corpus pins and closes a SHA-256/size manifest.

**Current E3.3 qualification status:** the first native attempt [run 48075963376](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48075963376) emitted and linked an AMD64 PE32+ DLL but failed because the E3.2 `out_of_scope_number` expected stream was not migrated to the E3.3 numeric owner; independent downloaded-DLL replay was therefore not qualified. The E3.3 specification now freezes exactly one transition while leaving the E3.2 source corpus bytes and the other 23 E3.2 expected streams unchanged.

The primary runner and independent reviewer now each verify the original E3.2 OutOfScopeStop golden and exact source hex before applying their own four-record Identifier/WhitespaceRun/DecimalInteger/EOF overlay. Both recompute the 48-case queue after that migration and require 23 unchanged E3.2 goldens plus exactly one scope transition. The primary report records those counts and still sets `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`.

- Updated E3.3 starting-head pin: `8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229`.
- Clarified E3.3 specification blob: `b3736064e13582309e2f45ab8514767ddade16b3`.
- E3.3 native source fixture blob: `ce2dd6fe1f3916a230b5946febdfa154f2b728c7`.
- Primary runner with the numeric ownership overlay: blob `5c40980ca5f37f0244aaf6b7da58999d7f0ab7eb`.
- Independent reviewer with the same independently computed overlay: blob `944b8caf95e4d3483b60263941dde05583d6fe3a`.

**The corrected exact-head Windows run and downloaded-package review are still pending.** The earlier failure remains REVISE, not ACCEPT. E3.3 remains the sole next authorized substage; E3.4/E3.5/E3 aggregate/E4/B.2 remain blocked or not accepted.

- **E3.2:** ACCEPT.
- **E3.3:** SOLE NEXT AUTHORIZED SUBSTAGE; exact-head native implementation and independent replay pending.
- **E3.4:** BLOCKED until E3.3 ACCEPT; punctuation, longest-match operators and opaque preprocessor directive/body tokens.
- **E3.5:** BLOCKED until E3.4 ACCEPT; production 24-byte token serialization and frozen E1 response-envelope integration.

Each substage requires exact-head Windows native DLL execution, the accepted Compiler pin, 93/93 inherited regressions, source/PE/import/unwind inspection, closed candidate manifest, and independent downloaded-package replay before the next substage is authorized. No preprocessing execution is allowed.

## E4 — integrated B.2 native lexer qualification (BLOCKED until E3 ACCEPT)

Match all 10 positive token counts and SHA-256 digests and all 12 negative diagnostic tuples. Add empty input, max source and max+1, token count ceiling and ceiling+1, exact and one-byte-short output capacity, null pointers, >4-GiB pointers, checked arithmetic, CR/LF/TAB edges, comments, and no-partial-success failure behavior.

Acceptance requires exact-head Windows Server 2022 AMD64, accepted Engine/Compiler pins, inherited Compiler suites 93/93, actual emitted PE32+ DLL inspection, native invocation, closed SHA-256 manifest and a separate Windows reviewer that downloads the artifact, recomputes every manifest row and replays all 22 vectors against the downloaded DLL.

## Scope and downstream blockers

No preprocessing execution, grammar parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, rendering, Engine executable or final import-table work. Keep accepted REA6.1 and original HLSL bytes unchanged. Keep `SharnouRbxAbi.dll` unchanged. No D3DCompiler_47.dll delegation or external toolchain.

B.3 remains blocked until complete B.2 lexer ACCEPT; B.4 waits for B.3; B.5 waits for B.4; B.6 waits for B.5; REA6.2 waits for B.6.
