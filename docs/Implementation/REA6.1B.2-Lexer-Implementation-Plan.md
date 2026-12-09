## Superseding governance — 2026-12-09 (all E3 stages accepted; E3 aggregate next)

**This section is authoritative and supersedes every older E3/E4 status below.** E3.1 ACCEPT · E3.2 ACCEPT · E3.3 ACCEPT · E3.4 ACCEPT · E3.5 ACCEPT. The exact E3.5-D 442-call reconciliation and separate downloaded-package review passed on tested head `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8`, workflow run `48317961851`. Its primary job `148352400777` and separate independent job `148352766818` both succeeded. There were 221 B calls + 221 C calls, 221 one-to-one pairs, zero mismatches, zero duplicates and zero missing calls.

| Gate | Current disposition | Boundary |
|---|---|---|
| E3.1 | ACCEPT | Raw byte cursor and position state only. |
| E3.2 | ACCEPT | ASCII validation, whitespace, identifiers and comments only. |
| E3.3 | ACCEPT | Decimal number recognition and invalid-number diagnostics only. |
| E3.4 | ACCEPT | Punctuation, operators and opaque directive classification only. |
| E3.5-A/B/C/D | ACCEPT | Production token record serialization and SHL1 response integration; D reconciled 442 native calls. |
| **E3 aggregate** | **SOLE NEXT MILESTONE — READY FOR IMPLEMENTATION, NOT EXECUTED** | `docs/Implementation/REA6.1B.2-E3-Aggregate-Acceptance.md`; tracking issue #35. It revalidates exact stage artifacts and lineage; no production build or native replay. |
| E4 integrated B.2 lexer | BLOCKED / NOT AUTHORIZED | Requires E3 aggregate ACCEPT and its own separately opened qualification gate. |
| B.3–B.6 / REA6.2 | BLOCKED / NOT AUTHORIZED | Remain downstream of their own sequential gates. |

### E3 aggregate evidence baseline

- E3.1 run `48060298756`, head `f20592142fdd41b87259a206e4520851196650db`: 20 primary + 20 independent calls; Compiler `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.
- E3.2 run `48066435670`, head `1720142eb42ff966b57b4e73d7e47f4823a80849`: 48 + 48 calls; same Compiler pin.
- E3.3 run `48078060532`, head `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6`: 96 + 96 calls; same Compiler pin.
- E3.4-D run `48154964389`, head `5eed994db4438884a4b8e33f05e2f1f0539fc526`: 162 + 162 calls, 192/192 D checks, zero pairwise mismatches; same Compiler pin.
- E3.5-D run `48317961851`, tested head `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8`, acceptance-record head `a65d6308f27fd5cf06a7bbd34fa812b4f8591458`: 221 + 221 calls, 221 pairs, zero mismatches, zero duplicates, zero missing; Compiler `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Aggregate total: **547 primary + 547 independent = 1,094 stage execution observations**. E3.5-A's 13 smoke calls remain separately itemized and are not included in that total.
- E3.1–E3.4 use Compiler `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`; E3.5 uses the separately qualified additive String-pointer-null builtin Compiler `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`. The latter is 12 commits ahead of the earlier pin with no behind commits; this stage-specific version change is deliberate and frozen.

The E3 aggregate audit will re-download 19 exact workflow artifacts by ID, check outer hashes, nested CRCs, every closed manifest and size/hash row, stage/compiler identities, ancestry and the full execution ledger. A separate Windows job will download the exact aggregate package and independently reopen all 19 original stage artifacts. The aggregate audit adds zero native calls and performs no production rebuild. It may set `e3_aggregate_accepted=true` only after both jobs pass. At this point `e3_aggregate_accepted=false`, `b2_aggregate_accepted=false`, and `e4_authorized=false`.

No PR, merge, release, default-branch promotion, Compiler promotion, Engine promotion or branch promotion is authorized. Older E3 status sections retained below are historical and must not override this section.

---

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

### E3.3 — decimal integer/float recognition and invalid-number diagnostics: ACCEPT

Tracking issue: [#25](https://github.com/Sharnou/Sharnou-Engine/issues/25) — CLOSED / ACCEPT.  
Exact implementation Engine head: `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6`.  
E3.3 starting Engine head: `8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229`.  
Frozen specification: `docs/Implementation/REA6.1B.2-E3.3-Decimal-Numbers.md`, blob `b3736064e13582309e2f45ab8514767ddade16b3`.  
Frozen numeric case corpus: `tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json`, blob `8d6351773aeee31c3b46d8fecc97785fce149d46`.  
Accepted Compiler pin: `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

#### E3.3 exact-head acceptance evidence

Windows Server 2022 AMD64 workflow [run 48078060532](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48078060532) completed the exact-head primary and independent downloaded-package jobs successfully:
- Primary Windows checks: **40/40 PASS**.
- Independent downloaded-package checks: **39/39 PASS**.
- Inherited Compiler regression suites: **93/93 PASS**.
- Primary native calls: **96/96 PASS**.
- Independent downloaded-DLL replays: **96/96 PASS**.
- Closed candidate manifest: **19/19 payload rows** independently rehashed and size-verified.

The 48 raw-byte inputs were the 24 E3.2 carry-forward cases plus 24 E3.3 numeric cases. The E3.2 input file remained byte-for-byte unchanged. Exactly one E3.2 expected-event migration was made under the E3.3 numeric ownership rule (`out_of_scope_number`, raw bytes `6964656e746966696572203137`); the other 23 E3.2 expected streams remained byte-for-byte unchanged. Both exact and one-byte-short output capacities passed, with 96 fresh high-address input/output allocation pairs in each job. Source immutability, full-record preflight, trailing-buffer preservation and external `0xA5` guards were verified.

Actual native DLL:
- `SharnouRea61B2E33DecimalNumbers.dll`, AMD64 PE32+, **21,504 bytes**.
- SHA-256: `6bb270516232c7cab9349ca972917dd12d2b71c35e351d95882cd4f046d2063e`.
- Exactly one executable-backed, non-forwarded named export.
- Normal-import, delay-import and CLR import directories empty.
- Seven independently decoded AMD64 runtime-function entries.
- Exported-frame unwind allocation: **18,632 bytes**.

Artifact integrity:
- Candidate inner ZIP SHA-256: `9a91c8ab1c8a02e028552e69dac25567b475a9dd1fe2a5ab615561453e506438`.
- Uploaded primary Actions artifact digest: `721889bbfdee94c657dbd9a662cf529251caf784e8686a94e8b31a91fd7aa146`.
- Independent review artifact digest: `ed1693c9bb8693d3bd7be26dc34bd893a141b5144eff9a60a5cfe0b29106f2e5`.

The downloaded independent review record was separately inspected and returned `PASS_INDEPENDENT_DOWNLOADED_E33_REPLAY`, 39/39 checks, 96/96 native replays and zero failures. The downloaded candidate ZIP passed CRC validation; all 19 manifest rows matched the SHA-256 and byte size of each payload member. The independent report verified all 96 downloaded-DLL replays against the primary return values, output hashes and sentinels.

The first E3.3 trial [run 48075963376](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48075963376) was correctly classified REVISE because the E3.2 numeric OutOfScopeStop expectation had not yet been migrated. The E3.3 specification and both independent harness models were corrected to apply exactly one numeric ownership overlay, then the corrected exact-head run above passed.

**E3.3 disposition: ACCEPT**, strictly for DecimalInteger, DecimalFloat and `SHN_LEX_INVALID_NUMBER`, plus its accepted E3.1/E3.2 carry-forward behavior. The primary and reviewer reports both explicitly retain `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`. This is not acceptance of the complete B.2 lexer.

### E3.4 — punctuation, operators and opaque preprocessor directives: ACTIVE; E3.4-A ACCEPT; E3.4-B NEXT

Tracking issue: [#26](https://github.com/Sharnou/Sharnou-Engine) remains OPEN. E3.4 exact starting Engine head is `045944e2f9368126667ea94e4c8cea3512a28c7e`. Corrected E3.4 specification blob `8fe56c4e2d6577b58f8236b21608ba28cc56ffa6`; corrected E3.4 input corpus blob `859f15d7aa1a51db3616dd627e903e334f0439ee`; accepted Compiler pin `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

**E3.4-A — ACCEPTED strictly for fixture compilation and structural output.** Exact E3.4-A implementation head `ce5b36fc0cd93b2c5f7133c44d6d5f58f9fca3c2`. Windows Server 2022 AMD64 run [48095219044](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48095219044): primary 33/33, Compiler 93/93; independent downloaded-package reviewer 12/12; manifest 16/16. Actual Sharnou-native E3.4 fixture compiled to AMD64 PE32+ DLL, 27,136 bytes, SHA-256 `d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739`. Exact one-export/two-counted-String boundary; normal/delay/CLR imports absent; ten ordered .pdata RUNTIME_FUNCTION records; ten independently cross-checked UNWIND_INFO records against actual .pdata/.xdata and downloaded sidecars. A-gate report explicitly records `native_execution_performed=false`. This ACCEPT does not qualify token classification.

**E3.4-B — SOLE NEXT ACTIVE SUBGATE.** Frozen subgate document: `docs/Implementation/REA6.1B.2-E3.4-B-Primary-Native-Qualification.md`, blob `89cfb9abb2c9c4bc1497f1c0a4a99e2372780653`. The exact E3.4-B starting Engine head is pinned by issue #26 to the commit containing this document and this synchronized plan. B reruns the accepted Compiler suites 93/93, compiles the E3.4 source at its own exact head, reconstructs the exact nine overlays, and invokes the emitted DLL for all 81 case rows using exact and one-byte-short capacity: **162 primary native calls**. It validates high pointers, fresh allocations, full-record preflight, event bytes, source immutability, guards, PE/import/export/unwind metadata and a closed candidate manifest.

**E3.4-C — BLOCKED until B ACCEPT.** A separate Windows reviewer downloads the primary package, independently reconstructs all nine expected-event transitions, rehashes all manifest rows, independently audits PE/unwind and replays all 162 calls against the downloaded DLL.

**E3.4-D — BLOCKED until B and C ACCEPT.** Reconcile 81 named rows and 324 combined primary/independent calls, all nine expected-event transitions, PE/unwind and closed manifests. E3.4 as a whole stays NOT ACCEPTED until D ACCEPT with zero unexplained mismatches.

The combined inputs remain 81 named rows (24 E3.2 + 24 E3.3 + 33 E3.4), 80 unique raw-byte sequences. The overlay register remains one accepted E3.2-to-E3.3 numeric transition, four E3.2-to-E3.4 transitions and four E3.3-to-E3.4 transitions; 19 original E3.2 and 20 original E3.3 golden streams remain unchanged.

- **E3.4-A:** ACCEPT (compile/PE/unwind only; no lexical inputs executed).
- **E3.4-B:** SOLE NEXT ACTIVE SUBGATE; exact-head primary native 162-call qualification pending.
- **E3.4-C/D:** BLOCKED behind prior gates.
- **E3.4 overall:** NOT ACCEPTED.
- **E3.5:** BLOCKED until E3.4 ACCEPT.
- E3 aggregate remains NOT ACCEPTED; E4, B.3–B.6 and REA6.2 remain blocked/downstream-not-authorized.

## E4 — integrated B.2 native lexer qualification (BLOCKED until E3 ACCEPT)

Match all 10 positive token counts and SHA-256 digests and all 12 negative diagnostic tuples. Add empty input, max source and max+1, token count ceiling and ceiling+1, exact and one-byte-short output capacity, null pointers, >4-GiB pointers, checked arithmetic, CR/LF/TAB edges, comments, and no-partial-success failure behavior.

Acceptance requires exact-head Windows Server 2022 AMD64, accepted Engine/Compiler pins, inherited Compiler suites 93/93, actual emitted PE32+ DLL inspection, native invocation, closed SHA-256 manifest and a separate Windows reviewer that downloads the artifact, recomputes every manifest row and replays all 22 vectors against the downloaded DLL.

## Scope and downstream blockers

No preprocessing execution, grammar parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, rendering, Engine executable or final import-table work. Keep accepted REA6.1 and original HLSL bytes unchanged. Keep `SharnouRbxAbi.dll` unchanged. No D3DCompiler_47.dll delegation or external toolchain.

B.3 remains blocked until complete B.2 lexer ACCEPT; B.4 waits for B.3; B.5 waits for B.4; B.6 waits for B.5; REA6.2 waits for B.6.
