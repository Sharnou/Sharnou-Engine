# REA6.1B.2-E3.4-B — Primary Native Punctuation, Operator and Directive Qualification

**Disposition:** READY FOR EXACT-HEAD WINDOWS PRIMARY EXECUTION; NOT YET IMPLEMENTED.  
**Parent milestone:** E3.4 — Punctuation, Operators and Opaque Preprocessor Directives.  
**Subgate:** E3.4-B — Primary Windows native qualification.  
**Active prerequisite:** E3.4-A ACCEPTED strictly for native source-fixture compilation, AMD64 PE emission, exact export/import boundary and independently verified unwind metadata.  
**Accepted E3.4-A implementation head:** `ce5b36fc0cd93b2c5f7133c44d6d5f58f9fca3c2`.  
**Accepted E3.4-A DLL SHA-256:** `d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739`.  
**Accepted Sharnou Compiler:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.  
**Parent E3.4 specification blob:** `8fe56c4e2d6577b58f8236b21608ba28cc56ffa6`.  
**Frozen E3.4 input corpus blob:** `859f15d7aa1a51db3616dd627e903e334f0439ee` (33 cases: 23 complete / 10 diagnostics).  
**Accepted E3.2 input corpus:** `cc3582e27c454570530cf370e472b001343bc017`.  
**Accepted E3.3 input corpus:** `8d6351773aeee31c3b46d8fecc97785fce149d46`.  
**E3.4 native source fixture blob:** `cc94978942cbfafafb12200e66ca13df3c3e8283`.

The exact E3.4-B Engine starting head is pinned in issue #26 to the commit containing this subgate specification and its synchronized implementation-plan update. The primary runner/workflow must assert that exact base as an ancestor and verify the immutable fixture/corpus/spec blobs above. Do not float the starting head or any frozen input identity.

## 1. Objective and strict acceptance boundary

E3.4-B must execute the actual Sharnou-Compiler-emitted E3.4 native DLL on Windows Server 2022 AMD64 against the complete frozen E3.2/E3.3/E3.4 expected-event register.

This subgate qualifies the primary native execution and candidate evidence only. It does **not** accept the downloaded independent replay (E3.4-C), aggregate evidence audit (E3.4-D), the entire E3.4 milestone, E3.5, the integrated B.2 lexer, or downstream compiler stages.

The actual exported native function must be loaded from the DLL built from the exact checked-out fixture:
`SharnouRea61B2E34PunctuationOperatorsDirectives(string input, string output)`.

Preserve the established Win64 two-counted-String/four-GP-slot ABI, source borrowing, exact native export name, one-export boundary, and Sharnou-owned compiler/toolchain. No MSVC, Clang, Visual Studio, MSBuild, CMake, LLVM, MinGW, downloaded toolchain, external compiler/assembler/linker, native wrapper, SDK installation, or Compiler language extension is permitted. Keep `SharnouRbxAbi.dll` byte-for-byte unchanged.

## 2. Frozen input rows and deterministic event overlays

E3.4-B must load and verify the original source bytes and original expected-event bytes from all three pinned case corpora before applying any transition. Do not modify the accepted E3.2 or E3.3 source corpus files or the frozen E3.4 corpus file.

The combined test queue is exactly **81 named case rows**:
- 24 accepted E3.2 cases;
- 24 accepted E3.3 cases;
- 33 new E3.4 cases (23 complete scans, 10 diagnostics).

There are **80 unique raw-byte sequences**. The E3.3 `out_of_scope_dot` and E3.4 `bare_dot_punctuation` rows both use source byte `2e`; keep both named rows and execute each independently.

### 2.1 Accepted E3.2-to-E3.3 numeric transition — exactly one

Verify the original E3.2 `out_of_scope_number` raw input `6964656e746966696572203137` and its original OutOfScopeStop stream before replacing its expected events with the E3.3-accepted Identifier, WhitespaceRun, DecimalInteger and EOF sequence.

### 2.2 New E3.2-to-E3.4 transitions — exactly four

Validate the original raw bytes and original E3.2 OutOfScopeStop golden before applying only these overlays:

1. `out_of_scope_punctuation`, hex `6964656e7469666965723b`: Identifier, Semicolon, EOF.
2. `out_of_scope_operator`, hex `6964656e7469666965722b6f74686572`: Identifier, UnsupportedOperator `+`, Identifier, EOF.
3. `out_of_scope_directive`, hex `23696620464f4f`: PreprocessorHash, PreprocessorDirective, PreprocessorBody, EOF.
4. `unclassified_slash`, hex `612f62`: Identifier, UnsupportedOperator `/`, Identifier, EOF.

The accepted E3.2-to-E3.3 migration plus these four E3.2-to-E3.4 transitions leave exactly **19 of the 24 original E3.2 event streams byte-for-byte unchanged**.

### 2.3 New E3.3-to-E3.4 transitions — exactly four

Validate the original raw bytes and original E3.3 OutOfScopeStop golden before applying only these overlays:

1. `out_of_scope_dot`, hex `2e`: Dot, EOF.
2. `out_of_scope_unary_minus`, hex `2d37`: Minus, DecimalInteger, EOF.
3. `out_of_scope_left_paren`, hex `28`: LeftParen, EOF.
4. `out_of_scope_comma_after_integer`, hex `312c`: DecimalInteger, Comma, EOF.

Exactly **20 of the 24 original E3.3 event streams must remain byte-for-byte unchanged**.

### 2.4 Exact overlay accounting

Primary runner and candidate report must independently record:
- one accepted E3.2-to-E3.3 numeric transition;
- four new E3.2-to-E3.4 transitions;
- four E3.3-to-E3.4 transitions;
- 19 unchanged E3.2 golden streams;
- 20 unchanged E3.3 golden streams;
- 33 unmodified E3.4 expected-event rows.

Any additional event-golden transition, modified raw input, unexplained changed stream, missing row or unexpected duplicate row is REVISE.

## 3. Native call matrix and required memory behavior

Each of the 81 named case rows must run in exactly two modes:
- exact output capacity: `event_count * 24` bytes;
- one-byte-short capacity: `event_count * 24 - 1` bytes.

This produces exactly **162 primary native invocations**.

Every invocation must use fresh input and output allocations. Input and output addresses must both exceed 4 GiB. Native return values and complete output event bytes must match the frozen expected trace.

For exact-capacity calls:
- return value equals the complete expected trace byte length;
- every 24-byte event record matches byte-for-byte;
- source bytes remain unchanged;
- the byte immediately after output capacity remains `0xA5`.

For one-byte-short calls:
- return value is exactly `-2`;
- all complete event records preceding the final record match the expected prefix;
- no byte of the final 24-byte record is partially written;
- all unused output bytes remain `0xA5`;
- the external byte immediately after the counted output remains `0xA5`;
- the source span remains byte-for-byte unchanged.

Record the input/output pointers, mode, capacity, status, event count, return value, expected and actual output hashes, source-preservation result, tail result, and sentinel value for all 162 calls.

The native input/output spans remain borrowed counted strings. Do not silently add terminators, decode the input into host text before native calls, or reuse the same pointer pair between calls.

## 4. Exact-head Windows qualification and emitted PE evidence

The primary workflow must run on Windows Server 2022 build 20348, AMD64, with a 64-bit process. It must:
1. verify the exact Engine workflow SHA and that it descends from the issue-pinned E3.4-B start;
2. verify the exact accepted Compiler pin and the six pinned Compiler implementation/regression blobs used by the E3.4-A runner;
3. verify the E3.4 specification, 81-row source corpora, synchronized plan, E3.4 native fixture, E3.2/E3.3 input hashes, and all overlay identities;
4. rerun inherited Compiler regression suites exactly **93/93**;
5. compile the checked-out E3.4 fixture with the pinned `Stage0/SharnouCompiler.ps1`;
6. run the pinned `Tools/SharnouPEVerify.ps1` against the actual DLL;
7. inspect the AMD64 PE32+ export, normal/delay/CLR imports, exception directory, .pdata/.xdata and linked unwind metadata;
8. invoke the actual exported DLL for all 162 primary calls;
9. create a closed SHA-256/byte-size manifest and upload the complete candidate package.

The PE audit must confirm:
- AMD64 PE32+ DLL;
- exactly one named executable-backed non-forwarded export and exact entry-point name;
- normal import, delay-import and CLR directories absent;
- the actual .pdata directory has 10 ordered runtime-function records;
- all ten RUNTIME_FUNCTION records match the sidecar linkmap;
- all ten UNWIND_INFO records are version 1 / flags 0 and match exact linked .xdata bytes;
- the 120-byte DWORD-aligned unwind payload and per-function operation records match the actual PE;
- every sidecar and manifest member hash/size closes.

The accepted E3.4-A DLL SHA is a useful same-source reference, but E3.4-B must compile the source again at its exact current Engine head and audit the newly emitted DLL. Do not substitute a prior artifact for current-head output.

## 5. Primary candidate package requirements

The candidate ZIP must contain at minimum:
- `PrimaryReport.json`;
- `source-identities.json`;
- `suite-results.json`;
- `native-replay.json` with exactly 162 case/mode rows;
- `expected-event-overlay-report.json`;
- all three frozen input corpus files;
- the exact E3.4 Sharnou source fixture;
- the emitted DLL;
- PE, .pdata/.xdata and unwind audit reports;
- Compiler, PE-verifier and runner logs;
- `evidence-manifest.tsv` with SHA-256, byte size and normalized relative path for every other package member.

The report must explicitly retain:
- `native_execution_performed=true`;
- `e3_4_accepted=false`;
- `e3_5_authorized=false`;
- `integrated_b2_22_vectors_executed=false`;
- `b2_aggregate_accepted=false`.

E3.4-B primary success is necessary but insufficient for E3.4 acceptance.

## 6. E3.4-B ACCEPT criteria

E3.4-B ACCEPT requires all of the following on the exact same Engine head:
1. primary Windows Server 2022 AMD64 workflow succeeds;
2. exact Engine/Compiler/spec/corpus/fixture identities pass;
3. inherited Compiler regressions are 93/93;
4. actual Sharnou Compiler-emitted DLL passes full AMD64 PE/import/export/.pdata/.xdata/UNWIND_INFO inspection;
5. exact overlay accounting passes with one plus four plus four transitions and no additional migrations;
6. all 81 named rows and all 162 native calls pass;
7. all pointers exceed 4 GiB, all allocations are unique, all input spans remain unchanged, all exact/short-capacity semantics and sentinels pass;
8. closed manifest and independently readable case-level artifacts are uploaded;
9. no unexplained mismatch or incomplete evidence remains.

A compile-only pass, primary-only partial run, host emulation, copied prior DLL, uninspected artifact, or workflow success label without the actual evidence is insufficient.

## 7. Downstream gates

- **E3.4-C:** separate Windows reviewer downloads the E3.4-B candidate, independently validates all manifest rows and PE/unwind records, reconstructs all nine expected-event transitions from frozen original corpus files, and independently replays all 162 calls against the downloaded DLL. E3.4-C remains blocked until E3.4-B ACCEPT.
- **E3.4-D:** inspect and reconcile primary and independent packages, all 81 case rows, 324 native invocations (162 primary + 162 independent), all nine transitions, PE/unwind boundary and manifest closure. E3.4-D remains blocked until B and C ACCEPT.
- **E3.4 overall:** remains NOT ACCEPTED until B/C/D pass with zero unexplained mismatches.
- **E3.5:** BLOCKED until E3.4 ACCEPT.
- **E3 aggregate / E4 / B.3–B.6 / REA6.2:** remain blocked or not authorized as previously specified.

No PR, merge, release or default-branch promotion is authorized by this subgate.
