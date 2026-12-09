# REA6.1B.2-E3.5-A — Production Response Implementation and Compile/PE Qualification

**Disposition:** E3.5-A compile/PE result is accepted only for its original scope; upgraded A compile/PE + bounded native smoke qualification is PENDING a new exact-head run and independent downloaded-artifact replay.  
**Parent milestone:** REA6.1B.2-E3.5 — Production Token Serialization and SHL1 Response Integration.  
**Parent issue:** [#29](https://github.com/Sharnou/Sharnou-Engine/issues/29).  
**Sole next executable E3.5 subgate:** E3.5-A.  
**E3.4 accepted implementation anchor:** `5eed994db4438884a4b8e33f05e2f1f0539fc526`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.  
**Specification-generation source head:** `96b188217f2c119b3cb09e1f7c3032cb897bf186` (the live branch head when this subgate was generated; not a substitute for the E3.4 ancestry anchor).

## 1. Purpose and strict boundary

E3.5-A implements the production native response export, qualifies its compilation and actual emitted PE boundary, and executes a small bounded native ABI/behavior smoke matrix against the actual emitted DLL. It joins accepted E3.4 lexical semantics to the immutable E1 SHL1 transport and B.2 token-record schema.

A qualifies only:
1. exact source and dependency identity;
2. the Sharnou-native production source and public ABI shape;
3. successful compilation by the pinned Sharnou Compiler;
4. actual AMD64 PE32+ DLL structure, export, imports, exception directory and complete unwind data;
5. the pinned Compiler regression suite, 93/93;
6. a bounded 13-call native smoke matrix over the actual emitted DLL (five small response cases in exact/short modes plus three pointer-null precedence calls); this is smoke evidence only and is not the 221-call B matrix;
7. a closed, hash-bound A evidence artifact.

**A now executes exactly 13 bounded native smoke invocations, but it does not qualify the complete lexical/runtime matrix.** The smoke set checks empty input, one identifier, one integer, one invalid character, one invalid numeric suffix, exact/one-byte-short response semantics, and all three null-pointer precedence combinations. The independent reviewer repeats these 13 calls against the exact DLL downloaded from A. These checks prove that the emitted export loads and responds on elementary ABI paths; they do not qualify the 22-vector corpus, 81 projection rows, 15 boundary tests, resource limits, or B's 221 required calls.

## 2. Immutable contract and input pins

A must fail closed if any pinned input differs.

| Input | Frozen identity |
|---|---|
| Accepted E3.4 implementation anchor | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| Accepted Compiler | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Current E3.5 parent integration specification | `f0280c70910cfb200bf0f26d72c9c7a2690e8e92` |
| Current E3.5 parent qualification matrix | `f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33` |
| Historical pre-null E3.5 specification snapshot (not the current build input) | `9ed57029fff2887046516d862bb0452d6d88f526` |
| Historical pre-null E3.5 matrix snapshot (not the current build input) | `0d384fe5ebea5640a11637592d0056052b3bbe7a` |
| E3.5 derived 81-row response corpus | `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| B.2 lexer specification | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 token contract | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 22-vector corpus | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| E1 response-envelope specification | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| E1 response-envelope JSON | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |
| E3.2 event corpus | `cc3582e27c454570530cf370e472b001343bc017` |
| E3.3 event corpus | `8d6351773aeee31c3b46d8fecc97785fce149d46` |
| E3.4 event corpus | `859f15d7aa1a51db3616dd627e903e334f0439ee` |
| E3.4 production source reference | `cc94978942cbfafafb12200e66ca13df3c3e8283` |

The current E3.5 parent integration specification and qualification matrix above are the authoritative current inputs. The older pre-null identifiers are historical only and must not be used in place of the current parent revisions. The exact source head for an A execution is the workflow's `GITHUB_SHA`; the runner must record it and verify that it descends from the frozen E3.4 anchor. The compiler checkout must resolve to the exact Compiler pin above. Do not build from a floating branch or an unrecorded local workspace.

## 2A. Qualified prerequisite — pointer-null observability

The earlier pre-implementation blocker is resolved by a separate Compiler qualification. The selected E3.5 Compiler pin is:

- Compiler commit: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`
- Compiler source blob `Stage0/SharnouCompiler.ps1`: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`
- Capability tracking: [Sharnou-Compiler issue #221](https://github.com/Sharnou/Sharnou-Compiler/issues/221)
- Exact-head Windows qualification: [workflow run 48169405496](https://github.com/Sharnou/Sharnou-Compiler/actions/runs/48169405496), conclusion SUCCESS.
- Primary lane: Compiler regressions 93/93, pointer-null native vectors 11/11, negative type/arity checks 3/3, checks 25/25.
- Separate downloaded-artifact review: 20/20 manifest payloads, actual downloaded PE/unwind inspection, native replay 11/11, reviewer checks 12/12.
- Qualification probe DLL: 4,608 bytes, SHA-256 `027fffd76becee44b5f50f729f87f8b89fcc753e2248a45fa2c492603b526ace`.
- Primary candidate artifact ID `16222930172`; independent review artifact ID `16222550412`.

The builtin is `int sh_string_is_null(string value)`. It checks only the raw 64-bit String pointer slot and returns 1 exactly for pointer zero; a non-null pointer returns 0 even when byte length is zero. It never dereferences the pointer and has no helper, allocation, OS import or runtime dependency. The existing two-slot String ABI, register order, length representation and existing ABI qualification are unchanged.

This qualifies only the Compiler pointer-null capability. It does not qualify E3.5-A or any E3.5 Engine output. E3.5-A must bind exactly the Compiler commit above; it must use this builtin to check both native entrypoint String pointers before checking output capacity. E1 remains unchanged.

## 3. Frozen implementation outputs

Use the exact paths already frozen by the E3.5 parent specification:

| Purpose | Exact path/name |
|---|---|
| Production Sharnou-native source | `tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou` |
| A compile/PE runner | `tests/rea6-1b2/e3-5/Run-Rea61B2E35FixtureCompile.ps1` |
| A native smoke runner (shared test harness; executed independently in both jobs) | `tests/rea6-1b2/e3-5/Invoke-Rea61B2E35NativeSmoke.ps1` |
| A downloaded-artifact inspector | `tests/rea6-1b2/e3-5/Inspect-Rea61B2E35DownloadedCompileArtifact.ps1` |
| A workflow (primary + independent downloaded-artifact review jobs) | `.github/workflows/dg-0-2c1-rea6-1b2-e3-5a-native-fixture.yml` |
| Emitted DLL | `SharnouRea61B2LexerResponseV1.dll` |
| Sole public export | `SharnouRea61B2LexerResponseV1` |

Do not introduce a second production source, alternate DLL name, wrapper DLL, second export, or competing implementation directory. The A workflow may upload a transport-only Actions artifact named `REA6.1B.2-E3.5-A-compile-evidence`; that artifact is not the B candidate package and is not an E3.5 acceptance package.

## 4. Native source and ABI requirements

The sole public native export is:

`int32 SharnouRea61B2LexerResponseV1(String input_source, String output_response)`

The two counted Strings consume all four Win64 integer argument slots in this exact order:
1. input pointer;
2. input byte length;
3. output pointer;
4. output capacity.

The source must not read beyond either counted span, append or require a NUL terminator, retain caller pointers, allocate caller-independent storage, invoke operating-system APIs, or add a fifth parameter. The empty-input case is represented by a non-null input pointer and a zero byte length.

Use the qualified `sh_string_is_null` builtin for both pointer-presence checks before capacity validation. Use the already-qualified Sharnou byte-span primitives and Compiler capability. The production source must implement the frozen lexical behavior and the normative event-to-token projection; it must not serialize E3.4 evidence events as production tokens merely because both formats are 24 bytes.

The A static source audit must identify exactly one exported function and validate the public signature and required source structure. It must verify that the entrypoint checks both String pointer slots with `sh_string_is_null` before capacity checks and never infers nullness from zero length. These source checks are only implementation-shape checks; they do not replace B's runtime tests.

## 5. Required production algorithm

Implement the immutable E1 two-pass response contract:

1. Call `sh_string_is_null(input_source)` and `sh_string_is_null(output_response)` without reading either String's contents. If either pointer is null, return `-1` and write nothing. This check must run even when the corresponding byte length or capacity is zero; never infer nullness from zero length.
2. Validate output capacity of at least 36 bytes. If smaller, return `-2` and write nothing. Pointer precedence is mandatory.
3. Validate the counted source and the 1,048,576-byte source limit without writing output.
4. Reuse E3.4's accepted byte-lexical semantics and the accepted nine ownership transitions. Determine the first lexical diagnostic, or preflight the complete production token count including EOF.
5. Enforce the 100,000-record limit including EOF, 24-byte record size, checked multiplication/addition and the frozen 4 MiB response bound.
6. For lexical failure, write only the exact 36-byte SHL1 status-1 header and no token records.
7. For resource or insufficient full-response capacity (when capacity is at least 36), write only the exact 36-byte status-2 header with all diagnostic fields zero.
8. For success, write all complete 24-byte token records and commit the exact 36-byte status-0 header last.

The exact SHL1 header is nine u32 little-endian fields: magic `0x314C4853`, header size 36, status, token count, diagnostic kind, diagnostic byte offset, diagnostic byte length, diagnostic line and diagnostic byte-column.

Each successful token record is six u32 little-endian fields: `kind, flags, source_byte_offset, source_byte_length, line, column`. Flags are zero. Offsets are zero-based raw source-byte offsets; line and byte-column are one-based. Whitespace and comments are omitted. Successful responses contain exactly one final EOF record at the exact counted input length, with zero length and the final cursor position.

The E1 transport returns are immutable:
- `0`: a complete response is committed; caller reads header status;
- `-1`: null pointer; no writes;
- `-2`: output capacity below 36; no writes;
- `-3`: unexpected bounded-store failure; caller discards the entire output span.

A must preserve the exact diagnostic remapping by symbolic diagnostic: invalid character→1, invalid number→2, unterminated comment→3, non-ASCII source→4. Do not reuse E3.4 evidence diagnostic integers as SHL1 header values without symbolic remapping.

## 6. A compile and PE qualification

Run only on Windows Server 2022 AMD64 (build 20348), using the exact workflow commit and pinned Sharnou Compiler. The runner must:

- verify the Engine `HEAD` equals `GITHUB_SHA` and has the frozen E3.4 anchor as an ancestor;
- verify the pinned E3.5 specification, matrix, golden corpus, E1/B.2 contracts and accepted E3.2–E3.4 corpus/source blobs;
- verify the Compiler checkout and required Compiler source/test blobs against the pinned Compiler commit;
- run the four inherited Compiler regression suites and require exactly 93/93;
- compile the frozen production source using the pinned Sharnou Compiler as a DynamicLibrary;
- run the Sharnou PE verifier and independently inspect the emitted DLL bytes;
- save machine-readable source identity, compiler identity, PE audit, unwind audit, suite results, complete check ledger and hashes in the A artifact.

The actual emitted PE must satisfy all of the following:
- AMD64 machine (`0x8664`), PE32+ optional header (`0x020B`), DLL image;
- exactly one named, executable-backed, non-forwarded export: `SharnouRea61B2LexerResponseV1`;
- no normal import directory, no delay-import directory and no CLR directory;
- independently decoded PE section ranges and export directory;
- independently decoded exception directory and every .pdata RUNTIME_FUNCTION entry;
- every referenced .xdata UNWIND_INFO record decoded and reconciled to the actual .pdata/.xdata bytes and linked sidecars;
- valid ordered/non-overlapping runtime-function ranges, valid unwind RVAs, legal unwind opcodes/slots/prolog offsets/frame register/stack operations, and no unaccounted unwind record;
- no assumed E3.4 runtime-function count, stack allocation, DLL hash or unwind-record count.

The actual PE import table remains the dependency authority. A source-level claim of independence is not sufficient. Any import, delay import or CLR directory is a qualification failure under this frozen contract.

## 6A. Bounded native smoke qualification — exactly 13 calls

After compilation and PE/unwind audit, the primary job must load the emitted DLL and invoke only the exact production export using the frozen four-slot Win64 ABI. It must run five small cases in exact and one-byte-short modes (10 calls): empty input, identifier `a`, integer `42`, invalid character `@`, and invalid numeric suffix `1f`. Expected SHL1 headers and token records for these tiny cases are built from literal, contract-defined fields in the smoke runner; they are not taken from the DLL output or PrimaryReport.

The remaining three calls test null input, null output, and both pointers null. Every null test must return -1 before capacity/source access and must leave a valid output buffer untouched where one is supplied. For all non-null pointers use fresh guarded high-address allocations; prove input/output disjointness, source immutability, output guards, and untouched short-capacity tails. Check actual response bytes, not only the return value.

The separate downloaded-artifact reviewer must independently run the same 13-call smoke suite against the DLL extracted from the downloaded A candidate package, after validating its hash against the A report. The smoke runner source blob must be pinned and included in the A package. A smoke pass must report `native_execution_performed=true`, `native_smoke_invocations=13`, `full_221_matrix_performed=false`, and `e3_5_accepted=false`.

## 7. A evidence artifact and failure reporting

The A workflow has two separate Windows jobs. The primary job compiles the source, audits the emitted PE and uploads a closed transport artifact named `REA6.1B.2-E3.5-A-compile-evidence`. The independent-review job must download that artifact by the exact current workflow run, not read files from the primary job workspace, and invoke the frozen downloaded-artifact inspector. The reviewer independently checks ZIP CRCs, manifest closed-set coverage, all payload sizes and hashes, the actual DLL PE/export/import/exception/unwind bytes and report consistency. It must not accept the primary report's PE fields as its own oracle; it must parse the downloaded DLL bytes. It emits a separate review record/artifact named `REA6.1B.2-E3.5-A-independent-review`.

The primary artifact must include the exact emitted DLL, source/compiler identity, compile and PE-verifier logs, PE audit, full unwind audit, Compiler suite results, PrimaryReport and a SHA-256/byte-size manifest that covers every payload file except the manifest itself. The independent review artifact must include its review ledger, downloaded-A artifact identity, independently observed DLL hash/size, independently parsed PE/unwind facts and its own closed manifest.

The report must state:
- exact Engine workflow head and E3.4 ancestry result;
- exact Compiler head;
- production source blob and SHA-256;
- actual DLL byte length and SHA-256;
- PE machine/optional-header/image characteristics;
- complete export/import/exception-directory facts;
- total runtime-function and decoded unwind-record counts discovered from this DLL;
- Compiler suites 93/93;
- check counts and failed-check count;
- `native_execution_performed=true` only when the 13-call smoke completed;
- `native_smoke_invocations=13` and independent reviewer smoke replay `13/13`;
- `full_221_matrix_performed=false`;
- `e3_5_a_compile_pe_qualified=true` only when every A criterion passes;
- `e3_5_accepted=false`, `e3_aggregate_accepted=false`, `e4_authorized=false`.

Failure runs must preserve failure evidence where possible and fail the workflow. Missing or incomplete artifacts are not a pass. The manifest is a closed set: unmanifested payloads, missing payloads, duplicate paths, traversal paths, wrong sizes or hash mismatches fail.

## 8. A acceptance criteria

E3.5-E3.5-A may be marked **ACCEPT** only after independent inspection establishes all of these on one exact workflow commit, including the bounded native smoke extension:

1. exact Engine SHA and accepted E3.4 ancestry pass;
2. all frozen contract/corpus/compiler blob identities pass, including Compiler commit `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` and its `sh_string_is_null` source blob;
3. exactly one production source and one public export exist at the frozen path/name;
4. source and ABI structure checks pass;
5. pinned Sharnou Compiler compilation succeeds;
6. Compiler regression suites are exactly 93/93;
7. actual output is AMD64 PE32+ DLL;
8. exact single export is executable-backed and non-forwarded;
9. normal imports, delay imports and CLR directory are absent;
10. every actual .pdata/.xdata unwind entry is decoded and independently reconciled;
11. emitted DLL identity is recorded and package manifest is complete;
12. the separate independent-review job downloads the exact A artifact, validates ZIP CRC, manifest path set, sizes and SHA-256 values, and independently parses the actual DLL PE/unwind data;
13. primary and reviewer independently report the same DLL SHA-256 and byte length, with zero discrepancies;
14. exactly 13 primary native smoke invocations pass, including exact/short response checks and three pointer-null precedence checks;
15. the separate reviewer independently replays all 13 smoke calls against the downloaded DLL and confirms identical DLL SHA/size;
16. report explicitly states that the full 221-call B matrix was not performed and does not claim B/E3.5 acceptance.

Any failed, missing, stale, contradictory or uninspectable criterion is REVISE or DEFER. Both the primary job and the independent downloaded-artifact review job must succeed on the same exact workflow SHA. A green compile alone is insufficient.

## 9. Explicit non-claims and exclusions

A's 13-call smoke does not qualify all 22 normative vectors, all 81 cross-stage response rows or all 15 boundary tests. It gives bounded evidence for basic response bytes, pointer precedence, source immutability and guards only. It does not establish full token-corpus correctness, large resource boundaries, the complete 221-call primary lane, independent 221-call replay or the 442-call reconciliation. Those remain B/C/D responsibilities.

A does not alter E1 SHL1, B.2 token IDs/record layout, accepted E3.1–E3.4 evidence inputs, Compiler baseline or historic implementation-plan snapshot. It does not implement preprocessing, macro expansion, include resolution, parsing, AST, semantic analysis, IR, DXBC, SM5, D3D11, rendering or final Engine integration.

No external compiler/toolchain, SDK, C/C++ wrapper, third-party runtime DLL, OS API inside the native scanner, PR, merge, release, default-branch promotion or Compiler-baseline promotion is authorized.

**Next transition:** E3.5-B remains BLOCKED until E3.5-A is ACCEPT on an exact downloaded A evidence artifact. No later E3.5 subgate is advanced by A acceptance alone.


## 10. Implementation ABI constraint

The scanner is split into three private two-String pass functions (preflight, diagnostic-only, token emission). This preserves the compiler's four Win64 integer argument-register-slot limit: each String consumes two slots, and adding a third scalar parameter would exceed that limit. The only public export remains the two-String entrypoint above; no additional exported ABI or fifth argument is introduced.
