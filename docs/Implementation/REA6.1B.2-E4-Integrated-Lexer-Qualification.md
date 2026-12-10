# REA6.1B.2-E4 — Integrated Native Lexer Qualification Gate

**Gate state: E4-C ACCEPT — B.2 INTEGRATED LEXER AGGREGATE ACCEPTED.**  
**Final disposition: E4-A ACCEPT, E4-B ACCEPT, E4-C ACCEPT. B.3 remains separately gated and not authorized. No production DLL replacement, PR, merge, release or branch promotion was performed.**  
**Accepted prerequisite:** REA6.1B.2-E3 Aggregate ACCEPT at exact Engine head `8913099892c2e88aeb18813b726f5a2a7f5990b6`.  
**Tracking issue:** [#39 — REA6.1B.2-E4 Integrated Native Lexer Qualification Gate](https://github.com/Sharnou/Sharnou-Engine/issues/39).  
**Qualification branch:** `qualification/rea6-1b2-e4-gate-20261210`.  
**Base commit:** `8913099892c2e88aeb18813b726f5a2a7f5990b6`.

## 1. Purpose and authority

E4 is the integrated native qualification of the already frozen REA6.1B.2 byte-oriented lexer contract. The purpose is to prove that one Sharnou-native DLL implements the complete B.2 lexer and its frozen SHL1 response envelope, not merely that the staged E3 components can be compiled or their feasibility probes can run.

E4-A implementation and primary qualification, E4-B independent downloaded-package review, and E4-C final exact-source reconciliation have all completed successfully. The actual evidence is pinned below; planning documents and owner statements were not used as acceptance evidence.

## 2. Exact frozen starting point and prerequisites

The only permitted E4 source base is the accepted E3 aggregate source head:

- Repository: `Sharnou/Sharnou-Engine`
- Base commit: `8913099892c2e88aeb18813b726f5a2a7f5990b6`
- Accepted branch containing that commit: `fix/rea6-1b2-e3-aggregate-parser-closure-20261210`
- E3 aggregate workflow: [run #38](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48538360635)
- Final E3 acceptance artifact ID: `16402417407`
- Final E3 acceptance outer SHA-256: `e651f2bc682d305303aa8cd39c3bed64ba13a64f9e29962d9a2f2d735cb0db3c`

The R1, R2 and R3 jobs in run #38 all succeeded on that exact source head. E3.1–E3.5 and E3 Aggregate remain ACCEPTED. The E3 ledger is 547 primary + 547 independent = 1,094 observations; E3.5-A's 13 smoke calls remain a separate population. The aggregate audit itself added zero native calls and did not rebuild or modify the production DLL.

E4 must verify, not merely trust, the accepted final artifact and the frozen E3 records. It must preserve the distinction between:
- E3 Aggregate: ACCEPTED.
- B.2 integrated lexer: **ACCEPTED by E4-C** at exact Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`.
- E4-A, E4-B and E4-C: **ACCEPTED** with independent exact-source evidence.
- B.3 and later stages: blocked.

### 2.1 Immutable inputs

E4-A must bind and hash these exact inputs before implementation:

| Input | Repository path | Git blob SHA |
|---|---|---|
| B.2 lexer specification | `docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md` | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 lexer contract | `tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json` | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 lexical corpus | `tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json` | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| SHL1 response envelope | `tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json` | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |
| Parent REA6.1 language specification | `docs/Implementation/REA6.1-HLSL-Subset-Specification.md` | `fee60c7f72d451c6480a6faa586cd744534c8882` |

The two positive source fixtures remain byte-for-byte frozen:
- `tests/rea4/engine_shader.hlsl`: 603 bytes, SHA-256 `fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1`.
- `tests/rea4/macro_probe.hlsl`: 357 bytes, SHA-256 `4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f`.

### 2.2 Program independence and the exact runtime boundary

For this milestone, **independent** means that the delivered lexer DLL has no external program or library dependency at runtime. It does not mean that a DLL can execute without an operating system or a calling process: a Windows DLL is a loadable module, not a process image. Windows must map the module into an AMD64 process, and a caller must invoke the exported function using the frozen ABI. E4-A must not misrepresent those unavoidable loader/caller requirements as zero-host execution.

The product DLL must satisfy all of the following:

- Exactly one named, executable-backed, non-forwarded export: `SharnouRea61B2LexerResponseV1`, with the already frozen two-counted-String ABI. The PE export-module identity is `Sharnou.dll` (as required by the pinned Sharnou PE verifier); the actual candidate filename remains `SharnouRea61B2LexerResponseV1.dll`, matching the accepted E3.5 product artifact convention.

The PE export directory exposes the name and RVA, not a C/Win64 function type. Therefore the frozen signature cannot be proved by PE export parsing alone: require the exact Sharnou source declaration `export fn SharnouRea61B2LexerResponseV1(string input_source, string output_response)`, compiler/code-generation audit, and an independently typed four-argument Win64 delegate that invokes this actual export using the four frozen GP slots. All 48 new E4-A primary cases must be executed through that delegate.
- Zero normal imports, zero delay imports, zero bound-import dependencies, zero IAT directory, and no CLR directory. In the PE32+ optional header, data-directory entries for Import (index 1), TLS (9), Bound Import (11), IAT (12), Delay Import (13), and CLR (14) must all be zero. The `.idata` section must be present but all-zero, as required by the pinned Sharnou PE verifier's no-import DLL profile.
- No runtime calls or mechanisms that dynamically acquire another module or symbol, including `LoadLibrary`/`LdrLoadDll`/`GetProcAddress`-style resolution, PEB/TEB loader-list traversal, manual loading, import-by-hash, direct system-call invocation (`syscall`/legacy equivalents), or equivalent indirect dependency discovery.
- No filesystem, network, registry, environment, process-creation, service, or external IPC access. The lexer operates only on the two caller-owned counted spans and its own bounded internal state. No direct kernel/system-service calls are permitted.
- No runtime requirement for `SharnouEngine.exe`, `SharnouIDE.exe`, the Sharnou Compiler, `SharnouRbxAbi.dll`, `D3DCompiler_47.dll`, a CRT/VC runtime, a .NET runtime, PowerShell, Python, Node.js, or any sidecar executable/DLL/data file.
- No retained caller pointers, global mutable state shared between calls, hidden heap/runtime allocator, TLS callback, or dependency on process-global initialization outside the documented ABI. The DLL entrypoint must be the canonical inert loader-safe stub verified by the pinned PE profile.

The actual emitted PE32+ import directories and an independent source/call-graph audit are decisive. A source statement or matrix flag is not proof. If any import, dynamic dependency path, or required sidecar is found, E4-A is REVISE/DEFER and the candidate is not a dependency-independent baseline.

#### Build-time versus runtime

The pinned Sharnou Compiler revision `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` is a **build-time Sharnou-owned compiler source/tool dependency only**. At that exact commit, the repository README identifies Stage 0 as a PowerShell/.NET native x64 bootstrap compiler that emits AMD64 PE32+ images directly without invoking an external compiler, assembler, or linker. This distinction must remain explicit: the compiler's bootstrap driver runs under PowerShell/.NET during build and qualification; neither PowerShell nor .NET may be imported, loaded, invoked, or required by the finished product DLL.

The following pinned Compiler files are the pre-existing feasibility references that E4-A.0 must re-hash and inspect:
- `README.md` — blob `cb43aaddc6a11438e74e8bd93deca5118f38e215`.
- `Stage0/SharnouCompiler.ps1` — blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`; exposes `-OutputKind DynamicLibrary`.
- `Tools/SharnouPEVerify.ps1` — blob `42e547b1059e53e4b0ea0887bba7bfe9cddbbbec`; its DynamicLibrary profile requires a no-import DLL layout and a canonical `Sharnou.dll` module identity.
- `Tests/Test-PeDllExports.ps1` — blob `a70e34cba094497484c706a4df9dd3f3e9baa7ff`; source-level precedent for Sharnou-generated DLL export and no-import checks.
- `Tests/Test-PeDllHostInvocation.ps1` — blob `edf838ad48246b7468e1469bea575866e8c56198`; source-level precedent for loading the generated DLL and exercising its exports from a 64-bit Windows PowerShell/.NET host.
- `Tests/Test-StringPointerLengthAbi.ps1` — blob `2493ace307478e5bdbef105caf002d1b021253ae`; source-level precedent for the four-slot pointer/length ABI.

These are **feasibility references, not E4 execution evidence or E4 acceptance**. E4-A.0 must revalidate them against the exact Compiler pin and determine the exact supported build/test commands. The existing export test contains multiple synthetic exports; it does not prove that the final one-export `Lexer` DLL has been built or qualified.

No external or downloaded compiler, assembler, linker, SDK, wrapper, third-party PE utility, package installation, or local toolchain installation is permitted. Do not use Visual Studio/MSVC, LLVM/Clang, MinGW, CMake, downloaded toolchains, or setup actions that download additional runtimes. E4-A must use only the exact pinned Sharnou bootstrap and runtimes already provisioned on the GitHub-hosted Windows Server 2022 AMD64 runner. Record their exact versions. Do not install anything on the user's PC. If any required build or regression runtime is absent from the runner, record DEFER; do not download or substitute it. The exact 93/93 Compiler regression entrypoint and its actual runner prerequisites must be inspected at E4-A.0; run them in E4-A.2 only with already provisioned runtimes, without installing packages.

#### Qualification host

A DLL cannot be called in a literal absence of a host process. E4-A therefore uses a temporary, repository-owned qualification harness executed on the Windows Server 2022 AMD64 runner under its already provisioned PowerShell/.NET host. The harness loads the candidate using the Windows loader, resolves the sole `SharnouRea61B2LexerResponseV1` export, allocates/protects test spans, invokes the frozen ABI, and captures all results. Existing Sharnou PowerShell/.NET host-invocation code is a feasibility reference; E4-A must create or adapt an exact 48-vector harness and independently audit it. The harness is qualification infrastructure only: it is not shipped, installed on the user's PC, or required by any product executable at runtime. Its use of Windows loader APIs is not part of the product DLL's import table. If a separate test executable is technically necessary, it must be emitted by the pinned Sharnou bootstrap and remain temporary; no external host program may be added.

The independence claim is deliberately limited to the product runtime dependency boundary on the frozen Win64 target. It means the finished `SharnouRea61B2LexerResponseV1.dll` (PE export-module identity `Sharnou.dll`) can be loaded by any conforming AMD64 Windows process and its `SharnouRea61B2LexerResponseV1` export called using the documented ABI without requiring a separate Sharnou/third-party program or library. It does not claim the DLL can run without Windows, the Windows loader, or a caller process, nor that the DLL is a standalone executable.

The implementation must use the previously accepted Sharnou Compiler revision `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` as its pinned Compiler dependency and re-run the inherited 93/93 Compiler regression population. No Compiler change is implied or authorized by this specification.

## 3. Frozen ABI and response invariants

The native export contract remains exactly:

`int32 SharnouRea61B2LexerResponseV1(String input_source, String output_response)`

The two counted Strings occupy four Win64 GP argument slots in this order: input pointer, input byte length, output pointer, output capacity. There are no extra arguments. Both spans are caller-owned; source bytes are immutable during the call; neither pointer may be retained. Input is counted bytes, not NUL-terminated text.

The SHL1 envelope is frozen:
- Header: 36 bytes, nine consecutive little-endian u32 fields.
- Magic: `0x314C4853` (`SHL1`).
- Token record: 24 bytes, six little-endian u32 fields in the frozen order `kind, flags, source_byte_offset, source_byte_length, line, column`.
- Token-record maximum: 100,000 records including the single EOF.
- Maximum source: 1,048,576 bytes.
- Maximum token-record payload: 2,400,000 bytes.
- Maximum response payload: 4,194,304 bytes.
- Complete success response length: checked `36 + token_count * 24` bytes.

Transport return and response-status semantics are not interchangeable:
- Transport `0`: a complete 36-byte-or-larger SHL1 response is committed; inspect header status.
- Transport `-1`: either required pointer is null; no output byte is written.
- Transport `-2`: output capacity is below 36 bytes; no output byte is written.
- Transport `-3`: unexpected bounded store failure; caller discards the entire output span and no valid response is committed.
- Header status `0`: success, token_count 1..100,000, exactly one final EOF, zero diagnostic fields.
- Header status `1`: lexical diagnostic, token_count zero, exact first diagnostic tuple, exactly 36 response bytes and no token records.
- Header status `2`: resource/capacity failure, token_count zero, zero diagnostic fields, exactly 36 response bytes and no token records.

Precedence is mandatory: validate both pointers first; then validate the 36-byte header capacity; then reject source lengths over 1 MiB before reading source bytes; then perform a complete read-only scan; then check token count and checked complete-response arithmetic/capacity; only then write records. The status-0 header is the final commit record. A lexical failure emits status 1, never a partial token stream. A resource/capacity failure emits status 2, never a partial token stream. A non-null pointer with zero input length is valid; a null input pointer is not valid even at length zero.

## 4. Required lexical qualification population

The frozen B.2 corpus is the normative 22-case population:
- 10 positive vectors: match every exact token count and token-record SHA-256.
- 12 negative vectors: match every diagnostic kind/code, byte offset, byte length, one-based line and one-based byte column.
- Preserve one EOF exactly on every successful input.
- Preserve the frozen unsupported-operator and directive-body phase separation.
- Preserve the original corpus and source fixtures; no re-baselining to make an implementation pass.

The E4 qualification matrix adds 26 named execution cases to make the native boundary observable. It does not alter the original 22 corpus vectors:

| Population | Cases | Required behavior |
|---|---:|---|
| Frozen corpus | 22 | All 10 success digests/counts and 12 diagnostic tuples exactly match. |
| One-byte-short capacity | 10 | Repeat each positive corpus input with capacity exactly one byte below its complete success response; return transport 0, status 2, zero token records/diagnostic fields, exactly 36 header bytes, untouched tail. |
| Resource limits | 5 | Empty input; exact 1 MiB source; 1 MiB + 1 source; exact 100,000 record ceiling; 100,001 record attempt. |
| Position/whitespace edges | 3 | CRLF + TAB; CR/VT/FF byte columns; CRLF inside a block comment. |
| Transport precedence/capacity | 5 | Null input; null output; both null; non-null spans with capacity 35; positive input with capacity exactly 36. |
| High-address pointers | 2 | Independently exercise a source pointer above 4 GiB and an output pointer above 4 GiB without truncation. |
| Maximum-token one-byte-short | 1 | Exact 100,000-record input with response capacity 2,400,035; status 2 and no partial records. |
| **Total** | **48** | **48 primary calls and 48 independent downloaded-DLL replays.** |

Therefore the complete E4 execution ledger is exactly 48 primary + 48 independent = 96 native observations. These are planned populations, not execution evidence. The primary and independent jobs must both bind the same immutable Engine source SHA. E4-B is a separate reviewer workflow; it records its own reviewer-code `GITHUB_SHA` separately from `source_under_review_sha`.

### 4.1 Exact extension-vector expectations

The machine-readable matrix freezes the exact input bytes, expected token records and expected SHA-256 for:
- empty input;
- CRLF/TAB position accounting;
- CR/VT/FF one-byte-column accounting;
- multiline block-comment position accounting;
- the exact 1 MiB comment-only source;
- the exact 100,000-record boundary.

The generated boundary inputs are formula-bound in the matrix, not supplied by a mutable text file:
- Max-source fixture: bytes `//` followed by 1,048,574 ASCII `x` bytes; successful EOF at offset 1,048,576, line 1, column 1,048,577.
- Max-source-plus-one fixture: bytes `//` followed by 1,048,575 ASCII `x` bytes; reject with status 2 before source scanning.
- Max-record fixture: ASCII `a ` repeated 99,999 times; exactly 99,999 Identifier records plus EOF = 100,000 records; complete response length 2,400,036.
- Max-record-plus-one fixture: ASCII `a ` repeated 100,000 times; 100,000 Identifier records plus EOF = 100,001 records; status 2, no token records.
- Exact 100,000-record one-byte-short capacity: 2,400,035 bytes; status 2, no partial records.

For exact maximum success cases, compare every record or independently recompute the complete canonical record digest; checking only count or a primary-provided digest is insufficient.

## 5. E4 sequential qualification milestones

The sequence below defines future gates only. None of E4-A/B/C is started or authorized by this specification.

### E4-A — Primary integrated implementation and exact-head Windows qualification

**State: ACCEPT — primary implementation and exact-head Windows qualification complete.**

E4-A executed on exact Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`. Its five internal milestones were completed and accepted against the actual Windows artifact and evidence package:

| Internal milestone | Required result | Stop condition |
|---|---|---|
| **E4-A.0 — Independent baseline feasibility** | Bind every frozen input; prove exact E3 ancestry and Compiler pin; re-hash the pinned bootstrap/verifier/host-invocation precedent files; establish the exact PowerShell/.NET runner versions already provisioned; identify the 93/93 regression entrypoint and its preinstalled runtime prerequisites; prove the pinned Sharnou bootstrap supports the `Sharnou.dll` DynamicLibrary profile, emits the accepted export name `SharnouRea61B2LexerResponseV1`, and the test harness can call its four-slot export without any product import. Freeze the no-runtime-dependency contract and exact commands. | If the pinned native build path, Windows loader host, or required regression suite cannot run using only runner-preinstalled runtimes and source-controlled Sharnou scripts, stop with DEFER. No runtime download, package installation or external toolchain substitution. |
| **E4-A.1 — Self-contained native implementation** | Use the existing E3.5 accepted production source as the implementation baseline, prove its exact two-pass behavior against the frozen B.2 contract, and make only evidence-led corrections on the E4-A branch. Preserve the accepted `SharnouRea61B2LexerResponseV1` export and two-counted-String ABI. No dependency on the Engine, IDE, runtime library, external parser or sidecar. | Any ABI/envelope change, hidden runtime service, unbounded allocation or dependency path stops the lane. |
| **E4-A.2 — Primary native behavior qualification** | Use the temporary repository-owned PowerShell/.NET qualification harness on the hosted Windows runner to execute all 48 exact cases: 22 frozen corpus vectors plus 26 extensions. Capture the actual host/runtime versions; this harness is not a product dependency. Re-run the pinned Compiler regression suites 93/93 and capture exact returns, headers, token bytes/digests, diagnostics, canaries and source immutability. | Any missing vector, result mismatch, partial output, unexplained discrepancy or unavailable host defers acceptance. |
| **E4-A.3 — Product runtime independence and PE qualification** | Independently inspect the actual candidate PE32+ export, import/delay-import/bound-import/IAT/TLS/CLR directories, sections, RVAs and unwind records; prove zero imported modules, no dynamic module/symbol acquisition, no sidecars, and no filesystem/network/registry/environment/process dependency. Audit source and reachable call paths against the same policy. | Any non-zero import, dynamic dependency, unsupported host requirement, or mismatch between source audit and emitted binary is REVISE/DEFER. |
| **E4-A.4 — Closed evidence artifact** | Emit the closed candidate package, source/input register, 48-row call ledger, discrepancy ledger, host/build provenance, PE/unwind/dependency report, response/record digests and SHA-256/byte-size manifest; upload the artifact and record exact artifact ID, name, run ID, source SHA and digest. | Missing/unmanifested bytes, an open package, wrong source SHA, unverifiable provenance or incomplete ledger blocks E4-A. |

The required implementation and behavior remain:
- Preserve the accepted two-String ABI and SHL1 response envelope without widening the export or changing token-record layout.
- Implement deterministic two-pass behavior: first pass validates/counts and identifies the first lexical failure without output writes; preflight checks source, token, arithmetic and complete-response capacity; second pass writes the full token stream; status-0 header commits last.
- Match all 22 frozen corpus cases and all 26 extension cases exactly.
- Check source immutability, caller-owned spans, guard bytes, untouched tails, null-pointer precedence, exact/short capacity, high addresses, EOF placement, diagnostic tuples and no-partial-success behavior.
- Use only the pinned Sharnou Compiler for the permitted build and re-run its inherited 93/93 regressions. It is build-time only, never a product runtime dependency.
- No external toolchain, compiler, assembler, linker, SDK, wrapper, scripting runtime, downloaded program, local toolchain installation or third-party PE utility.
- No `D3DCompiler_47.dll`, another compiler, third-party parser, `SharnouRbxAbi.dll`, CRT/VC runtime, .NET runtime, or any other imported/dynamically resolved runtime dependency.
- The product DLL must have zero normal/delay/bound imports and zero IAT and TLS directories, no CLR directory, no PEB/TEB loader resolution, no direct syscalls, no TLS callbacks, an inert DLL entrypoint, and an all-zero .idata section. The temporary repository-owned PowerShell/.NET qualification harness may use Windows loader APIs for qualification, but it is not shipped or required by the product.
- Inspect the actual emitted AMD64 PE32+ DLL, not a source-level claim: exact export count/name/signature (`SharnouRea61B2LexerResponseV1`), executable-backed non-forwarded export, import directories, sections, and every applicable runtime-function/unwind record.

A primary result is provisional. It cannot set B.2 acceptance or authorize B.3.

### E4-B — Separate independent downloaded-package review

**State: ACCEPT — independent downloaded-package review complete (run #48574959899).**

A separate Windows Server 2022 AMD64 job and process must:
1. Download E4-A's exact candidate artifact by immutable artifact ID, not by "latest" name selection.
2. Verify outer artifact SHA-256, ZIP CRCs, safe paths, duplicate rejection, exact closed membership and every manifest size/SHA row.
3. Independently verify frozen source/contract/corpus/envelope identities, Engine ancestry and Compiler pin.
4. Parse the downloaded DLL's PE32+ export/import/section/unwind structures independently.
5. Independently reconstruct the expected result for all 48 cases from the frozen contract and test generators; do not load, invoke, dot-source, import or trust the primary test oracle or report flags.
6. Load the downloaded DLL and replay all 48 native calls; independently compare transport returns, headers, token records, hashes, diagnostics, sentinels and source immutability.
7. Emit its own closed review package, independent ledger and explicit empty discrepancy ledger on success.

A primary-only pass, a reviewer using the primary in-memory DLL, or a copied `PASS` flag is not independent review.

### E4-C — Exact-head final reconciliation and B.2 disposition

**State: ACCEPT — final exact-source reconciliation complete (run #48578931379).**

A finalizer must download both exact artifacts by recorded IDs and require:
- E4-A and E4-B completed successfully in their separate, independently identified workflow runs. The E4-A primary report and E4-B independent report must both identify the same immutable Engine source SHA (`source_under_review_sha` in E4-B); the E4-B reviewer-code SHA is recorded separately and must never be confused with the Engine source SHA. Record both workflow run IDs, job IDs, attempts and immutable artifact IDs. Requiring one shared workflow run is incorrect because E4-B is deliberately a separate reviewer process that downloads E4-A's completed artifact.
- Both reports have expected schemas, exact source/contract/compiler identities, non-zero check populations, zero failed checks and zero discrepancies.
- Exactly 48 primary and 48 independent calls reconcile 1:1; no missing, duplicated, reordered, substituted or unexplained rows.
- All 22 frozen corpus vectors and 26 extensions pass in both lanes.
- Every package manifest is closed, all bytes are independently rehashed, and the downloaded DLL identities match the reviewed candidate.
- No production DLL identity drift, unapproved ABI change, third-party compiler delegation, external toolchain, or excluded feature is present.
- The final acceptance artifact records exact source SHA, workflow/job IDs, artifact IDs, hashes, 96-call ledger, and the explicit scope flags.

Only E4-C may set `b2_aggregate_accepted=true`. E4-C has now set that decision to true after reconciling 48 primary and 48 independent observations on the same Engine source SHA. `b3_authorized=false` remains mandatory; B.3 requires its own separately defined and explicitly authorized qualification gate.

## 6. Objective outcomes and stop rules

Use only evidence-based outcomes:
- **ACCEPT:** every E4-C criterion passes on exact-head, independently inspected artifacts.
- **REVISE:** a reproducible contract/implementation/test/artifact mismatch is found. Correct only the defective E4-owned item; do not weaken the frozen B.2 contract or mutate accepted E3 evidence.
- **DEFER:** required input, workflow, artifact, independent environment or exact-head evidence is unavailable, expired, incomplete or inconclusive.
- **EXCLUDE:** only a formally reviewed and explicitly authorized scope exclusion; never silently omit a difficult corpus/boundary case.

Immediate stop conditions include any change to the accepted ABI, SHL1 header, 24-byte token layout, frozen fixtures/corpus, Compiler pin, or E3 evidence; primary/reviewer source-head mismatch; missing/expired artifact; unsafe or unmanifested ZIP member; checksum/size mismatch; incorrect pointer precedence; partial token output on failure; nondeterministic diagnostic; hidden dependency/toolchain; unexpected import; or unexplained native-call result.

This gate specification alone does not authorize execution or production replacement. E4-A/B/C were separately authorized and executed on temporary candidate artifacts. No production DLL replacement, Engine executable change, Compiler change, third-party dependency, PR, merge, release, or branch promotion was performed.

## 7. Explicit exclusions and downstream boundaries

E4 covers only the integrated B.2 byte lexer and SHL1 response contract. It does not implement or qualify:
- preprocessing semantics/conditional stack (B.3);
- grammar parsing or AST construction (B.4);
- semantic/type analysis (B.5);
- parser/type/IR integration (B.6);
- REA6.2 backend, DXBC, SM5, D3D11, shader execution or rendering;
- final `SharnouEngine.exe` import-table closure or production release.

Keep accepted REA6.1 and original REA.4 source bytes unchanged. Keep `SharnouRbxAbi.dll` unchanged. No `D3DCompiler_47.dll` delegation, external compiler, assembler, linker, SDK, wrapper or downloaded toolchain. No local VS/MSVC/LLVM/MinGW/Python/Node/CMake toolchain installation.

## 8. Final disposition — evidence-backed ACCEPT

- **E3 Aggregate:** ACCEPT.
- **E4-A:** ACCEPT — exact Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`; primary workflow [#48562144600](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48562144600), job `149207079063`; 48/48 native calls; Compiler regressions 93/93.
- **E4-B:** ACCEPT — independent workflow [#48574959899](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48574959899), job `149252838299`; exact `source_under_review_sha` equals E4-A source SHA; 48/48 downloaded-DLL replays; Compiler 93/93; zero discrepancies.
- **E4-C:** ACCEPT — finalizer workflow [#48578931379](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48578931379), job `149266978052`; 28/28 checks; 96/96 observations reconciled one-to-one; zero failures and zero discrepancies.
- **B.2 aggregate:** ACCEPTED by E4-C only.
- Product artifact: `Sharnou.dll`, 73,216 bytes, SHA-256 `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`, exactly one `Lexer` export, zero imported modules, 13 independently decoded unwind records.
- E4-C evidence artifact [ID 16421122136](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48578931379/artifacts/16421122136), size 2,214,417 bytes, SHA-256 `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f`.
- Final decision JSON SHA-256: `12389c0cbe0fe8fd5d4b225861a29df5097d6a01b4affa9cfcaeab4a0e2fb47e`.
- Reconciled 96-observation ledger SHA-256: `76a9121e97d931c95777cd66b479ab870cff1565342ab8290a1d47a2305bec42`.

**B.3 remains FUTURE / BLOCKED / NOT AUTHORIZED.** E4-C ACCEPT does not authorize B3-0 or B3-A. A separate explicit B.3 execution authorization remains required. No production DLL replacement, Engine executable change, PR, merge, release, default-branch promotion or branch promotion was performed.
