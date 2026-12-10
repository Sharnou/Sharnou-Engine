# REA6.1B.2-E4 — Integrated Native Lexer Qualification Gate

**Gate state: SPECIFICATION FROZEN FOR REVIEW — NOT IMPLEMENTED, NOT EXECUTED, NOT ACCEPTED.**  
**Current authorization: gate specification and tracking record only. E4 implementation, native execution, testing, and downstream work remain NOT AUTHORIZED.**  
**Accepted prerequisite:** REA6.1B.2-E3 Aggregate ACCEPT at exact Engine head `8913099892c2e88aeb18813b726f5a2a7f5990b6`.  
**Tracking issue:** [#39 — REA6.1B.2-E4 Integrated Native Lexer Qualification Gate](https://github.com/Sharnou/Sharnou-Engine/issues/39).  
**Qualification branch:** `qualification/rea6-1b2-e4-gate-20261210`.  
**Base commit:** `8913099892c2e88aeb18813b726f5a2a7f5990b6`.

## 1. Purpose and authority

E4 is the integrated native qualification of the already frozen REA6.1B.2 byte-oriented lexer contract. The purpose is to prove that one Sharnou-native DLL implements the complete B.2 lexer and its frozen SHL1 response envelope, not merely that the staged E3 components can be compiled or their feasibility probes can run.

This commit freezes the E4 gate only. It does not create lexer implementation code, modify the production DLL, run a workflow, perform native calls, or authorize E4 execution. The instruction to generate the next milestone is treated as authority to prepare this gate specification and tracking record only; it is not authority to begin E4-A.

E4 may not start until a separate explicit authorization is recorded. Even after E4 authorization, E4-A, E4-B and E4-C are sequential and independently gated. Creating this specification or issue is not qualification.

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
- B.2 integrated lexer: NOT ACCEPTED until E4-C passes.
- E4 execution authorization: currently false.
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

- Exactly one named, executable-backed, non-forwarded export: `Lexer`, with the already frozen two-counted-String ABI.
- Zero normal imports, zero delay imports, zero bound-import dependencies, and no CLR directory. The DLL must not import Windows APIs, the C/C++ runtime, .NET, a scripting runtime, a graphics compiler, or any Sharnou/third-party DLL.
- No runtime calls or mechanisms that dynamically acquire another module or symbol, including `LoadLibrary`/`LdrLoadDll`/`GetProcAddress`-style resolution, manual loading, import-by-hash, or equivalent indirect dependency discovery.
- No filesystem, network, registry, environment, process-creation, service, or external IPC access. The lexer operates only on the two caller-owned counted spans and its own bounded internal state.
- No runtime requirement for `SharnouEngine.exe`, `SharnouIDE.exe`, the Sharnou Compiler executable, `SharnouRbxAbi.dll`, `D3DCompiler_47.dll`, a CRT/VC runtime, a .NET runtime, or any sidecar executable/DLL/data file.
- No retained caller pointers, global mutable state shared between calls, hidden heap/runtime allocator, or dependency on process-global initialization outside the documented ABI.

The actual emitted PE32+ import directories and an independent source/call-graph audit are decisive. A source statement or matrix flag is not proof. If any import, dynamic dependency path, or required sidecar is found, E4-A is REVISE/DEFER and the candidate is not a dependency-independent baseline.

#### Build-time versus runtime

The pinned Sharnou Compiler revision `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` is a **build-time Sharnou-owned source/tool dependency only**. It may be used to produce the candidate, but it must not be imported, loaded, invoked, or required after the candidate DLL has been produced. The inherited 93/93 compiler regressions qualify that pinned compiler baseline; they do not add a runtime dependency to the lexer DLL.

No external or downloaded compiler, assembler, linker, SDK, wrapper, package, or local toolchain installation is permitted. In particular, do not install or invoke Visual Studio/MSVC, LLVM/Clang, MinGW, Python, Node.js, CMake, or a third-party PE utility. The pinned Sharnou Compiler path must be sufficient for the permitted build. If it cannot emit the required DLL and the minimal qualification host without those tools, stop and record DEFER; do not silently substitute another program.

#### Qualification host

A DLL cannot be called in a literal absence of a host process. E4-A therefore requires a minimal, temporary, Sharnou-owned AMD64 qualification host whose only purpose is to load the candidate, allocate/protect test spans, call `Lexer`, and capture results. It is qualification infrastructure only: it is not shipped, installed on the user's PC, or required by `SharnouEngine.exe` at runtime. Its use of the Windows loader is separate from the product DLL's import boundary. The host must itself be produced through the permitted Sharnou-native path; if this cannot be demonstrated, E4-A is DEFER.

The independence claim is deliberately limited to the product runtime dependency boundary on the frozen Win64 target. It does not claim that the DLL is cross-platform, can run without Windows, or is a standalone executable.

The implementation must use the previously accepted Sharnou Compiler revision `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` as its pinned Compiler dependency and re-run the inherited 93/93 Compiler regression population. No Compiler change is implied or authorized by this specification.

## 3. Frozen ABI and response invariants

The native export contract remains exactly:

`int32 Lexer(String input_source, String output_response)`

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

Therefore the complete E4 execution ledger is exactly 48 primary + 48 independent = 96 native observations. These are planned populations, not execution evidence. The primary and independent jobs must both start from and report the same immutable `GITHUB_SHA`.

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

**State: BLOCKED pending explicit E4 execution authorization.**

After authorization, E4-A may implement the integrated B.2 native lexer on a new exact descendant of the accepted base. E4-A is one parent acceptance gate with the following strictly ordered internal milestones; no later phase can compensate for a failed or skipped earlier phase:

| Internal milestone | Required result | Stop condition |
|---|---|---|
| **E4-A.0 — Independent baseline feasibility** | Bind every frozen input; prove exact E3 ancestry and Compiler pin; demonstrate that the pinned Sharnou Compiler path can produce the AMD64 PE32+ candidate and the temporary Sharnou-owned qualification host without an external toolchain; freeze the no-runtime-dependency contract in the source review checklist. | If the compiler/host path requires an external compiler, assembler, linker, SDK, downloaded utility or local toolchain installation, stop with DEFER. |
| **E4-A.1 — Self-contained native implementation** | Implement the integrated two-pass byte lexer using only the frozen ABI, caller-owned spans, bounded internal state and Sharnou-native code generation. No dependency on the Engine, IDE, runtime library, external parser or sidecar. | Any ABI/envelope change, hidden runtime service, unbounded allocation or dependency path stops the lane. |
| **E4-A.2 — Primary native behavior qualification** | Use the temporary Sharnou-owned host to execute all 48 exact cases: 22 frozen corpus vectors plus 26 extensions. Re-run the pinned Compiler regression suites 93/93 and capture exact returns, headers, token bytes/digests, diagnostics, canaries and source immutability. | Any missing vector, result mismatch, partial output, unexplained discrepancy or unavailable host defers acceptance. |
| **E4-A.3 — Product runtime independence and PE qualification** | Independently inspect the actual candidate PE32+ export, import/delay-import/bound-import/CLR directories, sections, RVAs and unwind records; prove zero imported modules, no dynamic module/symbol acquisition, no sidecars, and no filesystem/network/registry/environment/process dependency. Audit source and reachable call paths against the same policy. | Any non-zero import, dynamic dependency, unsupported host requirement, or mismatch between source audit and emitted binary is REVISE/DEFER. |
| **E4-A.4 — Closed evidence artifact** | Emit the closed candidate package, source/input register, 48-row call ledger, discrepancy ledger, host/build provenance, PE/unwind/dependency report, response/record digests and SHA-256/byte-size manifest; upload the artifact and record exact artifact ID, name, run ID, source SHA and digest. | Missing/unmanifested bytes, an open package, wrong source SHA, unverifiable provenance or incomplete ledger blocks E4-A. |

The required implementation and behavior remain:
- Preserve the accepted two-String ABI and SHL1 response envelope without widening the export or changing token-record layout.
- Implement deterministic two-pass behavior: first pass validates/counts and identifies the first lexical failure without output writes; preflight checks source, token, arithmetic and complete-response capacity; second pass writes the full token stream; status-0 header commits last.
- Match all 22 frozen corpus cases and all 26 extension cases exactly.
- Check source immutability, caller-owned spans, guard bytes, untouched tails, null-pointer precedence, exact/short capacity, high addresses, EOF placement, diagnostic tuples and no-partial-success behavior.
- Use only the pinned Sharnou Compiler for the permitted build and re-run its inherited 93/93 regressions. It is build-time only, never a product runtime dependency.
- No external toolchain, compiler, assembler, linker, SDK, wrapper, scripting runtime, downloaded program, local toolchain installation or third-party PE utility.
- No `D3DCompiler_47.dll`, another compiler, third-party parser, `SharnouRbxAbi.dll`, CRT/VC runtime, .NET runtime, or any other imported/dynamically resolved runtime dependency.
- The product DLL must have zero normal/delay/bound imports and no CLR directory. A temporary Sharnou-owned host may use the Windows loader for qualification, but it is not shipped or required by the product.
- Inspect the actual emitted AMD64 PE32+ DLL, not a source-level claim: exact export count/name/signature, executable-backed non-forwarded export, import directories, sections, and every applicable runtime-function/unwind record.

A primary result is provisional. It cannot set B.2 acceptance or authorize B.3.

### E4-B — Separate independent downloaded-package review

**State: BLOCKED until E4-A passes.**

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

**State: BLOCKED until E4-A and E4-B pass on the same exact source SHA.**

A finalizer must download both exact artifacts by recorded IDs and require:
- E4-A and E4-B jobs succeeded in the same workflow run and identify identical `GITHUB_SHA`.
- Both reports have expected schemas, exact source/contract/compiler identities, non-zero check populations, zero failed checks and zero discrepancies.
- Exactly 48 primary and 48 independent calls reconcile 1:1; no missing, duplicated, reordered, substituted or unexplained rows.
- All 22 frozen corpus vectors and 26 extensions pass in both lanes.
- Every package manifest is closed, all bytes are independently rehashed, and the downloaded DLL identities match the reviewed candidate.
- No production DLL identity drift, unapproved ABI change, third-party compiler delegation, external toolchain, or excluded feature is present.
- The final acceptance artifact records exact source SHA, workflow/job IDs, artifact IDs, hashes, 96-call ledger, and the explicit scope flags.

Only E4-C may set `b2_aggregate_accepted=true`. Before E4-C ACCEPT, B.2 remains NOT ACCEPTED. Even after E4-C ACCEPT, `b3_authorized=false`; B.3 requires its own separately defined and explicitly authorized qualification gate.

## 6. Objective outcomes and stop rules

Use only evidence-based outcomes:
- **ACCEPT:** every E4-C criterion passes on exact-head, independently inspected artifacts.
- **REVISE:** a reproducible contract/implementation/test/artifact mismatch is found. Correct only the defective E4-owned item; do not weaken the frozen B.2 contract or mutate accepted E3 evidence.
- **DEFER:** required input, workflow, artifact, independent environment or exact-head evidence is unavailable, expired, incomplete or inconclusive.
- **EXCLUDE:** only a formally reviewed and explicitly authorized scope exclusion; never silently omit a difficult corpus/boundary case.

Immediate stop conditions include any change to the accepted ABI, SHL1 header, 24-byte token layout, frozen fixtures/corpus, Compiler pin, or E3 evidence; primary/reviewer source-head mismatch; missing/expired artifact; unsafe or unmanifested ZIP member; checksum/size mismatch; incorrect pointer precedence; partial token output on failure; nondeterministic diagnostic; hidden dependency/toolchain; unexpected import; or unexplained native-call result.

No native call, production DLL rebuild, production DLL replacement, Engine executable change, Compiler change, third-party dependency, PR, merge, release, or branch promotion is authorized by the gate specification.

## 7. Explicit exclusions and downstream boundaries

E4 covers only the integrated B.2 byte lexer and SHL1 response contract. It does not implement or qualify:
- preprocessing semantics/conditional stack (B.3);
- grammar parsing or AST construction (B.4);
- semantic/type analysis (B.5);
- parser/type/IR integration (B.6);
- REA6.2 backend, DXBC, SM5, D3D11, shader execution or rendering;
- final `SharnouEngine.exe` import-table closure or production release.

Keep accepted REA6.1 and original REA.4 source bytes unchanged. Keep `SharnouRbxAbi.dll` unchanged. No `D3DCompiler_47.dll` delegation, external compiler, assembler, linker, SDK, wrapper or downloaded toolchain. No local VS/MSVC/LLVM/MinGW/Python/Node/CMake toolchain installation.

## 8. Current disposition

- E3 Aggregate: **ACCEPTED**.
- B.2 integrated native lexer: **NOT ACCEPTED / E4 NOT EXECUTED**.
- E4 gate specification: **PREPARED ON A SEPARATE QUALIFICATION BRANCH**.
- E4-A/B/C: **DEFINED, NOT STARTED**.
- E4 implementation/native execution/testing: **NOT AUTHORIZED**.
- B.3–B.6 and REA6.2: **BLOCKED**.
- PR/merge/release/default-branch promotion: **NOT PERFORMED / NOT AUTHORIZED**.

The next decision is a separate explicit authorization to begin E4-A. Until that authorization is recorded, the only permitted activity is review or correction of this E4 gate specification and its machine-readable matrix.
