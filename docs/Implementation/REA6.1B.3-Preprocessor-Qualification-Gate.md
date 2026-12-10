# REA6.1B.3 — Preprocessor Qualification Gate

**Disposition: FUTURE GATE DEFINED — E4-C ACCEPTED; B.3 BLOCKED / NOT STARTED / NOT AUTHORIZED.**  
**Preparation scope:** this document defines a future gate only. It does not authorize B.3 implementation, tests, native calls, workflow execution, or downstream work.  
**Required prerequisite:** REA6.1B.2 has been ACCEPTED by E4-C on Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`.  
**Separate authorization:** an explicit B.3 execution authorization is required after E4-C ACCEPT.  
**Current E4 planning branch:** qualification/rea6-1b2-e4-gate-20261210.  
**Planning reference:** the E4 qualification branch is specification storage only; its moving HEAD is not a future B.3 engineering base.  
**Future B.3 engineering base:** the exact Engine SHA accepted by E4-C, not this planning branch head.
**Tracking issue:** [#43 — B.3 Preprocessor Qualification Gate](https://github.com/Sharnou/Sharnou-Engine/issues/43).

**Sequential tracking:**
- [#44 — B3-0 Interface, Phase-Order and Test-Oracle Closure](https://github.com/Sharnou/Sharnou-Engine/issues/44).
- [#45 — B3-A Primary Native Preprocessor Qualification](https://github.com/Sharnou/Sharnou-Engine/issues/45).
- [#46 — B3-B Independent Downloaded-Package Review](https://github.com/Sharnou/Sharnou-Engine/issues/46).
- [#47 — B3-C Exact-Head Final Reconciliation](https://github.com/Sharnou/Sharnou-Engine/issues/47).

## 1. Purpose and strict boundary

B.3 owns the limited V1 HLSL preprocessor semantics frozen by REA6.1. It processes the external counted macro table and exactly these directives:

- #ifndef IDENT
- #if IDENT == DECIMAL_INTEGER
- #if IDENT != DECIMAL_INTEGER
- #else
- #endif
- #error message...

The only admitted external macro definition for the frozen macro probe is one object-like REA4_TINT_MODE definition with decimal integer value 7. Missing or wrong values activate the source's corresponding #error. Duplicate macro records, additional macro names, empty names/definitions, function-like macros and unsupported encodings are rejected. No macro is implicitly invented.

B.3 does not add general macro expansion, textual #define, #undef, #elif, #include, #pragma, filesystem access, environment lookup, current-directory lookup, network access or include callbacks. Unsupported directives are rejected even in inactive branches; B3-0 must include an explicit vector proving this fail-closed rule. Conditional nesting is capped at 32; conditional structure must balance; only one #else is legal per conditional frame.

B.3 must preserve the distinction between preprocessing diagnostics and lexical/parser diagnostics. It does not broaden the HLSL grammar, implement the parser/AST/type checker, generate DXBC, or qualify rendering.

## 2. Prerequisites and exact immutable inputs

### 2.1 E4 completion and independent approval

B.3 must not start until:
1. E4-A primary qualification is ACCEPTED.
2. E4-B independently downloaded-package review is ACCEPTED.
3. E4-C final exact-head reconciliation is ACCEPTED after reconciling the separate E4-A primary and E4-B independent workflow runs on the same exact Engine source SHA.
4. E4-C records one immutable accepted Engine source SHA and the exact accepted DLL and evidence artifact identities.
5. A separate explicit B.3 authorization is recorded.

The future B.3 working branch must be a descendant of that exact E4-C accepted SHA. Do not use the present E4 planning branch as a substitute for the accepted E4 source base.

The E4-C accepted runtime-dependency boundary is inherited unchanged: the B.3 product DLL must retain the zero-import/no-IAT/no-TLS/no-sidecar/no-dynamic-loading profile. B.3 may not introduce PowerShell/.NET, CRT/VC, D3DCompiler, an external preprocessor, another DLL, direct syscalls, PEB/TEB module resolution, or any other runtime program/service dependency into the product. If the actual interface appears to require a new runtime dependency or export/ABI, B3-0 must DEFER and resolve the architecture before B3-A; it may not silently widen the accepted boundary.

### 2.2 Frozen source contracts

The following existing inputs are immutable and must be reopened and hash-verified at B3-0:

| Input | Path | Frozen Git blob |
|---|---|---|
| REA6.1 parent language/preprocessor specification | docs/Implementation/REA6.1-HLSL-Subset-Specification.md | fee60c7f72d451c6480a6faa586cd744534c8882 |
| REA6.1 machine-readable language subset | tests/rea6-1/REA6.1-HLSL-Subset.json | 79e9d4539341e0acbcf4f207dd0899267662c21d |
| REA6.1 front-end corpus | tests/rea6-1/REA6.1-Corpus.json | 30818ebec6945ef15d6585e52c5f815e1f84899d |
| REA5 API design contract | tests/rea5/REA5-API-Contract.json | 942947ff16bcb880b8d4c4e7ab265ae3dedc89a7 |
| B.2 lexer specification | docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md | 9dda2201278926827ca2eb70adc452b47baa0b13 |
| B.2 lexer contract | tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json | f337576204d06726cddb3a6cef5f7a3b48c770b2 |
| B.2 lexer corpus | tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json | 02a0ee8daa291e560890ebfb3e25865205bb5bec |
| B.2 SHL1 response envelope | tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json | 757bcec391ad4409bad00b2b11bb3bd1aec3bc92 |

The exact positive source fixtures remain:
- tests/rea4/engine_shader.hlsl: 603 bytes, SHA-256 fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1.
- tests/rea4/macro_probe.hlsl: 357 bytes, SHA-256 4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f.

### 2.3 Critical API qualification boundary

The current REA5 API contract explicitly reports DESIGN_CANDIDATE_NOT_QUALIFIED. Its SHNQ1 request schema describes a counted external macro table, but that design status is not evidence that a production export, request builder, macro-table parser, or runtime boundary has been qualified.

Therefore B.3 must not assume that the REA5 SHNQ1 macro interface is already implemented or accepted. B3-0 must inspect the actual exact-head DLL/import/export tables and implementation artifacts after E4-C and decide, with evidence, whether the existing interface can be reused. It must freeze the real call boundary, field layout, pointer ownership, limits, diagnostics and integration point. No new export, DLL, ABI, wrapper or dependency may be assumed or added merely to fit this plan.

The REA5 design values (1,100,000 request bytes; 1 MiB source; 32 macro records; 256-byte macro names; 1,024-byte definitions; 4 MiB output payload; 4 MiB+40-byte response; conditional depth 32; 100,000 tokens) are prior design constraints, not qualified B.3 implementation facts. B3-0 must prove which of these apply to the actual qualified B.3 interface.

## 3. Required preprocessing semantics

The implementation and test oracle must derive behavior from the frozen parent contract, not from Microsoft compiler behavior or an external preprocessor.

1. A directive is recognized only when # is the first non-whitespace byte on the logical source line.
2. Directive-line parsing must distinguish directive name, conditional operands, and opaque #error message bytes.
3. #ifndef IDENT tests the externally supplied macro table.
4. #if IDENT == DECIMAL_INTEGER and #if IDENT != DECIMAL_INTEGER evaluate only the admitted V1 integer comparison.
5. #else switches the active branch once; a second #else is invalid.
6. #endif closes exactly one active conditional frame.
7. Nested depth 32 is the maximum; depth 33 is rejected.
8. Stray #else, stray #endif, unterminated conditional frames, malformed expressions and depth overflow map to SHN_PP_CONDITIONAL_STRUCTURE.
9. Duplicate/additional/empty/unsupported external macro records map to SHN_PP_MACRO_TABLE.
10. Unsupported directives map to SHN_PP_UNSUPPORTED_DIRECTIVE.
11. An active #error maps to SHN_PP_ERROR_DIRECTIVE; an inactive #error does not fire.
12. Inactive non-directive source is not passed through HLSL lexical token classification. Directive structure remains validated sufficiently to maintain nesting even under an inactive parent frame.
13. Non-ASCII and NUL rejection and source/request size checks remain fail-closed and must not be bypassed by inactive regions.
14. No filesystem, process environment, current directory, network, include callback, or implicit macro source exists.

## 4. B3-0 — Interface, phase ordering and test-oracle closure

**State: BLOCKED until E4-C ACCEPT and separate explicit B.3 authorization.**

B3-0 is a mandatory pre-implementation design-and-evidence gate. It must close all of the following before B3-A can begin.

### 4.1 Actual interface and dependency boundary
- Inspect the exact E4-C accepted Engine/DLL artifacts, export and import tables, actual source-call graph and relevant Compiler artifacts.
- Establish whether the existing REA5 macro request contract is implemented/qualified. The current design-candidate status is not enough.
- Freeze the actual macro-table source, record layout, supported value encoding, ownership, limits, transport/diagnostic precedence and integration entry point.
- Verify no D3DCompiler delegation, no third-party preprocessor, no new OS dependency, no unapproved DLL, and no change to the accepted B.2 ABI.

### 4.2 Phase-ordering and inactive-source rule
The parent contract says inactive text is not lexed as HLSL. B3-0 must prove an unambiguous order in which conditional directives are processed before HLSL token classification of inactive text. It must preserve original source byte offsets, line/column positions, and deterministic diagnostics.

A candidate implementation is a same-length private masked source view: directive lines and inactive non-directive lines are replaced by ASCII spaces while every CR and LF byte is retained; active non-directive bytes remain identical. This preserves the original byte-offset coordinate space and avoids mutating caller memory. This is a proposal to be validated and frozen at B3-0, not an implementation assertion. Any alternative must provide an equally precise and independently testable source-origin mapping.

### 4.3 Exact test corpus and oracle
- Reopen P001–P004 and N001–N006 from the immutable REA6.1 corpus as the B.3-owned inherited population.
- Keep N007–N022 as downstream lexical/parser/type/request regressions, not as B.3-owned preprocessing outcomes.
- Add deterministic extension cases for nested conditional truth tables, exact depth 32/depth 33, one/multiple/stray #else, stray/missing #endif, active/inactive #error, malformed conditions, directives in inactive branches, indentation/whitespace, CR/LF preservation, invalid macro-table shapes, and unsupported directives.
- Freeze exact source bytes, macro records, expected preprocessed bytes or source-map records, SHA-256 digests, diagnostic code/phase/offset/length/line/column, transport outcomes and status precedence.
- Define exact resource and boundary values based on the actual qualified request ABI, not merely the REA5 design document.
- Require an independently implemented oracle or independently specified byte-level expected fixtures; do not have the reviewer import or reuse the primary preprocessor implementation/oracle.

B3-0 ACCEPT means the interface, phase ordering, frozen corpus, exact output/diagnostic expectations, and acceptance schemas are independently inspectable. It does not implement B.3 or prove runtime behavior.

## 5. Sequential B.3 qualification milestones

All of the following remain future blocked gates.

### B3-A — Primary native preprocessor qualification
After B3-0 ACCEPT and separate B.3 execution authorization:
- Implement only the frozen V1 preprocessor semantics.
- Use the exact E4-C accepted Engine base and exact accepted Compiler/dependency pins.
- Re-run all inherited Compiler regression suites required by the frozen dependency boundary.
- Execute every B3-0 frozen preprocessor vector against the actual emitted Sharnou-native artifact.
- Check exact active-source projection/source mapping, byte identity, source immutability, conditional stack behavior, diagnostics, no inactive-HLSL tokenization, resource limits and no hidden dependencies.
- Inspect actual AMD64 PE32+ export/import/CLR/section/unwind structures; preserve the E4-C zero-import/no-delay-import/no-bound-import/no-IAT/no-CLR and no-runtime-sidecar profile, and prove no dynamic loading or direct OS service invocation was introduced.
- Produce a closed primary package, lossless call ledger, discrepancies, artifact register and SHA-256/size manifest; upload it as a GitHub Actions artifact.
- B3-A ACCEPT is provisional. It does not accept B.3 aggregate or authorize B3-B automatically unless the separate review issue's prerequisite is met.

### B3-B — Independent downloaded-package review
A separate Windows Server 2022 AMD64 job and process must:
- Download B3-A's exact artifact ID.
- Recompute outer digest, CRC, safe-path and closed-manifest evidence.
- Independently inspect the downloaded DLL and all PE/unwind/import evidence; require the inherited zero-import runtime profile and no dynamic dependency path.
- Independently reconstruct the frozen B3-0 test oracle.
- Replay every native preprocessor vector against the downloaded DLL.
- Reconcile source/output hashes, byte maps, diagnostic tuples and resource outcomes.
- Emit an independent closed review package and explicit discrepancy ledger.

### B3-C — Exact-head final reconciliation
A finalizer may run only after B3-A and B3-B both pass in their separate primary and independent workflow runs on the same immutable Engine source SHA. The primary and reviewer run IDs and job IDs must be recorded separately. The B3-B reviewer-code SHA is provenance only and must not be confused with the Engine source SHA under review. The finalizer must download and re-open both artifacts by exact ID, rehash every manifest entry, reconcile every vector one-to-one, and require zero failures and zero discrepancies.

Only B3-C may set b3_aggregate_accepted=true. Even B3-C ACCEPT does not authorize B.4; B.4 requires its own separate gate and explicit authorization.

## 6. Evidence and outcome policy

Use only ACCEPT, REVISE, DEFER, EXCLUDE.
- ACCEPT: every required exact-head and independent check passes against the frozen matrix and reviewed bytes.
- REVISE: a reproducible contract, implementation, ABI, test, artifact or reconciliation mismatch is established.
- DEFER: exact-head evidence, a qualified interface, artifact, independent environment or complete oracle is unavailable or inconclusive.
- EXCLUDE: a formal scope exclusion is reviewed and recorded; never omit a hard case silently.

A plan, tracking issue, specification validator, owner statement, compile-only result, primary-only run, or copied report flag cannot establish B.3 acceptance.

## 7. Explicit exclusions

No general macro expansion, textual define/undef, function-like macros, include resolution, file/network/environment access, #elif, #pragma, arbitrary macro names, arbitrary expression grammar, parser/AST, type analysis, typed IR, DXBC, SM5, D3D11, renderer, final Engine executable/import-table closure, or B.4+ work.

Keep the accepted REA6.1 source specification, original corpus, original HLSL fixtures, B.2 ABI, B.2 token layout, SHL1 response envelope, E4 accepted DLL and SharnouRbxAbi.dll unchanged. No D3DCompiler_47.dll delegation, external compiler/parser, assembler, linker, SDK, wrapper, downloaded toolchain, or local toolchain installation.

## 8. Current disposition

- E4-A/B/C: **ACCEPTED** on Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`.
- E4-C acceptance artifact: ID `16421122136`; SHA-256 `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f`.
- B.3 gate definition: PREPARED FOR FUTURE REVIEW ONLY.
- B3-0 interface/phase/oracle closure: **BLOCKED — separate B.3 execution authorization not granted**.
- B3-A primary: BLOCKED.
- B3-B independent: BLOCKED.
- B3-C final: BLOCKED.
- B.4 and later: BLOCKED.
- No B.3 implementation, test, native call, workflow dispatch, production change, PR, merge, release or branch promotion has been performed or authorized.
