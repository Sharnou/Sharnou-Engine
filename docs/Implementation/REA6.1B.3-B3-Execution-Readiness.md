# REA6.1B.3 — B3-A/B/C Execution Readiness Register

**Sequence authorization:** received from the user on 2026-12-10 for B3-0 → B3-A → B3-B → B3-C.  
**Current execution state:** B3-0 DEFER; B3-A AUTHORIZED BUT BLOCKED; B3-B and B3-C SEQUENCE-AUTHORIZED BUT BLOCKED.  
**Production implementation state:** NOT STARTED.

## 1. Immutable engineering ancestry

The first implementation commit for B3-A must descend directly from the accepted E4-C Engine source:

- Engine SHA: `2d96f2525d7d57cb4ba0a141af34af666472c701`
- Compiler pin: `915ca1cfd9b6bd2644744a6964db5319ebf4e67`
- E4-C artifact ID: `16421122136`
- E4-C artifact SHA-256: `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f`
- Accepted product DLL SHA-256: `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`

The restored B3-0 reconciliation branch is documentation/evidence state only. The fresh reverse-engineering branch is also review material, not an implementation base. B3-A's implementation branch must be created from the E4-C Engine SHA after B3-0 ACCEPT.

## 2. B3-A authorization and hard start gate

The explicit B3-A authorization has now been received in the user's 2026-12-10 instruction. No repeat authorization is required for this sequence. The remaining start gate is **B3-0 ACCEPT**.

B3-A must not begin source implementation, compile, call the native DLL, or dispatch its workflow while B3-0 is DEFER. A sequence authorization cannot reverse the declared dependency order.

## 3. B3-A implementation envelope after B3-0 ACCEPT

1. Reopen the exact E4-C source, compiler pin, and product artifact by immutable identity.
2. Implement the B3-0 reviewer-frozen SHNP1 parser and SHP1 response path only in Sharnou-native source, within the existing `Lexer(String input_source, String output_response)` export and accepted Sharnou runtime model. Do not substitute Python, JavaScript, C, C++, external wrappers, or third-party runtime components for production code.
3. Preserve the established call entry ordering: observe both pointer-null states; return on null; check output capacity before input reads; detect the exact five-byte tag; route tagged payload before the legacy 1 MiB raw-source bound; preserve the non-tagged B.2 path and SHL1 bytes unchanged.
4. Validate all header fields, version, flags, checked arithmetic, canonical offsets, source range, macro record layout/count/value, source encoding, conditional grammar, nesting, and response capacity in the frozen B3-0 precedence.
5. Build a private same-length projection only if B3-0 reviewer evidence accepts the exact semantics. Preserve CR/LF, every active source byte, and caller-owned source memory; mask directive/inactive lines without shifting source offsets.
6. Execute every tagged case frozen by B3-0 against the emitted native DLL, plus all inherited compiler regression suites pinned by the E4-C boundary. The current accepted candidate core is 69 tagged cases. The new B3RE-001..028 reverse-engineering delta is proposed, not frozen; B3-0 review must decide case by case whether each is ACCEPTED into the suite, REVISED, or EXCLUDED before implementation. The two legacy B.2 controls remain B.2 regression provenance, not B3 acceptance cases.
7. Inspect actual AMD64 PE32+ bytes: exports, normal/delay/bound imports, IAT, TLS, CLR, sections, entry point, unwind metadata, and any code path for dynamic module/symbol loading or direct syscalls. The E4-C zero-import/no-sidecar boundary is a hard invariant.
8. Produce a closed artifact with source SHA, compiler pin, runner SHA, workflow/job IDs, artifact ID, PE evidence, vector call ledger, projection/diagnostic hashes, manifest and discrepancy ledger.

**B3-A ACCEPT:** every B3-0-frozen tagged case passes on one exact Engine source SHA; compiler regressions pass; product DLL and package are manifest-closed; the zero-import runtime boundary is preserved; there are no unexplained discrepancies.

## 4. B3-B independent downloaded-package review

B3-B runs only after B3-A ACCEPT. It must use a separate Windows Server 2022 AMD64 workflow run/process, download the exact artifact by immutable ID, independently verify package closure and PE/unwind evidence, and replay every B3-0-frozen tagged case against the downloaded DLL.

The independent reviewer must not load or import the primary in-memory DLL, primary oracle generator, primary test driver, or primary process state. It must independently reconstruct expected bytes and diagnostic tuples from the frozen contract and emit its own evidence package. Reviewer workflow-code SHA is separate provenance and must never be confused with the Engine source SHA.

## 5. B3-C final exact-head reconciliation

B3-C runs only after B3-A and B3-B ACCEPT on the same immutable Engine source SHA. It downloads both artifacts by exact ID, verifies their closed manifests, reconciles every case one-to-one, verifies all diagnostics/projection/output hashes and PE/import evidence, and requires zero failures and zero discrepancies.

Only B3-C can set `b3_aggregate_accepted=true`. B3-C ACCEPT does not authorize B.4.

## 6. Explicit non-goals / protected boundary

No general macro expansion, `#define`, `#undef`, `#include`, `#elif`, `#pragma`, filesystem/environment/network access, external compiler, D3DCompiler delegation, third-party preprocessor, new DLL/export/ABI, runtime sidecar, new dependency, toolchain installation, parser/AST, semantic analysis, DXBC/SM5/D3D11/rendering, final Engine executable/import-table closure, B.4+, PR, merge, release or default-branch promotion.

## 7. Current gate decisions

| Gate | Authorization | State | What unblocks it |
|---|---|---|---|
| B3-0 | Authorized | **DEFER** | Independent review of E4-C source/PE evidence, 69-case core, and fresh B3RE candidate delta; case-by-case freeze |
| B3-A | Explicitly authorized | **AUTHORIZED / BLOCKED** | B3-0 ACCEPT |
| B3-B | Sequence-authorized | **BLOCKED** | B3-A ACCEPT |
| B3-C | Sequence-authorized | **BLOCKED** | B3-A and B3-B ACCEPT on identical Engine SHA |
| B.4 | Not authorized | **BLOCKED** | Separate B.4 gate and authorization after B3-C ACCEPT |


## 8. Native implementation policy and fresh reverse-engineering candidate

Sharnou project production implementation is to be authored in the Sharnou-native language and built by the pinned Sharnou Compiler. The primary product-facing qualification harness must also be Sharnou-native. No Python/JavaScript/C/C++ implementation, generated wrapper, interpreter, sidecar or external runtime is to be shipped or substituted for native product code. Auxiliary off-target analysis may be used only for evidence inspection and must never be represented as production implementation or native qualification.

The accepted E4-C product is B.2 only: one `Lexer` export, SHL1 responses, no SHNP/SHP1 implementation. The fresh reverse-engineering report `docs/Implementation/REA6.1B.3-B3-0-Independent-Reverse-Engineering.md` (SHA-256 `0cd5b2d5c7f174f242e193520b7f3058e481896fc6e985ab7c991221d79351e6`) documents immutable E4-C source and PE findings and a separate B3RE-001..028 candidate delta. The separate 28-case reference consistency audit is `docs/Implementation/REA6.1B.3-B3-0-RE-28-Independent-Audit.md` (SHA-256 `7029a9676286cf70448e8bc2f96c0d5b8c772bf5b6aacfa731906b4848810a69`). Those 28 candidates are not frozen and are not native-runtime-qualified. They do not silently increase the 69-case core population. B3-0 review must adjudicate them individually before B3-A.

B3-0 remains DEFER. B3-A remains explicitly authorized but blocked until B3-0 ACCEPT. No production source implementation, compiler invocation, DLL call, or workflow dispatch may begin before that acceptance.


## 9. Reverse-engineering sub-milestones and current qualification

These are evidence sub-milestones beneath B3-0. Their ACCEPT status applies only to their narrow stated scope and does not set B3-0 aggregate ACCEPT.

| Sub-milestone | Scope | Disposition | Evidence / exit condition |
|---|---|---|---|
| B3-0-RE-A | Inspect exact E4-C source tree, export control flow, PE dependency boundary and unwind metadata | **ACCEPT** | Exact E4-C source and DLL identities reproduced; complete 252-entry tree scanned; all 8 Sharnou source files scanned with zero SHNP/SHP1/SHN_PP/REA4_TINT_MODE/SHNQ1/SHNR1 markers; DLL has one Lexer export, zero import-related directories, zero-filled .idata and 13 runtime-function records. |
| B3-0-RE-B | Construct and consistency-audit the fresh B3RE delta | **ACCEPT — fixture consistency only** | B3RE-001..028 have exact request and expected SHP1 bytes/hashes; independent analysis verifier reconstructed 28/28 with zero discrepancies; 28 unique IDs and zero overlap with the 69-case core; deterministic generator rerun. This is not native execution or external review. |
| B3-0-RE-C | Separate independent contract adjudication and candidate freeze | **DEFER — NEXT** | A genuinely separate reviewer under [B3-0-RE-C issue #58](https://github.com/Sharnou/Sharnou-Engine/issues/58) must inspect E4-C evidence, all 69 core vectors, and each B3RE candidate. Assign ACCEPT / REVISE / DEFER / EXCLUDE per case, resolve all semantic disputes, and issue an exact-hash review artifact. No owner attestation, signature or identity proof is required; evidence must be reproducible. |

### Evidence interpretation boundary

The accepted E4-C binary is a B.2-only lexer. It does not implement SHNP1/SHP1, macro-table admission, conditional evaluation or same-length source projection. The B3RE expected outputs are generated from the proposed protocol contract. They are **not recovered E4-C behavior**, not historical recovered cases and not native runtime observations. This distinction is binding for all B3-0 and B3-A reports.

The 69-case core remains the existing B3 tagged candidate suite. The 28 B3RE candidates are additional review material only. Do not state that the B3 acceptance population is 97 or freeze those cases until B3-0-RE-C completes case-by-case adjudication.

## 10. Next milestones

1. **B3-0-RE-C — Independent contract/candidate adjudication.** This is the sole next milestone. Its reviewer package must bind the E4-C source SHA, E4-C DLL SHA, PE/unwind audit, current protocol document, 69-case core hash, B3RE candidate hash, and all exact input/output hashes. The result must identify every case disposition and every protocol correction. The exact candidate JSON SHA-256 is `30108575ba29de17d4ffba9136d3ee321df2523bc5fcfb0761e183c04c2e76e3`; the candidate audit SHA-256 is `03ff579ebf65ac8b80ff1a87f9345869dfc2a518eed160b00b34180a0ab4ef48`. Overall B3-0 remains DEFER until this output is inspected and qualified.
2. **B3-0 aggregate — Protocol and oracle closure.** May become ACCEPT only after RE-C ACCEPT and every B3-0 acceptance criterion is satisfied. It does not implement production code.
3. **B3-A — Native implementation and primary qualification.** Already authorized, but blocked until B3-0 ACCEPT. Begin from exact Engine SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`. Production parser, preprocessor, projection and primary product-facing harness must be Sharnou-native and built with Compiler pin `915ca1cfd9b6bd2644744a6964db5319ebf4e67`. Preserve the one-export/two-String ABI, the B.2 SHL1 path and the zero-import/no-sidecar/no-dynamic-loading boundary.
4. **B3-B — Independent downloaded-package qualification.** Begins only after B3-A ACCEPT. Use a separate Windows Server 2022 AMD64 run/process; download by immutable artifact ID; re-inspect PE/unwind; independently reconstruct and replay every B3-0-frozen case.
5. **B3-C — Exact-head aggregate reconciliation.** Begins only after B3-A and B3-B ACCEPT on the identical Engine source SHA. Reconcile all ledgers and hashes; zero unexplained discrepancies required.
6. **B.4 — Separate future gate.** Not authorized by B3-C; requires its own qualification plan and explicit authorization.

## 11. Native implementation architecture constraints to carry into B3-A

The accepted E4-C source proves the following existing Sharnou-native primitives in the product boundary: `sh_string_is_null`, `sh_string_length`, `sh_span_read_u8_at`, and `sh_span_write_u8`. No SHNP parser, macro table, conditional stack or allocator API was observed in the accepted eight Sharnou source files. B3-A must not invent unavailable builtins or introduce a foreign wrapper.

The implementation design must use the verified String/span ABI, bounded byte reads/writes, checked integer/range arithmetic, and the caller-provided output span. It must establish the exact 36-byte response capacity check before input reads, detect the exact tag before applying the B.2 1 MiB raw-source bound, parse and validate the SHNP body before projection, and commit the SHP1 header last. The conditional-depth representation and arithmetic strategy must be proven against actual Sharnou language/compiler capabilities before implementation; no assumption about arrays, 64-bit bitwise operations, recursion or heap allocation is accepted without compiler evidence.

**Current overall state remains unchanged:** RE-A ACCEPT; RE-B ACCEPT (candidate-consistency scope only); RE-C DEFER; B3-0 DEFER; B3-A authorized but blocked; B3-B/C blocked. No B3-A production source, compiler invocation, DLL call or workflow dispatch has occurred.


## 12. B3-A internal execution milestones — planned only, gated by B3-0 ACCEPT

The following decomposition is a forward plan, not current authorization to execute. Every B3-A sub-milestone remains blocked until B3-0 aggregate ACCEPT. The B3-A sequence authorization is already recorded.

| Sub-milestone | Native scope | Exit evidence |
|---|---|---|
| B3-A0 — Sharnou capability closure | Use the pinned Sharnou Compiler on test-only Sharnou source to establish the actual supported primitives for bounded byte parsing, mutable locals, loops, checked integer arithmetic, conditional depth storage, and bounded projection writes. | Exact compiler source pin, probe source SHA, native compile output, emitted probe PE/import evidence, and explicit ACCEPT/REVISE/DEFER per primitive. No assumptions about arrays, bitwise operations, recursion, heap allocation or 64-bit arithmetic. |
| B3-A1 — SHNP envelope parser | Implement tagged-request detection, fixed header decoding, exact body/magic/version/flags checks, checked range arithmetic, macro table record bounds, source bounds, overlap checks and canonical packing. | Sharnou-native parser; exact invalid-request/resource responses; structural vectors and boundary output ledger; no reads beyond counted spans. |
| B3-A2 — Macro-table semantics and source validation | Enforce the permitted macro policy, object-like definition shape, ASCII decimal parsing and signed-32-bit bounds. Validate the complete source for BOM/NUL/non-ASCII before directive scanning. | Exact macro diagnostic domain/spans and precedence results; no implicit macros or textual expansion; exact source byte validation ledger. |
| B3-A3 — Conditional evaluator and source projection | Parse only frozen V1 directives; enforce nesting/else/endif structure; distinguish active/inactive branches; implement active/inactive #error semantics; create same-length projection while preserving CR/LF and original byte positions. | Exact projection bytes and hashes; exact diagnostic tuples/messages/line/columns; proof that inactive non-directive HLSL text is not lexed while conditionals remain structurally validated. |
| B3-A4 — ABI integration and B.2 compatibility | Integrate tagged dispatch in the existing Lexer export after both null checks and the 36-byte capacity check, but before B.2's 1 MiB raw-source limit. Preserve all non-tagged B.2 logic unchanged. | Native call ledger for tagged and non-tagged paths; all frozen B.2 SHL1 regression outputs byte-identical; response payload is fully written before SHP1 header commit. |
| B3-A5 — Exact-head primary native qualification | Compile the exact E4-C descendant using the compiler pin; run the full B3-0-frozen case population against the actual product DLL; inspect the downloaded product package and PE/unwind boundary. | One immutable Engine SHA, compiler SHA, native-call ledger, package-closed artifact, independent PE report, zero failures and zero unexplained discrepancies. |

### B3-A0 fail-closed rule

A compiler feature is available only when an exact pinned Sharnou-native probe compiles and its emitted artifact is inspected. If the language/compiler cannot express the fixed-depth conditional state or checked range logic within the accepted runtime boundary, B3-A must DEFER and propose a Sharnou-native compiler capability extension as a separate gated project. It must not silently replace production code with a host-language wrapper, external runtime, third-party library, or new DLL.

### B3-A5 acceptance population

The active tagged candidate core is the existing 69-case set. The 28 B3RE candidates enter B3-A5 only if B3-0-RE-C explicitly ACCEPTS them into the frozen B3-0 corpus. Cases marked REVISE must be regenerated and re-audited; DEFER cases block B3-0 ACCEPT; EXCLUDE cases are recorded with rationale and remain outside B3 acceptance. There is no automatic 97-case population.



## 13. Exact GitHub milestone map and dependency chain

The following issues decompose the already-authorized sequential work. These are planning/acceptance records; their existence does not start or qualify their work.

| Order | Milestone | Tracking issue | Entry condition |
|---:|---|---:|---|
| 1 | B3-0-RE-C — separate contract and 69-core/B3RE case adjudication | [#58](https://github.com/Sharnou/Sharnou-Engine/issues/58) | **SOLE NEXT MILESTONE.** Independent review and per-case ACCEPT / REVISE / DEFER / EXCLUDE results. |
| 2 | B3-0 aggregate — protocol and oracle closure | [#59](https://github.com/Sharnou/Sharnou-Engine/issues/59) | #58 ACCEPT; all normative conflicts and corpus dispositions reconciled. |
| 3 | B3-A0 — Sharnou-native compiler capability closure | [#60](https://github.com/Sharnou/Sharnou-Engine/issues/60) | #59 ACCEPT. First authorized native compiler probe stage. |
| 4 | B3-A1 — native SHNP envelope parser | [#61](https://github.com/Sharnou/Sharnou-Engine/issues/61) | #60 ACCEPT. |
| 5 | B3-A2 — macro semantics and whole-source byte validation | [#62](https://github.com/Sharnou/Sharnou-Engine/issues/62) | #61 ACCEPT. |
| 6 | B3-A3 — conditional evaluator and same-length projection | [#63](https://github.com/Sharnou/Sharnou-Engine/issues/63) | #62 ACCEPT. |
| 7 | B3-A4 — Lexer ABI integration and B.2 compatibility | [#64](https://github.com/Sharnou/Sharnou-Engine/issues/64) | #63 ACCEPT. |
| 8 | B3-A5 — exact-head native DLL qualification | [#65](https://github.com/Sharnou/Sharnou-Engine/issues/65) | #64 ACCEPT; completes B3-A primary qualification subject to exact evidence reconciliation. |
| 9 | B3-B — independent downloaded-package review | [#46](https://github.com/Sharnou/Sharnou-Engine/issues/46) | B3-A aggregate ACCEPT. |
| 10 | B3-C — exact-head final reconciliation | [#47](https://github.com/Sharnou/Sharnou-Engine/issues/47) | B3-A and B3-B ACCEPT on the same exact Engine source SHA. |

### Authorization and execution correction

The user's explicit B3-A sequence authorization was already received on 2026-12-10 and is satisfied. No additional B3-A authorization request is required. All B3-A0..A5 issues inherit that authorization, but remain **BLOCKED** until B3-0 aggregate ACCEPT. B3-A0 is not permitted to compile or dispatch before that gate.

The first production implementation branch must be created directly from E4-C Engine SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`. Neither this planning branch nor any B3-0 reverse-engineering branch is an implementation base.

B3-B and B3-C retain their existing issue numbers; no duplicate parent issues were created. B.4 remains unauthorized.


## 14. B3-0-RE-C case-review closure subtasks (2026-12-11)

A technical case-by-case adjudication was committed at `docs/Implementation/REA6.1B.3-B3-0-RE-C-Technical-Case-Adjudication.md`. It is explicitly **partial and not independent acceptance**.

- B3RE candidate dispositions: 27 ACCEPT-for-candidate-retention; B3RE-026 DEFER due to insufficiently explicit normative semantics for an empty `#error` in an inactive parent.
- Existing 69-vector oracle: 69 records directly inspected; its 69/69 report is same-environment reference reconstruction only, not native execution or external review.
- The repository does not yet contain a standalone canonical 28-case executable JSON corpus with complete exact requests/responses and field-level manifest. Do not claim 97 frozen cases.

New closure subtasks:
- [#66 — B3-0-RE-C1 canonical exact-byte corpus and hash closure](https://github.com/Sharnou/Sharnou-Engine/issues/66): materialize and validate exact requests/responses, resolve or retain DEFER for B3RE-026, verify all IDs and hashes.
- [#67 — B3-0-RE-C2 separate independent review](https://github.com/Sharnou/Sharnou-Engine/issues/67): separate process review of E4-C pins, all 69 core cases, every retained B3RE case and normative semantics.

B3-0-RE-C (#58) remains DEFER until #66 and #67 are ACCEPT and the final case dispositions are reconciled. B3-0 aggregate (#59) and B3-A0 (#60) remain blocked. No native implementation or compiler invocation is permitted before B3-0 aggregate ACCEPT.
