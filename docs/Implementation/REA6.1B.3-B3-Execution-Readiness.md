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

The B3-0 planning/reconciliation branch is documentation and evidence storage only. It is not an implementation base. B3-A's implementation branch must be created from the E4-C Engine SHA after B3-0 ACCEPT.

## 2. B3-A authorization and hard start gate

The explicit B3-A authorization has now been received in the user's 2026-12-10 instruction. No repeat authorization is required for this sequence. The remaining start gate is **B3-0 ACCEPT**.

B3-A must not begin source implementation, compile, call the native DLL, or dispatch its workflow while B3-0 is DEFER. A sequence authorization cannot reverse the declared dependency order.

## 3. B3-A implementation envelope after B3-0 ACCEPT

1. Reopen the exact E4-C source, compiler pin, and product artifact by immutable identity.
2. Implement the frozen SHNP1 parser and SHP1 response path only within the existing `Lexer(String input_source, String output_response)` export and accepted Sharnou source/runtime model.
3. Preserve the established call entry ordering: observe both pointer-null states; return on null; check output capacity before input reads; detect the exact five-byte tag; route tagged payload before the legacy 1 MiB raw-source bound; preserve the non-tagged B.2 path and SHL1 bytes unchanged.
4. Validate all header fields, version, flags, checked arithmetic, canonical offsets, source range, macro record layout/count/value, source encoding, conditional grammar, nesting, and response capacity in the frozen B3-0 precedence.
5. Build a private same-length projection only if B3-0 reviewer evidence accepts the exact semantics. Preserve CR/LF, every active source byte, and caller-owned source memory; mask directive/inactive lines without shifting source offsets.
6. Execute the exact 69 tagged cases against the emitted native DLL, plus all inherited compiler regression suites pinned by the E4-C boundary. The two legacy B.2 controls remain B.2 regression provenance, not B3 acceptance cases.
7. Inspect actual AMD64 PE32+ bytes: exports, normal/delay/bound imports, IAT, TLS, CLR, sections, entry point, unwind metadata, and any code path for dynamic module/symbol loading or direct syscalls. The E4-C zero-import/no-sidecar boundary is a hard invariant.
8. Produce a closed artifact with source SHA, compiler pin, runner SHA, workflow/job IDs, artifact ID, PE evidence, vector call ledger, projection/diagnostic hashes, manifest and discrepancy ledger.

**B3-A ACCEPT:** all 69 tagged cases pass on one exact Engine source SHA; compiler regressions pass; product DLL and package are manifest-closed; the zero-import runtime boundary is preserved; there are no unexplained discrepancies.

## 4. B3-B independent downloaded-package review

B3-B runs only after B3-A ACCEPT. It must use a separate Windows Server 2022 AMD64 workflow run/process, download the exact artifact by immutable ID, independently verify package closure and PE/unwind evidence, and replay all 69 cases against the downloaded DLL.

The independent reviewer must not load or import the primary in-memory DLL, primary oracle generator, primary test driver, or primary process state. It must independently reconstruct expected bytes and diagnostic tuples from the frozen contract and emit its own evidence package. Reviewer workflow-code SHA is separate provenance and must never be confused with the Engine source SHA.

## 5. B3-C final exact-head reconciliation

B3-C runs only after B3-A and B3-B ACCEPT on the same immutable Engine source SHA. It downloads both artifacts by exact ID, verifies their closed manifests, reconciles every case one-to-one, verifies all diagnostics/projection/output hashes and PE/import evidence, and requires zero failures and zero discrepancies.

Only B3-C can set `b3_aggregate_accepted=true`. B3-C ACCEPT does not authorize B.4.

## 6. Explicit non-goals / protected boundary

No general macro expansion, `#define`, `#undef`, `#include`, `#elif`, `#pragma`, filesystem/environment/network access, external compiler, D3DCompiler delegation, third-party preprocessor, new DLL/export/ABI, runtime sidecar, new dependency, toolchain installation, parser/AST, semantic analysis, DXBC/SM5/D3D11/rendering, final Engine executable/import-table closure, B.4+, PR, merge, release or default-branch promotion.

## 7. Current gate decisions

| Gate | Authorization | State | What unblocks it |
|---|---|---|---|
| B3-0 | Authorized | **DEFER** | External independent review + 28-case itemized disposition |
| B3-A | Explicitly authorized | **AUTHORIZED / BLOCKED** | B3-0 ACCEPT |
| B3-B | Sequence-authorized | **BLOCKED** | B3-A ACCEPT |
| B3-C | Sequence-authorized | **BLOCKED** | B3-A and B3-B ACCEPT on identical Engine SHA |
| B.4 | Not authorized | **BLOCKED** | Separate B.4 gate and authorization after B3-C ACCEPT |
