# B3-0-RE-C — Technical Case-by-Case Adjudication Record

**Review status: PARTIAL / NOT AN INDEPENDENT REVIEW ACCEPTANCE.**  
**Branch:** `rea6-1b3-b3-0-reverse-engineering-20261211`  
**E4-C source pin:** `2d96f2525d7d57cb4ba0a141af34af666472c701`  
**Accepted DLL SHA-256:** `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`  
**Core oracle blob:** `d7acb4612ddb0e4010166645896173a1767cbf05` (69 vectors)  
**B3RE candidate source:** `docs/Implementation/REA6.1B.3-B3-0-Independent-Reverse-Engineering.md` blob `ccb4fdbb2784b454181030cecd273ce1517fb647`.

## 1. Scope and evidence boundary

This is a fresh technical inspection of the pinned E4-C source/PE observations and a case-by-case semantic review of the 28 B3RE candidate definitions. It is not a recovered historical supplement: the E4-C product exports only the B.2 Lexer and contains no SHNP1/SHP1 runtime implementation. Candidate expected responses are contract-derived expectations, not observed native outputs.

The 69-case core JSON was parsed directly from the repository: 69 unique tagged vector records were present. Its companion report records a same-environment 69/69 reference reconstruction. That is not native execution and is not an external independent review. The 28 B3RE cases are described in the RE document; the repository tree currently has no separate 28-row machine-readable exact-byte corpus file. That packaging gap must be closed before freezing the combined corpus.

## 2. B3RE case-by-case dispositions

Disposition here means technical disposition of the candidate against the presently documented contract. ACCEPT means suitable to retain as a candidate pending external review and exact corpus packaging; it does not mean native behavior is qualified.

| ID | Candidate | Technical disposition | Basis / required action |
|---|---|---|---|
| B3RE-001 | HeaderBytes differs from 64 | ACCEPT | Fixed 64-byte header contract; malformed structural field should return SHP_INVALID_REQUEST. |
| B3RE-002 | Nonzero request flags | ACCEPT | Reserved/unsupported flags are rejected structurally; expected generic invalid-request response is consistent. |
| B3RE-003 | Invalid macro record before source NUL | ACCEPT | Macro semantic validation precedes full-source byte validation in the documented phase order; invalid permitted-name policy wins. |
| B3RE-004 | Source NUL before earlier active #error | ACCEPT | Whole-source byte validation precedes directive scan; NUL diagnostic correctly wins independent of textual order. |
| B3RE-005 | Zero-record table offset nonzero | ACCEPT | Canonical empty-table representation requires zero table offset. |
| B3RE-006 | Source non-ASCII before earlier unsupported include | ACCEPT | Whole-source encoding validation precedes source-order directive interpretation. |
| B3RE-007 | Nonempty table offset not 64 | ACCEPT | Header plus fixed record table must begin at the canonical body offset. |
| B3RE-008 | Record stride not 16 | ACCEPT | Fixed 16-byte record ABI; alternate stride is malformed. |
| B3RE-009 | SourceOffset not canonical after table | ACCEPT | Canonical packed layout requires source to follow the record table at the defined cursor. |
| B3RE-010 | NameOffset + NameBytes overflows u32 | ACCEPT | Checked range arithmetic must reject wraparound before dereference. |
| B3RE-011 | DefinitionOffset + DefinitionBytes overflows u32 | ACCEPT | Same checked-span invariant for definition range. |
| B3RE-012 | Name span exceeds RequestBytes | ACCEPT | Span must be fully contained in request body. |
| B3RE-013 | Definition span begins at RequestBytes | ACCEPT | Non-empty span at the exclusive end is out of bounds. |
| B3RE-014 | Name and definition spans overlap | ACCEPT | Macro fields must be disjoint; overlap must be rejected before canonical cursor acceptance. |
| B3RE-015 | Definition overlaps source | ACCEPT | Macro storage and source span must be disjoint. |
| B3RE-016 | Trailing unreferenced byte | ACCEPT | Canonical packing rejects unexplained trailing request bytes. |
| B3RE-017 | Body at hard ceiling with unreferenced padding | ACCEPT | Ceiling admission does not waive canonical layout; trailing unreferenced bytes remain invalid. Confirm the generated body length is exactly 1,100,000 in the final manifest. |
| B3RE-018 | Body one byte above hard ceiling | ACCEPT | Request-size ceiling is checked before deeper layout parsing; resource/capacity result is consistent with the documented contract. |
| B3RE-019 | NameBytes exactly 256 | ACCEPT | 256 is the structural maximum; the test must then fail the semantic permitted-name rule, not the structural length bound. |
| B3RE-020 | DefinitionBytes exactly 1024, decimal 7 | ACCEPT | Inclusive 1024-byte definition limit and leading-zero decimal grammar permit this value; exact parser bounds still require native tests. |
| B3RE-021 | Signed INT32_MAX definition | ACCEPT | INT32_MAX is the inclusive representable upper bound under the stated signed-decimal domain. |
| B3RE-022 | Leading-zero macro and comparison decimal | ACCEPT | Consistent with the stated [0-9]+ grammar and numeric comparison semantics; freeze leading-zero behavior explicitly. |
| B3RE-023 | VT and FF directive-prefix whitespace | ACCEPT | The documented prefix whitespace set includes VT and FF; LF alone terminates a logical line. |
| B3RE-024 | CR does not terminate logical line | ACCEPT | Consistent with LF-only logical-line termination; CR remains whitespace within the line. |
| B3RE-025 | HT separator and opaque #error message | ACCEPT | HT is an allowed horizontal separator; message bytes after the separator are opaque and preserved exactly. |
| B3RE-026 | Empty #error inside inactive parent | DEFER | The candidate assumes empty #error is malformed even in an inactive parent. The current normative text does not state this with sufficient precision. Amend the contract to require SP/HT separator plus at least one message byte, and specify whether malformed #error grammar is validated in inactive branches; then regenerate/re-hash and re-review this case. |
| B3RE-027 | Trailing token after #else | ACCEPT | #else grammar is closed; trailing tokens are conditional-structure errors even where branch content is inactive. |
| B3RE-028 | TAB byte column and #error at EOF | ACCEPT | Byte-column accounting treats TAB as one byte; EOF terminates the final logical line for diagnostic span purposes without requiring LF. Verify exact line/column and span from raw source bytes in the final manifest. |

**Candidate disposition count:** 27 ACCEPT-for-candidate-retention; 1 DEFER (B3RE-026); 0 REVISE; 0 EXCLUDE. This is not a frozen corpus count.

## 3. Core 69-case review

The repository's exact-byte oracle contains 69 tagged records. IDs are unique within that file. The historical two B.2 controls are listed separately as excluded controls and are not part of the B3 core count.

The repository companion rerun summary claims 69 PASS / 0 FAIL for a Python reference reconstruction. Because that run is same-environment and not native, this review classifies the core as **RETAIN AS EXISTING REFERENCE BASELINE; external/native qualification NOT ESTABLISHED**. This record does not independently certify all 69 expected semantics.

## 4. Blocking corrections before B3-0 aggregate

1. Produce a standalone canonical B3RE JSON corpus containing all 28 exact request bytes (or deterministic recipes for large inputs), exact expected response bytes, complete SHP1 fields, diagnostic tuple, lengths and hashes. The current RE document is prose/table documentation, not a canonical executable corpus file.
2. Reconcile B3RE-026 by normative amendment and regenerated exact request/response fixture, or retain it as DEFER and exclude it from the frozen population.
3. Validate every candidate request length and digest from actual bytes; validate expected response bytes and digest from actual serialized bytes, not only copied table values.
4. Verify all 28 IDs are disjoint from the 69 core IDs and document final count. Do not assume 97 while B3RE-026 is deferred.
5. Have a genuinely separate reviewer inspect the immutable source pins, full core corpus, B3RE exact-byte corpus, protocol and this adjudication. The reviewer must produce a reproducible case-level report. The current assistant-controlled review cannot satisfy this criterion.
6. Execute no native SHNP1 calls in this gate; the accepted E4-C DLL has no SHNP1 implementation. Native behavior starts only after B3-0 aggregate ACCEPT and B3-A0 capability closure.

## 5. Disposition

**B3-0-RE-C: DEFER / PARTIAL TECHNICAL REVIEW ONLY.**  
**B3-0 aggregate: DEFER.**  
**B3-A0: BLOCKED.**

No B3-A production source, compiler invocation, native DLL call, workflow dispatch, PR, merge or release is authorized by this review record. Existing B3-A sequence authorization remains recorded but gated by B3-0 aggregate ACCEPT.
