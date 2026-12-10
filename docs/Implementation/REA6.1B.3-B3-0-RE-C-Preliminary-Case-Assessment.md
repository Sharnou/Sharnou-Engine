# B3-0-RE-C — Preliminary Case-by-Case Technical Assessment

**Status: PRELIMINARY TECHNICAL ASSESSMENT ONLY. This is not B3-0-RE-C ACCEPT and does not change the B3-0 DEFER disposition.**

## Scope and provenance

This assessment cross-checked the exact E4-C baseline and normative candidate protocol against the 69-case tagged oracle and every B3RE-001..028 candidate. The 28-case data was machine-extracted from the tracked RE report into:

- Case manifest: `tests/rea6-1b2/b3/B3-0-RE-C-28-Case-Extract.json`
- Manifest SHA-256: `05bc7f2cf7828a71ce12efbc629d211b312172b166ff4ac8dce661d8d74addf0` (to be re-hashed after final update; do not use until recomputed).
- Source report blob: `ccb4fdbb2784b454181030cecd273ce1517fb647`
- Source report actual SHA-256: `8ab40b1df8eb7656e642dd857d31dd5fd1f27e76efb3b13ae456962c65ee5d9f`
- Existing core oracle: 69 tagged cases, 114,537 bytes, SHA-256 `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c`.
- Existing 69 reconstruction report: 69 PASS / 0 FAIL; explicitly records no external reviewer and no native execution.

The 28 request and expected-response byte sequences were re-extracted from the committed Markdown report. A standalone SHA-256 implementation was self-tested against the standard `abc` vector; every extracted request length/hash and response length/hash matched the values in the report, including the two large deterministic requests. This establishes byte-serialization integrity, not native behavior.

## Case-by-case recommendation

All decisions below are **technical recommendations for the proposed candidate delta**, not final reviewer dispositions. They must be confirmed by the separate RE-C review process before any case is frozen.

| Case | Candidate decision | Technical basis |
|---|---|---|
| B3RE-001 | ACCEPT recommended | HeaderBytes=63 violates the fixed 64-byte header; fixed SHP_INVALID_REQUEST response is consistent. |
| B3RE-002 | ACCEPT recommended | Nonzero Flags violates the zero-flags contract; fixed invalid-request response is consistent. |
| B3RE-003 | ACCEPT recommended | Canonical layout reaches macro semantics; disallowed name BAD is diagnosed on the body-relative name span before source NUL validation, matching the stated precedence. |
| B3RE-004 | ACCEPT recommended | Whole-source NUL validation precedes directive scanning; NUL at source offset 14 correctly outranks the earlier active #error. |
| B3RE-005 | ACCEPT recommended | MacroCount=0 requires MacroTableOffset=0; a nonzero offset is structurally invalid. |
| B3RE-006 | ACCEPT recommended | Full-source non-ASCII validation precedes source-order directive diagnostics; later non-ASCII byte correctly outranks earlier #include. |
| B3RE-007 | ACCEPT recommended | One-record spans are in-bounds and non-overlapping, but a nonempty macro table at body offset 68 violates canonical offset 64. |
| B3RE-008 | ACCEPT recommended | MacroEntryBytes=12 violates the required 16-byte record stride; otherwise the one-record source offset is laid out for a 16-byte record. |
| B3RE-009 | ACCEPT recommended | SourceOffset=84 inserts a four-byte gap after the 16-byte record; canonical SourceOffset is 80. The spans remain in-bounds. |
| B3RE-010 | ACCEPT recommended | NameOffset=0xFFFFFFF8 plus 14 bytes overflows u32; checked arithmetic must reject before range access. |
| B3RE-011 | ACCEPT recommended | DefinitionOffset=0xFFFFFFFF plus one byte overflows u32; checked arithmetic must reject before range access. |
| B3RE-012 | ACCEPT recommended | Name span begins at RequestBytes-2 and extends beyond the counted body. |
| B3RE-013 | ACCEPT recommended | Definition span begins exactly at RequestBytes with length one; end-exclusive range is out of bounds. |
| B3RE-014 | ACCEPT recommended | Name span [84,98) overlaps definition span beginning at 88; structural overlap rejection is correct. |
| B3RE-015 | ACCEPT recommended | Definition span [83,84) overlaps the source span [80,84); structural overlap rejection is correct. |
| B3RE-016 | ACCEPT recommended | Appended unreferenced byte makes RequestBytes exceed the final canonical cursor; trailing bytes are forbidden. |
| B3RE-017 | ACCEPT recommended | Body length equals the 1,100,000-byte ceiling. Size validation therefore passes; canonical packing then rejects the deliberately unreferenced zero tail. This distinguishes exact-limit handling from the over-limit result in B3RE-018. |
| B3RE-018 | ACCEPT recommended | Body length 1,100,001 exceeds the hard ceiling by one; header-only SHP_RESOURCE_OR_CAPACITY with RequiredBytes=0 is consistent with §4.1/§6. |
| B3RE-019 | ACCEPT recommended | NameBytes=256 is structurally at the inclusive maximum; the disallowed identifier is then rejected semantically with a diagnostic spanning the full name. |
| B3RE-020 | ACCEPT recommended | DefinitionBytes=1024 is structurally at the inclusive maximum; 1,023 leading zeroes plus 7 remain a valid decimal spelling of value 7. |
| B3RE-021 | ACCEPT recommended | 2,147,483,647 is the inclusive maximum nonnegative signed-32-bit value and should be admitted. |
| B3RE-022 | ACCEPT recommended | Both macro definition and comparison operand use permitted leading-zero decimal forms and compare numerically equal to 7. |
| B3RE-023 | ACCEPT recommended | VT and FF belong to directive-prefix whitespace; masking must preserve byte positions and CR/LF. |
| B3RE-024 | ACCEPT recommended | CR is whitespace but not a logical-line terminator; the trailing Y before LF remains an extra condition token and is rejected. |
| B3RE-025 | ACCEPT recommended | HT is a legal #error separator; only the maximal initial separator run is syntax, while message tabs and trailing spaces remain opaque payload bytes. |
| B3RE-026 | ACCEPT recommended | Empty #error message is malformed even beneath an inactive parent; conditional-structure diagnostic is consistent with the explicit rule. |
| B3RE-027 | ACCEPT recommended | #else accepts no trailing operand; trailing bytes make the directive structurally invalid. |
| B3RE-028 | ACCEPT recommended | Leading HT counts as one byte column; #error at EOF without LF spans bytes 1..10, line 1, column 2, with payload eof. |

## Core 69-case reconciliation

The current core is exactly 69 tagged SHNP1 cases. The two B.2 legacy controls remain excluded from B3 acceptance. The committed core oracle's controlling SHA-256 is `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c`; `973a6937...` is a stale historical digest and must not be cited as the current file hash.

The current reconstruction artifact records 69/69 PASS and 0 failures. Its own provenance explicitly says `external_reviewer=false` and `native_execution=false`. It is prior separate-process evidence, not a newly independent external reviewer result.

## Repository-integrity defects corrected by this pass

1. The B3RE candidate JSON digest `30108575...` referenced by issue #58 and the matrix did not identify a tracked file in the branch tree. The new `B3-0-RE-C-28-Case-Extract.json` is an exact machine-readable extraction of the tracked report and now provides the missing case data artifact.
2. The prior report hash and the 28-case audit Markdown hash in the matrix were stale. The actual current file SHA-256 values are listed above and must replace the stale values.
3. The 69-core SHA `973a6937...` cited in older issue text is stale; use the controlling 114,537-byte oracle SHA `73efa979...`.
4. Earlier 28-case verifier source SHA `68092d24...` is not a tracked repository source file. It must not be presented as independently reproducible code. The new separate-runner review script/workflow will provide a tracked verifier path and immutable run evidence.

## What this assessment does not establish

- It does not establish an external human reviewer or an identity-independent third-party judgment.
- It does not prove SHNP1 behavior in the accepted E4-C DLL; E4-C remains B.2-only.
- It does not execute a native SHNP1 DLL or alter the 69-case frozen status.
- It does not itself freeze the proposed 28-case delta.

**Disposition remains B3-0-RE-C INCOMPLETE / B3-0 DEFER.** The next evidence must be the tracked separate-runner replay, review of its actual output, and independent disposition of all 69 core and 28 proposed cases. B3-A0 remains blocked until B3-0 aggregate ACCEPT.
