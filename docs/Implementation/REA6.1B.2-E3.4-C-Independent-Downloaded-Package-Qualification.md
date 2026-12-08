# REA6.1B.2-E3.4-C — Independent Downloaded-Package Qualification

**Disposition:** READY FOR IMPLEMENTATION; NOT YET EXECUTED.  
**Parent:** E3.4 — Punctuation, Operators and Directives Native Qualification.  
**Subgate:** E3.4-C — Independent downloaded-package qualification.  
**Sole active subgate after E3.4-B ACCEPT.**  
**Parent tracking issue:** #26.  
**C tracking issue:** #27.

## 1. Immutable primary evidence under review

E3.4-B is ACCEPTED for primary native execution only. This reviewer must treat its artifact as untrusted input and independently reproduce its observable behavior.

| Identity | Frozen value |
|---|---|
| E3.4-B starting Engine head | \`b30542c00bb6e99b0fbaa4968b69ec352d47837b\` |
| E3.4-B exact Engine head | \`5ba0f32242ccb951b0c63be7417f06cf3675d156\` |
| E3.4-B primary workflow run | \`48102383616\` |
| E3.4-B artifact ID | \`16186484094\` |
| Artifact name | \`REA6.1B.2-E3.4-B-primary-candidate\` |
| Outer Actions artifact SHA-256 | \`b2fb098776e9e7074bc736a59db661c12b494403ab751bf018f1cb43b3ed1e74\` |
| Inner candidate ZIP SHA-256 | \`5fdb3a8f8884b9a72080a62c0860f8b997a3b5cc4926100a19fbc6e3d2adee2a\` |
| Candidate DLL | \`SharnouRea61B2E34PunctuationOperatorsDirectives.dll\` |
| Candidate DLL SHA-256 | \`d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739\` |
| Accepted Sharnou Compiler | \`2ab1ff8b90d4329e3b784ea023d3b3f8179e4794\` |

Primary-run facts to reconcile, not assume:
- Runner report: 49/49 checks; inherited Compiler regression suites: 93/93.
- 81 named rows, 80 unique raw source-byte sequences.
- Nine exact expected-event overlays: one accepted E3.2→E3.3 transition, four E3.2→E3.4 transitions, four E3.3→E3.4 transitions.
- 162 primary native calls: 81 exact-capacity and 81 one-byte-short.
- 25 candidate manifest payload members.
- Actual output is not promoted to E3.4 aggregate acceptance by this primary result.

The reviewer must download artifact ID \`16186484094\` from run \`48102383616\` using a separate Windows job. Do not use a checked-out or locally rebuilt DLL as a substitute for the DLL extracted from the downloaded candidate ZIP.

## 2. Exact reviewer execution environment

Run in a separate Windows Server 2022 AMD64 job, build 20348, 64-bit process. Record the reviewer workflow SHA, Engine checkout SHA, OS build, architecture, process bitness and run/artifact IDs.

The reviewer must:
1. Download the immutable Actions artifact by its run/artifact identity.
2. Verify the downloaded outer archive SHA-256 against the frozen digest above.
3. Extract the single candidate ZIP and verify its SHA-256 against the frozen inner digest above.
4. Normalize ZIP member paths by converting both slash and backslash separators to canonical forward slashes before validating names. The primary candidate was packaged on Windows; do not mistake backslash ZIP member names for a missing or unmanifested file.
5. Validate ZIP CRCs, reject duplicate normalized paths, absolute paths, traversal components, unexpected file types and case-fold collisions.
6. Verify the candidate's exact closed manifest: 25 payload rows, each containing SHA-256, byte length and normalized relative path. Rehash and re-size every payload member. Verify the manifest covers every non-manifest payload file exactly once and nothing else.
7. Confirm the report, source-identities, compiler suite results, all three original corpora, fixture, emitted DLL, PE/unwind sidecars and logs are present and their manifest rows match.
8. Verify every source/Compiler Git blob identity recorded in \`source-identities.json\` against the frozen values in this document and the E3.4-B specification. Do not accept a report merely because it self-reports a matching hash.

The primary candidate has 26 ZIP members: 25 payload members plus \`evidence-manifest.tsv\`. The manifest covers the 25 payload members; it must not include itself.

## 3. Independent corpus reconstruction — do not use the primary report as oracle

Use the three original corpus files inside the downloaded candidate:
- E3.2: 24 cases, original partition 10 complete / 9 diagnostic / 5 out-of-scope.
- E3.3: 24 cases, original partition 12 complete / 8 diagnostic / 4 out-of-scope.
- E3.4: 33 cases, original partition 23 complete / 10 diagnostic.

Reconstruct each test input from its raw \`source_hex\`. Reconstruct each original expected event stream from its six unsigned 32-bit little-endian fields, in this exact order: \`kind, source_byte_offset, source_byte_length, line, column, diagnostic_id\`. Each event is exactly 24 bytes.

Before applying a transition, independently verify the original row name, source-byte hex, original status and original expected-event byte stream. Then apply only these nine registered overlays:

### Accepted E3.2→E3.3 transition — one
- \`out_of_scope_number\`, source \`6964656e746966696572203137\`: Identifier, WhitespaceRun, DecimalInteger, EOF.

### New E3.2→E3.4 transitions — four
- \`out_of_scope_punctuation\`, source \`6964656e7469666965723b\`: Identifier, Semicolon, EOF.
- \`out_of_scope_operator\`, source \`6964656e7469666965722b6f74686572\`: Identifier, UnsupportedOperator \`+\`, Identifier, EOF.
- \`out_of_scope_directive\`, source \`23696620464f4f\`: PreprocessorHash, PreprocessorDirective, PreprocessorBody, EOF.
- \`unclassified_slash\`, source \`612f62\`: Identifier, UnsupportedOperator \`/\`, Identifier, EOF.

### New E3.3→E3.4 transitions — four
- \`out_of_scope_dot\`, source \`2e\`: Dot, EOF.
- \`out_of_scope_unary_minus\`, source \`2d37\`: Minus, DecimalInteger, EOF.
- \`out_of_scope_left_paren\`, source \`28\`: LeftParen, EOF.
- \`out_of_scope_comma_after_integer\`, source \`312c\`: DecimalInteger, Comma, EOF.

The reviewer must prove:
- Exactly 81 unique named case rows.
- Exactly 80 distinct raw source-byte sequences; the duplicate byte sequence \`2e\` remains two different named test rows.
- Exactly nine transitions, partitioned one + four + four as above.
- Exactly 19 unchanged original E3.2 expected streams.
- Exactly 20 unchanged original E3.3 expected streams.
- All 33 original E3.4 expected streams remain byte-for-byte unchanged.
- No additional overlay, modified input byte, unregistered transition, missing case, duplicate case name or unexplained difference.

The primary \`expected-event-overlay-report.json\`, \`PrimaryReport.json\` and \`native-replay.json\` are comparison material only. They must not supply the reviewer's reconstructed expected bytes or drive its native result decisions.

## 4. Independent downloaded-DLL structural inspection

Perform an independent PE parse directly from the downloaded DLL bytes. Do not depend on the primary \`pe-audit.json\` for PE field values.

Required findings:
- AMD64 machine \`0x8664\`, PE32+ optional-header magic \`0x020B\`, DLL image.
- Exactly one named export, exact name \`SharnouRea61B2E34PunctuationOperatorsDirectives\`, executable-backed and not forwarded.
- Normal imports absent; delay imports absent; CLR directory absent.
- Exception directory maps to exactly ten ordered 12-byte \`RUNTIME_FUNCTION\` records (120 bytes).
- Independently map every function and unwind RVA into the actual PE sections.
- Independently decode all ten \`UNWIND_INFO\` records from actual .xdata. Validate version, flags, code count, frame register/offset, opcodes, operands, slot ordering, alignment and each function's corresponding unwind RVA.
- Recompute actual .pdata and .xdata section hashes and compare against sidecars; verify the 120-byte DWORD-aligned unwind payload against the exact linked bytes.
- Verify the single native export is executable-backed and its RVA belongs to the actual .text section.
- Reconcile the downloaded DLL's SHA-256 and byte length against the immutable candidate identity.

A sidecar's own claims are not proof: every relevant field must be rebound to the downloaded PE bytes.

## 5. Independent native replay of all 162 calls

Load the DLL from the extracted candidate directory using the Windows loader and resolve the exact export using the system export resolver. Invoke the actual downloaded export, not a source simulation or rebuilt DLL.

Preserve the established two-counted-String ABI/four Win64 GP argument slots. The reviewer delegate uses the equivalent native signature:
\`(input_pointer, input_length, output_pointer, output_capacity) -> signed 32-bit result\`.

For every one of the 81 named cases, allocate a fresh source buffer and a fresh output buffer in both modes. No pointer pair may be reused.

### Exact-capacity call
- Output capacity = complete reconstructed event stream length.
- Return value equals that byte length.
- Every output byte equals the independently reconstructed expected event stream.
- Input source bytes remain unchanged.
- Byte immediately after the counted output capacity remains \`0xA5\`.

### One-byte-short call
- Output capacity = expected stream length minus one.
- Return value exactly \`-2\`.
- All preceding complete 24-byte records match the reconstructed expected prefix.
- The 23 available bytes belonging to the final event remain \`0xA5\`; the native implementation must preflight the complete final record before writing any of it.
- Every remaining output byte and the external sentinel immediately after the counted output remain \`0xA5\`.
- Source input remains byte-for-byte unchanged.

### Pointer/allocation requirements
- Every input and output pointer is above 4 GiB.
- All 162 input addresses are distinct.
- All 162 output addresses are distinct.
- All 324 addresses are mutually unique; no input/output overlap.
- Record all addresses, call mode, capacity, result, case status, input identity, expected-event hash, actual-output hash, source-preservation outcome, final-record/tail outcome and sentinel outcome.
- Confirm all 81 case rows appear exactly twice, once per mode: **162/162 calls**.

The reviewer must construct its own native replay JSON and text log. Only after independently computing expected streams and observing DLL results may it compare case-level results and hashes with the primary report/replay.

## 6. Regression and evidence package

At minimum independently check the exact accepted Compiler commit pin and the six Compiler source/regression blobs captured in the primary source identity file. Re-run the four pinned Compiler regression suites on the reviewer host and require exactly 93/93:
- PE DLL exports: 26.
- PE DLL host invocation: 33.
- String pointer/length ABI: 11.
- Stage7A: 23.

Produce an independent review package containing:
- \`IndependentReport.json\`, with explicit \`PASS_INDEPENDENT_DOWNLOADED_E3_4B_REVIEW\` or failure disposition.
- Downloaded outer artifact and inner candidate ZIP identities, artifact ID and run ID.
- Candidate manifest validation report with every row and observed digest/size.
- Independent source/blob identity report.
- Independently reconstructed 81-case/9-overlay report, including all 19/20/33 unchanged partitions.
- Independent PE parse, export/import and decoded .pdata/.xdata/unwind report.
- Independent 162-row native replay report and complete reviewer-native log.
- Compiler 93/93 suite results and logs.
- Comparison report against primary results, with every mismatch enumerated.
- A closed SHA-256/byte-size/path manifest for every independent-review package payload.

The independent review's expected events and PE decoding must be generated from the frozen raw corpora and downloaded DLL bytes, not copied from primary audit JSON.

## 7. E3.4-C ACCEPT criteria

E3.4-C ACCEPT requires all of the following on the downloaded artifact pinned above:
1. Downloaded outer/inner artifact identities are exact.
2. The candidate ZIP validates and the 25/25 manifest payload set closes with zero hash/size/path mismatches.
3. Frozen Engine/Compiler/spec/corpus/fixture identities all match.
4. Original corpus rows are independently reconstructed and all nine overlays pass exact accounting (19 E3.2 + 20 E3.3 + 33 E3.4 unchanged).
5. The actual downloaded DLL independently passes PE export/import/exception-directory and ten-record unwind decoding.
6. Reviewer Compiler regressions pass 93/93.
7. All 162 independent calls pass with exact output bytes, exact return values, fresh mutually disjoint >4-GiB pointers, borrowed-source preservation and output/tail/external sentinels.
8. Primary and independent call records match across all 81 named cases and both modes; zero unexplained byte, return, pointer-contract, overlay or structural mismatches.
9. The independent review package itself has a closed manifest and can be inspected after download.

A report-only pass, primary-workspace reuse, replay against a rebuilt DLL, primary-output-as-oracle, incomplete manifest, partial case run, emulated call, or unexplained mismatch is REVISE/DEFER, never ACCEPT.

## 8. Ordered downstream gates

- **E3.4-C:** sole next authorized subgate after E3.4-B ACCEPT.
- **E3.4-D:** blocked until C ACCEPT; reconcile B and C packages, all 81 named cases, 324 total calls, nine overlays, regressions, downloaded PE/unwind evidence and both manifest closures. Only D may authorize E3.4 overall ACCEPT.
- **E3.4 overall:** remains NOT ACCEPTED until B, C and D are all accepted on the same primary Engine head with zero unexplained mismatches.
- **E3.5:** BLOCKED until E3.4 overall ACCEPT; only then may production 24-byte token-record serialization and frozen E1 response-envelope integration begin.
- E3 aggregate remains NOT ACCEPTED; E4 and the integrated 22-vector lexer remain blocked.
- B.3–B.6 and REA6.2 remain downstream-blocked.
- No PR, merge, release, default-branch promotion or Compiler baseline promotion is authorized.
