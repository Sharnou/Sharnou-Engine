# REA6.1B.3 B3-A1 — Native SHNP1 Envelope Parser

State: ACCEPT — exact-head Windows qualification and artifact inspection completed 2026-12-11.
Implementation branch: rea6-1b3-b3-a1-native-envelope-20261211.
Required ancestor: E4-C Engine source 2d96f2525d7d57cb4ba0a141af34af666472c701.
Compiler pin: Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.

## Scope boundary

A1 validates the fixed SHNP1 request envelope only. It does not implement macro policy, lexical source validation, directives, conditional evaluation, source projection, or the public Lexer integration. The A1 native export is a test-only entrypoint in a separately compiled probe DLL; it is not an additional production export and does not modify or call the accepted E4-C DLL.

The fixtures are the exact 69-case core oracle and 28-case B3RE candidate corpus. The PowerShell host oracle independently reconstructs requests and classifies structural validity; the Sharnou-native probe is invoked against each exact request.

## Fixed header contract

The outer counted input is the one-byte NUL tag followed by a body. The exact discriminator is 00 53 48 4E 50. Body-relative header fields are little-endian u32:

| Offset | Field | Required value |
|---:|---|---|
| 0 | Magic | 0x504E4853 (SHNP) |
| 4 | HeaderBytes | 64 |
| 8 | AbiVersion | 0x00010000 |
| 12 | Flags | 0 |
| 16 | RequestBytes | Exact body length, outer length minus one |
| 20 | SourceOffset | Body-relative, canonical packed location |
| 24 | SourceBytes | Body-relative source length |
| 28 | MacroTableOffset | 0 for no records; 64 for records |
| 32 | MacroCount | Record count |
| 36 | MacroEntryBytes | 0 for no records; 16 otherwise |
| 40–60 | Reserved0–5 | All zero |

Each 16-byte macro record contains NameOffset, NameBytes, DefinitionOffset, and DefinitionBytes as four little-endian u32 fields.

## Deterministic parse stages

1. Observe both String pointer-null states before calling either length accessor. Either null pointer returns -1 and writes nothing.
2. Read only output capacity. Capacity below 36 returns -2, with no input reads and no output writes.
3. Recognize the exact five-byte tag. Non-tagged bytes return the test harness legacy-dispatch sentinel without writing; the production B.2 legacy path is not changed here.
4. For tagged input, body length above 1,100,000 returns a 36-byte SHP1 resource response with RequiredBytes 0. A tagged body shorter than 64 bytes is invalid.
5. Validate magic, header size, ABI version, flags, exact RequestBytes, and all six reserved words.
6. Reject SourceOffset beyond RequestBytes. Validate the source range using subtraction-based bounds checks. Validate the complete macro-table range using MacroCount <= (RequestBytes - MacroTableOffset) / 16 before multiplying.
7. Validate every record and every name/definition range; reject out-of-body spans and overlap with a non-empty source span.
8. Only after span-range validation, enforce the canonical empty/non-empty table geometry and contiguous source/name/definition cursor. RequestBytes must equal the final cursor.
9. Only after a structurally canonical layout is established, apply resource limits: at most 32 records, 256 name bytes, 1,024 definition bytes, and 1,048,576 source bytes.

All additions used in spans are protected by a prior subtraction/range check. The bounded request body ensures accepted offsets and arithmetic intermediates fit signed 32-bit integers. The parser uses no arrays, records, bitwise operators, 64-bit arithmetic, recursion, or heap allocation in Sharnou source.

## Test-only response contract

For structurally invalid tagged input, the probe writes exact SHP1 invalid-request bytes: 36-byte header plus the 21-byte SHNP1 invalid request payload. When output capacity is 36–56 bytes, it writes only the SHP1 resource header with RequiredBytes 57. For hard resource failures it writes only the 36-byte SHP1 resource header with RequiredBytes 0.

For a valid canonical envelope, the test DLL writes a private 36-byte B3A1 record containing the validated request/body geometry. This marker is deliberately not SHP1 and must never be treated as a production success response; it exposes parsed envelope fields to the host test harness without adding a production API.

The caller buffers are borrowed only for the duration of the test call. The native probe must not modify the request. Guard bytes surround both host allocations. The test DLL is copied byte-for-byte into an isolated directory containing only the DLL before it is loaded.

## Qualification requirements

- Exact input hashes and lengths for all 97 frozen vectors.
- Independent host-side envelope classification and exact native output comparison for all 97.
- Frozen B3RE structural-class labels must match the host oracle.
- Pointer-null, output-capacity, exact tag/legacy dispatch, 1,100,000-byte body ceiling, 36/57-byte invalid-response capacity boundary, and input/output canary checks.
- Pinned Sharnou compiler execution and PE verifier success.
- Manual PE inspection of architecture, test export, import/IAT/TLS/bound/delay/CLR directories, .idata, and exception/unwind metadata.
- Exact evidence artifact, per-file SHA-256 manifest, run provenance, and independent output inspection before A1 ACCEPT.

## Explicit exclusions

No SHNP1 code is inserted into the accepted E4-C Sharnou.dll. No production export list, ABI, import table, dependency boundary, compiler pin, or accepted B.2 source is changed. No B3-A2, A3, A4, A5, B3-B, B3-C, or B.4 implementation is started by this milestone.

## 2026-12-11 — B3-A1 ACCEPT

The exact-head Windows qualification completed successfully on run [48702093931](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48702093931).

- Engine branch: \`rea6-1b3-b3-a1-native-envelope-20261211\`
- Exact qualified Engine commit: \`a09a00eff39d91b4265e6f677c09d27782191945\`
- E4-C ancestor / merge base: \`2d96f2525d7d57cb4ba0a141af34af666472c701\` (the branch is 14 commits ahead, 0 behind)
- Sharnou Compiler: \`915ca1cfd9b6bd2644744a6964cdb5319ebf4e67\`
- Stage0 compiler blob: \`23d0dd2a99093f25abae5cc4bf1829f7f0e6a469\`
- Runner: GitHub-hosted Windows 2022, AMD64; run attempt 1
- Workflow artifact: ID \`16482168097\`; SHA-256 \`198388c7d03132cd7439569518e13e0bafb31b9e7f90aba3a032d2aadbaaa5de\`; 371,411 bytes.

### Native matrix and parser audit

The test-only native DLL executed all 97 frozen vectors: 69 core and 28 B3RE. All 97 ledger rows are \`ACCEPT\`, with zero discrepancies. Distribution: 71 canonical envelopes, 21 invalid requests, and 5 resource-limit requests.

The extended native boundary suite passed all 14/14 probes: high-bit/u32 source and record offsets/lengths, table-count multiplication and available-record guards, name/source and definition/source overlaps, zero-length name/definition fields, and exact end-of-request boundaries. The suite also exercised the 32-record and 33-record frozen boundary cases, the 1,100,000-byte body ceiling, null pointer precedence, tagged/non-tagged dispatch, and 35/36/57-byte response-capacity boundaries.

The field/range trace contains 111 rows: all 97 frozen cases plus 14 adversarial cases. It records each fixed-header u32 field, signed Int32 interpretation, source and macro-table range guards, per-record name/definition ranges, overlap checks, canonical geometry/cursor steps, and resource-limit decisions. All 97 frozen classifications match the independent host oracle. The report records 44 explicit PASS checks and zero FAIL checks; the 97 case rows and 14 adversarial rows are recorded separately as ACCEPT/PASS respectively.

### Exact native artifacts

Test DLL:
- \`B3A1-EnvelopeProbe.dll\`, 25,600 bytes, SHA-256 \`0f71ed9990cb785bba685311415f755dd4489fbbbadd721f761c7904f546de3b\`
- AMD64 PE32+; sole export: test-only \`B3A1Validate\`
- Import, IAT, TLS, bound-import, delay-import and CLR directories are zero; the 512-byte \`.idata\` section is all zero.
- Exception directory: 7 runtime-function entries; embedded \`.xdata\` is byte-identical to the 84-byte unwind sidecar.

E4-C-descendant candidate:
- \`Sharnou-A1-Candidate.dll\`, 92,160 bytes, SHA-256 \`01dce2d78438355070afd3e202cb9ec379712c907188a60567553b8b3e814a84\`
- Candidate source: 135,645 bytes, SHA-256 \`bdce49e3ec4bc79ab5c096989cbc65d8d9b2218c5edee92085e594aacb31e3c4\`; Git blob \`0436d5baab75e04d1bf82d064a273f155fae0f00\`
- Original Lexer baseline: 123,871 bytes, SHA-256 \`9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed\`; Git blob \`4f7fa39c7ee53861134f3150905aad449a46acf5\`
- Candidate parser-helper prefix is byte-identical to the probe's helper prefix; the baseline source is an exact byte-for-byte suffix. The candidate source contains exactly one public export declaration: \`Lexer\`.
- AMD64 PE32+; actual export table contains exactly \`Lexer\`. Import, IAT, TLS, bound-import, delay-import and CLR directories are zero; its 512-byte \`.idata\` section is all zero.
- Exception directory and \`.pdata\` match exactly at RVA \`0x1B000\`, size 228 bytes, with 19 runtime-function entries. The embedded \`.xdata\` is 228 bytes and byte-identical to the unwind sidecar (SHA-256 \`13ba87746d525409652a41ada786c721352f51755b11bead88b998d75f5d1eef\`). The PE runtime-function rows, unwind-linkmap, JSON records and binary sidecar reconcile one-to-one.

The downloaded artifact's outer SHA-256 matches GitHub's artifact digest. All 24 entries in \`B3A1-SHA256SUMS.txt\` and all 25 workflow file-hash entries were independently rehashed successfully. The nested evidence ZIP (188,528 bytes; SHA-256 \`ea05f29c6c107ebc404fd3764086fb52c711e4dc9ea770822d70f1437e90aa51\`) was compared byte-for-byte against the outer evidence directory; no missing or differing entries were found.

### Qualification boundary

**B3-A1 is ACCEPT.** This accepts the fixed-envelope parser candidate and its exact evidence only. The production candidate is a separate E4-C-descendant qualification DLL, not a promoted or merged E4-C product DLL. The accepted E4-C product DLL was not loaded, modified, or called. The parser's valid-envelope response marker remains test-only and is not a production SHP1 success response.

Macro semantics, source-byte policy, directives, conditional evaluation, source projection and Lexer dispatch integration remain outside A1. B3-A2 is now the sole next gate; no A2 implementation is included in this A1 result.
