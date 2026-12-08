# REA6.1B.2-E3.4-D — Exact-Head Aggregate Acceptance Audit

**Disposition:** READY FOR IMPLEMENTATION; NOT YET EXECUTED.  
**Parent milestone:** E3.4 — Punctuation, Operators and Directives Native Qualification.  
**Subgate:** E3.4-D — Exact-head aggregate acceptance audit.  
**Sole active subgate after E3.4-B and E3.4-C ACCEPT.**  
**Parent tracking issue:** #26.  
**D tracking issue:** #28.

## 1. Purpose and acceptance boundary

D is the final evidence-reconciliation gate for E3.4. It must independently acquire and inspect the immutable E3.4-B primary candidate and E3.4-C independent downloaded-package evidence; verify both package closures; compare the two execution ledgers at case/mode granularity; reconcile the event overlay register and PE/unwind boundary; and determine whether E3.4 as a whole satisfies its acceptance criteria.

D is not a new scanner implementation, new test corpus, or third execution lane. It does not silently replace the frozen inputs, rebuild a candidate DLL, or trust report disposition flags as evidence.

D is the only subgate allowed to set \`e3_4_accepted=true\`. E3.5, E3 aggregate, E4 and downstream B.2 aggregate work remain blocked until this audit passes and is recorded.

## 2. Immutable primary and independent evidence

### E3.4-B primary evidence

| Identity | Frozen value |
|---|---|
| Primary Engine head | \`5ba0f32242ccb951b0c63be7417f06cf3675d156\` |
| E3.4-B exact starting Engine head | \`b30542c00bb6e99b0fbaa4968b69ec352d47837b\` |
| Accepted Sharnou Compiler | \`2ab1ff8b90d4329e3b784ea023d3b3f8179e4794\` |
| B workflow run | \`48102383616\` |
| B Actions artifact ID | \`16186484094\` |
| B outer Actions ZIP SHA-256 | \`b2fb098776e9e7074bc736a59db661c12b494403ab751bf018f1cb43b3ed1e74\` |
| B inner candidate ZIP SHA-256 | \`5fdb3a8f8884b9a72080a62c0860f8b997a3b5cc4926100a19fbc6e3d2adee2a\` |
| Native DLL SHA-256 | \`d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739\` |

Accepted B evidence: 49/49 primary checks, Compiler 93/93, 81 named rows, 80 unique raw byte strings, nine registered overlays and 162/162 primary native calls. The exact B native execution records are in \`native-replay.json\`.

### E3.4-C independent evidence

| Identity | Frozen value |
|---|---|
| C reviewer-source Engine head | \`25659ccc33ae1e6cf0995d492cff140726318117\` |
| C workflow run | \`48112587511\` |
| C Actions artifact ID | \`16192011328\` |
| C outer Actions ZIP SHA-256 | \`001220efc13a99cdb5e9bc877cff9ec284b630fb40c7c17118d9f87d326f78d8\` |
| C nested independent-review ZIP SHA-256 | \`d7496add5f4fca0cb0f59f01b45649328c20932d214c05aeb26733a378e0de00\` |
| C inner review manifest SHA-256 | \`9faf4b81a33f2a3c8999df3afd688ad2238bd643584701d16f80a3e88eb27d1d\` |
| C report SHA-256 | \`75c0c17f0283c1b0d1b270e8558657f3b3422edece3014c31aa2e39246cd4158\` |
| C native replay SHA-256 | \`49e872442d385f37da7dee365416d76e51fe930c052a0e8772248f45b5da04d6\` |
| C overlay rebuild SHA-256 | \`71256329b8f7b1614cdbe7a98f3bb5fe9f337b6ecc8317e3d9524408a62f5e3c\` |
| C PE/unwind audit SHA-256 | \`3cb7a578f227abfd55058fa2d9193263e60234afe9809219deac7e85e97dde23\` |

Accepted C evidence: 43/43 independent checks, Compiler 93/93, original B candidate manifest 25/25, nine independently reconstructed overlays, 162/162 downloaded-DLL calls and zero primary/independent mismatches. The C artifact contains exactly the closed independent-review ZIP; that ZIP contains 11 manifested payloads plus its manifest. Windows ZIP entry paths must be normalized from backslashes to forward slashes before manifest-path reconciliation.

## 3. D execution environment and acquisition

Run D on a separate Windows Server 2022 AMD64 host, build 20348, 64-bit PowerShell process.

Download the immutable artifact IDs from their original workflow runs. Do not substitute local workspace files, copied previous outputs or freshly rebuilt DLLs.

The acquisition stage must:
1. Download B artifact \`16186484094\` from run \`48102383616\`.
2. Download C artifact \`16192011328\` from run \`48112587511\`.
3. Verify the outer B ZIP SHA-256 and outer C ZIP SHA-256 against the exact identities above.
4. Require the B outer ZIP to contain only the exact inner candidate ZIP and validate its SHA-256.
5. Require the C outer ZIP to contain only \`REA6.1B.2-E3.4-C-Independent-Review.zip\` and validate its SHA-256.
6. Validate ZIP CRC for every central-directory member in each outer archive and nested archive.
7. Reject duplicate or case-colliding normalized paths, absolute paths, drive-qualified paths, traversal components and unmanifested payloads.
8. Validate B inner candidate manifest closure: exactly 25 payload rows plus the manifest (26 members).
9. Validate C nested review manifest closure: exactly 11 payload rows plus the manifest (12 members). Convert ZIP member paths and manifest paths to canonical forward slashes before comparison. This normalization is required because Windows ZIP creation stores backslash-separated subdirectory names.
10. Recompute SHA-256 and byte length for every manifest row; require zero hash, size, path or CRC discrepancies.

Do not treat an Actions artifact digest as a file signature. It is an archive integrity identity. D must inspect the actual downloaded archive bytes and nested evidence bytes.

## 4. Same-head and immutable source reconciliation

D must verify:
- B \`PrimaryReport.json\` and \`source-identities.json\` pin Engine head \`5ba0f32242ccb951b0c63be7417f06cf3675d156\`, starting head \`b30542c00bb6e99b0fbaa4968b69ec352d47837b\`, and Compiler \`2ab1ff8b90d4329e3b784ea023d3b3f8179e4794\`.
- C \`IndependentReport.json\` records that same candidate Engine head and Compiler pin; its reviewer source checkout is \`25659ccc33ae1e6cf0995d492cff140726318117\`.
- The frozen E3.4 spec, B subgate spec, synchronized plan, three corpora and fixture blobs match the values in the accepted B/C evidence.
- B and C report the same exact native DLL SHA-256 and byte size (27,136 bytes).
- C's \`manifest-review.json\` binds to the exact B outer and inner archive hashes and reports 25/25 candidate manifest payload rows with zero failures.
- C's independent report carries \`e3_4_b_accepted=true\`, \`e3_4_c_accepted=true\`, but keeps \`e3_4_accepted=false\`, \`e3_5_authorized=false\`, \`integrated_b2_22_vectors_executed=false\` and \`b2_aggregate_accepted=false\`.

A report field is not a substitute for checking the actual archive, file, hash, manifest row or native record to which it refers.

## 5. Case register and event-overlay reconciliation

D must parse the B original case-corpus files and C independent overlay-rebuild report, then independently reconcile their original input identities and overlay digests.

Required combined register:
- 81 uniquely named rows.
- 80 unique raw byte sequences.
- 24 E3.2, 24 E3.3 and 33 E3.4 case rows.
- The duplicate \`2e\` input remains two separately named cases: E3.3 \`out_of_scope_dot\` and E3.4 \`bare_dot_punctuation\`.

Nine and only nine registered expected-event transitions are permitted:
1. One accepted E3.2→E3.3 numeric-ownership transition.
2. Four E3.2→E3.4 transitions: punctuation, unsupported operator, directive and unclassified slash.
3. Four E3.3→E3.4 transitions: dot, unary minus, left parenthesis and comma after integer.

D must reconcile for each transition:
- case name and transition identifier;
- unchanged raw source-byte hex;
- original event count and original expected-event SHA-256;
- replacement event count and replacement expected-event SHA-256;
- B and C transition entries agree field-for-field after mapping \`original_expected_sha256\` / \`replacement_expected_sha256\` in B to \`original_sha256\` / \`replacement_sha256\` in C.

Unchanged golden partitions must be exactly:
- 19 original E3.2 event streams;
- 20 original E3.3 event streams;
- all 33 original E3.4 event streams.

Any extra transition, raw input mutation, missing/duplicate case, unexplained golden change, mismatch in overlay digest or inconsistent status is REVISE.

## 6. Aggregate reconciliation of 324 native invocations

D must load the B \`native-replay.json\` (162 rows) and C \`reviewer-native-replay.json\` (162 rows) and compare every case/mode pair.

Normalize field names and mode names as follows:
- B \`case_name\` ↔ C \`caseName\`.
- B \`case_status\` ↔ C \`status\`.
- B \`input_bytes\` ↔ C \`inputBytes\`.
- B \`event_count\` ↔ C \`eventCount\`.
- B \`expected_trace_bytes\` ↔ C \`expectedTraceBytes\`.
- B \`output_capacity\` ↔ C \`capacity\`.
- B \`input_pointer\` ↔ C \`inputPointer\`; B \`output_pointer\` ↔ C \`outputPointer\`.
- B snake-case pointer-range booleans ↔ C camel-case pointer-range booleans.
- B \`actual_return\` ↔ C \`actualReturn\`; B \`expected_return\` ↔ C \`expectedReturn\`.
- B \`actual_output_sha256\` ↔ C \`outputSha256\`.
- B \`expected_trace_sha256\` ↔ C \`expectedTraceSha256\`.
- B \`external_sentinel\` ↔ C \`sentinel\`.
- B \`source_preserved\` ↔ C \`sourcePreserved\`.
- B \`unused_output_bytes_untouched\` / \`final_record_unwritten_completely\` ↔ C \`tailUntouched\` (with exact-capacity semantics normalized to the recorded pass flag).
- B \`passed\` ↔ C \`passed\`.
- B mode \`exact-capacity\` ↔ C mode \`exact\`; B mode \`one-byte-short\` ↔ C mode \`one-byte-short\`.

Require:
- Each of the 81 named case rows occurs exactly once in each mode in B and once in each mode in C.
- Exactly 162 primary and 162 independent rows; **324 total native invocations**.
- Exactly 81 exact-capacity and 81 one-byte-short calls in each lane.
- Every B and C call reports pass; every actual return equals its expected return; every output hash equals its expected trace hash.
- Every native input and output pointer exceeds 4 GiB.
- Within each lane, 162 input addresses and 162 output addresses are individually unique, with all 324 addresses mutually distinct.
- Every input span is preserved; external sentinel is \`0xA5\`; short-capacity final record is not partially written; unused output tail remains intact.
- B and C expected trace hashes, actual output hashes, returns, capacities, statuses, case ordering and guard results match for all 162 corresponding rows.
- Zero unexplained primary/independent mismatches.

The aggregate report must contain a 162-row pairwise reconciliation table with primary and independent normalized outcomes plus a mismatch list (which must be empty).

## 7. PE, import/export and unwind reconciliation

The actual DLL is the one extracted from B's nested candidate ZIP, independently rehashed and shown in C's review of the downloaded bytes.

D must reconcile B's \`pe-audit.json\`, \`unwind-audit.json\`, linkmap and binary/JSON sidecars with C's independent \`pe-unwind-review.json\` and independently decoded actual downloaded bytes.

Required invariant facts:
- DLL SHA-256 \`d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739\`; 27,136 bytes.
- AMD64 machine \`0x8664\`; PE32+ magic \`0x020B\`; DLL image.
- Exactly one named executable-backed non-forwarded export: \`SharnouRea61B2E34PunctuationOperatorsDirectives\`.
- Normal imports, delay imports and CLR import directory absent.
- Exception directory has ten ordered 12-byte \`RUNTIME_FUNCTION\` records (120 bytes).
- All ten actual .pdata rows bind to their exact .xdata RVAs and ten 12-byte version-1/flags-zero \`UNWIND_INFO\` records.
- Actual .pdata, .xdata and .text hashes reconcile with the pinned B sidecars and independently parsed C results.
- Unwind payload is 120 bytes, DWORD aligned, and exact-byte equal to the linked .xdata and binary sidecar.
- For the export frame, unwind decoding separates the 21,872-byte stack allocation from the one 8-byte saved nonvolatile-register push; aggregate decoder total including the push is 21,880 bytes. Preserve this distinction; do not compare these two different quantities as though they were identical.

Any unexplained section, directory, export, runtime-function, RVA, unwind-byte, per-function hash or stack-operation mismatch is REVISE.

## 8. Compiler regression reconciliation

B and C must each report the four accepted Compiler regression suites:
- PE DLL exports: 26.
- PE DLL host invocation: 33.
- String pointer/length ABI: 11.
- Stage7A: 23.

Require primary 93/93 and independent 93/93, all zero failures. D checks both suites' detailed result records and ensures the exact Compiler commit pin is the same.

## 9. D aggregate report and evidence package

Produce \`AggregateReport.json\` with:
- disposition \`PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE\` or a specific REVISE/DEFER disposition;
- exact B primary head/start and Compiler pin;
- B/C workflow run IDs, Actions artifact IDs, outer/inner archive hashes;
- B and C manifest row counts and zero manifest mismatches;
- case and overlay counts, all nine transition records and unchanged partitions;
- Compiler 93/93 primary + 93/93 independent;
- 162/162 primary and 162/162 independent native calls;
- 324 total reconciled calls and a zero-mismatch pair table;
- DLL SHA/size, PE facts, import/export boundary, ten .pdata/.xdata/unwind rows and export-frame stack accounting;
- explicit non-acceptance flags if D fails.

D's uploaded evidence package must include:
- \`AggregateReport.json\`;
- downloaded B and C archive identities and artifact metadata;
- candidate and reviewer manifest-validation reports;
- independently normalized B/C manifest member tables;
- overlay reconciliation table;
- pairwise 162-row primary/independent call comparison;
- PE/.pdata/.xdata/UNWIND_INFO reconciliation;
- Compiler suite reconciliation;
- logs;
- a closed SHA-256/byte-size/normalized-path manifest for every D package payload.

D must self-check this package manifest, upload the evidence artifact and ensure the uploaded artifact can be downloaded and its manifest revalidated.

## 10. E3.4-D ACCEPT criteria

D ACCEPT requires all of the following:
1. Both immutable B and C artifacts download with exact pinned SHA-256 values.
2. B candidate and C review packages each pass CRC, normalized-path and closed-manifest inspection with zero errors.
3. Same exact Engine/Compiler/source/fixture/corpus/DLL identities are confirmed.
4. All 81 rows, 80 unique raw inputs and nine transitions reconcile; unchanged partitions are 19/20/33.
5. Both Compiler lanes are 93/93.
6. All 324 invocations (162 primary + 162 independent) reconcile with zero unexplained mismatches.
7. Downloaded DLL PE/import/export/.pdata/.xdata/UNWIND_INFO facts reconcile on the same DLL bytes.
8. No missing, stale, incomplete, self-reported-only or contradictory evidence remains.
9. D's own evidence package has a closed, self-validated manifest and is uploaded.

A workflow green label without downloaded evidence inspection is insufficient. A report with mismatches, a primary-only result, an independently rebuilt DLL, or an unclosed manifest is REVISE/DEFER, never ACCEPT.

## 11. Downstream progression

- **E3.4-D:** sole active subgate.
- **E3.4 overall:** ACCEPT only after D passes; D is the only gate allowed to set \`e3_4_accepted=true\`.
- **E3.5:** BLOCKED until E3.4 overall ACCEPT; after D acceptance it becomes the sole next authorized E3 substage.
- E3 aggregate and E4 remain NOT ACCEPTED/BLOCKED.
- Integrated B.2 22-vector lexer qualification and B.3–B.6/REA6.2 remain blocked.
- No PR, merge, release, default-branch promotion or Compiler baseline promotion is authorized.
