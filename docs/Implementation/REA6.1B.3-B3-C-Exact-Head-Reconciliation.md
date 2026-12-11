# REA6.1B.3 B3-C — Exact-Head Aggregate Reconciliation

## Purpose and scope

B3-C is the final B3 aggregate gate. It downloads the immutable B3-A5 primary artifact and immutable B3-B independent review artifact by artifact ID, verifies their archive and manifest closure, and performs exact row-by-row reconciliation at one Engine source SHA. It does not rebuild or modify the production DLL. B3-C does not authorize B.4.

## Frozen inputs

| Input | Identity |
|---|---|
| B3-A5 primary artifact | ID `16519522584`; 983,377 bytes; SHA-256 `21d9a994b0dd3b97de0d698ddd77437248a9628fed5c3c7dc875b549e3a8251a` |
| B3-A5 nested package | 1,802,788 bytes; SHA-256 `5f02ea0bf4d7ca248d77882be547574910cba7aca2b9e7f16c940dde82766cc9`; 359 manifest rows |
| B3-B independent artifact | ID `16534952957`; 4,333,097 bytes; SHA-256 `1b8c44408299f33a4569fd6cb5fe561f457aa9391f17cc5db096c984956c8f8e`; 754 SHA256SUMS rows |
| Engine source | `4b570a462543dcee3f16287219236727e4b2c5ff` |
| E4-C ancestry | `2d96f2525d7d57cb4ba0a141af34af666472c701` |
| Compiler pin | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| B3-0 corpus | SHA-256 `78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad`; 97 cases (69 core + 28 B3RE) |

Primary run identity is checked against the GitHub Actions API, not inferred from the package report. The B3-B reviewer run, branch commit and reviewer script/workflow blob identities are independently checked and recorded separately from the Engine source SHA.

## Archive and manifest requirements

B3-C checks exact bytes and SHA-256 for both downloaded artifacts and the nested B3-A5 package. It decompresses every archive entry to force CRC validation, rejects path traversal, case-colliding duplicates, symlinks and path escapes, and verifies fixed archive entry counts. The B3-A5 package manifest must contain 359 verified entries with closed membership. Both nested build/native archives must match their closure digests and decompress with expected entry counts. The B3-B evidence archive must match all 754 SHA256SUMS rows and have closed membership after excluding only its own report and manifest.

## Reconciliation

The primary B3-A5 97-case native ledger is compared against the independently downloaded B3-B 97-case replay ledger in order. All 97 rows must match case ID, population, request bytes/hash, response bytes/hash, transport return, result code, payload bytes/hash and diagnostic tuple. Zero-write cases are compared as empty byte streams with the frozen sentinel/canary proof preserved in the independent ledger.

The primary B2 48-call parity ledger, frozen 48-call matrix and independent B3-B 48-call replay ledger are compared in order. Each row must match input bytes/hash, mode, capacity, candidate and control return values, candidate and control full-buffer output hashes, expected output lengths and parity. Header fields and token count/hash are checked against the frozen matrix where token hashes are defined.

The B3-B candidate and E4-C control PE audits are checked against their exact DLL hashes and sizes. The candidate must retain the exact Lexer export, zero normal imports/IAT/TLS/bound/delay/CLR directories, a zero-filled import section and 35 validated runtime-function/unwind records. The control must meet its pinned image identity and 13-record boundary.

## Acceptance

B3-C may set `b3_aggregate_accepted=true` only when:
- both immutable archive identities and all package/evidence manifests verify;
- Engine, E4-C, Compiler and corpus identities agree across primary, independent and frozen checkout;
- all 97 B3 ledger rows reconcile one-to-one in corpus order;
- all 48 B2 rows reconcile one-to-one with complete candidate/control byte parity;
- all PE/unwind boundaries remain exact;
- there are zero failed checks and zero unexplained discrepancies.

The workflow emits the original downloaded artifacts, final report, 97-row reconciliation ledger, 48-row reconciliation ledger, input-closure record, checks and a SHA-256 manifest. A passing B3-C aggregate does not itself authorize B.4; that next milestone remains separately gated and requires separate explicit authorization.


## Execution and downloaded-artifact review — 2026-12-11

**Result: ACCEPT.** Windows AMD64 exact-head run `48810534222` completed successfully. It downloaded and reconciled the immutable B3-A5 primary artifact and B3-B independent artifact by their fixed IDs, after verifying both upstream Actions run identities.

The final B3-C artifact is ID `16537327627`, 10,905,181 bytes, SHA-256 `a9a610159f66bce5f7d996e23a205004089abdb035703ea584b2f84890bc418a`. A separate post-download inspection validated the ZIP CRC for all 1,126 entries and independently recomputed all 1,125 SHA256SUMS rows; every path, byte count and file hash matched.

The downloaded report records `disposition=ACCEPT` and `b3_aggregate_accepted=true`. The primary artifact copy and independent artifact copy embedded in B3-C were re-hashed and matched their pinned size and SHA-256 values. The report and reconciliation ledgers verified:
- 97/97 B3 rows MATCH (69 core + 28 B3RE);
- 48/48 inherited B2 rows MATCH;
- 28 aggregate checks, 0 failed checks;
- 0 B3 discrepancies, 0 B2 discrepancies and 0 total discrepancies;
- exact Engine source, E4-C ancestry, Compiler and frozen corpus identities;
- candidate/control PE and unwind boundaries at 35/13 runtime-function records.

No production source or DLL was replaced, and no merge, release or default-branch promotion occurred. B3 aggregate acceptance is limited to the immutable artifact/source identities recorded by the report. **B.4 remains not started and separately unauthorized**; this result does not authorize it.
