# REA6.1B.3 B3-0 — 69-Vector Scope Reconciliation

**Disposition: DEFER.** The 69-case tagged SHNP1 population has been separated from the two legacy B.2 controls and reconstructed successfully. This does not establish external review or native runtime qualification.

## Frozen scope

B.3 acceptance population: **69 tagged SHNP1 cases only**.

Excluded from the B.3 acceptance population and retained only as B.2 regression provenance:

- `B3O-072_LEGACY_B2_EMPTY_SHL1`
- `B3O-045_PREFIX_NEAR_MISS_LEGACY_DISPATCH`

The historical 71-case package remains provenance only. It is not the B.3 acceptance suite.

## Exact artifacts

| Artifact | Bytes | SHA-256 | Result |
|---|---:|---|---|
| 69-case exact-byte oracle | 114,537 | `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c` | 69 tagged vectors; legacy controls excluded |
| Separate reconstruction verifier | 24,747 | `09654a5918e4e1de7aa4ae8394d1b88746a77155561257d42d5efd09a3597c92` | Re-decodes and reconstructs request/response/projection semantics |
| Reconstruction report | 48813 | `a718332758901f7ca2e1824ba4f93f7f26661773b20e671720e593fb432da929` | 69 PASS / 0 FAIL |

The verifier ran against the exact 69-vector file and rebuilt request records, checked encoded bytes, executed its own bounded preprocessor model, reconstructed the SHP1 response, and compared response lengths, hashes, diagnostics, and projection bytes. Result: **69/69 PASS, 0 discrepancies**.

This is a separate-process reconstruction in the assistant-controlled environment. The report explicitly records `external_reviewer=false` and `native_execution=false`. It is not a third-party review and does not execute a Sharnou DLL.

The previous issue digest `973a6937b35ef473c53f2989fa04c5683077e9bf5d179371456868b87b08a0d9` does not match the exact file recovered and regenerated in this pass. The controlling file and digest are the exact 114,537-byte artifact above; the old digest is retained only as a historical unverified reference.

## Reverse-engineering findings carried forward

The exact accepted E4-C artifact and source remain the immutable baseline:

- Engine source SHA: `2d96f2525d7d57cb4ba0a141af34af666472c701`
- Compiler pin: `915ca1cfd9b6bd2644744a6964db5319ebf4e67`
- E4-C artifact ID: `16421122136`
- E4-C outer SHA-256: `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f`
- Product DLL SHA-256: `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`

The inspected product remains B.2-only: one `Lexer` export and SHL1 lexical response; no SHNP1 request parser or preprocessing diagnostic runtime was present. SHNP1/SHP1 is still an additive interface design candidate on that existing ABI, not implemented behavior.

The exact dispatch ordering already derived from the accepted source must remain frozen for B3-A: both `sh_string_is_null` pointer observations; null return; output capacity at least 36 bytes; then tag detection; then SHNP1 parsing; non-tagged traffic continues through the unchanged B.2 source limit and SHL1 path. Tagged dispatch must precede the legacy 1 MiB raw-input limit because the outer tagged request includes its own header.

## The 28-case supplement remains unresolved

The checked repository and retrieved Library artifacts contain family-level coverage descriptions, but no concrete 28-row supplement manifest with case IDs, exact source/request bytes, expected outputs, diagnostic tuples, or per-case rationale. Consequently **0/28 cases have been individually adjudicated**. They are not silently inserted into the 69-case acceptance population and are not falsely marked EXCLUDE. This remains a B3-0 blocker until their exact definitions are available and each receives a recorded ACCEPT or EXCLUDE disposition.

## B3-0 outcome

**DEFER — not ACCEPTED.** Remaining gates:

1. A genuinely separate independent reviewer must reconstruct and review the 69-case oracle, SHNP1/SHP1 wire fields, validation precedence, diagnostic domains, source projection, B.2 backward-compatibility boundary, and exact E4-C evidence.
2. The concrete 28-case supplement must be recovered and adjudicated item by item, or formally withdrawn with a documented scope decision that is compatible with the frozen REA6.1 contract.
3. The exact reviewer report and every referenced file digest must be inspected before changing the disposition.

No B3-A native implementation, native DLL call, workflow dispatch, production source change, dependency change, PR, merge, release, or branch promotion was performed by this reconciliation.

## Authorization and sequencing

The user's 2026-12-10 instruction explicitly authorizes the sequential B3-0 → B3-A → B3-B → B3-C work. B3-A's separate authorization is now recorded. That authorization does not waive the predecessor gate: B3-A remains **AUTHORIZED BUT BLOCKED UNTIL B3-0 ACCEPT**. B3-B and B3-C are sequence-authorized but remain blocked by their declared dependencies. B.4 remains unauthorized.


## Direct execution against the exact committed 69-vector inputs

The committed `independent_review.py` was then executed directly against the exact committed 69-vector oracle (not merely by filtering the historical 71-case report). Command: `python independent_review.py`; interpreter: Python 3.13.5. Result: **69 PASS, 0 FAIL, errors=[]**. The generated direct-run report is 48,636 bytes, SHA-256 `82c2062cea40f35b8e5fa82b86c60487ae06cde073180094a1ee270bcd992b96`. The compact committed run summary is [B3-0-69-Oracle-Rerun-Summary.json](https://github.com/Sharnou/Sharnou-Engine/blob/rea6-1b3-b3-0-69-reconciliation-20261210/tests/rea6-1b2/b3/B3-0-69-Oracle-Rerun-Summary.json), SHA-256 `db931c9644cb4a85d51152f1dc75c36a4e6c5ee63cd0aa48990b7e78c37c8b71`. The updated detailed report is [Independent-Review-Reconstruction.json](https://github.com/Sharnou/Sharnou-Engine/blob/rea6-1b3-b3-0-69-reconciliation-20261210/tests/rea6-1b2/b3/Independent-Review-Reconstruction.json), SHA-256 `a718332758901f7ca2e1824ba4f93f7f26661773b20e671720e593fb432da929`.

This is still an assistant-controlled, separate-process reference reconstruction. It is **not** an external independent review, does **not** execute a native Sharnou DLL, does **not** resolve the missing 28-case manifest, and does **not** change B3-0 from DEFER.
