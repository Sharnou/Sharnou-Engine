# REA6.1B.2-E3.5-D — Exact-Head Aggregate Reconciliation and Acceptance

**Disposition: ACCEPT — E3.5-D exact-head 442-call reconciliation and separate independent downloaded-package review passed. E3.5 overall ACCEPTED. E3 aggregate remains NOT ACCEPTED; E4 remains BLOCKED / NOT AUTHORIZED.**
**Parent:** [E3.5 #29](https://github.com/Sharnou/Sharnou-Engine/issues/29).
**Prerequisites:** A compile/PE/unwind plus 13-call smoke ACCEPT; B primary 221-call lane ACCEPT; C independent downloaded-package 221-call replay ACCEPT. A's 13 smoke invocations are outside D's B+C population.
**Authority boundary:** D is the only E3.5 subgate permitted to set `e3_5_accepted=true`; D does not accept E3 aggregate or authorize E4.

## 1. Purpose

D performs the exact-head reconciliation of the B and C evidence populations. It consumes the immutable primary B candidate package and the immutable independent C review package, validates both package boundaries, and compares every required call row. It does not run a replacement native scanner or rebuild the production DLL.

The required population is exactly 221 primary B invocations plus 221 independent C invocations, **442 native invocations total**. A is accepted for compile/PE/unwind plus a 13-call native smoke. Those 13 A smoke invocations are not part of D's 442-call B/C reconciliation.

## 2. Immutable predecessor evidence

D must not begin until A, B and C are independently accepted and their exact identities are recorded. The exact A identity is the later accepted run recorded by the accepted B package (not the historical A compile-only run):

- A run `48193609051`, head `9fe95537d17169ea5e219f801ec3c72f3d55ac57`;
- A primary artifact `16233160374`, 104,398 bytes, outer SHA-256 `f625ff2bc33b500d2fecf91716a0d9ac379dd7d3dd8d54ea2bdfd1f81c079550`;
- A independent-review artifact `16232543309`, 6,328 bytes, outer SHA-256 `f900528d308b030924bbfc32d5092071d5f157d5787413d1de3633f02f195aa9`;
- tested DLL SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`, size 73,216 bytes;
- Compiler `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

B and C run IDs, heads, artifact IDs, artifact names and outer/inner hashes are deliberately not prefilled: they must be copied from actual accepted B/C executions only. D must fail closed for missing or ambiguous values. No latest-run or latest-artifact selection is allowed.

D's Engine head must be a descendant of both exact B and C heads, and of A head and E3.4 anchor `5eed994db4438884a4b8e33f05e2f1f0539fc526`. The frozen production source, Compiler, E1/B.2 contracts, 22-vector corpus, 81-row golden corpus and E3.2–E3.4 source/event corpora must retain their exact blob identities at D head. D may add only its own auditor/workflow and aggregate review material.

## 3. Frozen source and contract register

| Input | Required identity |
|---|---|
| Accepted E3.4 anchor | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| Production source blob | `e378cfb55afb80235c96c005eb5993a8992a658c` |
| Compiler commit | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Compiler source blob | `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469` |
| Current E3.5 specification | `f0280c70910cfb200bf0f26d72c9c7a2690e8e92` |
| Current E3.5 qualification matrix | `f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33` |
| E3.5 81-row response corpus | `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| B.2 lexer specification | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 token contract | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 22-vector corpus | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| E1 response envelope specification | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| E1 response envelope JSON | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |
| E3.2 event corpus | `cc3582e27c454570530cf370e472b001343bc017` |
| E3.3 event corpus | `8d6351773aeee31c3b46d8fecc97785fce149d46` |
| E3.4 event corpus | `859f15d7aa1a51db3616dd627e903e334f0439ee` |
| E3.4 production source reference | `cc94978942cbfafafb12200e66ca13df3c3e8283` |

## 4. Frozen D outputs

| Purpose | Exact path/name |
|---|---|
| D aggregate auditor | `tests/rea6-1b2/e3-5/Audit-Rea61B2E35AggregateAcceptance.ps1` |
| D workflow | `.github/workflows/dg-0-2c1-rea6-1b2-e3-5d-aggregate.yml` |
| D aggregate package | `REA6.1B.2-E3.5-Aggregate-Review.zip` |
| D workflow artifact | `REA6.1B.2-E3.5-D-aggregate-evidence` |
| D independent downloaded-package reviewer | separate job in the same workflow, using the exact uploaded aggregate artifact |
| D independent review artifact | `REA6.1B.2-E3.5-D-independent-review` |

The primary D job downloads the exact B and C artifacts by pinned run/artifact identity, validates outer digests, nested ZIP CRCs, closed manifests, path sets, sizes and SHA-256 values, and extracts the evidence ledgers and DLL identity. It must not depend on unverified local workspaces or summaries.

The independent D reviewer is a separate Windows job. It downloads the exact D aggregate artifact from that same D workflow run, independently validates its package/manifest, then independently reopens the exact B and C source packages and recomputes the 442-row comparison. It must not merely read the D primary job's pass flag or count.

## 5. Required 442-row reconciliation

Require exactly these immutable populations:

| Lane | Normative B.2 | E3.1–E3.4 projections | Transport/resource | Total |
|---|---:|---:|---:|---:|
| B primary | 44 | 162 | 15 | 221 |
| C independent | 44 | 162 | 15 | 221 |
| **Aggregate** | **88** | **324** | **30** | **442** |

Match each B row to exactly one C row by stable case ID, mode, raw input byte identity/hash, DLL SHA-256 and invocation contract. For every pair compare: return value; all nine SHL1 header fields; exact response byte length and bytes; token-record sequence and record digest; diagnostic kind/offset/length/line/byte-column; input/output address validity; pointer ranges and disjointness; source immutability; guard and sentinel preservation; unused output tail; and per-call failure/timeout state.

Recompute all SHA-256 values from raw bytes. Do not accept matching self-reported digests without byte-level comparison. Report B-vs-C equality separately from each lane's expected-response correctness; both must pass. Any unexplained difference is REVISE/DEFER, even if both lanes independently claim pass.

Expected matrix totals in each lane: 22 normative named vectors (10 success and 12 rejection), 81 projection rows (80 unique raw inputs; 54 success, 27 diagnostics; 267 success token records including EOF), and 15 boundaries T01–T15. Each lane must have 221 required calls and zero missing/duplicate required IDs. Additional diagnostic invocations, if present, must remain separately identified and must not alter the 442 required-call count.

## 6. DLL identity and binary reconciliation

Verify the A production DLL identity is identical in A, B and C: name `SharnouRea61B2LexerResponseV1.dll`, 73,216 bytes, SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`, sole export `SharnouRea61B2LexerResponseV1`. Reconcile actual AMD64 PE32+ DLL characteristics, executable-backed non-forwarded export, absence of normal/delay/CLR imports, and the 13/13 unwind/runtime-function inventory. Independently hash and compare the actual DLL payload bytes from both B and C packages. No rebuild, relink or substitute is allowed.

Reconcile Compiler regression outcomes: B=93/93 and C=93/93, from their raw suite evidence. Do not collapse these into a single 93/93 claim.

## 7. D aggregate evidence package

On complete pass, produce `REA6.1B.2-E3.5-Aggregate-Review.zip` containing exact A/B/C run and artifact identities; B and C outer/inner hashes; exact production DLL identity; frozen input blob register; B and C original 221-row ledgers and lossless responses; the 442 pairwise comparison rows; recomputed input/output/response SHA-256 values; expected-response derivation and each lane's results; PE/export/import/unwind reconciliation; Compiler 93/93 evidence for each lane; full discrepancy and failure ledger; D primary report; and a closed SHA-256/byte-size manifest.

Reject missing, duplicate, traversal, unmanifested, wrong-sized, or hash-mismatched files. Require ZIP CRC and closed path-set checks. The independent reviewer must produce its own manifest/report and prove it inspected the downloaded D aggregate package and source B/C candidate packages.

## 8. D acceptance criteria

D may be ACCEPT only if:

1. A, B and C identities are exact and immutable; B and C are already ACCEPT.
2. D head descends from B, C, A and E3.4 anchors; frozen inputs are unchanged.
3. Exact B and C artifacts are downloaded, outer digests match, nested ZIP CRCs pass, and every manifest payload path/size/hash matches.
4. B contains exactly 221 required primary invocations; C contains exactly 221 required independent invocations.
5. All 442 calls reconcile one-to-one with zero unexplained differences.
6. Every actual response byte matches independently reconstructed expected bytes in both lanes.
7. All per-call memory, pointer, source, guard, sentinel and output-tail invariants pass in both lanes.
8. Production DLL bytes, PE/import/export/unwind facts and Compiler pins match across A, B and C.
9. Compiler regressions are 93/93 in B and 93/93 in C.
10. D aggregate package is closed, hash-bound, CRC-checked and losslessly inspectable.
11. Separate downloaded-artifact reviewer independently validates D package and recomputes B/C reconciliation.
12. Final report explicitly marks `e3_5_accepted=true` only within the E3.5 scope, while `e3_aggregate_accepted=false` and `e4_authorized=false` remain false.

Any missing row, skipped invocation, duplicate, byte mismatch, unresolved discrepancy, failed invariant, changed DLL, manifest defect, or reviewer discrepancy blocks ACCEPT. Workflow success alone is insufficient.

## 9. Downstream boundary

D ACCEPT completes E3.5 only. E3 aggregate remains NOT ACCEPTED until the complete ordered E3.1–E3.5 qualification record is separately reviewed. E4 remains BLOCKED until E3 aggregate ACCEPT. No PR, merge, release, default-branch promotion, Compiler promotion, or final Engine promotion is authorized by this D specification.

## 10. Exact implementation and runner provenance

The checked-in Windows launcher entrypoints are:

- `tests/rea6-1b2/e3-5/Audit-Rea61B2E35AggregateAcceptance.ps1`
- `tests/rea6-1b2/e3-5/Inspect-Rea61B2E35AggregateDownloadedPackage.ps1`

They extract and verify the immutable runner source bundle at the eight ordered parts `part-00.b64`, `part-01a.b64`, `part-01b.b64`, `part-02.b64`, `part-03.b64`, `part-04a.b64`, `part-04b.b64`, and `part-05.b64` under `tools/e35d/runner-sources/`. Its decoded ZIP SHA-256 is `81e5043737ebb854219f4a5ddf7134281556c433a5ebae2ab113f2d92136c1c7`; it contains the standard-library-only Python implementations `e35d_audit.py` and `e35d_reviewer.py`. Each launcher re-hashes the decoded bundle before execution and fails closed on mismatch.

Both jobs run on the Windows Server 2022 GitHub-hosted runner. Python is used only as a CI evidence parser/reconciler; no Python package is installed, no local developer toolchain is required, and no production Engine or Compiler binary is rebuilt or modified. The runner is not part of the production DLL or executable dependency boundary. The aggregate and independent-review jobs are separate Windows jobs; the latter downloads the exact D artifact by artifact ID, validates it, reopens the exact B and C source artifacts, and independently recomputes the 221 one-to-one pairs.


The current credential-safe redirect implementation is pinned by runner-source ZIP SHA-256 `81e5043737ebb854219f4a5ddf7134281556c433a5ebae2ab113f2d92136c1c7` (26,718 bytes; 35,624 base64 characters). The download client deliberately does not forward the GitHub API authorization header across the redirect to the signed artifact-storage URL.


## 11. D execution result — ACCEPT

The exact-head D workflow completed successfully on Windows Server 2022.

| Evidence | Result |
|---|---|
| Exact D workflow head | `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8` |
| Workflow run | `48317961851` |
| Primary aggregate job | `148352400777` — SUCCESS |
| Separate independent-review job | `148352766818` — SUCCESS |
| D aggregate artifact | `16292233294` |
| D independent-review artifact | `16292026930` |
| Final disposition | `ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW` |

The primary run reconciled **442 native invocations**: 221 from B and 221 from C. It formed 221 one-to-one pairs, with **0 mismatches, 0 duplicates, and 0 missing calls**. All 81 projection exact outputs were rechecked, and all call output buffers, expected headers, token digests, and raw input bytes were compared. The memory/ABI checks passed for guard regions, disjoint input/output allocations, non-null pointer ranges above 4 GiB, per-call source immutability, unused output tails, and zero-length/zero-capacity sentinels.

The separate Windows reviewer downloaded the exact D aggregate by artifact ID, reopened the original B and C source artifacts, and independently recomputed all 221 pairs. The D aggregate package contained 21 manifest entries; CRC passed and the path set was closed. Its SHA-256 is `20e9180ff1e6cd9757a06e18a671ad63fa9f39eac13cf0778f6d56007b47be17`. The independent review package SHA-256 is `d877caf919a92f61baf26df559eabb950f4c432af65bfcaa02f9cc786cfbeedf`; the downloaded acceptance JSON SHA-256 is `88d2d80026753116c0704b3ff3ee461735ce99e88a5275da7ba12ae44f0e9def`.

**E3.5 is ACCEPTED.** This result accepts E3.5 and E3.5-D only. `e3_aggregate_accepted=false`; `e4_authorized=false`. No branch promotion, merge, release, or broader E3/E4 acceptance is implied. No production Engine or Compiler binary was rebuilt or modified by D; the runner is CI-only evidence tooling.
