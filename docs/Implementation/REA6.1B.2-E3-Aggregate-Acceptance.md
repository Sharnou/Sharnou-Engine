# REA6.1B.2 — E3 Aggregate Evidence Acceptance

**Disposition: READY FOR IMPLEMENTATION — NOT EXECUTED.**
**Sole next authorized milestone:** E3 Aggregate Acceptance.
**Accepted prerequisites:** E3.1 ACCEPT · E3.2 ACCEPT · E3.3 ACCEPT · E3.4 ACCEPT · E3.5 ACCEPT.
**E3 aggregate:** NOT ACCEPTED. **E4:** BLOCKED / NOT AUTHORIZED. **Tracking issue:** [#35](https://github.com/Sharnou/Sharnou-Engine/issues/35).
**Exact starting Engine head:** `a65d6308f27fd5cf06a7bbd34fa812b4f8591458`.
**Implementation branch:** `qualification/rea6-1b2-e3-aggregate-20261209`.
**Tracking issue:** [#35](https://github.com/Sharnou/Sharnou-Engine/issues/35).

## 1. Purpose and authority

This milestone performs one bounded operation: independently reconcile the already accepted evidence for the ordered E3.1–E3.5 stages into a single closed, provenance-complete E3 qualification record.

It is not a new lexer implementation, a new production DLL build, or a fresh native execution lane. It does not repeat any production call. It reopens, hashes, parses and cross-checks immutable stage evidence that has already passed its own Windows primary and independent downloaded-package gates.

Only this milestone may set `e3_aggregate_accepted=true`, and only after its primary audit and separate independent downloaded-package review both pass at the exact aggregate source head. Creating this milestone, writing its scripts, or producing a plan does not accept E3.

## 2. Accepted stage register

| Stage | Accepted Engine head | Workflow run | Native primary + independent | Compiler pin | Final scope |
|---|---|---:|---:|---|---|
| E3.1 | `f20592142fdd41b87259a206e4520851196650db` | `48060298756` | 20 + 20 = 40 | `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794` | Byte cursor and position state |
| E3.2 | `1720142eb42ff966b57b4e73d7e47f4823a80849` | `48066435670` | 48 + 48 = 96 | `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794` | ASCII validation, whitespace, identifiers and comments |
| E3.3 | `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6` | `48078060532` | 96 + 96 = 192 | `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794` | Decimal numeric scanning and invalid-number diagnostics |
| E3.4 | `5eed994db4438884a4b8e33f05e2f1f0539fc526` | `48154964389` | 162 + 162 = 324 | `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794` | Punctuation, operators and opaque directives |
| E3.5 | tested head `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8`; acceptance-record head `a65d6308f27fd5cf06a7bbd34fa812b4f8591458` | `48317961851` | 221 + 221 = 442 | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` | Production 24-byte token records and frozen SHL1 response integration |

The stage subgates, their exact workflow runs, and their final acceptance states are immutable inputs. The E3.5 D result is the accepted end of the ordered E3 execution sequence; its two documentation-only commits are not new production or execution commits.

## 3. Aggregate totals and separate populations

| Population | Primary | Independent | Total |
|---|---:|---:|---:|
| E3.1 cursor calls | 20 | 20 | 40 |
| E3.2 ASCII/comment calls | 48 | 48 | 96 |
| E3.3 decimal-number calls | 96 | 96 | 192 |
| E3.4 punctuation/directive calls | 162 | 162 | 324 |
| E3.5 production response calls | 221 | 221 | 442 |
| **Ordered E3.1–E3.5 execution observations** | **547** | **547** | **1,094** |

E3.5-A additionally records 13 bounded native smoke calls. They are a separate compile/PE smoke population and are **not included** in the E3.5 B/C 221+221 matrix or the 1,094 aggregate execution total. If counting every distinct E3-stage native observation including that A smoke, the total is 1,107; the acceptance ledger must preserve the two populations separately.

The aggregate stage audit adds **zero** native calls. It verifies prior evidence rather than generating a sixth execution lane.

## 4. Exact immutable artifact inventory

The machine-readable matrix carries the full 19-artifact register, including immutable GitHub Actions artifact IDs, exact workflow-run IDs, artifact names, outer SHA-256 digests, and known nested-package SHA-256 values. This register is exhaustive for the stage evidence needed by this audit.

| Stage | Evidence artifact IDs |
|---|---|
| E3.1 | `16167865841`, `16166948058` |
| E3.2 | `16169108119`, `16170945226` |
| E3.3 | `16175677675`, `16174453896` |
| E3.4 | `16186484094`, `16192011328`, `16212461451` |
| E3.5 | `16233160374`, `16232543309`, `16243271366`, `16242892693`, `16243586202`, `16276052473`, `16277036521`, `16277261360`, `16292233294`, `16292026930` |

The exact B/C/D identities are not inferred from artifact display names or latest-run selection. Each fetch must use its pinned artifact ID. The auditor must reject an expired, missing, wrong-run, wrong-name, digest-mismatched, or substituted artifact. The expected outer artifact digests and exact nested hashes are frozen in the JSON matrix.

The E3.5 D nested aggregate is SHA-256 `20e9180ff1e6cd9757a06e18a671ad63fa9f39eac13cf0778f6d56007b47be17`; its 21-entry manifest passed CRC, closed-path, SHA-256 and byte-size verification. The separate E3.5 D reviewer ZIP is SHA-256 `d877caf919a92f61baf26df559eabb950f4c432af65bfcaa02f9cc786cfbeedf`; the downloaded acceptance JSON is SHA-256 `88d2d80026753116c0704b3ff3ee461735ce99e88a5275da7ba12ae44f0e9def`. The independent disposition is `ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW`.

## 5. Compiler-version boundary

E3.1–E3.4 use the accepted Compiler commit `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`. E3.5 uses the separately qualified additive pointer-null observability Compiler commit `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

The Compiler comparison was checked directly: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` is 12 commits ahead of `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`, with the older commit as the merge base and no behind commits. The change adds `sh_string_is_null` and its qualification material; it does not rewrite the earlier stage pin. This is an intentional, separately qualified, stage-specific Compiler dependency revision, not a claim that all five E3 stages used one identical Compiler commit.

Compiler regressions are 93/93 at each accepted stage/lane wherever required by that stage's specification. The aggregate must verify the Compiler pin and 93/93 evidence in each relevant report; it must not silently collapse the two Compiler identities into one.

## 6. Sequential Engine ancestry

The following exact ancestry comparisons were checked using Git compare operations; in every edge the predecessor is the merge base, the later head is ahead, and the comparison reports zero behind:

| Edge | Ahead commits |
|---|---:|
| E3.1 accepted `f20592142fdd41b87259a206e4520851196650db` → E3.2 starting `9ff475024af89ca9bf3d72fe453a4944ed83feaa` | 9 |
| E3.2 start `9ff475024af89ca9bf3d72fe453a4944ed83feaa` → E3.2 accepted `1720142eb42ff966b57b4e73d7e47f4823a80849` | 2 |
| E3.2 accepted `1720142eb42ff966b57b4e73d7e47f4823a80849` → E3.3 start `8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229` | 4 |
| E3.3 start `8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229` → E3.3 accepted `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6` | 1 |
| E3.3 accepted `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6` → E3.4 start `045944e2f9368126667ea94e4c8cea3512a28c7e` | 6 |
| E3.4 start `045944e2f9368126667ea94e4c8cea3512a28c7e` → E3.4 accepted `5eed994db4438884a4b8e33f05e2f1f0539fc526` | 44 |
| E3.4 accepted `5eed994db4438884a4b8e33f05e2f1f0539fc526` → E3.5 D tested `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8` | 192 |
| E3.5 D tested `43df8c6ea6638c77ac4008ec5012096ea9fb3ed8` → E3.5 acceptance record `a65d6308f27fd5cf06a7bbd34fa812b4f8591458` | 2 |

The E3 aggregate branch starts from the exact E3.5 acceptance-record head `a65d6308f27fd5cf06a7bbd34fa812b4f8591458`. The future aggregate workflow head must be an exact descendant of this base. No ancestry inference from branch names is allowed.

## 7. Primary audit job

Required workflow: `.github/workflows/dg-0-2c1-rea6-1b2-e3-aggregate.yml`  
Required primary entry point: `tests/rea6-1b2/e3-aggregate/Run-Rea61B2E3AggregateAudit.ps1`.

The primary Windows Server 2022 AMD64 job must:

1. Check out its exact `GITHUB_SHA` and verify `git rev-parse HEAD` matches it.
2. Retrieve all 19 exact artifact IDs listed in the matrix through the GitHub Actions artifact API. Do not select a latest successful artifact or use a mutable artifact name as identity.
3. Verify each downloaded outer ZIP's exact expected SHA-256 before extraction. Handle the API's temporary signed redirect without forwarding the GitHub API authorization header to the artifact-storage host.
4. Check outer ZIP CRC, exact expected artifact/run association, safe relative paths, duplicate paths, traversal/absolute path rejection, and closed-set membership.
5. Reopen all nested candidate, reviewer and aggregate packages. Recompute every manifest SHA-256 and byte-size row from the actual uncompressed bytes, and require exact path-set equality.
6. Parse each stage's primary/reviewer JSON and confirm exact stage disposition, source head, Compiler pin, workflow run, artifact identity, expected test counts and required acceptance flags.
7. Reconstruct the execution ledger: E3.1 20+20, E3.2 48+48, E3.3 96+96, E3.4 162+162, E3.5 221+221. Require 547 primary + 547 independent = 1,094 observations. Keep E3.5-A's 13 smoke calls in a separate ledger.
8. Reconcile each stage's own primary/reviewer output rows and verify zero stage-local unexplained mismatches. For E3.4, independently verify its 192/192 aggregate checks and 324 prior lane observations. For E3.5, verify the 221 one-to-one pair rows, zero mismatches, zero duplicates, zero missing calls, and the accepted separate-review disposition.
9. Cross-check the PE/DLL identity, export/import/CLR and unwind facts already attached to the accepted stage packages. Do not rebuild or replace any DLL.
10. Emit an aggregate report, a lossless evidence ledger, a discrepancy ledger (including an explicit empty ledger on success), an input/artifact identity table, and a closed SHA-256/byte-size manifest.

The primary job must fail closed on any absent, stale, expired, duplicate, unexpected, incomplete or digest-mismatched input. A success flag copied from an upstream JSON report is insufficient; the job must reopen and verify the bytes that report describes.

## 8. Separate independent downloaded-package review

The independent job must be a separate Windows Server 2022 AMD64 job, not a second step in the primary job's process.

Required independent entry point: `tests/rea6-1b2/e3-aggregate/Inspect-Rea61B2E3AggregateDownloadedPackage.ps1`.

It must download the exact E3 aggregate artifact by the artifact ID emitted by the primary job, hash the downloaded outer ZIP, check CRC and closed-set manifest, and independently reopen the complete E3 aggregate ledger. It must then independently fetch the original 19 pinned source artifacts again by immutable artifact ID and repeat the artifact hash, manifest and stage disposition checks. It must recompute the 1,094-observation totals and stage/compiler/ancestry register from source evidence rather than trusting the primary report.

The reviewer must not merely read the primary aggregate's conclusion and copy its ACCEPT value. It must independently re-derive the accepted chain and fail if the primary package omits a source artifact, a call ledger row, a manifest payload, an E3.5 independent-review result or an exact compiler pin.

## 9. Frozen inputs and non-mutation controls

The aggregate audit is evidence-only. It may add only its own specification, matrix, primary/reviewer scripts, workflow and evidence artifacts. It must not change:

- the accepted B.2 specification or 22-vector normative corpus;
- E1 SHL1 response-envelope specification and JSON;
- accepted E3.1–E3.4 source/event corpora, overlays, native sources or runner inputs;
- the 81-row E3.5 production-response golden corpus;
- the E3.5 production Sharnou source or its accepted Compiler pin;
- any accepted candidate DLL or original stage evidence artifact.

No source/build identity is regenerated or floated. No production DLL is recompiled. No new native calls are executed.

## 10. E3 aggregate acceptance criteria

E3 aggregate may be marked ACCEPT only if all of the following are evidenced at the exact aggregate source head:

1. E3.1, E3.2, E3.3, E3.4 and E3.5 all remain individually ACCEPT with their exact recorded workflow runs and heads.
2. Every one of the 19 exact immutable GitHub Actions artifacts is retrievable and its outer digest matches the matrix.
3. All nested ZIP CRC checks pass; every nested manifest is closed; every payload SHA-256 and byte size matches.
4. All report source heads, workflow run IDs, artifact IDs, compiler pins and ancestry edges match the accepted register.
5. All stage-specific native call totals reconcile to 1,094, split exactly 547 primary and 547 independent. The 13 E3.5-A smoke calls remain a separate population.
6. E3.4-D's 192/192 audit checks and 324 lane invocations are reconciled to its exact B/C input evidence.
7. E3.5-D's 221 one-to-one pairs are present; 442 underlying B/C calls are represented; mismatches=0, duplicates=0, missing=0; all 81 projection outputs are rechecked; B and C Compiler suites remain 93/93.
8. The separately downloaded E3.5-D reviewer package reports `ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW`, and its own manifest and acceptance JSON match the pinned digests.
9. The aggregate primary report and separate independent reviewer both pass with zero discrepancies and a closed evidence set.
10. The final aggregate report sets `e3_aggregate_accepted=true` only after both jobs pass and retains `e4_authorized=false`, `b2_aggregate_accepted=false`, and no E4 implementation authorization.

Any failure, incomplete artifact, stale identity or mismatch yields REVISE or DEFER, never ACCEPT.

## 11. Required evidence package

Primary artifact name: `REA6.1B.2-E3-Aggregate-Candidate.zip`.  
Final independent-review artifact name: `REA6.1B.2-E3-Aggregate-Independent-Review.zip`.

The primary package must contain: exact aggregate head and ancestry report; all 19 input artifact identities and outer hashes; a copy of each source artifact's verified manifest and upstream acceptance report; a normalized stage ledger; all 1,094 observation identity rows or a lossless reference to the full upstream call ledgers; stage-specific Compiler pins and 93/93 evidence; the E3.4 and E3.5 aggregate audit results; the full discrepancy ledger; the primary report; and a closed SHA-256/byte-size manifest.

The separate reviewer package must contain: exact downloaded aggregate artifact ID and SHA-256; independent report; independently reconstructed stage/ancestry/compiler/artifact ledger; full manifest-reinspection ledger; any discrepancy report; and its own closed manifest.

## 12. Explicit exclusions and downstream boundary

This milestone does not accept the complete integrated B.2 lexer, does not accept the B.2 aggregate, does not implement or execute E4, and does not authorize B.3–B.6 or REA6.2. Although E3.5's frozen response matrix includes 22 normative B.2-vector rows, that bounded E3.5 acceptance does not replace E4's separate integrated-lexer acceptance gate.

E4 remains BLOCKED until E3 aggregate is ACCEPTED and a separate E4 milestone is explicitly opened against the accepted aggregate head. At this stage `e4_authorized=false`.

No PR, merge, release, default-branch promotion, Compiler promotion, Engine promotion, branch promotion or production-file change is authorized. No third-party packages, external toolchain, SDK, C++ wrapper, Python installation or local developer toolchain may be introduced. The primary/reviewer audit scripts use the Windows hosted runner's existing PowerShell/.NET and GitHub Actions read permissions only.

## 13. Downstream order

- E3.1–E3.5: **ACCEPTED individually**.
- **E3 aggregate:** sole next milestone; READY FOR IMPLEMENTATION, NOT EXECUTED.
- **E4 integrated B.2 lexer acceptance:** BLOCKED until E3 aggregate ACCEPT and a separate E4 gate is opened.
- B.3–B.6 and REA6.2: BLOCKED / NOT AUTHORIZED.
