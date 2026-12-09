# REA6.1B.2-E3.5-C — Independent Downloaded-Package and Native Replay Qualification

**Disposition:** E3.5-C ACCEPT — independent downloaded-package replay passed 221/221, the separate downloaded-review inspection passed 10/10, and the C aggregate workflow result succeeded. E3.5 overall remains unaccepted pending D's 442-call reconciliation.
**Parent:** [E3.5 #29](https://github.com/Sharnou/Sharnou-Engine/issues/29).
**Prerequisites:** E3.5-A ACCEPT (compile/PE only) and E3.5-B ACCEPT (221-call primary lane).
**Accepted production DLL:** `SharnouRea61B2LexerResponseV1.dll`, 73,216 bytes, SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`.
**Accepted Compiler:** `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

## 1. Purpose and non-substitution rule

E3.5-C is a separate Windows Server 2022 AMD64 qualification lane. It downloads the exact immutable E3.5-B candidate artifact, validates its package, independently parses the actual DLL bytes, independently reconstructs expected responses from frozen source/event corpora, and replays the complete 221-call native matrix against the DLL contained in that downloaded B artifact.

C is not a rerun of B reports. It must not use B expected-response tables, parsed response rows, native call outcomes, memory-check booleans, or claimed PE facts as its oracle. B data is used only to identify the immutable candidate and later support D comparison. C must derive its own expectations from original frozen inputs.

C acceptance does not accept E3.5 overall. Only E3.5-D may reconcile both lanes and set `e3_5_accepted=true`.

## 2. Exact inputs and ancestry

The accepted A input is fixed:

- A run `48193609051`, head `9fe95537d17169ea5e219f801ec3c72f3d55ac57`;
- A primary artifact `16233160374`, outer SHA-256 `f625ff2bc33b500d2fecf91716a0d9ac379dd7d3dd8d54ea2bdfd1f81c079550`;
- A independent-review artifact `16232543309`, outer SHA-256 `f900528d308b030924bbfc32d5092071d5f157d5787413d1de3633f02f195aa9`;
- production DLL SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`, size 73,216 bytes;
- accepted Compiler `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

The B lane has now completed and passed both its primary and separate downloaded-package inspection jobs. Pin these exact immutable B identities; do not use a latest-run or floating-artifact fallback:

- B run `48216485518`, run number 30, conclusion `success`;
- B Engine head `4ea09cc73bf0f5efb86a3b89558208ad82dce520`;
- B candidate artifact ID `16242892693`, exact artifact name `REA6.1B.2-E3.5-B-primary-candidate`, outer artifact size 355,683 bytes, SHA-256 `d68fd9944314a0c6128727f15b28831c5d888aa3f387868e8cf89760332e55bf`;
- nested `REA6.1B.2-E3.5-Candidate.zip`, 777,897 bytes, SHA-256 `61e957f57e07b468aa23a22fb6f42d1d4934d77552119ad245c554e7acfb1db8`;
- separate B Phase 2B inspection artifact ID `16243586202`, exact name `REA6.1B.2-E3.5-B-downloaded-package-inspection`, 894 bytes, SHA-256 `f7eaf7ce31acfc680069d649fa7f56cb408e8208eca97ce16673dff0a404e4ee`; its report records `e3_5_b_primary_qualified=true`, 221/221 calls and 7/7 inspection checks;
- B Phase 1 artifact ID `16243271366`, outer SHA-256 `3e8a2bd87207b3cac812ff55ba266d6a5ec2623ab1d365d872578187ded94036`.

C must fetch these exact artifacts, validate exact IDs/names/digests and candidate contents, confirm the B run succeeded, and fail closed if the run/artifact identities or acceptance report disagree.

B and C implementations are separate commits. Therefore B `head_sha` must be an ancestor of C `GITHUB_SHA`, not equal to it. A head and the E3.4 anchor must also be ancestors of C head. All frozen implementation inputs must retain exact blob identities at C head and remain unchanged since A/B: production source, Compiler pin/source, E1 envelope, B.2 lexer/token contracts and corpus, current E3.5 specification/matrix/81-row response corpus, and accepted E3.2–E3.4 source/event corpora. C may add only its own runner, workflow and review evidence.

## 3. Frozen source and contract identities

| Input | Required identity |
|---|---|
| Accepted E3.4 anchor | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| A-qualified production source blob | `e378cfb55afb80235c96c005eb5993a8992a658c` |
| Accepted Compiler commit | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Compiler source blob | `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469` |
| Current E3.5 specification | `7c30a7ca1d4ed66d70ecf74aa13f337eeb0077e1` |
| Current E3.5 qualification matrix | `e504f21a3ace78fa202d8c101455639317ecb8d7` |
| E3.5 derived 81-row response corpus | `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| B.2 lexer specification | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 token contract | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 22-vector corpus | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| E1 envelope specification | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| E1 envelope JSON | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |
| E3.2 event corpus | `cc3582e27c454570530cf370e472b001343bc017` |
| E3.3 event corpus | `8d6351773aeee31c3b46d8fecc97785fce149d46` |
| E3.4 event corpus | `859f15d7aa1a51db3616dd627e903e334f0439ee` |
| E3.4 production source reference | `cc94978942cbfafafb12200e66ca13df3c3e8283` |

## 4. Frozen C implementation outputs

| Purpose | Exact path/name |
|---|---|
| C independent package inspector/replay runner | `tests/rea6-1b2/e3-5/Inspect-Rea61B2E35DownloadedPackage.ps1` |
| C workflow | `.github/workflows/dg-0-2c1-rea6-1b2-e3-5c-independent.yml` |
| C review package | `REA6.1B.2-E3.5-Independent-Review.zip` |
| C workflow artifact | `REA6.1B.2-E3.5-C-independent-review` |
| Downloaded tested DLL | `SharnouRea61B2LexerResponseV1.dll` |
| Sole export | `SharnouRea61B2LexerResponseV1` |

C runs in a separate Windows job from B. It downloads the explicitly pinned B Actions artifact, validates the outer artifact digest, nested ZIP CRC, closed manifest, path set, payload lengths and SHA-256 values, then extracts the exact DLL. Rebuilding, relinking, copying from a prior workspace or substituting a DLL is prohibited.

C independently parses the downloaded DLL: AMD64 PE32+, DLL image, exactly one executable-backed non-forwarded named export, absent normal/delay/CLR imports, and actual exception/.pdata/.xdata records. Every unwind reference must be reconciled against actual bytes. The expected A inventory is 13/13 runtime-function records, `.pdata` SHA-256 `ee8fc13d0c404cf1ca62cc15dd30966af6ca9fa93ab8415e59edc55dd135f5f2`, and `.xdata` SHA-256 `3c039ee3777eeb7daf3f148e8a39ad92984121f76b7281f8f94c6ecd7fda7199`; C must independently parse the downloaded bytes rather than trust copied report fields.

## 5. Independent native invocation matrix — exactly 221 calls

| Population | Calls |
|---|---:|
| 22 normative B.2 vectors × exact and one-byte-short modes | 44 |
| 81 E3.1–E3.4 projection rows × exact and one-byte-short modes | 162 |
| 15 named transport/resource boundary tests | 15 |
| **C required total** | **221** |

C must execute exactly one invocation for each required case/mode pair. A skipped, duplicated, merged, replaced or unlabelled invocation is a failure.

C independently derives expected bytes by reconstructing the normative 22 vectors from immutable B.2 corpus/E1 contract; rebuilding all 81 projection rows from original E3.2/E3.3/E3.4 raw sources and event corpora; applying exactly the nine accepted overlays; retaining 81 named rows and 80 unique raw inputs; mapping normative token IDs and diagnostics; rebuilding 36-byte SHL1 headers and 24-byte token records; and recomputing response lengths and SHA-256 values. It then compares the actual downloaded-DLL bytes byte-for-byte.

Expected projection totals: 81 rows, 80 unique raw inputs, 54 success responses, 27 lexical-diagnostic responses, 267 success token records including EOF, zero unresolved `OutOfScopeStop` rows.

The 15 boundary cases are exactly T01–T15 from the frozen B specification: null-pointer precedence, zero/35-byte capacities, empty input, exact/short success capacity, diagnostic header-only behavior, exact 1 MiB and 1 MiB+1 source lengths, and 100,000/100,001 records including EOF. The exact return/header/no-write semantics must be preserved.

## 6. Native memory, ABI and environment invariants

Run on Windows Server 2022 AMD64 build 20348 in a 64-bit process. Use only the exact named export and frozen two-counted-String/four-slot Win64 ABI.

For every valid invocation use fresh input/output spans; every non-null pointer must be above `0xFFFFFFFF`; input and output ranges must be disjoint from each other and guards; source bytes must remain immutable; external prefix/suffix sentinels and unused output tail bytes must remain unchanged; status 1/2 must write exactly 36 bytes; returns -1/-2 must write nothing. Record each raw response, header, token digest, return code, addresses/ranges and invariant outcome. The intentionally null pointer in T01–T03 is exempt from the high-address rule; every other non-null pointer remains valid and guarded.

## 7. Compiler and PE checks

C independently checks out Compiler commit `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` and runs the four pinned regression suites: PE DLL exports 26/26, PE DLL host invocation 33/33, String pointer/length ABI 11/11, Stage7A 23/23; total exactly 93/93.

C also verifies the production DLL SHA-256 and size against A and B. No external toolchain, SDK, C/C++ wrapper, third-party runtime, OS API inside the scanner or Compiler substitution is permitted.

## 8. C review package and acceptance

On complete pass, produce `REA6.1B.2-E3.5-Independent-Review.zip` containing exact B artifact/run identity and outer/inner hashes; exact downloaded DLL identity; C run/head/environment and frozen-input identities; independent PE/unwind parse; all 221 call rows with lossless response bytes; independently reconstructed expected responses; per-call input, response, headers, return codes and memory-invariant evidence; Compiler 93/93 results; and a closed SHA-256/size manifest.

The package must pass CRC and closed-set path validation: no missing, duplicate, traversal or unmanifested payloads; every size/hash must match. Upload as workflow artifact `REA6.1B.2-E3.5-C-independent-review`.

C may be ACCEPT only when B is already ACCEPT with exact run/head/artifact/outer/inner hashes recorded; B head is an ancestor of C head; C descends from A and E3.4 anchors; all frozen inputs remain exact; the exact B artifact is downloaded and fully revalidated; downloaded DLL identity equals A and B; independent PE/unwind checks pass; all 221 calls pass; all 81 rows are independently reconstructed with zero discrepancies; all memory invariants pass; Compiler is 93/93; C package is closed, hash-bound and replayable; and the report explicitly keeps `e3_5_accepted=false`, `e3_aggregate_accepted=false`, `e4_authorized=false`.

Any missing row, mismatch, skipped invocation, changed DLL, invalid memory evidence, failed regression or incomplete package is REVISE/DEFER. A green workflow label alone is not acceptance.

## 9. Downstream boundary

C ACCEPT qualifies the independent replay lane only. E3.5-D remains blocked until both B and C independently ACCEPT. D alone may compare 442 native invocations and set `e3_5_accepted=true`. No PR, merge, release, default-branch promotion, Compiler promotion, external toolchain, SDK, wrapper DLL or third-party runtime dependency is authorized.

## 10. Final C execution evidence — ACCEPT (2026-12-09)

### Exact C run and job results

- C Actions run: `48290942161`, run number 18, conclusion `success`.
- Exact C Engine workflow head: `77bcea93a0406de64bf59d9b3ba73538712bf12d`.
- C1 preflight job `148258063272`: **success**. Exact B run/artifacts and ancestry were verified; C phase-one package completed with 5/5 checks and zero native calls.
- C2 replay job `148258285735`: **success**. All 221 native invocations passed: 44 normative B.2, 162 projection and 15 boundaries.
- C3 downloaded-review job `148258775769`: **success**. The separately downloaded C review package passed all **10/10** independent inspection checks.
- C aggregate qualification job `148259068736`: **success**. All three independent C phases were required and passed.

### Exact C artifacts

- C Phase 1 artifact `16276052473`, `REA6.1B.2-E3.5-C-phase1`, 713,256 bytes, outer SHA-256 `ddf011266efc9e4485ab88c68602a140d9fe81918d7a8a703abad4f9afbc35ab`.
- C primary independent-review artifact `16277036521`, `REA6.1B.2-E3.5-C-independent-review`, 477,281 bytes, outer SHA-256 `259ce53735c851cd3badd6dba728312e2a1b7f27ec0fdb5ff4fe5f4999c139a5`.
- Nested `REA6.1B.2-E3.5-Independent-Review.zip`, 1,052,554 bytes, SHA-256 `bf2016a3bc6006c3ee7d9cfa70599ad3e0b8616c0747d92f7ff866eb94841172`.
- C3 independent inspection artifact `16277261360`, `REA6.1B.2-E3.5-C-downloaded-review-inspection`, 1,073 bytes, outer SHA-256 `65baa7c2ab834f89122b5764d33c931ecf59c6dee898860bd2604b27185b1f7b`. Its `E3.5-C-Downloaded-Review-Inspection.json` payload is 1,751 bytes, SHA-256 `a692c4dc47b79d21a6ec0aa01ef07b425f04af1b25e914dfa8533b995b4133e3`.

### Downloaded package inspection

I downloaded the actual C review artifact and independently checked the outer wrapper and nested package. The wrapper contains exactly the nested review ZIP. Both ZIP CRC checks passed. The nested package contains 1,311 entries: 1,310 manifest-listed payloads plus the manifest. Every manifest-listed path was unique and present; every byte length and SHA-256 matched; there were no unmanifested payloads.

The independent package contents reconcile as follows:

- Exactly 221 unique native-call ledger keys and 221 unique response files; all 221 rows passed and each response file's length and SHA-256 matched its ledger entry.
- Lane split exactly 44 / 162 / 15; progress log contains 221 each of `before`, `returned` and `passed`.
- The DLL in C's package is the exact A/B DLL: 73,216 bytes, SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`.
- Independently reconstructed projection evidence: 81 named rows, 80 unique raw inputs, nine overlays, 54 successes, 27 diagnostics, 267 success token records including EOF, and zero unresolved OutOfScopeStop rows.
- All 438 non-null pointer values are unique and above 4 GiB. Every ledger row reports source immutability, zero-length/zero-capacity sentinels, input/output guards, unused output tails and disjoint spans unchanged.
- Compiler regressions passed 93/93: 26 PE DLL exports, 33 PE DLL host invocation, 11 String pointer/length ABI and 23 Stage7A.
- The independent PE/unwind audit passed on the actual DLL bytes and reconciled 13 runtime-function records, with normal, delay and CLR imports absent.

The separate C3 downloaded-package inspection independently reports: 221/221 native calls; 44 normative, 162 projection and 15 boundary calls; 438 unique non-null pointers; Compiler 93/93; PE/unwind PASS with 13 runtime functions; 1,310 manifest rows; independent reconstruction 221/221; 10 checks passed, zero failed.

**Final disposition: E3.5-C ACCEPT.** This accepts only the independent C replay lane. The C package/report explicitly keeps `e3_5_accepted=false`, `e3_aggregate_accepted=false` and `e4_authorized=false`. E3.5-D is now the sole next gate: compare the accepted B and C lanes across 442 native calls and independently inspect the aggregate package. E3.5 overall remains unaccepted until D passes.
