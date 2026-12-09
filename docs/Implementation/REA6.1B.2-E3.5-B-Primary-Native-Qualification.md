# REA6.1B.2-E3.5-B — Primary Exact-Head Native Qualification

**Disposition:** E3.5-A ACCEPTED for its bounded compile/PE/unwind and 13-call smoke scope; **E3.5-B ACCEPT — primary 221-call lane and separate downloaded-package inspection passed.** E3.5 overall remains unaccepted pending independent C replay and D reconciliation.  
**Parent milestone:** REA6.1B.2-E3.5 — Production Token Serialization and SHL1 Response Integration.  
**Parent issue:** [#29](https://github.com/Sharnou/Sharnou-Engine/issues/29).  
**Prerequisite:** E3.5-A ACCEPT, including independent inspection of its downloaded compile-evidence artifact.  
**Accepted E3.4 implementation anchor:** `5eed994db4438884a4b8e33f05e2f1f0539fc526`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

## 1. Purpose and gate ordering

E3.5-B is the primary Windows Server 2022 AMD64 runtime qualification for the production response DLL produced and PE-qualified by E3.5-A.

B must test the **actual A-qualified DLL bytes**, not a host-side simulation, event fixture, substitute implementation or unverified rebuild. B is a primary lane only: it cannot accept E3.5 overall, cannot replace independent C replay and cannot set E3.5 aggregate acceptance.

E3.5-B is now ACCEPT for its primary lane. The exact accepted B run is `48216485518` (run number 30), Engine head `4ea09cc73bf0f5efb86a3b89558208ad82dce520`. Phase 1 passed 8/8; Phase 2A invoked the exact A-qualified DLL and passed all 221 calls (44 normative B.2, 162 independently reconstructed projection, 15 boundaries), with Compiler regressions 93/93 and zero recorded pointer/source/guard/tail failures. Phase 2B separately downloaded the B candidate and passed 7/7 checks against the exact 444-row manifest and all 221 response files. The candidate outer artifact is ID `16242892693`, SHA-256 `d68fd9944314a0c6128727f15b28831c5`; its nested candidate ZIP is 777,897 bytes, SHA-256 `61e957f57e07b468aa23a22fb6f42d1d4934d77552119ad245c554e7acfb1db8`. The independent inspection artifact is ID `16243586202`, SHA-256 `f7eaf7ce31acfc680069d649fa7f56cb408e8208eca97ce16673dff0a404e4ee`. An earlier attempt on head `76c76fb5860fbf02612350abe181ce42665d44d6` terminated with a CLR internal error before any native invocation; that failed attempt is not qualification evidence and is superseded by the later successful exact B run. B does not accept E3.5 overall: independent C replay and D reconciliation remain required.

The A run is an immutable earlier commit. B implementation necessarily adds the B runner/workflow after A, so equality between A `head_sha` and B `GITHUB_SHA` is impossible and is not a valid acceptance condition. The correct identity rule is: A `head_sha` must be an ancestor of B `GITHUB_SHA`; the frozen production source, compiler pin, contracts and source/event corpora must remain byte-identical at B head to their pinned blob identities. B must fail closed if ancestry, any frozen blob identity, either A artifact, or the actual DLL identity fails.

## 2. Frozen inputs and run identity

| Input | Frozen identity |
|---|---|
| E3.4 accepted implementation anchor | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| Accepted Compiler | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Current E3.5 specification | `7c30a7ca1d4ed66d70ecf74aa13f337eeb0077e1` |
| Current E3.5 qualification matrix | `e504f21a3ace78fa202d8c101455639317ecb8d7` |
| E3.2 event corpus | `cc3582e27c454570530cf370e472b001343bc017` |
| E3.3 event corpus | `8d6351773aeee31c3b46d8fecc97785fce149d46` |
| E3.4 event corpus | `859f15d7aa1a51db3616dd627e903e334f0439ee` |
| E3.4 production source reference | `cc94978942cbfafafb12200e66ca13df3c3e8283` |
| E3.5 derived 81-row response corpus | `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| B.2 lexer specification | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 token contract | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 normative 22-vector corpus | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| E1 response-envelope specification | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| E1 response-envelope JSON | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |

The upgraded E3.5-A qualification now includes an exact 13-call native smoke in its primary Windows job and an independent 13-call replay against the DLL extracted from the same run's downloaded artifact. This is bounded smoke evidence only; it is not B's 221-call primary matrix and does not qualify all corpus or boundary cases.

The exact accepted A qualification inputs are frozen as follows:

| A evidence item | Exact accepted identity |
|---|---|
| A Actions run | `48193609051`, conclusion `success`, run attempt `1` |
| A Engine head / branch | `9fe95537d17169ea5e219f801ec3c72f3d55ac57` / `implementation/dg-0.2c1-rea6-1b2-byte-lexer-20261208` |
| A primary artifact | `16233160374`, `REA6.1B.2-E3.5-A-compile-evidence`, outer ZIP 104,398 bytes, SHA-256 `f625ff2bc33b500d2fecf91716a0d9ac379dd7d3dd8d54ea2bdfd1f81c079550` |
| A inner candidate package | `REA6.1B.2-E3.5-A-Candidate.zip`, 109,238 bytes, SHA-256 `ec6e2254ba4c63e6678f744a2f0edacc1be0744cef083afe4006ac922ed86b77`; inner manifest 21/21 payloads |
| A independent-review artifact | `16232543309`, `REA6.1B.2-E3.5-A-independent-review`, outer ZIP 6,328 bytes, SHA-256 `f900528d308b030924bbfc32d5092071d5f157d5787413d1de3633f02f195aa9` |
| A inner independent-review package | `REA6.1B.2-E3.5-A-independent-review.zip`, 6,497 bytes, SHA-256 `ce0479b417102c3ce14028ba1749843bd19e4b3efb9c7d70258440e0773730c5`; review manifest 3/3 payloads |
| Production source | `tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou`, blob `e378cfb55afb80235c96c005eb5993a8992a658c`, SHA-256 `7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc` |
| Compiler | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; source blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469` |
| Actual production DLL | `SharnouRea61B2LexerResponseV1.dll`, 73,216 bytes, SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`; one executable-backed, non-forwarded export `SharnouRea61B2LexerResponseV1` |
| A primary qualification result | 46/46 compile/PE checks; Compiler regressions 93/93; native smoke 13/13; `native_execution_performed=true`; full 221 matrix `false` |

The A primary outer ZIP and nested candidate ZIP both pass CRC checks; all 21/21 manifest payload rows match the exact inner payload path set, sizes and SHA-256 values. The A reviewer outer ZIP and nested reviewer ZIP pass CRC checks; all 3/3 review-manifest payload rows match the exact inner path set, sizes and hashes. The downloaded DLL bytes match the recorded A DLL identity. The A primary report records `native_execution_performed=true`, `native_smoke_invocations=13`, and `full_221_matrix_performed=false`. The independent reviewer replays 13/13 calls against the downloaded DLL and agrees on the exact 73,216-byte DLL hash. Both reports keep `e3_5_accepted=false`, `e3_aggregate_accepted=false`, and `e4_authorized=false`.

The B workflow must:
- run on Windows Server 2022 AMD64 (build 20348) in a 64-bit process;
- check out and record the exact B Engine workflow SHA (`GITHUB_SHA`), proving the accepted E3.4 anchor and the exact A head above are ancestors of it;
- check out the exact pinned Compiler commit and verify `sh_string_is_null` source blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`;
- fetch only A run `48193609051`, requiring primary artifact ID `16233160374` and independent-review artifact ID `16232543309` and their exact artifact names/digests above;
- validate the exact A run/repository/branch/conclusion/head, primary and reviewer artifact outer digests, nested ZIP CRCs, closed manifests, all path/size/hash entries, and reviewer-to-primary DLL identity agreement;
- verify all frozen source/contract/corpus/compiler blob identities in the B checkout, including production source blob `e378cfb55afb80235c96c005eb5993a8992a658c` and current E3.5 spec/matrix blobs above;
- verify with Git ancestry and a frozen-path diff that no pinned production source, compiler source, E1/B.2 contract, golden corpus, or accepted E3.2–E3.4 source/event corpus changed between A head and B head;
- extract the DLL from the downloaded A artifact, verify its SHA-256 and size against both A reports, and invoke those exact bytes without rebuilding, relinking or replacing them;
- apply the exact `sh_string_is_null` pointer-only precedence in the tested production source; never infer nullness from String byte length.

A must not be selected by `latest` and no floating artifact fallback is allowed. Artifact IDs, names and expected digests are immutable inputs. B accepts A's 13-call smoke as bounded startup/ABI evidence only; B must still perform all 221 required calls and independently check all response rows.

No "latest successful run" or floating artifact selection is allowed.

## 3. Frozen B implementation outputs

Use the exact paths from the E3.5 parent specification:

| Purpose | Exact path/name |
|---|---|
| B primary native runner | `tests/rea6-1b2/e3-5/Run-Rea61B2E35PrimaryNative.ps1` |
| B workflow | `.github/workflows/dg-0-2c1-rea6-1b2-e3-5b-primary.yml` |
| B candidate package | `REA6.1B.2-E3.5-Candidate.zip` |
| Actual tested DLL | `SharnouRea61B2LexerResponseV1.dll` |
| Tested export | `SharnouRea61B2LexerResponseV1` |

Do not create a second DLL, a host-generated response substitute, a second primary runner, or a competing candidate package.

## 4. Exact primary invocation matrix — 221 calls

B must perform exactly 221 required native invocations against the A-qualified downloaded DLL.

| Population | Exact/short modes | Native calls |
|---|---|---:|
| 22 normative B.2 vectors | each vector exact response capacity + one byte short | 44 |
| 81 E3.1–E3.4 cross-stage projection rows | each row exact response capacity + one byte short | 162 |
| 15 fixed transport/resource boundary tests | one call per named test | 15 |
| **Total** | | **221** |

No required case may be skipped, merged, substituted or counted twice. If diagnostic behavior or a failure requires additional investigative invocations, register those as extra calls; do not let them displace any of the 221 required calls. The report must distinguish the required 221 from any additional diagnostic calls.

### 4.1 Normative B.2 corpus — 44 calls

Run all 22 immutable B.2 cases: 10 success cases (`L001_ENGINE_HLSL` through `L010_DIRECTIVE_INDENTED`) and 12 lexical rejections (`E001_UNTERMINATED_BLOCK_COMMENT` through `E012_UNKNOWN_CHARACTER`).

For each of the ten success vectors:
- exact-capacity invocation must return 0 and status 0;
- compare every header field and every 24-byte token record;
- require the exact token count, all token IDs/flags/spans/line/byte-column fields, one final EOF, exact response size and recomputed token-record SHA-256;
- one-byte-short capacity (full response size minus one) must return 0/status 2 with a header-only response, zero token count/diagnostics, and untouched output bytes after the 36-byte header.

For each of the twelve lexical rejection vectors:
- exact 36-byte capacity must return 0/status 1 with the exact symbolic diagnostic remapped to the SHL1 numeric kind, exact offset/length/line/byte-column, zero token count and no records;
- the one-byte-short 35-byte invocation must return -2 and write no output byte.

Preserve the exact original HLSL source bytes and fixture hashes. Do not normalize line endings, decode/re-encode, append NUL, or derive input bytes from display text.

### 4.2 Cross-stage E3.1–E3.4 production projection — 162 calls

Run all 81 named rows from E3.2 (24), E3.3 (24) and E3.4 (33), retaining the intentional duplicate raw input `2e` under its two names. Verify 80 unique raw inputs.

Before comparing DLL output, independently reconstruct every production response from the original source and event corpora:
- verify each original raw source and event stream;
- apply exactly one accepted E3.2→E3.3 transition, four E3.2→E3.4 transitions and four E3.3→E3.4 transitions;
- preserve unchanged partitions of 19 E3.2 rows, 20 E3.3 rows and 33 E3.4 rows;
- project normative events to B.2 production token IDs, omit whitespace/comments and reject any unresolved OutOfScopeStop;
- map diagnostics by symbolic diagnostic into the E1 SHL1 numeric order;
- independently rebuild all nine-u32 headers, all six-u32 token records, response lengths and SHA-256 digests.

Compare the reconstructed bytes against the pinned 81-row derived golden corpus, then compare the actual DLL output against those independently reconstructed bytes. Do not trust golden hashes, a runner-produced expected table or a DLL-provided digest without recomputation.

For all 81 rows:
- exact-capacity output must exactly match the independently rebuilt response;
- the one-byte-short mode follows the frozen semantics (success→return 0/status 2/header only; diagnostic at 35 bytes→return -2/no writes).

Expected independently reconstructed totals: 81 rows; 80 unique raw byte inputs; 54 success responses; 27 lexical-diagnostic responses; 267 successful token records including EOF; zero unresolved OutOfScopeStop rows.

### 4.3 Fixed transport/resource boundary matrix — 15 calls

| ID | Native input/condition | Required result |
|---|---|---|
| T01 | Null input pointer; valid output pointer/capacity | return -1; no writes |
| T02 | Valid input pointer; null output pointer | return -1 |
| T03 | Both pointers null | return -1; null takes precedence |
| T04 | Both pointers non-null; output capacity 0 | return -2; no writes |
| T05 | Both pointers non-null; output capacity 35 | return -2; no writes |
| T06 | Empty input, non-null input pointer, capacity 60 | return 0/status 0; one EOF at offset 0, length 0, line 1, column 1 |
| T07 | Non-empty valid source, output capacity 36 | return 0/status 2; header only |
| T08 | Same valid source, exact complete response capacity | return 0/status 0; exact response |
| T09 | Same valid source, complete response capacity minus one | return 0/status 2; header only; bytes after byte 35 untouched |
| T10 | Lexical diagnostic source, capacity 36 | return 0/status 1; exact diagnostic header only |
| T11 | Same diagnostic source, capacity 35 | return -2; no writes |
| T12 | Exactly 1,048,576 bytes of ASCII whitespace | return 0/status 0; one EOF; boundary accepted |
| T13 | 1,048,577 whitespace bytes | return 0/status 2; resource failure; no tokens |
| T14 | 99,999 one-byte identifiers separated by spaces | 100,000 records including EOF; return 0/status 0 |
| T15 | 100,000 one-byte identifiers separated by spaces | 100,001 records including EOF; return 0/status 2 |

For T14/T15, verify exact source size, token count, exact response size and every token span. T15 must commit no records. Response calculations and capacity checks must use checked arithmetic.

## 5. Native memory and ABI invariants

For every valid native invocation:
- use a fresh input allocation and a fresh output allocation;
- both addresses must be above `0xFFFFFFFF`;
- input and output ranges must be mutually disjoint and must not overlap any guard region;
- do not reuse or retain an allocation across invocations;
- do not mutate the source bytes;
- preserve external prefix/suffix sentinels and unused output tail bytes;
- for status 1/2, verify exactly 36 response bytes and no writes after the header;
- for -1/-2, verify no output byte changed;
- invoke only the exact named export using the frozen two-counted-String/four-slot Win64 ABI.

Record each call's case ID, mode, DLL SHA-256, input/output addresses, lengths/capacities, transport return, all nine parsed header values, response bytes, token-record digest, sentinel results and source-immutability result. Addresses are runtime evidence for that run; do not use them as stable identity or expose unrelated host memory.

For the 15 boundary tests, the pointer-null cases are the explicit exceptions to the above-threshold requirement for the pointer that is intentionally null; every non-null pointer must still be valid and guarded.

## 6. Compiler regressions and output-side checks

In the B Windows job, re-run the four pinned Compiler regression suites and require exactly:
- PE DLL exports: 26/26;
- PE DLL host invocation: 33/33;
- string pointer/length ABI: 11/11;
- Stage7A: 23/23;
- total: **93/93**.

The B lane must also re-parse the A-downloaded DLL's PE/export/import/unwind properties or independently verify the A byte-level audit against the exact downloaded DLL bytes. The A DLL SHA-256, byte length and export identity must match. C will independently inspect the downloaded B package and the same DLL bytes.

## 7. B candidate evidence package

On complete pass, create the exact package `REA6.1B.2-E3.5-Candidate.zip` with a closed manifest. Include, at minimum:

- the exact DLL bytes received from A;
- A run ID, A head SHA and A qualification report;
- Engine SHA and Compiler SHA;
- all pinned input blob identities;
- the 221-row native invocation ledger and raw response bytes or lossless per-call response payloads;
- independent expected-response reconstruction results for all 81 projection rows;
- normative 22-vector comparison results;
- 15 boundary-test results;
- per-call input immutability and pointer/guard/sentinel evidence;
- actual DLL PE/export/import/unwind audit and source/compiler identity;
- Compiler suite results (93/93);
- complete check/failure ledger;
- package manifest with SHA-256 and byte size for each payload.

The package must not contain unmanifested or duplicate paths, path traversal, missing files, mismatched lengths or mismatched hashes. Preserve exact raw bytes needed for a reviewer to replay or independently inspect. A report summary without underlying replayable outputs is insufficient.

## 9. Final B execution evidence — ACCEPT (2026-12-09)

### Exact identities

- B Actions run: `48216485518`, conclusion `success`, run number 30.
- Exact Engine workflow head: `4ea09cc73bf0f5efb86a3b89558208ad82dce520`.
- Accepted A head: `9fe95537d17169ea5e219f801ec3c72f3d55ac57`; A and E3.4 anchors were verified as ancestors of B head, with the frozen input identities unchanged.
- Compiler: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Phase 1 artifact: `16243271366`, `REA6.1B.2-E3.5-B-phase1-validation`, 604,568 bytes, SHA-256 `3e8a2bd87207b3cac812ff55ba266d6a5ec2623ab1d365d872578187ded94036`. Its report records 8/8 Phase 1 checks, exact A artifacts, 21/21 and 3/3 manifests, zero Phase 1 native calls, 221-call plan, ABI and pointer-preflight checks.
- B primary candidate artifact: `16242892693`, `REA6.1B.2-E3.5-B-primary-candidate`, outer artifact 355,683 bytes, SHA-256 `d68fd9944314a0c6128727f15b28831c5d888aa3f387868e8cf89760332e55bf`.
- Inner `REA6.1B.2-E3.5-Candidate.zip`: 777,897 bytes, SHA-256 `61e957f57e07b468aa23a22fb6f42d1d4934d77552119ad245c554e7acfb1db8`.
- Phase 2B independent inspection artifact: `16243586202`, `REA6.1B.2-E3.5-B-downloaded-package-inspection`, 894 bytes, SHA-256 `f7eaf7ce31acfc680069d649fa7f56cb408e8208eca97ce16673dff0a404e4ee`. Its JSON payload SHA-256 is `199136bd4fb74a7ce245de1e619a53b13bc9a427453b54e237446d57a2758e38`.

### Phase 2A — exact A DLL execution

Phase 2A passed on the exact B head. It ran the exact downloaded A DLL bytes (`6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`, 73,216 bytes) without rebuilding or substituting the DLL. All 221 calls returned and passed: 44 B.2 calls, 162 projection calls, 15 boundary calls. Compiler regressions passed 93/93. All calls used fresh high-address allocations, disjoint pointer spans, immutable inputs, preserved guards and untouched tails.

The candidate records `native-call-progress.jsonl` events `before=221`, `returned=221`, `passed=221`; the native ledger has 221 passed rows. The split is exactly 44/162/15. Projection reconstruction records 81 named rows, 80 unique raw inputs, nine overlays, 54 success rows, 27 diagnostic rows and 267 success token records including EOF.

### Phase 2B — separate downloaded-package inspection

A separate Windows Server 2022 job downloaded the uploaded candidate artifact and independently inspected the downloaded ZIP. It passed 7/7 checks with zero failures:
1. exact B package digest and closed manifest;
2. downloaded DLL is byte-identical to A;
3. all 221 raw response files and ledger rows reconcile;
4. 44 normative B.2 calls match the reconstructed corpus digests;
5. 162 projection calls match reconstruction from original source/event corpora and overlays;
6. 15 transport/resource boundary calls pass;
7. pointer, source, guard and tail evidence passes.

The inspection report pins inner package SHA-256 `61e957f57e07b468aa23a22fb6f42d1d4934d77552119ad245c554e7acfb1db8`, size 777,897 bytes, 444 manifest payload rows, DLL SHA-256 `6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34`, and 438 unique non-null pointer allocations.

### Independent local artifact inspection

I downloaded the B candidate artifact and independently checked the nested ZIP bytes: CRC test passed; 445 entries total (444 manifest-listed payloads plus the manifest); zero duplicate paths; all 444 manifest path/size/SHA-256 entries matched; exactly 221 response files; 221 ledger rows; exactly 221 each of `before`, `returned`, and `passed` events; all 221 ledger rows were passed; lane split 44/162/15; 438 unique non-null pointer addresses; the exact A DLL hash/size matched; and the 93/93 Compiler result and 81-row reconstruction totals matched. The separate Phase 2B job also reported 7/7 independent checks and the full workflow's aggregate qualification-result job succeeded.

### Harness correction and disposition

The earlier suffix-canary alarm was a PowerShell argument-binding defect in the test harness, not demonstrated DLL output corruption. The empty positional byte-array argument had shifted the declared capacity, causing the suffix checker to begin at output offset 1. The downloaded failure snapshot showed the suffix bytes matched the actual response buffer beginning at byte 1. The corrected named-argument calls and explicit logical-capacity assertions are in B head `4ea09cc73bf0f5efb86a3b89558208ad82dce520`. The subsequent exact-head run passed all 221 calls and the separate package inspection.

**Final disposition: E3.5-B ACCEPT.** This accepts only the B primary lane. The overall E3.5 milestone remains `e3_5_accepted=false`; E3.5-C independent replay is now the sole next gate, and E3.5-D remains blocked until both B and C independently ACCEPT. No PR, merge, release or promotion has been performed.

## 8. B acceptance criteria

E3.5-B may be marked **ACCEPT** only when independently inspectable evidence establishes all of the following on one exact Engine workflow SHA and one exact A DLL identity:

1. exact prerequisite A run `48193609051` and both exact A artifact IDs (`16233160374`, `16232543309`) are verified;
2. A primary and independent-review jobs both succeeded on A head `9fe95537d17169ea5e219f801ec3c72f3d55ac57`;
3. A head is an ancestor of the exact B `GITHUB_SHA`; B head also descends from accepted E3.4 anchor `5eed994db4438884a4b8e33f05e2f1f0539fc526`;
4. the frozen production source, compiler, contracts and corpora retain all pinned blob identities at B head, with zero modifications between A head and B head;
5. A primary artifact and independent-review artifact outer digests, nested ZIP CRCs, closed manifests, payload sizes and hashes pass;
6. the independently reviewed A DLL SHA/size matches the downloaded A bytes;
7. Windows Server 2022 AMD64 build 20348 and 64-bit process are proven;
8. 22 normative vectors pass in both modes (44/44);
9. 81 cross-stage projection rows pass in both modes (162/162);
10. all 15 named transport/resource tests pass (15/15);
11. total required native calls are exactly 221/221, with every response byte independently compared;
12. all 81 rows are reconstructed from original source/event corpora and the nine accepted overlays; zero unexplained mismatches;
13. all calls preserve required pointer, source, sentinel and output-tail invariants;
14. Compiler regressions pass exactly 93/93;
15. exact DLL PE/import/export/unwind identity is carried forward from A and verified;
16. B candidate package is closed, hash-bound, CRC-checked and reproducible from its manifest;
17. report explicitly says `e3_5_accepted=false`, `e3_aggregate_accepted=false` and `e4_authorized=false`.

Any skipped invocation, unexplained mismatch, invalid pointer, source mutation, changed sentinel, partial status-0 response, incorrect status-1/2 header, capacity error, resource-boundary failure, compiler regression failure or evidence gap is REVISE/DEFER. Do not mark ACCEPT from a green workflow label alone.

## 9. Downstream boundary

E3.5-B acceptance qualifies only the primary native lane. It does not accept C, D, E3.5 overall, E3 aggregate, integrated B.2, E4, B.3–B.6, REA6.2 or final Engine integration.

C must download the immutable B candidate and replay all 221 calls against the same DLL bytes. D must reconcile the 221 B calls with the 221 C calls (442 total) with zero unexplained differences and independently validate the aggregate package. Only E3.5-D may set `e3_5_accepted=true`.

No PR, merge, release, default-branch promotion, Compiler promotion, external toolchain, SDK, wrapper DLL or third-party runtime dependency is authorized.
