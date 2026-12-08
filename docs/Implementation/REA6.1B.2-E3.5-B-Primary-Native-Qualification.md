# REA6.1B.2-E3.5-B — Primary Exact-Head Native Qualification

**Disposition:** SPECIFICATION GENERATED; BLOCKED PENDING E3.5-A ACCEPT; NOT EXECUTED.  
**Parent milestone:** REA6.1B.2-E3.5 — Production Token Serialization and SHL1 Response Integration.  
**Parent issue:** [#29](https://github.com/Sharnou/Sharnou-Engine/issues/29).  
**Prerequisite:** E3.5-A ACCEPT, including independent inspection of its downloaded compile-evidence artifact.  
**Accepted E3.4 implementation anchor:** `5eed994db4438884a4b8e33f05e2f1f0539fc526`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

## 1. Purpose and gate ordering

E3.5-B is the primary Windows Server 2022 AMD64 runtime qualification for the production response DLL produced and PE-qualified by E3.5-A.

B must test the **actual A-qualified DLL bytes**, not a host-side simulation, event fixture, substitute implementation or unverified rebuild. B is a primary lane only: it cannot accept E3.5 overall, cannot replace independent C replay and cannot set E3.5 aggregate acceptance.

B remains blocked until an exact E3.5-A run has passed and its downloaded artifact has been independently revalidated. The earlier Compiler pointer-null capability blocker is now resolved by the separately accepted Compiler qualification, but this does not waive E3.5-A. The A run ID and exact Engine `head_sha` are mandatory B inputs. B must fail closed if the artifact/run/head/DLL identity cannot be established.

## 2. Frozen inputs and run identity

| Input | Frozen identity |
|---|---|
| E3.4 accepted implementation anchor | `5eed994db4438884a4b8e33f05e2f1f0539fc526` |
| Accepted Compiler | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| E3.5 specification | `9ed57029fff2887046516d862bb0452d6d88f526` |
| E3.5 qualification matrix | `0d384fe5ebea5640a11637592d0056052b3bbe7a` |
| E3.5 derived 81-row response corpus | `df8936c9ac6c9cff0d479753247c07bc4154202c` |
| B.2 lexer specification | `9dda2201278926827ca2eb70adc452b47baa0b13` |
| B.2 token contract | `f337576204d06726cddb3a6cef5f7a3b48c770b2` |
| B.2 normative 22-vector corpus | `02a0ee8daa291e560890ebfb3e25865205bb5bec` |
| E1 response-envelope specification | `4ade25b5eb85c73da2054852eb9e110bdb67b305` |
| E1 response-envelope JSON | `757bcec391ad4409bad00b2b11bb3bd1aec3bc92` |

The B workflow must:
- run on Windows Server 2022 AMD64 (build 20348) in a 64-bit process;
- check out the exact Engine workflow SHA and verify the E3.4 anchor ancestry;
- check out the exact pinned Compiler commit and verify `sh_string_is_null` source blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`;
- require the explicitly supplied E3.5-A workflow run ID;
- fetch that exact A run's artifact by run ID and fixed artifact name `REA6.1B.2-E3.5-A-compile-evidence`;
- verify that the A run succeeded, its source `head_sha` equals the B workflow `GITHUB_SHA`, and its Engine repository/branch identity matches;
- verify every A artifact manifest row, byte size and SHA-256, then extract the actual DLL;
- verify the downloaded DLL SHA-256 equals the A report and the actual PE/export/import/unwind evidence;
- invoke that downloaded DLL without rebuilding or replacing it. The tested E3.5-A source must apply `sh_string_is_null` to both String pointers before capacity validation; the builtin's nullness is based on pointer value only, never on byte length.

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

## 8. B acceptance criteria

E3.5-B may be marked **ACCEPT** only when independently inspectable evidence establishes all of the following on one exact Engine workflow SHA and one exact A DLL identity:

1. exact prerequisite A run and both A artifact IDs are verified;
2. A primary and independent-review jobs both succeeded;
3. A `head_sha` equals B `GITHUB_SHA`;
4. A primary artifact and independent-review artifact manifests and payload hashes/sizes pass;
5. the independently reviewed A DLL SHA/size matches the downloaded A bytes;
6. Windows Server 2022 AMD64 build 20348 and 64-bit process are proven;
7. 22 normative vectors pass in both modes (44/44);
8. 81 cross-stage projection rows pass in both modes (162/162);
9. all 15 named transport/resource tests pass (15/15);
10. total required native calls are exactly 221/221, with every response byte independently compared;
11. all 81 rows are reconstructed from original source/event corpora and the nine accepted overlays; zero unexplained mismatches;
12. all calls preserve required pointer, source, sentinel and output-tail invariants;
13. Compiler regressions pass exactly 93/93;
14. exact DLL PE/import/export/unwind identity is carried forward from A and verified;
15. B candidate package is closed, hash-bound, CRC-checked and reproducible from its manifest;
16. report explicitly says `e3_5_accepted=false`, `e3_aggregate_accepted=false` and `e4_authorized=false`.

Any skipped invocation, unexplained mismatch, invalid pointer, source mutation, changed sentinel, partial status-0 response, incorrect status-1/2 header, capacity error, resource-boundary failure, compiler regression failure or evidence gap is REVISE/DEFER. Do not mark ACCEPT from a green workflow label alone.

## 9. Downstream boundary

E3.5-B acceptance qualifies only the primary native lane. It does not accept C, D, E3.5 overall, E3 aggregate, integrated B.2, E4, B.3–B.6, REA6.2 or final Engine integration.

C must download the immutable B candidate and replay all 221 calls against the same DLL bytes. D must reconcile the 221 B calls with the 221 C calls (442 total) with zero unexplained differences and independently validate the aggregate package. Only E3.5-D may set `e3_5_accepted=true`.

No PR, merge, release, default-branch promotion, Compiler promotion, external toolchain, SDK, wrapper DLL or third-party runtime dependency is authorized.
