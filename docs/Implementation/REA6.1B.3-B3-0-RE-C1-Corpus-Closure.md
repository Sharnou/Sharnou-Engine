# B3-0-RE-C1 — Canonical B3RE exact-byte corpus closure

**Disposition: C1 corpus output produced and author-validated; proposed corpus remains pending separate C2 review.**  
**Branch:** `rea6-1b3-b3-0-reverse-engineering-20261211`  
**Parent:** issue #58. **C1:** issue #66. **Next:** issue #67.

## 1. Immutable source basis

The corpus is derived from the fresh reverse-engineering report, its exact per-case request/response bytes and its deterministic recipes. Its normative decisions are checked against the current SHNP1/SHP1 contract.

- RE source: `docs/Implementation/REA6.1B.3-B3-0-Independent-Reverse-Engineering.md` — Git blob `ccb4fdbb2784b454181030cecd273ce1517fb647`.
- Normative contract: `docs/Implementation/REA6.1B.3-B3-0-Backward-Compatible-SHNP1-Interface.md` — Git blob `7972de0171636e0005e804b18798b8dd161619b2`.
- Existing tagged 69-case core: `tests/rea6-1b2/b3/REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json` — Git blob `d7acb4612ddb0e4010166645896173a1767cbf05`.
- E4-C Engine SHA: `2d96f2525d7d57cb4ba0a141af34af666472c701`; compiler pin: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Accepted source blob/SHA-256: `4f7fa39c7ee53861134f3150905aad449a46acf5` / `9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed`.
- Accepted DLL SHA-256: `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`.

The withdrawn supplement/Register JSON and its verifier are not used. No production source or B3-A implementation was changed.

## 2. Materialized output

- Canonical machine-readable candidate corpus: `tests/rea6-1b2/b3/REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json`.
- Reconstruction/verification script: `tests/rea6-1b2/b3/Verify-B3RE-Corpus.ps1` (Windows PowerShell 5.1 and built-in .NET SHA-256; no external package).
- Author-run validation report: `tests/rea6-1b2/b3/REA6.1B.3-B3RE-Corpus-Validation-Report.json`.
- Hash manifest: `tests/rea6-1b2/b3/B3RE-SHA256SUMS.txt`.

Each of the 28 case records includes exact outer request bytes or a deterministic byte-generation recipe, exact expected SHP1 response bytes, output capacity, input/output lengths, SHA-256 values, expected result code, diagnostic tuple, payload/required lengths and construction provenance. The two large boundary cases are represented as a precise concatenation of a 65-byte header with its exact `RequestBytes` value and a fixed count of zero bytes. No terminator, newline or implicit padding is added.

## 3. Reproduction

Run from the repository root on Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\rea6-1b2\b3\Verify-B3RE-Corpus.ps1
```

To emit the reconstructed request/response binary files:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\rea6-1b2\b3\Verify-B3RE-Corpus.ps1 -OutputDirectory .\B3RE-Reconstructed
```

The script recomputes SHA-256 from reconstructed bytes; verifies outer length and body `RequestBytes`; classifies the structural request layout; decodes all SHP1 fields; verifies payload and output-capacity lengths; enforces all 28 IDs; and compares candidate IDs against the 69-case core. It does not load or call the native DLL.

## 4. Author-run validation result

- 28/28 request byte lengths and SHA-256: PASS.
- 28/28 expected response byte lengths and SHA-256: PASS.
- 28/28 body `RequestBytes` and outer-count correspondence: PASS.
- 28/28 structural request classifications: PASS.
- 28/28 SHP1 header/result/diagnostic/payload/required-byte field checks: PASS.
- 28 unique B3RE IDs; zero duplicate IDs and zero overlap with the 69 core IDs.

| Request layout class | Cases |
|---|---:|
| `INVALID_REQUEST` | 14 |
| `VALID_CANONICAL` | 13 |
| `RESOURCE_LIMIT` | 1 |

This is fixture-identity, byte-layout and response-encoding validation. It does not execute SHNP1 in a native DLL and does not prove candidate results were observed from E4-C.

## 5. B3RE-026 resolution

B3RE-026 is retained as a candidate rather than deferred. The current normative interface already specifies the disputed behavior: §4 requires a non-empty message after the initial SP/HT separator run; §5 item 3 defines the `#error message...` form; and §5 item 6 states that malformed `#error` syntax, including an empty message, is `SHN_PP_CONDITIONAL_STRUCTURE` in both active and inactive branches. No normative contract change or byte mutation is required. C2 must independently verify that this rule governs the candidate.

The related leading-zero boundary cases also match §5 item 7, which permits decimal spelling `[0-9]+` and therefore includes leading zeroes.

## 6. Population and remaining gate

The current proposal contains the 69 existing tagged core records plus 28 B3RE candidates: 97 proposed review records. This is not a frozen or accepted 97-case population. Every B3RE record is marked `freeze_eligible=false` and `CANDIDATE_RETAINED_PENDING_C2`.

**C1 closes corpus construction and byte/hash/layout closure only. B3-0-RE-C remains DEFER pending C2.** The sole next milestone is issue #67, a separate review of E4-C pins, all 69 core cases, all 28 B3RE candidates and normative semantics. No B3-A source, compiler invocation, native DLL call, workflow dispatch, PR or merge was started.

## 7. Exact C1 artifact identities and execution limits

| Artifact | SHA-256 |
|---|---|
| Canonical 28-case corpus | `e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470` |
| Validation report | `c243f37c98c6cb922602bd5bf23d8a6ddd0c9ea9263f0c32f79f14d13a80d3fc` |
| PowerShell reconstruction verifier | `823e6a767bbb17b7c64e894ece8cc5f34b593e23c36ad81f18fe2e3dddccb719` |

The authoring environment did not provide Windows PowerShell, so the committed `.ps1` verifier has **not** been executed here. The 28/28 fixture checks recorded in the report were performed by reconstructing request/response byte arrays in the authoring environment, recomputing SHA-256 using a self-tested SHA-256 implementation, and independently decoding/validating the SHNP1 and SHP1 wire fields. The Windows PowerShell verifier is included to make a separate replay possible; C2 must not treat its mere presence as evidence that it was run.

Neither the author-run validation nor the PowerShell script establishes native SHNP1 behavior. The C1 deliverable is exact-byte candidate materialization and integrity/structure validation only.
## 8. Replay from committed verifier source

- Portable ECMAScript verifier: `tests/rea6-1b2/b3/Verify-B3RE-Corpus.js`.
- Verifier Git blob: `7e4a1728bccf99df1088040c0318c335ce48896b`.
- Verifier SHA-256: `12414031118f9009abfdc30d5e492e02580166cc783a3df1b9645cc971d18aa7`.
- Executed verifier source: fetched from the committed branch file, then run directly against the committed canonical corpus and existing 69-case core in an isolated JavaScript runtime.
- Replay result: 28/28 request hashes/lengths PASS; 28/28 response hashes/lengths PASS; 28/28 body `RequestBytes` and request-layout checks PASS; 28/28 SHP1 fields/payload/capacity checks PASS; 69 core IDs, 28 B3RE IDs, zero overlaps.
- SHA-256 implementation test vector `abc`: PASS.

The PowerShell 5.1 verifier remains an additional Windows replay route and was not executed in this environment. The portable ECMAScript verifier execution above is the committed-source replay used for the C1 author-side reproducibility check. C2 must still use a separate review process and independently determine the semantic correctness of the expected results; the committed verifier does not establish native runtime behavior.

## 9. C1 provenance correction and revalidation

A follow-up exact-artifact reconciliation found two documentation/provenance defects, both corrected without changing any request or expected-response fixture bytes:

1. The previous closure table recorded a validation-report SHA-256 that did not match the committed report. The closure and manifest now use the recomputed report digest `c243f37c98c6cb922602bd5bf23d8a6ddd0c9ea9263f0c32f79f14d13a80d3fc`.
2. The corpus provenance held a 39-character compiler pin (`915ca1cfd9b6bd2644744a6964db5319ebf4e67`), not a valid full Git commit SHA. The accepted E4-C Final-Decision and primary/independent reports consistently record `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; this 40-character commit resolves in `Sharnou/Sharnou-Compiler`. The corpus metadata now records the correct pin. Request/response fixture bytes and all 28 per-case request/response hashes are unchanged.

The committed portable verifier was replayed against the corrected corpus and unchanged 69-case core: 69 core IDs; 28 unique B3RE IDs; zero overlap; all 28 request hashes/lengths; all 28 response hashes/lengths; all request-layout and SHP1-field/capacity checks; SHA-256 known-answer test PASS. This is C1 corpus-integrity evidence only. It does not satisfy C2 process separation or semantic adjudication.

Corrected corpus SHA-256: `e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470`. Corrected validation report SHA-256: `c243f37c98c6cb922602bd5bf23d8a6ddd0c9ea9263f0c32f79f14d13a80d3fc`. Corrected compiler pin: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
