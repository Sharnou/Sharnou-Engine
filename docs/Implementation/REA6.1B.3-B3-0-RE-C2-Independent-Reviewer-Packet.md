# B3-0-RE-C2 — Independent Reviewer Execution Packet

**Status:** C2 is the sole next milestone; this packet is an execution aid only. It is not a C2 review, does not contain reviewer dispositions, and does not qualify B3-0.

## 1. Required output

Conduct a genuinely separate review of the exact E4-C product, the 69 tagged core cases, the 28 proposed B3RE candidates, and the normative SHNP1/SHP1 contract. The reviewer must reconstruct requests and expected responses independently, recompute byte lengths and SHA-256 values, verify PE/runtime boundaries, and assign every record exactly one outcome:

- `ACCEPT`
- `REVISE`
- `DEFER`
- `EXCLUDE`

The 97 records are a proposed review population, not a frozen B3-0 acceptance population. No candidate becomes frozen merely because it appears in this packet.

## 2. Immutable E4-C baseline to independently verify

| Item | Exact identity |
|---|---|
| Engine source commit | `2d96f2525d7d57cb4ba0a141af34af666472c701` |
| Compiler commit | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` |
| Compiler commit URL | https://github.com/Sharnou/Sharnou-Compiler/commit/915ca1cfd9b6bd2644744a6964cdb5319ebf4e67 |
| E4-C workflow run | `48578931379` |
| E4-C Actions artifact ID | `16421122136` |
| Downloaded artifact bytes | `2,214,417` |
| Downloaded artifact SHA-256 | `321fe1f42e7e44c950e7f37890a8ab7587a2a2cd4eaf33a2706476d221429f6f` |
| Final acceptance ZIP SHA-256 | `e45726640fd3358c4741f22a5fdcfccec8036609bac3f0196f91ce489a106af9` |
| Source file Git blob | `4f7fa39c7ee53861134f3150905aad449a46acf5` |
| Source SHA-256 | `9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed` |
| Product DLL | `Sharnou.dll`, 73,216 bytes |
| DLL SHA-256 | `00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f` |

The downloaded E4-C package contains a nine-entry inner evidence manifest. Author-side intake verified all nine listed file lengths and hashes. This is a starting reference only: C2 must independently download/re-hash the artifact and validate the manifest rather than relying on this statement.

Author-side direct PE parsing of the downloaded DLL observed AMD64 PE32+, one named export `Lexer`, zero normal/delay/bound imports, zero Import/IAT/TLS/CLR directories, a 512-byte all-zero `.idata` section, and 13 runtime-function entries. C2 must independently parse the actual DLL bytes and inspect the export and unwind tables. The accepted DLL is the B.2 lexer product; it does not implement SHNP1/SHP1.

## 3. Source records

| Record set | Path | Identity |
|---|---|---|
| 69 tagged core cases | `tests/rea6-1b2/b3/REA6.1B.3-B3-0-SHNP1-Exact-Byte-Oracle.json` | 114,537 bytes; SHA-256 `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c`; Git blob `d7acb4612ddb0e4010166645896173a1767cbf05` |
| 28 exact-byte candidates | `tests/rea6-1b2/b3/REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json` | SHA-256 `e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470` |
| Normative contract | `docs/Implementation/REA6.1B.3-B3-0-Backward-Compatible-SHNP1-Interface.md` | Git blob `7972de0171636e0005e804b18798b8dd161619b2` |
| RE source report | `docs/Implementation/REA6.1B.3-B3-0-Independent-Reverse-Engineering.md` | Git blob `ccb4fdbb2784b454181030cecd273ce1517fb647` |
| Existing C1 portable verifier | `tests/rea6-1b2/b3/Verify-B3RE-Corpus.js` | SHA-256 `12414031118f9009abfdc30d5e492e02580166cc783a3df1b9645cc971d18aa7` |

The exact 69-case oracle file was re-fetched and its SHA-256 was recomputed from the 114,537 UTF-8 bytes: `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c`. The older `973a6937b35ef473c53f2989fa04c5683077e9bf5d179371456868b87b08a0d9` value previously stated in issue #59 does not match this file and must not be used. C1 has already corrected its corpus provenance to the full 40-character compiler commit above. Its portable verifier has been replayed against the corrected corpus: 69 core IDs, 28 candidate IDs, zero overlap, 28/28 request and response hash/length checks, request-layout checks, and SHP1 field/capacity checks PASS. This only re-establishes C1 fixture integrity. **Do not reuse the C1 verifier's PASS status as independent semantic evidence or as a substitute for C2 reconstruction.**

### Existing prior 69-case reconstruction — NOT C2 evidence

A previously committed diagnostic reconstruction exists and must not be mistaken for the requested separate C2 review:

| Item | Identity |
|---|---|
| Reconstruction source | `tests/rea6-1b2/b3/independent_review.py` |
| Source bytes / SHA-256 | 24,747 / `09654a5918e4e1de7aa4ae8394d1b88746a77155561257d42d5efd09a3597c92` |
| Source Git blob | `24d46c88ea1a9aed3cfa4ffb7d22262016dd6229` |
| Reconstruction output | `tests/rea6-1b2/b3/Independent-Review-Reconstruction.json` |
| Output bytes / SHA-256 | 49,999 / `1b4488e0fdb015bc4225c5916c9780026ced748a7931baaf34267b31a0f8092b` |
| Output Git blob | `eb67ee92e3aed8b0336ba8f895f4bccc168985bd` |
| Reported result | 69 core vectors: 69 PASS / 0 FAIL |
| Input oracle SHA-256 | `73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c` |

The output itself records `external_reviewer=false`, `native_execution=false`, and states that it ran in the assistant-controlled container. It covers the 69-vector core only; it does not adjudicate the 28 B3RE candidates, independently download/inspect E4-C, or provide the required 97 per-record C2 dispositions. Treat it as prior diagnostic reconstruction only. The separate reviewer must independently reconstruct the core again and must not copy its PASS status, outputs, or conclusions as C2 evidence.

## 4. Required independent review procedure

1. Fetch the exact Engine source commit, Compiler commit, and E4-C Actions artifact by immutable identifiers. Independently validate the source blob/SHA, compiler SHA, outer artifact SHA, inner archive SHA, package manifest, DLL SHA, and PE32+ structure.
2. Independently derive the request/response contract from the normative interface. Record validation phase ordering, diagnostic domains, offsets, lengths, arithmetic bounds, and capacity behavior.
3. Reconstruct all 69 core vectors and all 28 B3RE requests from their source descriptions and byte-construction recipes. Do not copy claimed hashes or rely exclusively on the C1 verifier's generated result.
4. Recompute every request and expected-response SHA-256 and byte length. Decode all SHNP1 and SHP1 fields, check offset/range/cursor arithmetic and canonical packing, and identify any mismatch.
5. Independently adjudicate expected semantic results, including precedence cases and the disputed B3RE-026 empty-message `#error` rule. Verify the leading-zero decimal cases against the actual normative grammar.
6. Assign one disposition to each of the 97 records, with a case-specific reason, exact source/contract references, reconstructed hashes, and an explicit distinction between protocol-derived expectations and actual E4-C runtime observations.
7. Produce the independent reconstruction source and exact commands, runtime/platform details, raw stdout/stderr, input/output manifest, discrepancy ledger, and a reviewer result package whose hashes are independently reproducible.

## 5. Mandatory distinction: protocol expectation vs product observation

The accepted E4-C DLL has the B.2 `Lexer` export only. It does not contain a SHNP1 dispatcher, SHP1 response encoder, or preprocessor implementation. Thus:
- B.2 facts may be reported as actual E4-C observations only where backed by the downloaded DLL and E4-C runtime evidence.
- SHNP1/SHP1 results are candidate protocol expectations until B3-A is implemented and qualified.
- Never describe a protocol-derived expected response as a result recovered from E4-C native execution.

## 6. Process-separation and acceptance rules

The C2 review must run in a fresh reviewer workspace/process outside the C1 authoring/replay environment. A same-assistant re-run or another report generated in the same authoring environment does not satisfy C2. Preserve evidence of the fresh process and inputs without demanding personal identity disclosure, a signature, or personal attestation.

C2 is ACCEPT only when every one of the 97 records has a documented disposition, the exact E4-C pins are independently verified, all byte/hash/field reconstructions are reproducible, semantic discrepancies are resolved or explicitly DEFERred, and no SHNP1 behavior is falsely attributed to E4-C.

## 7. Hard stops

No B3-A source implementation, compiler invocation, native DLL call, workflow dispatch, PR, merge, or promotion before C2 qualifies, RE-C (#58) is accepted, and the B3-0 aggregate (#59) is independently ACCEPTed. B3-A remains blocked.

## 8. Author-side artifact intake record

The static archive-manifest and PE parse from the C2 preparation stage are recorded at `tests/rea6-1b2/b3/REA6.1B.3-B3-0-RE-C2-Author-Side-Artifact-Intake.json` (Git blob `a8dfdc53c0d408806ccefee13993dfedd4dc1ccd`). It is explicitly marked author-side / non-independent / not C2 acceptance. The separate reviewer must reproduce the actual artifact parse rather than cite this intake as their own work.

## 9. Empty adjudication worksheet

Use `tests/rea6-1b2/b3/REA6.1B.3-B3-0-RE-C2-Case-Adjudication-Worksheet.json`. It contains all 97 source records with all reviewer decisions unset. It is a blank worksheet, not evidence of review or an implied ACCEPT.
