# Sharnou Engine — Implementation Truth Register

**Audit date:** 2026-12-12  
**Inspected Engine `main` baseline:** `4102ae293b1e9fa2c44e271c3f3b4f425603e924`  
**Purpose:** distinguish product requirements, source candidates, isolated test binaries and independently reviewed product behavior.

## 1. Source identity and build compatibility

| Item | Exact identity | What it establishes |
|---|---|---|
| Engine product source | `src/SharnouEngine.cpp`, blob `41eed35c2f676d9e65d2b7184718728264ea1243` | A C++23 Engine implementation candidate exists |
| Engine self-test | `src/RuntimeSelfTest.cpp`, blob `72e1618ebcfde50a2e5f0559c0ddc6c953565cca` | A C++ self-test source candidate exists; it is not product runtime evidence |
| Engine build script | `toolchain/build-sharnou-engine.ps1`, blob `506b9595b817e90e5ba48b12d05fcd3d90451547` | Expects `sharnou-cxx.exe` / `sharnoucc.exe` and a C++-style CLI |
| Toolchain contract | `toolchain/sharnou-toolchain.contract.json`, blob `2fff6bb8420991a87e7a0797580d362df9b3c2d7` | Declares a fail-closed self-contained compiler requirement; it does not implement that compiler |
| Windows CI policy workflow | `.github/workflows/windows-build.yml`, blob `91e7618babff8269b8f541908761dffc68e87344` | Runs policy/file-presence checks; it only runs a self-test if a pre-existing runtime binary is found, and the current optional test injects IDE-session environment variables |
| Runtime architecture document | `docs/RUNTIME_ARCHITECTURE.md`, blob `0cd72630ac0f7f67f6daa4d8f8c395020e8c1676` | Previous wording contained an AVIF-only 3D texture contradiction and unqualified “runtime layers present” statements |
| Compiler pin used by native probes | `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` | Pinned Stage0 Sharnou-language bootstrap, not a C++ compiler |
| Pinned Stage0 file | `Stage0/SharnouCompiler.ps1`, blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469` | Accepts `-Source`, `-Output`, `-OutputKind`; emits AMD64 PE32+ from Sharnou source |
| Asset policy source | `src/asset/AssetFormatPolicy.hpp`, blob `a1658e7614c843c747d2848bf8cccca0b5f6fa3a` | Current classifier treats glTF/GLB and KTX2 source containers as runtime assets; this conflicts with owner-approved DEC-001/DEC-002 and is not yet corrected or runtime-qualified |
| Revised asset contract candidate | `toolchain/sharnou-toolchain.contract.json`, blob `a6c266c0a9de89970a0fd4cc94d4dc12e458c0a0` | Candidate schema v3 expresses source containers, cooked runtime representations and separate GPU upload stages; no consumer/runtime qualification yet |

**Build conclusion:** the current Engine translation unit and the pinned Stage0 compiler are source-language/CLI incompatible. Do not add an arbitrary executable at the expected compiler path, relabel C++ as Sharnou source, or use a third-party compiler. The product build remains blocked by #83/#88/#89; #76 cannot accept until the actual Engine executable exists and its output is inspected.

## 2. CI workflow boundary

The audited `main` workflow was not an Engine build pipeline. Its required job ran `tools/sharnou-policy.ps1` and checked that branding, texture-policy, toolchain and IDE-integration files existed. Its optional runtime step searched three paths for an already-existing `SharnouEngine.exe`; when none existed, it performed no compile or runtime test. When a candidate was found, the baseline workflow injected IDE-session variables and included an IDE-nested runtime path. This PR removes those IDE-only environment variables and the IDE-nested executable candidate, and labels the KTX2/AVIF policy accurately. The workflow still only runs a self-test on a pre-existing Engine binary; it is not a build or clean-host standalone qualification. A green policy run proves policy-script and contract-file checks only.

## 3. Bounded native probe evidence

The following evidence was downloaded from the Actions artifacts associated with open PR branches. The artifact ZIPs were inspected locally for CRC integrity, safe manifest paths, exact file-set closure, file byte counts and SHA-256. The primary/independent workflows also report a Windows second-lane PE inspection and re-execution. This is evidence for those test fixtures only.

### B2 — fixed Stage0 host-service probe (PR #137)

- Engine test head: `cef47b0d778e4f94b96b324f00b8bca093c6e8e8`
- Workflow: [48900417355](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48900417355)
- Compiler pin: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`
- Emitted test executable: `NativeHostProbe.exe`, 10,752 bytes, SHA-256 `030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf`
- PE identity: AMD64, PE32+, six sections, eight import descriptors, 25 named imports from D3D11, DXGI, KERNEL32 and USER32; exception directory 12 bytes; delay-import and CLR directories zero.
- Reported runtime: exit code 0; bounded file fixture exists/size/read checks, hidden-window probe, thread/mutex probe and three D3D11 solid-clear frames.
- Adapter mode: not observed (hardware versus WARP is not distinguished).
- Geometry draw: false.

Downloaded artifact package identities:
- Primary (artifact 16584075204): 12,867 bytes; SHA-256 `8fe71de9e4031a37363e04590847b234c577b99b9eb1eb5aa24b98d791ebe3a5`.
- Independent report (16584555232): 1,511 bytes; SHA-256 `50ed8ebbcff67b2726c4e512e4742c195caa4d5afb79ca99d00f822f51c13d28`.
- Final reconciliation (16584045316): 1,588 bytes; SHA-256 `070ebc930e7ff43c54792f33c2fe2734b401774ce908c0cb6b99afca387b3ba3`.

Independent replay is scoped to the same bounded fixture and hosted Windows runner. The file test used a five-byte process-working-directory fixture; it does not establish selected-root isolation, path traversal resistance, symlink/reparse-point defense or permission revocation.

### B3 — remaining fixed Stage0 built-ins (PR #138)

- Engine test head: `5d29f2cfefe80a6559f39de45aadea7563a56054`
- Workflow: [48902368857](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48902368857)
- Compiler pin: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`
- DLL: `Stage0BuiltinProbe.dll`, 11,264 bytes, SHA-256 `53cca43e4dfb7c43023cc60c60f2b325586cdf48f9202461c3719b40ac62d7da`; AMD64 PE32+, seven sections, 25 named exports, no normal imports, exception directory 300 bytes.
- EXE: `Stage0ExeBuiltinProbe.exe`, 6,144 bytes, SHA-256 `f8270ac52292fffa95f8372245491879b14a863f34c08448d3c254279d2db03c`; AMD64 PE32+, six sections, four imported DLLs and 25 named imports; exception directory 12 bytes.
- Runtime corpus: 30/30 primary assertions; independent downloaded DLL/EXE inspection and replay; exact-head and binary hash reconciliation passed.
- Covered: String byte length/null/equality, bounded string-backed span reads, writes only to host-allocated writable buffers, 4,096-byte scratch-memory limit, logging and a one-message pump result of 0.
- The pump result 0 means this fixture observed no queued message; it does not prove interactive message delivery, quit propagation, callback dispatch or a persistent event loop.

Downloaded artifact package identities:
- Primary (artifact 16584978338): 30,028 bytes; SHA-256 `75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460`.
- Independent report (16584392474): 1,701 bytes; SHA-256 `0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa`.
- Final reconciliation (16583098684): 988 bytes; SHA-256 `9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3`.

B3 does not prove general pointer allocation, arbitrary memory access, external signatures, a general slice ABI, function pointers/callbacks, general COM, a product sandbox, or a product build.

## 4. Capability and feature matrix

| Area | Status | Evidence boundary |
|---|---|---|
| SharnouEngine.exe product build | `DEFERRED_OR_UNKNOWN` | No compatible native Engine build output is established; #83/#88/#89/#76 |
| Stage0 solid-clear executable | `INDEPENDENTLY_QUALIFIED` within #87 bounded static PE/import scope | No geometry, shader or hardware identity |
| B2 Stage0 host-service test | `INDEPENDENTLY_QUALIFIED` within its named fixture scope | Probe only; no product sandbox or full runtime |
| B3 fixed-intrinsic corpus | `INDEPENDENTLY_QUALIFIED` within its named 30-vector scope | Probe only; not general FFI or product capability |
| General FFI, arbitrary pointers, aggregates, callbacks and general COM | `DEFERRED_OR_UNKNOWN` / unsupported in the inspected pinned Stage0 surface | #88 requires a complete independent capability inventory |
| C++ renderer/runtime headers | `SOURCE_PRESENT_NOT_BUILT` | No product build/reachability proof |
| glTF/GLB, KTX2/Basis and AVIF production pipeline | `SOURCE_PRESENT_NOT_BUILT` or `DEFERRED_OR_UNKNOWN` by individual stage | Bootstrap validation is not full decode/transcode/GPU qualification; #129 and #72 |
| Direct Engine project workspace and checkpointing | `SPECIFIED_ONLY` | #101 |
| Capability sandbox and audit actions | `SPECIFIED_ONLY` | #102 |
| Native test runner and evidence browser | `SPECIFIED_ONLY` | #130 |
| Local model inference | `NOT_IMPLEMENTED` in this inspected product baseline | #104 blocked by native execution/dependency/security |
| Clean-host offline package | `SPECIFIED_ONLY` / blocked | #95 and #96 |
| Honour War end-to-end creator slice | `SPECIFIED_ONLY` / blocked | #117 |

## 5. Known documentation and contract corrections

1. Remove the incorrect AVIF-only 3D texture wording. glTF/GLB holds scene structure; KTX2 is the 3D texture container; AVIF is for approved raster/2D visuals.
2. Make `SharnouEngine.exe` the intended direct developer entry point and Sharnou-IDE an optional client. PR #136 is the existing candidate for the README/integration metadata correction; it is not merged in the audited baseline.
3. Replace any claim that C++ source modules are “runtime layers now present” with precise source/build/runtime status.
4. Keep all product binary dependency statements pending the actual final executable's import table and loaded-module observations.
5. Do not call source code, test fixtures, artifact hashes or policy workflows a shipped Engine capability.

## 6. Next non-duplicative gates

- **#88 A2:** complete the pinned compiler FFI/ABI source inventory and independent source-path review. This is the prerequisite to deciding what compiler/ABI work is actually needed; do not pre-generate a speculative generic-FFI milestone before the inventory is accepted.
- **#119:** reconcile the Engine/IDE/game authority and publish the truth register across the governed repositories. PRs #133 and #136 are existing candidates; do not fork duplicate copies of that work.
- **#131:** replace the missing referenced visual fixture with a verified recovered artifact or a new versioned contract. C1/C2 must consume one shared fixture.
- **#95:** finish the dependency closure / zero-setup source contract; final package acceptance remains dependent on a real product binary.
- **#101 and #102:** continue the workspace/checkpoint and least-privilege capability contracts independently; native enforcement remains gated by the accepted Sharnou execution route.

#89 is blocked until #87 and #88 satisfy its dependencies. #76 is blocked until the actual Engine source/build contract is compatible. #96 and #117 are downstream. Use only ACCEPT / REVISE / DEFER / EXCLUDE and require the exact requested output and independent evidence before changing any milestone state.


## 6. Owner-approved source/cooked asset boundary — implementation drift

DEC-001–DEC-003 now define:
- glTF/GLB: accepted source/interchange/bootstrap geometry inputs; cook to versioned Sharnou-native geometry;
- KTX2: canonical 3D texture input/cook container; Engine validation/transcode/resource/GPU upload are separate stages;
- AVIF: raster/2D/UI only;
- FBX/OBJ: conditional only after a Sharnou-owned importer is registered and independently qualified; no importer is currently established.

The inspected `AssetFormatPolicy.hpp` still exposes `Scene3D` and `Texture3D` roles and `isRuntimeAsset()` admits glTF/GLB/KTX2 directly. `RuntimeAssetIntake.hpp` is a constrained bootstrap glTF reader that also records a KTX2 URI. This is a confirmed implementation-policy mismatch. Do not report the C++ implementation as reconciled merely because the normative documents have changed.

The implementation correction must:
1. Introduce explicit source-input versus cooked-runtime roles and typed asset states.
2. Ensure source containers cannot be marked Resident/RuntimeReady before a verified cook receipt and cooked-package load succeed.
3. Keep geometry intake (#129) and KTX2 transcode/upload (#72) independently gated.
4. Preserve original inputs, hash-bound cook receipts and fail-closed unknown required content.
5. Be built/tested on an accepted Sharnou compiler/build route; the current C++ build mismatch prevents a credible product-runtime PASS today.

