# GFX-0.1B-A2R — Second-Method Reproduction Record

**Record type:** supplementary technical re-audit; not an independent reviewer attestation.  
**Disposition:** technical findings reproduced within the limits below; **#140 remains DEFERRED** because this record is not authored by a separate reviewer.  
**Parent gate:** #140.  
**Inventory candidate reviewed:** PR #132, head 3eef1ae4b835f78510bf23fc973e2203266d59b5.  
**Pinned compiler:** 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.  
**Pinned Stage0 blob:** 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469.

## 1. Review boundary

This record independently re-derives technical facts from the pinned source and downloaded artifacts using a second local analysis path. It does not copy the primary inventory's tables as the source of truth: source files were fetched at their stated commit, fixture hashes were rechecked against the GitHub blobs, evidence archives were downloaded/examined as bytes, archive/file hashes were recomputed, and a separate PE parser re-read headers, sections, import/export directories and exception-directory entries.

It is not a separate human or organizational reviewer. It therefore cannot satisfy the specific independent-reviewer acceptance condition in #140, cannot approve #88, and must not be presented as a sign-off.

## 2. Exact source identities reproduced

| Input | Exact identity |
|---|---|
| Engine inspection commit | 4102ae293b1e9fa2c44e271c3f3b4f425603e924 |
| Engine translation unit src/SharnouEngine.cpp | Git blob 41eed35c2f676d9e65d2b7184718728264ea1243 |
| Engine build script toolchain/build-sharnou-engine.ps1 | Git blob 506b9595b817e90e5ba48b12d05fcd3d90451547 |
| Engine toolchain contract | Git blob 2fff6bb8420991a87e7a0797580d362df9b3c2d7 |
| Compiler commit | 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67 |
| Compiler README.md | Git blob cb43aaddc6a11438e74e8bd93deca5118f38e215 |
| Stage0/SharnouCompiler.ps1 | Git blob 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469 |
| Consolidated inventory PR #132 | Candidate head 3eef1ae4b835f78510bf23fc973e2203266d59b5 |

The source hashes returned by GitHub match the identities declared in the inventory. The original compiler pin remains distinct from the later A4 candidate.

## 3. B2 evidence reproduction — seven fixed host builtins

**Workflow:** 48900417355.  
**Run source head:** cef47b0d778e4f94b96b324f00b8bca093c6e8e8.  
**Compiler / Stage0:** 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67 / 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469.  
**Jobs:** primary compile/run, downloaded PE parse/re-execution, and same-head reconciliation all completed successfully.

The B2 run-head fixture and workflow blobs were re-fetched at the run commit and at current PR #137 head. The blob identities matched:

| File | Git blob |
|---|---|
| .github/workflows/gfx-0-1b-b2-native-host-runtime.yml | 2d8ae018bcb8c839430660b72d236d3e9ae96df8 |
| tests/native-host/NativeHostProbe.sharnou | 2aeffe3ce695ccce2ca34fb2ea569621f3f99d2d |
| tests/native-host/Invoke-NativeHostProbe.ps1 | 9dd5090f9fe21a792ebdb31bd2bd4f040751541b |
| tests/native-host/Inspect-NativeHostPackage.ps1 | 93eff1ce1eb18535cb360c9ed566840f423d227c |

The downloaded primary ZIP is 12,867 bytes, SHA-256 8fe71de9e4031a37363e04590847b234c577b99b9eb1eb5aa24b98d791ebe3a5. Its 11 manifest entries were each rechecked for exact byte count and SHA-256; there were no missing, extra or mismatching payload files. ZIP CRC passed. The independent ZIP is 1,511 bytes, SHA-256 50ed8ebbcff67b2726c4e512e4742c195caa4d5afb79ca99d00f822f51c13d28. The final reconciliation ZIP is 1,588 bytes, SHA-256 070ebc930e7ff43c54792f33c2fe2734b401774ce908c0cb6b99afca387b3ba3. Both archive CRC checks passed.

The downloaded NativeHostProbe.exe is 10,752 bytes, SHA-256 030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf. The second-method PE parse reproduced AMD64 PE32+, six sections, eight import descriptors, 25 named imports across KERNEL32, USER32, D3D11 and DXGI, exception directory RVA 0x6000/size 12, and zero delay-import and CLR directories.

The source fixture directly invokes:
- sh_file_exists, sh_file_size, sh_asset_read_count, sh_asset_read_byte;
- sh_window_probe;
- sh_thread_sync_probe;
- sh_d3d11_render_demo.

The recorded Windows runtime values are 1, 5, 5, 83, 1, 1 and 3 frames respectively; exit code 0. The graphics path reaches window/device/swap-chain/render-target setup and clear/present. Adapter mode is not observed, so hardware versus WARP is unresolved. It performs no geometry or shader draw. File calls use the five-byte runner working-directory fixture and do not prove selected-root containment, reparse-point defense or workspace authorization. The window test is a hidden predefined STATIC window, not an app callback or persistent message loop. Thread/mutex behavior is a fixed probe, not a scheduler.

## 4. B3 evidence reproduction — remaining eight DLL builtins plus two EXE builtins

**Workflow:** 48902368857.  
**Run source head:** 5d29f2cfefe80a6559f39de45aadea7563a56054.  
**Current PR #138 candidate:** a0322c50df8b158f25bb810f72120e617f7060b2.  
**Jobs:** primary DLL/EXE compile and runtime, independent downloaded PE inspection and DLL/EXE replay, and exact-head/compiler/binary reconciliation all completed successfully.

The five B3 run-head files were re-fetched at both the run head and current PR #138 head. The blob identities matched:

| File | Git blob |
|---|---|
| .github/workflows/gfx-0-1b-b3-stage0-intrinsics.yml | 9b8f78f6ba9169e427cda6fe5c71b630500c551f |
| tests/stage0-builtin/Stage0BuiltinProbe.sharnou | 56e9d3fdba7caa1ded0576cd9bd17a5c87fb28a7 |
| tests/stage0-builtin/Stage0ExeBuiltinProbe.sharnou | b368b723b7a38d8f76206a7b8968438af4979973 |
| tests/stage0-builtin/Invoke-Stage0BuiltinProbe.ps1 | b5bb0c2b6b447393f34b4b244c316860e9b0b848 |
| tests/stage0-builtin/Inspect-Stage0BuiltinPackage.ps1 | 8bdf66567e93a7641ecdd06482fb2284090cfe3c |

The primary ZIP is 30,028 bytes, SHA-256 75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460. All 19 manifest files were rechecked for byte count and SHA-256; no payload was missing, extra or mismatched. ZIP CRC passed. The independent ZIP is 1,701 bytes, SHA-256 0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa. The final ZIP is 988 bytes, SHA-256 9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3. Both ZIP CRC checks passed.

### Actual PE facts

| Output | Size / SHA-256 | Second-method PE result |
|---|---|---|
| Stage0BuiltinProbe.dll | 11,264 bytes; 53cca43e4dfb7c43023cc60c60f2b325586cdf48f9202461c3719b40ac62d7da | AMD64 PE32+, 7 sections, 25 named exports, zero normal imports, exception directory size 300, no delay imports or CLR directory |
| Stage0ExeBuiltinProbe.exe | 6,144 bytes; f8270ac52292fffa95f8372245491879b14a863f34c08448d3c254279d2db03c | AMD64 PE32+, 6 sections, 25 named imports across KERNEL32/USER32/D3D11/DXGI, exception directory size 12, no delay imports or CLR directory |

### Per-builtin evidence mapping

| Builtin | Fixture operation / observed boundary | Result classification |
|---|---|---|
| sh_string_length | DLL: non-empty byte length and empty input | B3 runtime tested; byte count, not Unicode scalar count |
| sh_string_is_null | DLL: null pointer and non-null empty String | B3 runtime tested; compiler String representation only |
| sh_string_equal | DLL: equal bytes, unequal bytes, null/empty comparison | B3 runtime tested; byte equality only |
| sh_memory_fill | DLL: fill/read, negative length, 4097 length, 4096 maximum, value overflow | B3 runtime tested; compiler-owned 4 KiB scratch area only |
| sh_memory_byte_at | DLL: valid read after fill, negative index, index 4096 | B3 runtime tested; scratch area only |
| sh_span_read_u8 | DLL: offsets 0 and 14; index 15, negative index and null span rejected | B3 runtime tested; distinct 15-byte architectural ceiling |
| sh_span_read_u8_at | DLL: offset 15; end index, negative index and null span rejected | B3 runtime tested; caller-provided String span |
| sh_span_write_u8 | DLL: valid mutation of caller-owned writable memory; negative/end index, value outside 0..255 and null span rejected | B3 runtime tested; host-allocated writable test buffers only |
| sh_log | Separate EXE: marker appears in stdout and builtin return is 1 | B3 executable probe; fixed stdout bridge |
| sh_window_pump_once | Separate EXE: one bounded pump call; observed result 0 | B3 executable probe; no queued message observed, so no message-delivery or persistent-loop claim |

The B3 harness contains **30 DLL assertions**. The two EXE-only builtin probes are separately recorded by executable_builtin_checks=2 and are not part of that DLL assertion counter. The 30 DLL assertions passed in the primary and independent Windows lanes. This resolves the previous fixed-builtin test-coverage gap without expanding the scope to general FFI.

### B2/B3 aggregate result

The 17 ordinary fixed Stage0 builtins are covered by bounded positive runtime fixtures. The 17 are not a general-purpose FFI surface. B2's seven tests are mainly successful-path probes; untested error/boundary cases remain unqualified. B3 adds negative index/value/length cases where the wrappers provide them. Neither corpus qualifies arbitrary user memory, pointer provenance/lifetime, safe workspace file I/O, application WndProc callbacks, general COM, shader compilation, geometry drawing or the product Engine executable.

## 5. Pinned compiler source-path replay

The exact Stage0 source blob was re-read at commit 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67. The relevant implementation paths agree with the inventory's bounded classifications:

| Source region | Reproduced behavior | Classification |
|---|---|---|
| Lines 1–12 | Stage0 CLI accepts Source, Output and OutputKind (Executable/DynamicLibrary), with separate test/profile switches | Sharnou source compiler bootstrap; not the Engine GNU-like C++ CLI |
| Lines 200–226 | Function/builtin name resolution, argument count and type checking | Implemented source-call checks; not external import declarations |
| Lines 350–366 | Relative source-module loading | Source module import, not DLL import |
| Lines 368–427 | Integer/String parameter grammar; String consumes two GP register slots; maximum four GP slots | Narrow internal calling convention |
| Lines 486–493 and 548–562 | Function return restrictions; integer return expression required at final top-level position | Restricted language subset |
| Lines 783–1097 | Hard-coded builtin lowering dispatch | Fixed intrinsic implementation, not general FFI |
| Lines 1135–1343 | Hard-coded D3D11 device/swap-chain/render-target clear/present implementation, selected COM slot calls and WARP fallback | Specific intrinsic only; no generic COM, shader or geometry interface |
| Lines 1420–1463 | Internal call argument staging, Win64 register use, shadow-space allocation and stack restoration | Internal function ABI only; no general external call marshaller |
| Lines 1813–1840 | Fixed builtin registry | 17 ordinary fixed builtins plus separately gated internal ABI test intrinsic |
| Lines 1847–1863 | DynamicLibrary exported language functions restricted to exactly two String parameters | Narrow two-String export profile |
| Lines 1965–1975 | DynamicLibrary rejects OS-import call fixups | DLL export path is not a general imported-API host |
| Lines 2110–2178 | Fixed executable import descriptors/IAT entries | Static hard-coded KERNEL32/USER32/D3D11/DXGI import set |

No general source-authored extern/import declarations, arbitrary dynamic DLL loading, LoadLibrary/GetProcAddress, callable function pointers, callback registration, public record/union ABI layout, arbitrary pointer construction/dereference, general COM/vtable dispatch or generic result/ownership model is present in this pinned Stage0 interface. These remain unsupported or deferred at this pin; they must not be inferred from internal String pairs, stack slots or one hard-coded D3D11 routine.

## 6. Engine translation-unit compatibility reconciliation

The actual Engine translation unit is C++, not Stage0 Sharnou source. The source uses:
- Windows/D3D11/DXGI/D3DCompiler/DirectXMath headers and pragma library directives;
- user-defined records and classes, templates, arrays, vectors, smart pointers and COM interface types;
- pointer/out-parameter calls and COM ownership through ComPtr;
- a registered application WndProc callback and HWND user-data routing;
- D3DCompile, vertex/pixel shaders, input-layout creation, vertex/index buffers, constant buffers, shader resources, sampler state, DrawIndexed and Present;
- atomics, mutexes, condition variables, jthreads and job-system structures;
- filesystem paths, recursive asset traversal, file-size checks and AVIF/glTF processing.

The Engine build script explicitly selects src/SharnouEngine.cpp and calls the configured compiler with --target, --subsystem, --source-root, --entry and --output. The pinned Stage0 compiler instead exposes -Source, -Output and -OutputKind and accepts its Sharnou language. These are both source-language and command-line mismatches. An arbitrary AMD64 PE at the configured compiler path cannot fix either mismatch.

Therefore #83 cannot ACCEPT on source inventory alone. A3 requires an owned Sharnou-source build route plus its own running application lifecycle and actual D3D11 geometry draw. B2's clear/present output is not that draw. The final product gate still requires the actual built SharnouEngine.exe and its complete static/delay imports, unwind metadata, shipped-module closure and runtime-loaded-module evidence.

## 7. Separate A4 candidate reproduction

Compiler PR #222 remains open and unmerged at candidate head d6436064489b72dd973598776ac8b8d4b222b5bb. It is not part of the #88 compiler pin.

The downloaded PR artifact is 5,485 bytes, SHA-256 ac043f6ca40ff1666c0446e238c15504de9813b11676b06000a6131f3e9e7303; CRC passed. Its evidence JSON binds the artifact to the A4 candidate source head and records a 6,144-byte AMD64 PE32+ executable with SHA-256 98264cbbc0e16bde856c44839aed7dacce5b586b0233c1891c79af980c310785. The second-method PE parse reproduced the six sections, import directory RVA 0x3700/size 0xC8, exception directory RVA 0x5000/size 12, IAT RVA 0x3070/size 0x130 and the four additional KERNEL32 imports:
- GetCurrentProcess
- GetProcessId
- GetCurrentProcessId
- IsProcessorFeaturePresent

The downloaded evidence JSON records exit code 0 and runtime values 9116, 9116 and 1 in that run. The candidate's bounded import slice remains separate from the original Stage0 pin. This artifact inspection does not independently re-execute the A4 PE on Windows and does not qualify stack-argument runtime, arbitrary imports, typed pointer/output lifetimes, record layouts, COM, callbacks or Engine integration. A4-B #223 remains a distinct runtime gate.

## 8. Discrepancies and corrections

1. PR #138's body previously said 28 runtime assertions, inconsistent with its exact-head test harness, B3 primary/independent reports and qualification note. The harness contains 30 DLL assertions; the separate EXE probes are two additional checks. The PR body was corrected to state 30 DLL assertions plus two separate EXE builtin probes. Its test/workflow source blobs and run head were not changed.
2. The B3 window-pump result is 0, not evidence of a delivered message. The scope is restricted accordingly.
3. B2 does not report hardware-versus-WARP adapter identity and its D3D11 path draws no geometry. The review does not promote it to a renderer qualification.
4. B2 file tests do not provide project-root confinement or capability-based access. No secure workspace API claim is admitted.
5. A4's candidate is unmerged and remains outside the exact compiler pin. No pin change is implied.

## 9. Evidence-only dispositions

| Claim | Outcome | Rationale |
|---|---|---|
| Engine/compiler source and blob identities | ACCEPT | Exact source identities re-fetched and matched |
| B2 current test/workflow files match B2 run head | ACCEPT | Four relevant blobs match across run and current PR candidate |
| B3 current test/workflow files match B3 run head | ACCEPT | Five relevant blobs match across run and current PR candidate |
| B2/B3 downloaded archive integrity and package closure | ACCEPT | ZIP CRC, manifest byte counts, SHA-256 and file-set closure reproduced |
| B2/B3 bounded PE header/section/import/export/exception-directory facts | ACCEPT | Re-parsed from downloaded PE bytes |
| All 17 ordinary fixed builtins have bounded runtime fixture coverage | ACCEPT | B2 seven plus B3 eight DLL and two EXE builtin calls |
| General FFI, arbitrary pointers, callbacks and general COM | EXCLUDE / DEFER | Not implemented in the pinned Stage0 interface |
| Safe project-root filesystem/capability model | DEFER | Not proved by caller-path file intrinsics |
| Sharnou-native Engine compiler/CLI route | DEFER | Current C++ source/CLI is incompatible |
| A3 application lifecycle and geometry draw | DEFER | No accepted Sharnou-source geometry executable exists |
| A4 candidate promoted into the original compiler pin | EXCLUDE | Candidate remains open/unmerged |
| Separate independent reviewer criterion in #140 | DEFER | This is a second-method reproduction, not a separate reviewer |

## 10. Final recommendation

**#140: DEFER / NOT ACCEPTED.** The source-path classifications, test-file identities, B2/B3 artifact integrity, bounded PE facts and Engine compatibility gaps have been re-derived and recorded. The remaining #140 acceptance condition is a review by a distinct reviewer who independently adjudicates this record and the original source/artifact inputs. This supplement must not be counted as that review.

**#88: DEFER / NOT ACCEPTED.** All 17 fixed-builtin fixture gaps are resolved; the broader capability inventory cannot be accepted until #140 receives the required separate review.

**#83: IN PROGRESS. #89: BLOCKED. #76: BLOCKED.** The order and acceptance boundaries are unchanged. No product executable was built or qualified by this reproduction.


## 11. Fresh artifact redownload and provenance cross-check — 2026-12-12

All seven B2/B3/A4 ZIP artifacts were downloaded again for this continuation and rechecked from the actual archive bytes. ZIP CRC validation passed for all seven.

| Archive | Bytes | Recomputed SHA-256 | Package result |
|---|---:|---|---|
| B2 primary | 12,867 | 8fe71de9e4031a37363e04590847b234c577b99b9eb1eb5aa24b98d791ebe3a5 | 11/11 manifest-listed payload files match; 12 ZIP entries including manifest |
| B2 independent | 1,511 | 50ed8ebbcff67b2726c4e512e4742c195caa4d5afb79ca99d00f822f51c13d28 | report plus one-row archive manifest |
| B2 final | 1,588 | 070ebc930e7ff43c54792f33c2fe2734b401774ce908c0cb6b99afca387b3ba3 | reconciliation plus one-row archive manifest |
| B3 primary | 30,028 | 75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460 | 19/19 manifest-listed payload files match; 20 ZIP entries including manifest |
| B3 independent | 1,701 | 0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa | independent report plus one-row archive manifest |
| B3 final | 988 | 9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3 | reconciliation plus one-row archive manifest |
| A4 PR artifact | 5,485 | ac043f6ca40ff1666c0446e238c15504de9813b11676b06000a6131f3e9e7303 | six-file artifact; PE and sidecar hashes reconcile |

B2's independent report records the exact SHA-256 of the primary evidence-manifest.json; recomputation matches. B3's independent report and final reconciliation similarly match the primary manifest hash; the independent report's SHA-256 also matches the final reconciliation manifest entry.

A fresh separate PE parse reproduced these actual payload facts:

| Payload | Imports / exports | Exception directory | Delay import / CLR |
|---|---|---|---|
| B2 NativeHostProbe.exe | 25 imports, 8 descriptors, KERNEL32/USER32/D3D11/DXGI | RVA 0x6000, 12 bytes | both zero |
| B3 Stage0BuiltinProbe.dll | 25 named exports, zero imports | RVA 0x7000, 300 bytes | both zero |
| B3 Stage0ExeBuiltinProbe.exe | 25 imports, 8 descriptors, KERNEL32/USER32/D3D11/DXGI | RVA 0x5000, 12 bytes | both zero |
| A4 TypedNativeImports.exe | 29 imports, 9 descriptors, KERNEL32/USER32/D3D11/DXGI | RVA 0x5000, 12 bytes | both zero |

The A4 PR artifact contains an important provenance distinction: the top-level evidence JSON records PR candidate head d6436064489b72dd973598776ac8b8d4b222b5bb, while the PE/NC.3B sidecars record source commit 7e202eb08553c95e495772c45169c89aa481aacb. GitHub resolves 7e202... as the pull-request merge commit titled 'Merge d643606... into 915ca1...'. The A4 workflow file, Stage0 compiler source, PE verifier, native import manifest and native-import source fixture blobs were fetched at both d643606... and 7e202...; each of those six critical source identities matched exactly. Thus the metadata difference is consistent with a PR merge-ref build rather than an unexplained compiler-source change. The artifact is still an unmerged PR candidate, not the original #88 pin.

The independent A4 PE parse confirms the 29 import identities, including the four added KERNEL32 symbols; it does not re-execute the artifact on Windows and does not qualify A4-B's 0–16 argument runtime path.

**Reproducible local helper:** the second-method archive and PE parser used for this pass is retained outside the product repository as /mnt/data/recheck_a2r_artifacts.py, with its machine-readable results at /mnt/data/a2r-artifact-recheck.json. It is an audit helper only, not an Engine dependency or PC installation requirement.
