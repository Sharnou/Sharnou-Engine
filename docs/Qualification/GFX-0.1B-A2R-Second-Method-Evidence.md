# GFX-0.1B-A2R — Second-Method Source and Artifact Replay

**Record type:** reproducible technical evidence; not an approval/signature.  
**Controlling issue:** Sharnou/Sharnou-Engine #140.  
**Compiler pin:** `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.  
**Engine source baseline:** `4102ae293b1e9fa2c44e271c3f3b4f425603e924`.  
**Inventory candidate:** Engine PR #132 head `3eef1ae4b835f78510bf23fc973e2203266d59b5`.

## Scope and method

This package adds a separately executable exact-pin verifier (`Tools/Verify-GFX140-ExactPins.ps1`) and a second-method artifact parser (`Tools/Replay-GFX140-Artifacts.py`). The PowerShell verifier obtains exact commit-path contents through GitHub's Contents and Git Blob APIs, checks the commit tree's blob IDs, recomputes Git's SHA-1 blob object identity from the downloaded bytes, then applies source-path checks. It is written for Windows PowerShell 5.1 and uses only Windows PowerShell/.NET and GitHub's REST API; no toolchain or package installation is performed.

The artifact parser uses only Python's standard library. It treats report JSON as untrusted input, recomputes archive and payload hashes, checks ZIP CRC and manifest closure, and parses the actual PE32+ byte streams independently. It does not infer PE facts from the reports' stated PE fields.

The Windows workflow re-downloads the six B2/B3 artifacts from their original Engine workflow artifact IDs using the workflow's read-only Actions token. The A4 PR #222 archive is preserved as base64 text in `tests/qualification/gfx-140/a4-pr222-artifact.zip.base64`; its decoded ZIP is checked against the original SHA-256. The CI workflow therefore replays the exact original bytes without depending on the continued lifetime of an external signed download URL.

## #140.1 — Exact-pin source verifier

GitHub returned the following exact identities at the specified commit/path pairs:

| Input | Commit | Path | Git blob |
|---|---|---|---|
| Engine translation unit | `4102ae293b1e9fa2c44e271c3f3b4f425603e924` | `src/SharnouEngine.cpp` | `41eed35c2f676d9e65d2b7184718728264ea1243` |
| Engine build script | same | `toolchain/build-sharnou-engine.ps1` | `506b9595b817e90e5ba48b12d05fcd3d90451547` |
| Engine toolchain contract | same | `toolchain/sharnou-toolchain.contract.json` | `2fff6bb8420991a87e7a0797580d362df9b3c2d7` |
| Compiler README | `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` | `README.md` | `cb43aaddc6a11438e74e8bd93deca5118f38e215` |
| Stage0 compiler | same | `Stage0/SharnouCompiler.ps1` | `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469` |

The Windows PowerShell exact-pin verifier is the reproducible recomputation step. Its exact-head Windows CI output must be inspected before #140.1 can be treated as complete; this report does not pre-claim that run.

## #140.2 — Pinned Stage0 source-path replay

The pinned source exposes `-Source`, `-Output`, and `-OutputKind` (`Executable` or `DynamicLibrary`). Function-call arguments are checked against declared parameter types. String parameters consume two GP register slots (pointer plus byte length); the internal call path is limited to four integer-register slots and reserves the Windows x64 32-byte shadow area. The source contains a fixed intrinsic dispatch and a 17-entry ordinary builtin registry. DynamicLibrary output rejects OS-import call fixups. The inspected Stage0 source contains no `LoadLibraryA/W` or `GetProcAddress` implementation.

The specific D3D11 path is a hard-coded intrinsic: device/swap-chain/render-target setup, clear and present. It is not a general COM/vtable interface, shader compiler binding, or geometry draw API.

## #140.3 — Builtin evidence map

The exact 17 ordinary builtin names in the pinned registry are:

`sh_string_length`, `sh_string_is_null`, `sh_string_equal`, `sh_log`, `sh_memory_fill`, `sh_memory_byte_at`, `sh_span_read_u8`, `sh_span_read_u8_at`, `sh_span_write_u8`, `sh_file_exists`, `sh_file_size`, `sh_asset_read_count`, `sh_asset_read_byte`, `sh_window_probe`, `sh_window_pump_once`, `sh_thread_sync_probe`, `sh_d3d11_render_demo`.

B2 covers seven host-service builtins. B3 covers eight additional DLL builtins plus two separate EXE-only probes. The B3 count is **30 DLL assertions plus 2 EXE-only builtin checks**; the latter are not included in the 30-assertion counter.

## #140.4 — B2 artifact replay

Workflow run `48900417355`; run head `cef47b0d778e4f94b96b324f00b8bca093c6e8e8`; Compiler pin is exact. The independently replayed primary package has 11/11 manifest payload files, exact ZIP closure, valid CRC and SHA-256 `8fe71de9e4031a37363e04590847b234c577b99b9eb1eb5aa24b98d791ebe3a5`. The independent and final archives hash to `50ed8ebbcff67b2726c4e512e4742c195caa4d5afb79ca99d00f822f51c13d28` and `070ebc930e7ff43c54792f33c2fe2734b401774ce908c0cb6b99afca387b3ba3`.

The actual `NativeHostProbe.exe` is 10,752 bytes, SHA-256 `030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf`. Independent PE parsing observed AMD64 (`0x8664`), PE32+ (`0x20B`), six sections, eight import descriptors, 25 named imports across KERNEL32/USER32/D3D11/DXGI, exception directory RVA `0x6000` size `12`, no delay-import directory and no CLR directory. The primary and independent reports bind the same executable hash. The raw primary report records exit code 0 and values: file exists `1`, file size `5`, asset read count `5`, first byte `83`, window probe `1`, thread/sync probe `1`, D3D11 frames `3`.

The graphics intrinsic reaches window/device/swap-chain/RTV and clear/present. The evidence explicitly reports **no geometry draw** and does not distinguish hardware from WARP. The file fixture does not establish workspace-root confinement or reparse-point defense.

## #140.5 — B3 artifact replay

Workflow run `48902368857`; run head `5d29f2cfefe80a6559f39de45aadea7563a56054`; Compiler pin is exact. The independently replayed primary package has 19/19 manifest payload files, exact ZIP closure, valid CRC and SHA-256 `75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460`. Independent and final archives hash to `0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa` and `9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3`.

Actual PE parsing observed:

- `Stage0BuiltinProbe.dll`: 11,264 bytes, SHA-256 `53cca43e4dfb7c43023cc60c60f2b325586cdf48f9202461c3719b40ac62d7da`; AMD64 PE32+, seven sections, 25 named exports, zero normal imports, exception directory size `300`, no delay imports or CLR directory.
- `Stage0ExeBuiltinProbe.exe`: 6,144 bytes, SHA-256 `f8270ac52292fffa95f8372245491879b14a863f34c08448d3c254279d2db03c`; AMD64 PE32+, six sections, 25 named imports, exception directory size `12`, no delay imports or CLR directory.

The raw primary, independent and final reports reconcile both binary hashes and the 30/0 DLL assertion totals. The two EXE-only probes are separately counted (`2`), with log output observed and one window-pump result of `0`. This does not establish message delivery, a persistent message loop, arbitrary user-memory safety, or general FFI.

## #140.6 — A4 candidate isolation

The Compiler PR #222 original GitHub Actions artifact is preserved from Compiler workflow run `48908208226`, artifact ID `16586988885`, and the artifact API's published digest `sha256:7051b9661d24095582fef51260dd0112177a35ae5e2c96100897c920f98b9a2d`. The downloaded original archive is 5,486 bytes and its SHA-256 matches that published digest. It contains exactly the six expected evidence files. The earlier 5,485-byte base64 fixture did not match the original artifact bytes and is superseded. Its evidence JSON names candidate source head `d6436064489b72dd973598776ac8b8d4b222b5bb`; it is not the #88 pin. The actual 6,144-byte PE hash is `98264cbbc0e16bde856c44839aed7dacce5b586b0233c1891c79af980c310785`. Independent PE parsing observed nine import descriptors and 29 named imports, including the four candidate-only KERNEL32 imports `GetCurrentProcess`, `GetProcessId`, `GetCurrentProcessId`, and `IsProcessorFeaturePresent`. Its recorded Windows runtime exit code is 0, with output values `9116`, `9116`, `1`. This is artifact inspection and report reconciliation, not a new Windows re-execution of A4 and not a compiler pin change.

## #140.7 — Engine compatibility and evidence reconciliation

The exact Engine translation unit uses templates, `ComPtr`, pointer/out-parameter calls, `D3DCompile`, vertex/pixel shaders, input layouts, vertex/index/constant buffers, shader-resource and sampler state, `DrawIndexed`, `Present`, a WndProc callback, `std::jthread`, atomics, mutex/condition-variable facilities and filesystem traversal. The Engine build script uses GNU-like flags including `--target`, `--source-root`, `--entry` and `--output`; pinned Stage0 exposes `-Source`, `-Output`, `-OutputKind` and the Sharnou language. These are source-language and CLI mismatches, not a mere missing binary path.

The current evidence therefore does not show that the pinned Stage0 can build the Engine translation unit. The D3D11 clear/present intrinsic is not equivalent to the Engine's shader and indexed-geometry pipeline. The final product executable and its actual import table remain unbuilt/unqualified.

## Reproduction outputs

The repaired Windows workflow runs the exact-pin source verifier and the seven-archive replay in independent Windows jobs. Each job uploads its own machine-readable JSON artifact, so a replay failure cannot skip or suppress the source-verification output. The two artifacts are inspected and reconciled separately.

## Disposition boundary

This is an evidence-generation and reconciliation record only. It does **not** change #140, #88, #83, #89 or #76 status. No new qualification decision is made here. No Compiler pin changed, no Engine executable was built, and no PR was merged. The Windows exact-pin verifier run and inspection of its actual output remain necessary before the source-verification component is complete. General FFI, generic COM, callbacks, arbitrary pointer/aggregate layout, workspace security, geometry rendering and the product Engine build remain outside the demonstrated scope.


## 2026-12-16 — execution failure diagnosis and repair candidate

The first exact-head Windows attempt was run 49691203413 at candidate head `d8e3ba88aa36749c4a698df589a00cd8fe1c74f2`. Its raw log confirms Windows Server 2022 and the exact checkout, then shows the combined job stopped in artifact replay before the source verifier step. The source-verification JSON was therefore never generated. This was a workflow dependency defect: two independent evidence operations were sequenced serially in one job.

The same log decoded the A4 base64 fixture to a 5,486-byte ZIP with SHA-256 `1e879518aead144a2f1726e0ee5f0ef40d6315a4de4dc7c182dcfc1ccb206e07`, which did not equal the stale expected `ac043f...` value. The discrepancy was resolved against the original Compiler Actions run, not by relaxing the verifier: artifact `16586988885` from run `48908208226` reports `sha256:7051b9661d24095582fef51260dd0112177a35ae5e2c96100897c920f98b9a2d`; the directly downloaded 5,486-byte ZIP independently hashes to that exact value. Its six-file closure, embedded evidence JSON, executable SHA-256 `98264cbbc0e16bde856c44839aed7dacce5b586b0233c1891c79af980c310785`, and exact candidate source head `d6436064489b72dd973598776ac8b8d4b222b5bb` were inspected.

A repair candidate is now present on branch `gfx/140-source-job-isolation-a4-artifact-fix-20261216`. It:
- Splits exact-pin source verification and artifact replay into independent Windows jobs, each with a separately uploaded JSON evidence artifact.
- Replaces the stale A4 base64 fixture with the bytes downloaded from the original Compiler Actions artifact.
- Changes the A4 archive expectation to the GitHub-published artifact digest and checks exact six-file closure, source-head identity, recorded exit code, executable digest and parsed import identities.
- Corrects the string-parameter ABI source-path assertion, which the previous verifier pattern did not match against the pinned Stage0 source.
- Records the actual recomputed Git blob SHA-1 values and the GitHub blob IDs in the source-verification JSON rather than echoing the expected value into the recomputation field.

This is an implementation repair candidate only. The new branch's exact-head Windows workflow must execute successfully, and the raw logs plus both uploaded JSON files must be retrieved and inspected before #140.1 or the complete #140 package can receive a new qualification decision. No parent milestone is promoted by this repair.
