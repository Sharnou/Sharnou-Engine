# Sharnou Engine native build pipeline — E0.1

## Purpose

Establish the first reproducible path from Sharnou-owned source to a Windows AMD64 executable. The first slice deliberately avoids the current C++23 prototype because the pinned Sharnou compiler does not have a C++ frontend.

The result is the start of a native runtime path, not a claim that the full game Engine has been ported.

## Pinned inputs

- Compiler repository: Sharnou/Sharnou-Compiler
- Compiler source commit: a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3
- Language: .sharnou
- Frontend: toolchain/vendor/Stage0/SharnouCompiler.ps1
- Independent PE verifier: toolchain/vendor/Tools/SharnouPEVerify.ps1
- Regression suite: toolchain/vendor/Tests/Test-Stage7A.ps1
- Lock and Git blob SHA-1 pins: toolchain/compiler.lock.json

The compiler frontend is hosted by the Windows PowerShell already present on the Windows runner. It contains Sharnou-owned parsing, type checking, AMD64 code emission, and PE32+ image construction. This is not compiler self-hosting: no native sharnou-cxx.exe is produced, and no C++ frontend is included.

All compiler inputs used by the build are vendored in this repository and pinned by Git blob SHA-1. The build fails closed if an input is missing or differs from its pin. Build execution does not download a compiler, assembler, linker, SDK, IDE, or package manager.

## Build sequence

Run on Windows Server 2022 x64:

1. Run tools/sharnou-policy.ps1.
2. Validate toolchain/sharnou-toolchain.contract.json and toolchain/compiler.lock.json.
3. Recompute every vendored source Git blob SHA-1 and compare it with the lock.
4. Run the pinned Stage 7A test suite: eight positive executable programs, twelve negative parser/type cases, and three machine-code encoding checks. Expected result is 23 passed, 0 failed.
5. Compile src/native/SharnouEngine.sharnou to Build/Runtime/SharnouEngine.exe.
6. Execute the output with a 90-second watchdog.
7. Require the runtime exit code to be zero and require its D3D11 frame, clear/present, and Engine-result markers.
8. Run the PE verifier and a second independent parser over the generated file.
9. Write Build/Evidence/EngineBuildEvidence.json; the next CI step re-computes the hashes and PE profile and compares them with the recorded evidence.
10. Upload the executable, logs, exit code, and evidence manifest as a CI artifact only after every required step succeeds.

## Historical E0.1 PE acceptance profile (not the current E0.3 profile)

The independently parsed output must be:

- AMD64 machine 0x8664.
- PE32+ optional header 0x020B.
- Windows CUI subsystem 3.
- Exactly four sections, in order: .text, .rdata, .idata, .reloc.
- Actual import descriptors and thunk tables resolve to exactly four DLLs: D3D11.dll, DXGI.dll, KERNEL32.dll, and USER32.dll.
- Actual import-by-name entries resolve to the pinned 25-symbol profile. The evidence records the names read from the PE image, not merely a list copied from the source or toolchain contract.

The vendored PE verifier also checks section boundaries/alignment, import/IAT directory bounds, relocation metadata, required imports, and entry-point placement.

## Runtime scope

The bootstrap invokes the compiler's bounded D3D11 demo for three frames. A successful run observes:

- Win32 window creation;
- D3D11 device creation, with hardware preferred and WARP fallback;
- DXGI swap-chain creation;
- render-target view creation;
- three clear/present frames;
- message-pump checks and COM object release.

The current compiler intrinsic does not report whether the device was hardware or WARP. The evidence must not claim hardware GPU qualification based on this result.

## Explicit exclusions

This milestone does not compile the C++ Engine sources (src/SharnouEngine.cpp, src/RuntimeSelfTest.cpp, or subsystem headers). It does not provide:

- a self-hosted native compiler executable;
- a C++ frontend or C++ ABI implementation;
- 3D mesh/triangle rendering or shader compilation;
- PBR, materials, animation, gameplay, world streaming, or MMORPG networking;
- a dedicated-server executable;
- compatibility with the Sharnou-IDE --self-test / --runtime-test=300 command contract;
- an installer, release, main-branch merge, or full Engine acceptance.

The C++ implementation remains the reference implementation while the native Sharnou language and runtime gain the facilities needed for incremental subsystem migration and parity testing.

## Qualification decision rule

Only a same-commit Windows run with:

- 23/23 compiler regression assertions passing;
- a real Build/Runtime/SharnouEngine.exe;
- independent PE and actual-import-table verification passing;
- runtime exit code 0 with all required D3D11 markers;
- a machine-readable evidence manifest whose hashes revalidate in the subsequent CI step;

can support ACCEPT for this narrowly stated E0.1 scope. Any missing, skipped, stale, or inconclusive evidence remains REVISE or DEFER. A passing bootstrap does not qualify later Engine milestones.


## Current E0.3 interactive/indexed-triangle profile — superseding addendum

The four-DLL/25-symbol profile above is retained as the **historical E0.1 bootstrap profile only**. It is not the expected import set for the current E0.3 interactive/indexed-triangle candidate.

The current E0.3 candidate uses the versioned `pe_import_profile` in `toolchain/compiler.lock.json`. Its exact normal-import profile is:

- Five DLLs: `D3D11.dll`, `D3DCOMPILER_47.dll`, `DXGI.dll`, `KERNEL32.dll` and `USER32.dll`.
- Twenty-eight imported API symbols, including `D3DCompile` for the bounded inline vertex/pixel shader path.
- AMD64 PE32+, Windows CUI subsystem 3, and four locked sections: `.text`, `.rdata`, `.idata`, `.reloc`.

The current build verifier reads the expected DLL/API arrays from `toolchain/compiler.lock.json`; the profile is no longer intended to exist only as a duplicated hard-coded list in the verifier source. The independent PE parser must derive the actual DLL/API names from the generated executable and compare those bytes-derived observations with the locked profile.

The locked normal-import profile also freezes **all ten ordered import-descriptor rows**, not just the deduplicated set of DLL names and API names. This is necessary because a verifier based only on sets can miss a descriptor reorder, a DLL-to-descriptor reassignment, or a symbol moving into the wrong descriptor while the global set remains unchanged. The ordered mapping is stored in `pe_import_profile.import_descriptor_rows`; each row contains one DLL name and the ordered symbol list read from its lookup thunk table.

The currently observed rows are:
1. `KERNEL32.dll`: `GetStdHandle`, `WriteFile`, `ExitProcess`.
2. `USER32.dll`: `wsprintfA`.
3. `KERNEL32.dll`: `CreateFileA`, `GetFileSizeEx`, `ReadFile`, `CloseHandle`, `GetModuleHandleA`, `CreateThread`, `WaitForSingleObject`, `CreateMutexA`, `ReleaseMutex`.
4. `USER32.dll`: `CreateWindowExA`, `ShowWindow`, `UpdateWindow`, `PeekMessageA`, `TranslateMessage`, `DispatchMessageA`, `DestroyWindow`.
5. `D3D11.dll`: `D3D11CreateDeviceAndSwapChain`.
6. `DXGI.dll`: `CreateDXGIFactory`.
7. `KERNEL32.dll`: `QueryPerformanceCounter`, `QueryPerformanceFrequency`.
8. `USER32.dll`: `IsWindow`.
9. `D3DCOMPILER_47.dll`: `D3DCompile`.
10. `USER32.dll`: `RegisterClassExA`, `DefWindowProcA`.

The independent PE verifier now checks each descriptor row in order, including its DLL name and complete ordered API list. It also validates that every complete IAT range, including its null terminator, is within `IMAGE_DIRECTORY_ENTRY_IAT`, and that the IAT ranges belonging to separate descriptors do not overlap.

The exact Windows PE test script uses the two actual build outputs as positive inputs and derives mutated hostile fixtures from the built EXE. Its current regression corpus includes malformed/missing descriptor fields, unmapped name and lookup RVAs, non-ASCII and unterminated DLL/API strings, truncated or unterminated descriptor/thunk arrays, overlapping and undersized IAT regions, reordered descriptors, DLL-to-descriptor reassignment with the same global DLL set, and reordered symbols within a descriptor. These tests exercise the declared normal-import parser; they do not establish delay-import, forwarded-export, bound-import, dynamic-load, TLS, CLR, exception/unwind or loaded-module closure.

The same lock also fixes the **complete sixteen-entry PE optional-header data-directory vector** (`NumberOfRvaAndSizes = 16`). In the current E0.3 image, only these three directories are nonzero:

| Directory | RVA | Size | Required backing section |
|---|---:|---:|---|
| IMPORT | `0x00004700` | 220 bytes | `.idata` |
| BASERELOC | `0x00005000` | 12 bytes | `.reloc` |
| IAT | `0x00004070` | 312 bytes | `.idata` |

EXPORT, RESOURCE, EXCEPTION, SECURITY, DEBUG, ARCH, GLOBALPTR, TLS, LOAD_CONFIG, BOUND_IMPORT, DELAY_IMPORT, CLR and RESERVED are all locked to zero for this bootstrap. The PE verifier rejects any unexpected nonzero directory, verifies the three permitted ranges are wholly backed by exactly one raw section, and checks that IMPORT/IAT resolve to `.idata` while BASERELOC resolves to `.reloc`. The Windows fixture suite adds mutations for the unsupported directory types and the 15/17 data-directory count boundaries.

This is an **absence/fail-closed profile**, not an implementation of the absent capabilities. In particular, the build candidate contains no exception directory, TLS directory, delay-import directory, bound-import table, CLR header or export directory. The verifier does not decode relocation block entries or claim unwind support; it only checks the declared directory identity/bounds and the exact current profile. Any future need for one of the absent directories requires a separately implemented and tested decoder before the pinned profile can change.

The E0.3 runtime candidate extends the bounded bootstrap with:

- Indexed D3D11 triangle rendering using a three-vertex, three-index triangle-list draw.
- A GPU staging-texture readback captured as `SharnouEngineFrameCapture.rgba` and verified by `toolchain/verify-indexed-triangle-capture.ps1`.
- An interactive window loop with a registered native window procedure and a bounded Windows close-button/SC_CLOSE observation.

This remains a **bounded native bootstrap/interactive vertical slice**, not complete Engine or game acceptance. It does not establish general scene/mesh rendering, PBR/material systems, animation, gameplay, world streaming, MMORPG networking, the full IDE runtime protocol, hardware-tier coverage, or final clean-host DLL/module closure. Normal-import verification alone does not prove delay-import, forwarded-export, bound-import, dynamic-load, TLS, CLR, exception/unwind or runtime-loaded-module closure; those remain separately gated by #76 and #95/#96.

The compiler lock and import profile identify the executable candidate's stated contract. The actual exact-head Windows PE and runtime artifacts remain the qualification targets; updating a contract or verifier list alone cannot accept the candidate.


## Vendored source provenance status

The compiler lock currently pins the exact local vendor blobs used by the build. A cross-check against the declared upstream Compiler commit found that the vendored Stage0 compiler and PE verifier blobs differ from the corresponding paths at that commit; the Stage7A regression test blob matches. The lock records this as `REVISE_UPSTREAM_BLOB_RELATIONSHIP_UNRESOLVED`. The pipeline is therefore reproducible against its locally pinned vendor files, but **upstream byte identity and source-origin lineage are not yet qualified**. No build result should be described as proving that the vendored compiler/PE verifier are byte-identical to the declared upstream commit.
