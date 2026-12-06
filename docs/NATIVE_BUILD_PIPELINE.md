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

## PE acceptance profile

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
