# DG-0.2C.1-A.2 — Unresolved Build and Product-Intent Ledger

**Snapshot:** 2026-12-07  
**Engine:** 0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e  
**IDE:** ae596680806e7534feddd0889150874fb32fee49  
**Honour War:** 6608c5607e187f05b39b198eeb595c2e89af595b  
**Compiler pinned in IDE contract:** 352c65e05524d494970b2d8b52b7089d12d19435

## Accepted bounded facts

| ID | Fact | Exact evidence |
|---|---|---|
| F-A2-01 | Engine builder expects four local candidate paths for sharnou-cxx.exe / sharnoucc.exe. | Engine toolchain/build-sharnou-engine.ps1, blob 506b9595b817e90e5ba48b12d05fcd3d90451547, lines 21–28. |
| F-A2-02 | Engine builder uses src/SharnouEngine.cpp as entry, with src as source root, and requests Windows x64 GUI output. | Same builder, lines 2–5, 38–49. |
| F-A2-03 | Preflight only checks existence, MZ/PE shape and AMD64 machine; it does not pin compiler identity or verify C++/link semantics. | Engine toolchain/verify-sharnou-toolchain.ps1, blob f002478345f035541dee04e3b11c6aa666d03550. |
| F-A2-04 | No compiler binary or linker artifact is tracked in the inspected complete Engine, IDE, pinned Compiler or Honour War source trees. | Complete Git tree snapshots listed above; all tree responses were truncated=false. |
| F-A2-05 | Pinned Sharnou Stage 0 is a PowerShell/.NET compiler for .sharnou, not C++ Engine sources. | IDE compiler contract blob 6994061d5966c65a9257aac8b1796a3af4d1ec18; IDE bridge blob 785e35240e8338433622678332dc2f958b3172a3; IDE README blob c261998f32dab58bfa4ef16e5dc59ce30fe5ada1. |
| F-A2-06 | SPP compilation produces sharnou-bytecode/1 JSON. | IDE src/Compile-Spp.ps1, blob 7ed97ebdb58abde78571e470e5a7ac6d5e8344fd, lines 87–99. |
| F-A2-07 | Honour War standalone build calls the Engine repo builder and writes Build/Runtime/SharnouEngine.exe. | Honour War Tools/SharnouIDE/Build-StandaloneRuntime.ps1, blob 5eb1265086a35a67b17fe3b2186c907008e90ae4, lines 28–48. |
| F-A2-08 | Honour War duplicate C++ renderer appears in a CMake file explicitly labeled legacy, not in the active standalone build chain. | Legacy/Build/CMakeLists.txt, blob 6ec21d5fc18031eaec2a1f8fa767932def674ace; Engine builder F-A2-02. |
| F-A2-09 | Engine CI and Honour War CI do not compile Engine C++ source; they validate policy and optionally test an existing executable. | Engine workflow blob 91e7618babff8269b8f541908761dffc68e87344; Honour War workflow blob 5ec717a681680acdef739dcf944b84cb4190b4d1. |
| F-A2-10 | IDE and Honour War carry different controller-script blobs; synchronization authority is not stated. | IDE src/SharnouIDE.ps1 blob a56104e0b8812b94babdcd9a0d6193a443c3cb9b; Honour War Tools/SharnouIDE/SharnouIDE.ps1 blob 86a0fab7e85fa850a2772dd82a1a123fe6257d02. |
| F-A2-11 | Engine runtime source calls D3DCompile for vertex and pixel shaders during renderer initialization. | Engine src/SharnouEngine.cpp, blob 41eed35c2f676d9e65d2b7184718728264ea1243, lines 1–8, 26–29, 202–204, 272–282, 317–321. |

## Unresolved / DEFER items

| ID | Unresolved item | Required evidence to resolve | Disposition |
|---|---|---|---|
| U-A2-01 | Exact Engine C++ compiler executable and source identity. | Real Sharnou-owned compiler source, exact binary provenance, approved SHA-256 and reproducible version contract. | DEFER; no compiler binary found in inspected repository trees. |
| U-A2-02 | Whether the compiler command supports C++/C++20. | Direct source/specification and reproducible positive/negative compilation evidence for the actual Engine translation unit. | DEFER; Stage 0 .sharnou compiler is not a substitute. |
| U-A2-03 | Meaning of --source-root and source discovery/translation-unit behavior. | Pinned compiler CLI specification and exact build graph. | DEFER. |
| U-A2-04 | Whether src/RuntimeSelfTest.cpp and src/server/SharnouServer.cpp are part of the runtime executable. | Authoritative translation-unit/object graph from the compiler/build system. | DEFER; do not infer auto-discovery. |
| U-A2-05 | Header provenance and include search paths for Win32, D3D11, DXGI, DirectXMath, WRL and AVIF. | Sharnou-owned header contract or exact toolchain-provided header package and deterministic include resolution. | DEFER; do not install Windows SDK or external toolchains. |
| U-A2-06 | Linker identity and resolution of d3d11.lib, dxgi.lib, d3dcompiler.lib, user32.lib. | Pinned linker implementation/specification plus exact link-input map. | DEFER. |
| U-A2-07 | AVIF codec library linkage. | Exact libavif library/package provenance, link input and reproducible build evidence. | DEFER. |
| U-A2-08 | Actual D3DCompiler module imported by final SharnouEngine.exe. | Successful approved build from an exact source/compiler commit, then actual executable import-table evidence under a separately authorized gate. | DEFER; no PE import inspection in A.2. |
| U-A2-09 | Whether Honour War's project-local IDE scripts are a generated/synchronized distribution of canonical Sharnou-IDE. | Explicit ownership/version-sync contract and a reproducible comparison/update rule. | DEFER. |
| U-A2-10 | Authoritative customer runtime OS scope: Windows 10 only or Windows 10/11. | Reconciled Engine/IDE product contract and explicit deployment requirements. | DEFER; do not promote candidate rows. |
| U-A2-11 | Whether Windows Server is a customer runtime/build-worker target or CI only. | Named product deployment and support requirement. | DEFER; Windows-2022 CI evidence is not customer support. |
| U-A2-12 | Whether IoT/LTSC or console deployment is actually required. | Named customer/product deployment and applicable platform/edition requirements. | DEFER / OUT OF SCOPE until evidenced. |
| U-A2-13 | Any separate offline HLSL shader-cook worker or authoring-time D3DCompile process. | Named command, caller, source, output and a tracked or otherwise verifiable workflow. | NOT FOUND IN INSPECTED TRACKED SOURCE; do not invent a worker. |

## Scope and safety boundary

This ledger records unresolved product/build facts only. It does not authorize compiler implementation, C++ frontend development, import inspection, DLL collection, DLL loading, shader compilation, Engine modification, runtime execution, OS-image testing, external tool installation or any downstream milestone.
