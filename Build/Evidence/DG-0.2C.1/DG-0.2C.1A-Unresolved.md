# DG-0.2C.1-A.1 — Source, Assumption and Unresolved Ledger

**Baseline:** Engine `0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e`; IDE `ae596680806e7534feddd0889150874fb32fee49`; Honour War `6608c5607e187f05b39b198eeb595c2e89af595b`; Compiler main `a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3`.

## Facts (source-backed)

| ID | Fact | Source and immutable repository identity | Boundary |
|---|---|---|---|
| F-01 | Engine product flow is Sharnou-IDE -> SPP -> SharnouEngine -> Honour War. | [Engine README](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/README.md), blob `3aef1aea4e70cdba6e0b513e32a2c3999911727f`; [IDE README](https://github.com/Sharnou/Sharnou-IDE/blob/ae596680806e7534feddd0889150874fb32fee49/README.md), blob `c261998f32dab58bfa4ef16e5dc59ce30fe5ada1`. | Product documentation, not executable proof. |
| F-02 | Engine toolchain contract declares Windows 10 x64 and Direct3D 11 runtime. | [Engine toolchain contract](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/toolchain/sharnou-toolchain.contract.json), blob `2fff6bb8420991a87e7a0797580d362df9b3c2d7`. | Does not define all editions/releases. |
| F-03 | IDE engine contract declares Windows 10/11 64-bit and Direct3D 11. | [IDE engine contract](https://github.com/Sharnou/Sharnou-IDE/blob/ae596680806e7534feddd0889150874fb32fee49/engine/sharnou-engine.contract.json), blob `a6fae83ba8652c2607f9ab67c0203b66bb9c4c2d`. | Conflicts in breadth with Engine's Windows 10-only toolchain statement; requires reconciliation. |
| F-04 | Engine source includes `d3dcompiler.h`, links `d3dcompiler.lib` via a source pragma, embeds HLSL and calls `D3DCompile` twice in `Renderer::createPipeline()`. | [Engine source](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/src/SharnouEngine.cpp), blob `41eed35c2f676d9e65d2b7184718728264ea1243`. | Source-level evidence. Not proof of the final PE import name. |
| F-05 | Engine renderer initialization calls `createPipeline()`, placing shader compilation in runtime initialization. | Same Engine source blob as F-04. | Does not establish offline shader authoring/cook. |
| F-06 | Engine build script explicitly selects `src/SharnouEngine.cpp` and invokes a configurable `sharnou-cxx.exe` / `sharnoucc.exe` interface. | [Engine build script](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/toolchain/build-sharnou-engine.ps1), blob `506b9595b817e90e5ba48b12d05fcd3d90451547`. | Scripted intent only; no successful exact-head build supplied. |
| F-07 | Engine compiler preflight verifies PE AMD64 format and file presence; it does not pin compiler source identity or prove support for the C++/link command being passed. | [Engine verifier](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/toolchain/verify-sharnou-toolchain.ps1), blob `f002478345f035541dee04e3b11c6aa666d03550`. | Bounded to inspected verifier behavior. |
| F-08 | IDE SPP compiler emits `sharnou-bytecode/1` JSON; it does not use D3DCompile. | [IDE SPP compiler](https://github.com/Sharnou/Sharnou-IDE/blob/ae596680806e7534feddd0889150874fb32fee49/src/Compile-Spp.ps1), blob `7ed97ebdb58abde78571e470e5a7ac6d5e8344fd`. | SPP compilation is not shader compilation. |
| F-09 | IDE's pinned native compiler bridge is for `.sharnou` -> AMD64 PE32+; IDE documentation explicitly states it does not compile C++ Engine sources. | [IDE README](https://github.com/Sharnou/Sharnou-IDE/blob/ae596680806e7534feddd0889150874fb32fee49/README.md); [IDE compiler contract](https://github.com/Sharnou/Sharnou-IDE/blob/ae596680806e7534feddd0889150874fb32fee49/toolchain/sharnou-compiler.contract.json), blob `6994061d5966c65a9257aac8b1796a3af4d1ec18`. | Not proven to be the same compiler as Engine's `sharnou-cxx.exe`. |
| F-10 | Honour War has a parallel D3D11 renderer source with `d3dcompiler.h` and D3DCompile calls. | [Honour War D3D11 renderer](https://github.com/Sharnou/Honour-War/blob/6608c5607e187f05b39b198eeb595c2e89af595b/Engine/SharnouEngine/src/D3D11Renderer.cpp), blob `8918ef76c698b53d75ffeca18890ef6b261f2212`. | Inclusion in the canonical Engine executable is unproven. |
| F-11 | Honour War standalone runtime script delegates to the Engine repository's build script; inspected Honour War CI runs SPP compilation and conditional runtime commands but does not compile the separate C++ renderer sources. | [Honour War standalone builder](https://github.com/Sharnou/Honour-War/blob/6608c5607e187f05b39b198eeb595c2e89af595b/Tools/SharnouIDE/Build-StandaloneRuntime.ps1); [Honour War CI](https://github.com/Sharnou/Honour-War/blob/6608c5607e187f05b39b198eeb595c2e89af595b/.github/workflows/sharnou-engine-ci.yml). | Inspected tracked path only. |
| F-12 | Inspected Engine and Honour War CI workflows use `windows-2022`; their observed jobs are policy/test and SPP validation, not evidence of customer support on Server 2022. | [Engine workflow](https://github.com/Sharnou/Sharnou-Engine/blob/0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e/.github/workflows/windows-build.yml); [Honour War workflow](https://github.com/Sharnou/Honour-War/blob/6608c5607e187f05b39b198eeb595c2e89af595b/.github/workflows/sharnou-engine-ci.yml). | CI is not a product OS target by inference. |
| F-13 | Current Engine source has a named runtime shader compiler API consumer; current tracked evidence does not identify a separate authoring-time or offline shader-cook job. | F-04 to F-12. | Absence is bounded to tracked snapshots; external/generated work remains possible. |

## Assumptions explicitly not promoted to facts

| ID | Assumption | Treatment |
|---|---|---|
| A-01 | The `D3DCompile` calls in `Renderer::createPipeline()` execute during renderer initialization. | Supported by the inspected call chain; classify as runtime initialization, not build-time shader cooking. |
| A-02 | `d3dcompiler.lib` would resolve to a D3DCompiler runtime import when used by a conventional compatible linker. | Plausible implication only. The exact linker, import library and final PE are not established. |
| A-03 | The duplicate Honour War renderer might be an earlier or alternate implementation. | Do not label it obsolete or active without build-graph evidence. |
| A-04 | The Engine's `sharnou-cxx.exe` may be a distinct Sharnou-owned C++ compiler not represented by the IDE's .sharnou bridge. | Possible, but its identity/capabilities are not evidenced by the repository snapshot. |

## Unresolved items (must remain DEFER / NOT ESTABLISHED)

| ID | Unresolved question | Evidence needed | Gate |
|---|---|---|---|
| U-01 | Does the final `SharnouEngine.exe` actually import `D3DCompiler_47.dll`, another D3DCompiler DLL, or no such module? | Successful build from an exact source/compiler snapshot, then the final executable's actual import table. | Later separately authorized PE/import stage; not A.1. |
| U-02 | What exact executable is `sharnou-cxx.exe` / `sharnoucc.exe`, and what source language/link semantics does it support? | Exact binary provenance/hash, compiler identity, documented command contract and reproducible build evidence. | C.1-A.2 product/build-role reconciliation before any DLL image work. |
| U-03 | How does the Engine C++ build path relate to the IDE's pinned `.sharnou` compiler and SPP compiler? | An end-to-end source-to-executable flow with exact repository revisions, commands, inputs and outputs. | C.1-A.2. |
| U-04 | Is the Honour War repository's duplicate C++ D3D11 renderer source compiled into the canonical runtime? | Authoritative build graph showing its inclusion or explicit exclusion. | C.1-A.2. |
| U-05 | Is there a distinct offline shader authoring/cook worker or shader asset pipeline outside the inspected tracked workflow? | Named product command, consumer, source/build job and output contract. | C.1-A.2; otherwise keep NOT ESTABLISHED. |
| U-06 | Is the supported Engine OS target Windows 10 only or Windows 10 and 11? Which editions/releases and customer deployments are intended? | Reconciled Engine/IDE product contracts and explicit deployment-role intent. | C.1-A.2; no candidate lane promotion before resolution. |
| U-07 | Does the prior Windows Server 2022 DLL inventory correspond to any current customer deployment? | Product deployment requirement; CI runner status alone is insufficient. | C.1-A.2. |
| U-08 | Which compiler/linker recognizes `#pragma comment(lib, "d3dcompiler.lib")` and resolves it to which exact import library/module? | Exact compiler/linker identity and successful link provenance. | C.1-A.2 then later PE evidence gate. |

## Work-package disposition

A.1 has produced a source-backed product-intent report, structured D3DCompiler requirement record and this fact/assumption/unresolved ledger. This output does not make C.1-A accepted. It must be independently inspected against the A.1 exit criteria. **C.1-A.2 remains blocked** until that inspection records ACCEPT. C.1-B, C.2, C.3, DG-0.2D-F and GFX runtime implementation remain unauthorized.
