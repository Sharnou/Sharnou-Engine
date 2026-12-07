# DG-0.2C.1-A.1 — Existing Product-Intent Extraction

**Disposition:** OUTPUT PRODUCED — A.1 ACCEPTANCE PENDING INDEPENDENT INSPECTION  
**Snapshot date:** 2026-12-07  
**Engine source baseline:** `Sharnou/Sharnou-Engine` main `0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e`  
**IDE source baseline:** `Sharnou/Sharnou-IDE` main `ae596680806e7534feddd0889150874fb32fee49`  
**Game source baseline:** `Sharnou/Honour-War` main `6608c5607e187f05b39b198eeb595c2e89af595b`  
**Compiler source baseline:** `Sharnou/Sharnou-Compiler` main `a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3`

This report records repository facts and unresolved build/deployment questions. It is not a PE import-table result, DLL identity result, OS support decision, trust result, runtime qualification, or authorization to change the Engine.

## 1. Product stack and declared responsibilities

The Engine README defines the product chain as:

`Sharnou-IDE -> SPP -> SharnouEngine -> Honour War`

The IDE README states that Sharnou-IDE is the exclusive project-authoring and runtime-control entry point. It validates project identity, authors and compiles SPP to engine-consumable JSON bytecode, selects an existing runtime, and controls runtime testing/launch. Honour War is the first game using this stack.

The Engine toolchain contract declares:
- Platform: Windows 10 x64.
- Graphics runtime: Direct3D 11.
- Runtime assets: glTF/GLB, KTX2 and AVIF.
- No Windows SDK development installation or external-tool bootstrap.

The IDE engine contract separately declares Windows 10/11 64-bit and Direct3D 11. These statements do not resolve the exact Windows release/edition/customer-support matrix. The differing OS statements remain an A.2 product-intent reconciliation item.

## 2. Critical correction: the current Engine source contains a D3DCompiler API consumer

The bounded source inspection found a concrete source-level D3DCompiler consumer in the Engine repository itself. In `src/SharnouEngine.cpp` at Engine HEAD `0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e` (Git blob `41eed35c2f676d9e65d2b7184718728264ea1243`):

- The source includes `<d3dcompiler.h>`.
- It declares `#pragma comment(lib, "d3dcompiler.lib")`.
- The renderer stores embedded HLSL source in a C++ string.
- `Renderer::createPipeline()` calls `D3DCompile` for the vertex shader (`VS`, `vs_5_0`) and pixel shader (`PS`, `ps_5_0`).
- The renderer initialization path calls `createPipeline()`.

This is shader compilation performed by the Engine renderer during runtime initialization. It is **not evidence of an IDE authoring-time or offline shader-cook worker**. A Direct3D 11 device/runtime dependency and a D3DCompiler shader-compiler API dependency are distinct dependencies; the source proves both D3D11 use and a D3DCompile call site.

The Honour War repository also contains a separate D3D11 renderer implementation at `Engine/SharnouEngine/src/D3D11Renderer.cpp` (Honour War HEAD `6608c5607e187f05b39b198eeb595c2e89af595b`, blob `8918ef76c698b53d75ffeca18890ef6b261f2212`). It includes `<d3dcompiler.h>` and calls `D3DCompile` for embedded vertex/pixel shaders. This is corroborating source evidence of a D3DCompiler API use pattern, but the relationship of this duplicate source set to the canonical built executable is unresolved; do not count it as a second shipped consumer without build-graph evidence.

## 3. Where D3DCompile runs in the product flow

The checked-in Engine build script `toolchain/build-sharnou-engine.ps1` selects `src/SharnouEngine.cpp` as its entry source and passes it to a compiler executable using `--target windows-x64`, `--subsystem windows`, `--source-root`, `--entry` and `--output`.

The Honour War standalone build script `Tools/SharnouIDE/Build-StandaloneRuntime.ps1` delegates to that Engine build script and writes `Build/Runtime/SharnouEngine.exe`. Therefore the D3DCompile call sites are present in the source explicitly selected by the declared standalone build path.

The intended timing of the API calls is runtime renderer initialization: the executable's renderer creates its shader pipeline and compiles the embedded HLSL when initialized. The compiler library is referenced by a link pragma in source. Neither fact proves the exact DLL name emitted into a final executable's import table.

## 4. The build-chain identity is not yet reconciled

The build script expects a locally supplied `sharnou-cxx.exe` or `sharnoucc.exe`, but the checked-in Engine tree contains no such executable. Its helper `verify-sharnou-toolchain.ps1` checks that the selected executable is a valid AMD64 PE; it does not pin its hash, establish its compiler language, prove C++ front-end support, verify that it honors the link pragma, or establish the resolved import library.

The IDE's separate `toolchain/sharnou-compiler.contract.json` pins the Sharnou Compiler Stage 0 PowerShell/.NET bootstrap. The IDE README and contract describe that bridge as compiling `.sharnou` source into AMD64 PE32+ and explicitly distinguish it from SPP compilation and C++ Engine-source compilation. The SPP compiler is a separate PowerShell script that produces `sharnou-bytecode/1` JSON.

Consequently, the current repository evidence does **not** connect the IDE's pinned `.sharnou` compiler to the Engine builder's `sharnou-cxx.exe` interface. The Engine build path is specified in scripts, but an exact compiler binary/build run and a successful executable produced from this source snapshot have not been evidenced in this work package. This discrepancy is not silently resolved by assuming the compiler names refer to the same implementation.

## 5. Product roles — findings versus unknowns

| Role | Existing evidence | A.1 finding |
|---|---|---|
| Shipped Engine runtime | Engine contract specifies Windows 10 x64 + D3D11; Engine source contains runtime `D3DCompile` calls. | Runtime shader-compiler API consumer is present in source. Exact executable module dependency is unverified. |
| IDE authoring host | IDE owns project/SPP authoring; native bridge uses Windows PowerShell 5.1 x64 for `.sharnou` compiler bootstrap. | Authoring host is not shown to compile HLSL through D3DCompiler. |
| Offline shader-cook/build worker | No separate shader-cook command, shader-job contract, or offline HLSL compilation workflow was found in the inspected tracked trees/workflows. | NOT ESTABLISHED. Do not invent a worker or an OS lane. |
| CI/evidence runner | Engine and Honour War workflows use `windows-2022` for policy/tests; they do not build the C++ Engine source in the inspected workflow steps. | CI-only evidence environment, not customer support approval. |
| Historical/reference image | Prior DG-0.1 Server 2022 DLL inventory exists. | Historical reference only; does not establish the Engine's required module or client support. |
| Special-purpose/IoT deployment | No current Honour War/Engine deployment requirement was found. | NOT ESTABLISHED; do not add an IoT lane on assumptions. |
| Console target | Current renderer/backend contracts are Windows D3D11; no console SDK/backend contract is evidenced here. | Outside this Windows desktop/runtime decision. |

## 6. Product-intent conclusion

The earlier description of the suspected D3DCompiler use as an **authoring/build-time lane** was inaccurate and is corrected by this extraction.

- **D3D11 runtime:** PRESENT in the Engine product contract and source.
- **D3DCompile API source consumer:** PRESENT in the Engine renderer source; embedded HLSL is compiled during renderer initialization.
- **Offline IDE shader compilation / shader-cook worker:** NOT ESTABLISHED by the inspected repository snapshot.
- **Exact D3DCompiler DLL required by the final executable:** NOT ESTABLISHED.
- **Exact requirement for `D3DCompiler_47.dll`:** DEFERRED pending a successful exact-source build and inspection of the resulting executable's actual import table.
- **Build toolchain identity / C++ front-end / linker behavior:** UNRESOLVED; the Engine builder's `sharnou-cxx.exe` contract and the IDE's pinned `.sharnou` compiler bridge are not yet reconciled.

Do not classify the D3DCompiler API as NOT REQUIRED. There is a source consumer. Conversely, do not claim `D3DCompiler_47.dll` is a qualified deployed dependency: the source link pragma names the generic `d3dcompiler.lib`, and the actual import table of the final executable has not been inspected. Do not bundle, copy, load, invoke, add, remove or modify any DLL as a result of this report.

## 7. Scope boundary

A.1 performed source/contract/workflow inspection only. It did not parse a PE, inspect an import/export table, capture any DLL, test an OS image, invoke D3DCompile, compile shaders, build or launch the Engine, run an API, change Engine source, or qualify an OS lane. C.1-A.2 remains blocked until this output is independently inspected and accepted.
