# DG-0.2C.1-A.2 — Build-Graph and Product-Role Reconciliation

**Disposition:** ACCEPT — BOUNDED SOURCE/ROLE EXTRACTION.  
**Build execution status:** DEFER — the Engine C++ compiler/linker identity and reproducible output are not established.  
**Next authorization:** C.1-A.3 only, after this A.2 evidence is inspected.

## 1. Findings that are established

### 1.1 Three distinct compiler/control paths exist

The tracked sources demonstrate three separate workflows. They must not be merged by name similarity.

| Path | Input | Output | Evidence-based role |
|---|---|---|---|
| Sharnou IDE SPP compiler | Honour War .spp source | sharnou-bytecode/1 JSON | Project command validation/serialization for Engine consumption. Not native code generation. |
| Sharnou Compiler Stage 0 bridge | .sharnou source | AMD64 PE32+ executable | Purpose-built Sharnou language compiler. Pinned at compiler commit 352c65e05524d494970b2d8b52b7089d12d19435; not C++-compatible and not the Engine builder's requested compiler. |
| Engine C++ build path | src/SharnouEngine.cpp and src source root | Intended SharnouEngine.exe | Engine build script expects a separate local sharnou-cxx.exe or sharnoucc.exe. That compiler is not identified or present in the inspected tracked product repository trees. |

The IDE README explicitly says the .sharnou bridge does not compile C++ Engine sources. Invoke-SharnouCompiler.ps1 enforces .sharnou input extension. The SPP script instead serializes command records to a JSON document. Neither existing compiler path can be represented as the missing C++ compiler without new, direct evidence.

### 1.2 The Engine C++ builder is declarative but not presently reproducible from checked-in inputs

Sharnou-Engine/toolchain/build-sharnou-engine.ps1:
- defaults source root to Sharnou-Engine/src;
- selects src/SharnouEngine.cpp as its entry source;
- searches four local paths for sharnou-cxx.exe / sharnoucc.exe;
- invokes the executable with --target windows-x64, --subsystem windows, --source-root, --entry and --output;
- fails closed when the approved compiler is absent.

The paired preflight checks only file presence, MZ/PE headers and AMD64 machine type. It prints a SHA-256 but does not compare it with a pinned compiler digest or prove frontend, linker, source-discovery, header-resolution or library-resolution behavior.

The complete inspected Engine, IDE, pinned Compiler and Honour War source trees contained no tracked compiler executable/library artifact. This is a finding about those exact repository snapshots only. It does not prove that no local or private compiler exists elsewhere.

### 1.3 Build dependency and linker resolution remain open

The selected Engine translation unit includes Windows/Direct3D, DirectXMath, WRL and AVIF headers. It declares link pragmas for d3d11.lib, dxgi.lib, d3dcompiler.lib and user32.lib; it also calls AVIF codec APIs.

The build invocation does not document the actual compiler/linker, header search paths, library search paths, AVIF library/package resolution or source-root auto-discovery semantics. It is therefore not possible to infer whether d3dcompiler.lib resolves to D3DCompiler_47.dll, another module, or anything in the produced image. The final executable import table remains the controlling evidence and was not inspected here.

The source contains additional .cpp files in the Engine tree. The builder names one entry source plus a source-root argument but does not document whether other translation units are discovered. Their inclusion is UNKNOWN rather than assumed.

### 1.4 Honour War's duplicate renderer is legacy, not on the observed active builder path

Honour-War/Legacy/Build/CMakeLists.txt explicitly labels itself a historical recovery file and “not an active Honour War build path.” It lists Engine/SharnouEngine/src/D3D11Renderer.cpp and links d3dcompiler.

The tracked standalone builder instead calls Sharnou-Engine/toolchain/build-sharnou-engine.ps1 and asks it to compile the Engine repository's src/SharnouEngine.cpp. That builder does not reference the duplicate Honour War D3D11Renderer.cpp. The duplicate is therefore **not established as part of the current canonical standalone runtime build**. It must not be counted as another shipped consumer without a new build-graph fact.

### 1.5 CI validates policy or existing binaries; it does not build the Engine C++ source

- Engine windows-build.yml runs on windows-2022; it enforces policy/contracts and self-tests an approved runtime only if one already exists. If absent, it explicitly skips runtime execution. It does not call build-sharnou-engine.ps1.
- IDE sharnou-ide-policy.yml uses windows-latest, checks out the pinned Compiler commit, and tests the .sharnou compiler bridge. It does not build the Engine C++ source.
- Honour War sharnou-engine-ci.yml runs policy/foundation tests and SPP validation, then only performs generation when an approved Engine executable is already present. It does not compile the Engine C++ source.

These runner images are CI evidence environments, not customer support lanes and not successful Engine build evidence.

## 2. Product roles

The IDE authoring workflow, Engine runtime, standalone Engine build worker, CI evidence runners, historical DLL reference and special-purpose deployments are separate roles. The source-level D3DCompile consumer belongs to Engine runtime initialization: Renderer::init() calls createPipeline(), and Engine::init() invokes Renderer::init().

No tracked IDE authoring command or CI job compiles HLSL using D3DCompile. No independent offline shader-cook job/worker with a concrete command and output contract was found in the inspected tracked trees. That is a bounded “not found” result, not proof against future or untracked tools.

A second source-ownership issue was identified: Honour War checks in a project-local Tools/SharnouIDE/SharnouIDE.ps1 copy whose Git blob differs from the canonical IDE repository's src/SharnouIDE.ps1. They expose different command surfaces. The intended update/synchronization ownership is not explicit in the inspected contracts. This must be preserved as unresolved rather than assuming the copies are interchangeable.

## 3. Windows contract reconciliation

Three tracked statements differ:
- Engine toolchain contract: Windows 10 x64; Direct3D 11 runtime on Windows 10.
- IDE Engine integration contract: Windows 10/11 64-bit.
- Honour War standalone runtime manifest: Windows 10 x64.

The IDE's authoring-host contract does not automatically widen the Engine runtime support declaration. No authoritative customer-facing OS policy resolves this discrepancy. Therefore **Windows 10/11 customer support remains DEFER**. No Windows edition or release is approved by A.2.

Windows Server 2022/2025, LTSC, IoT Enterprise and console deployments have no evidenced customer-support requirement in the inspected workflow/product files. CI runner selection is not product-intent evidence.

## 4. A.2 disposition

A.2 meets its bounded extraction objective: exact tracked build paths and compiler roles are mapped, the absent Engine C++ compiler is explicitly DEFERRED, duplicate renderer participation is bounded to the legacy path, and all build/deployment unknowns are itemized. This is not a successful build, C++ compiler qualification, runtime test, D3DCompiler module identification or OS support decision.

No Engine source, build script, compiler source, executable, DLL or import table was modified or tested. No external compiler or toolchain was downloaded or installed.

See DG-0.2C.1A2-Unresolved.md for the exact blockers.
