# Sharnou Engine — Runtime Architecture and Qualification Roadmap

**Status snapshot:** 2026-12-12  
**Inspected Engine baseline:** `main` at `4102ae293b1e9fa2c44e271c3f3b4f425603e924`  
**Product identity:** SharnouEngine / Honour War  
**Target platform:** Windows x64; Direct3D 11 is the current graphics API target.

> This document separates the intended architecture from code presence, test probes, product builds and independently qualified product behavior. A source file, header, self-test, CI policy pass or isolated native probe is not evidence that the corresponding Engine product capability is shipped.

## Product architecture and asset contract

The intended product is a Sharnou-owned standalone game-development Engine. The product entry point is intended to be `SharnouEngine.exe`; Sharnou-IDE is an optional authoring, migration and review client, not a required parent process or runtime dependency. The Engine must eventually open a local project without GitHub credentials and without Sharnou-IDE. A completed game executable must run independently of both applications. These are product requirements, not current qualification claims; the direct-launch contract correction and local workspace remain under #119, #101 and #118.

### Owner-approved source and cooked-runtime asset contract (DEC-001–DEC-003)

The current normative contract separates source containers from production runtime packages:

- **Geometry/scene source inputs:** glTF 2.x `.gltf` and `.glb` are accepted authored/interchange/bootstrap containers. They are validated and cooked into a versioned Sharnou-native geometry/scene package. glTF/GLB are not final active runtime delivery containers.
- **3D texture source input:** KTX2 `.ktx2` is the canonical texture intake/cook container, including explicitly supported Basis Universal/KHR_texture_basisu profiles. Validation, format selection/transcoding, mip/color-space validation, Engine resource creation and GPU upload are distinct stages. Direct KTX2 sampling is not assumed.
- **Raster/2D/UI:** AVIF `.avif` is the shipped raster/2D/UI image format. It is not a substitute for 3D material textures.
- **Conditional source-model intake:** FBX/OBJ may be admitted only after a Sharnou-owned importer is registered, versioned and independently qualified. No qualified FBX/OBJ importer is currently established; these formats remain archive/interchange inputs until then.
- **Final runtime representation:** versioned Sharnou-native cooked geometry plus versioned Engine-native/GPU-native cooked textures and approved AVIF raster assets.

Every import/cook operation must preserve its original source and bind source/output SHA-256, importer/cook implementation identity, version, configuration, schema and diagnostics. Unknown required extensions and unsupported payloads fail closed.

**Implementation status:** the inspected `src/asset/AssetFormatPolicy.hpp` currently classifies glTF/GLB as `Scene3D` and KTX2 as `Texture3D`, while `isRuntimeAsset()` returns true for those source containers. This code-level classification has not yet been migrated to the owner-approved source/cooked model. It is a confirmed source/contract drift item, not a reason to silently treat the format decision as implemented. Correcting this code requires a separately tested exact-head Engine source change and a compatible Sharnou compiler/build route. The existing glTF source-intake gate #129 and KTX2/AVIF streaming gate #72 remain the implementation paths.

The desired visual direction for Honour War is stylized anime cel-shading combined with soft hand-painted watercolor textures, a high-saturation pastel palette, warm sunlight and controlled ambient occlusion/bloom. These are art-direction targets; they are not a claim that the present renderer has produced or qualified that visual result. GFX-0.1 and the shared fixture gates remain open.

## Actual build boundary

The current product source at the inspected baseline is C++23, including `src/SharnouEngine.cpp` and `src/RuntimeSelfTest.cpp`. The Engine build script `toolchain/build-sharnou-engine.ps1` expects a `sharnou-cxx.exe` / `sharnoucc.exe` executable and a GNU-like C++ command line.

The pinned Sharnou compiler revision used by the recent qualification probes is `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; its Stage0 source is `Stage0/SharnouCompiler.ps1` (blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`). That bootstrap accepts Sharnou-language source using `-Source`, `-Output` and `-OutputKind`. It is not a C++ compiler and does not satisfy the Engine build script's current C++ CLI contract.

Therefore:

1. The current full C++ Engine build remains **blocked**. The existence of C++ sources, a compiler pin, or an arbitrary AMD64 PE file cannot resolve the language/CLI mismatch.
2. No external C++ compiler, assembler, linker, SDK, IDE or build system is an approved workaround.
3. The Sharnou-native route must be proven through the source-language and ABI gates #83/#88/#89 before #76 can produce a product build.
4. Do not describe the solid-clear Stage0 probe as the Engine renderer or as the Engine executable.

### What the native probe evidence actually proves

The Stage0 qualification work is useful, but narrow:

- **A1 / #87:** a pinned Sharnou source fixture emitted an AMD64 PE32+ D3D11 solid-clear executable and passed static PE/import/unwind inspection. It did not qualify an interactive product runtime, physical hardware, geometry drawing or shaders.
- **B2 / PR #137:** exact-pin Windows primary execution, downloaded-image PE inspection/re-execution and exact-head reconciliation passed for bounded file reads, a hidden-window/message probe, thread/mutex synchronization and the Stage0 D3D11 device/swapchain/render-target/solid-clear path. The probe did not report hardware versus WARP and did not draw geometry.
- **B3 / PR #138:** exact-pin Windows primary execution, independent downloaded-DLL/EXE inspection and re-execution, and exact-head reconciliation passed for the remaining tested fixed Stage0 string, bounded scratch-memory, span-read/write, logging and one-message-pump behaviors. Its DLL has 25 test exports and no normal imports; the separate EXE has the fixed OS/D3D11 import set. The window-pump probe returned 0, indicating no queued message in that test, not a tested interactive quit/event lifecycle.

For both B2 and B3, downloaded artifact ZIP CRCs, manifests, file counts, sizes and SHA-256 identities were independently checked. These are **probe-specific results**. They do not prove general FFI, arbitrary pointers, callbacks, general COM, the C++ translation unit, project-root sandboxing, the full Engine renderer or a shipped `SharnouEngine.exe`. PRs #137 and #138 remain review branches; their outputs must not be promoted into a product claim.

## Implementation status

The following terms follow the implementation-truth vocabulary used by #119:

- `SPECIFIED_ONLY`: a contract or requirement exists, but no implementation output is established.
- `SOURCE_PRESENT_NOT_BUILT`: source exists, but the product build route has not built it.
- `BUILT_NOT_RUNTIME_QUALIFIED`: a product binary exists, but product runtime behavior is not qualified.
- `RUNTIME_OBSERVED_NOT_INDEPENDENTLY_QUALIFIED`: runtime behavior has been observed without completed independent evidence closure.
- `INDEPENDENTLY_QUALIFIED`: only the exact bounded scope supported by the evidence has qualified.
- `NOT_IMPLEMENTED`: no implementation was found in the inspected baseline.
- `DEFERRED_OR_UNKNOWN`: evidence is insufficient to assign a stronger status.

| Capability | Baseline status | Boundary / next gate |
|---|---|---|
| Full SharnouEngine.exe product build | `DEFERRED_OR_UNKNOWN` / blocked | C++/Stage0 language and CLI mismatch; #83, #88, #89, then #76 |
| Stage0 D3D11 solid-clear probe | `INDEPENDENTLY_QUALIFIED` for the bounded probe only | #87; B2/B3 add further fixed-intrinsic probes. No geometry or product claim |
| General native FFI / COM / callbacks | `DEFERRED_OR_UNKNOWN`; current pinned Stage0 inventory identifies major unsupported surfaces | #88 static source inventory and explicit compiler capability gaps |
| Renderer headers and GPU scheduling/culling prototypes | `SOURCE_PRESENT_NOT_BUILT` | Product build and GPU runtime evidence are absent; #69 and dependent renderer gates |
| Real mesh and shader draw path in the Sharnou-native Engine | `NOT_IMPLEMENTED` in the qualified Stage0 probe path | #89 requires vertex/index buffers, input layout, shaders and actual draw |
| glTF/GLB intake | `SOURCE_PRESENT_NOT_BUILT` / bootstrap only | Existing reader is not complete glTF accessor/material/GLB support; #129 |
| KTX2 support | `SOURCE_PRESENT_NOT_BUILT` / header checks only | Header validation is not Basis transcoding or GPU upload; #72 and #129 |
| AVIF decode/ship path | `SOURCE_PRESENT_NOT_BUILT` | C++ source references AVIF decode, but product decoder/build/dependency path is not qualified |
| World streaming, gameplay, networking and server code | `SOURCE_PRESENT_NOT_BUILT` | C++ module presence/self-tests do not prove a built product runtime; #120–#128 |
| Engine local workspace and checkpoint store | `SPECIFIED_ONLY` / not qualified | #101 |
| Capability sandbox and auditable actions | `SPECIFIED_ONLY` / not qualified | #102 |
| Native test runner/evidence subsystem | `SPECIFIED_ONLY`; native implementation blocked | #130, gated by #83/#88/#89 |
| Built-in local intelligence runtime | `NOT_IMPLEMENTED` in the inspected product baseline; downstream plan blocked | #104, after native execution, dependency and security gates |
| Standalone offline product package | `SPECIFIED_ONLY` / blocked | #95, #96 and #76 |
| End-to-end Honour War creator workflow | `SPECIFIED_ONLY` / blocked | #117 after its mandatory workspace, permission, build, asset and QA gates |

These statuses apply to the inspected baseline and named probes. They are not permanent judgments on later branches; each execution must re-pin the source and re-evaluate its outputs.

## Renderer and visual qualification sequence

The intended renderer roadmap remains: real indexed geometry; authored material maps; scene/material assembly; shader and texture execution; PBR/stylized lighting; animation; GPU visibility and streaming; then measured runtime/performance qualification. These stages must be tied to a common deterministic fixture and the actual executable.

The fixture reference cited by earlier GFX issues was not present in the inspected tree. #131 records that missing-contract defect. C1 geometry (#90) and C2 materials (#91) can exist as candidate authored packages, but must not claim final fixture conformance until #131 establishes a versioned schema, coordinate system, camera, units, lighting, color and capture contract. Package structure or a preview image cannot substitute for runtime rendering and independent review.

## Runtime dependency and import policy

The dependency allowlist is Windows OS components and GPU-driver components plus shipped Sharnou-owned code/data. The finished package must not rely on separately installed compilers, SDKs, IDEs, package managers, scripting runtimes, codec packs or reverse-engineering applications.

The final executable's **actual import table and loaded-module observations** must determine the product's dependency declaration. Source includes, linker pragmas, a build contract, and imports from A1/B2/B3 test binaries are not evidence of the final Engine executable's imports. In particular, the C++ source references D3DCompiler APIs, but the product import boundary cannot be declared until the actual product PE is built and independently inspected. The Stage0 solid-clear probes do not require D3DCompiler and do not resolve that product question.

#95 defines the dependency/zero-setup contract. #96 remains blocked until an exact product executable and package exist and pass clean-host offline qualification.

## Next gated work

Independent work may proceed where the dependency graph permits it:

1. **#88 A2:** complete and independently review the pinned compiler FFI/ABI capability inventory. Do not expand compiler claims beyond the source paths and Windows output that are actually qualified.
2. **#119:** reconcile Engine/IDE/game product authority and publish an implementation-truth register across governed documents. PRs #133 and #136 are candidates, not merged authority.
3. **#131:** recover the missing fixture reference or create a new versioned deterministic visual contract. Do not invent a recovered identity.
4. **#95:** complete the dependency/zero-setup contract; it can proceed as a source-and-contract audit, but cannot certify a binary that does not exist.
5. **#101 / #102:** define the workspace and capability enforcement contracts as independent foundations; native enforcement remains gated by the accepted execution route.

#89 remains blocked until #87 and #88 satisfy its explicit prerequisites. #76 remains blocked until the compiler/Engine route is genuinely compatible. #96 and #117 remain downstream. No milestone should be promoted solely because its specification, PR branch, source files, hash or workflow badge exists.
