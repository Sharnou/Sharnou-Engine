# GFX-0.1 — Renderer and Asset Baseline Evidence (2026-12-11)

## Disposition

**SOURCE_BASELINE_PARTIAL_PASS / GFX-0.1 NOT ACCEPTED.** The exact source baseline, declared build entry and source-level renderer/asset behavior have been recorded. The actual Sharnou compiler executable/build, final product import table, real hardware renderer capture, and authored visual fixture are not available in the inspected baseline. No source or binary promotion is implied.

- Engine baseline: `4b570a462543dcee3f16287219236727e4b2c5ff`
- Source inventory: `tests/gfx/GFX-0.1-Baseline-Source-Inventory.json`
- Visual fixture contract: `tests/gfx/GFX-0.1-Visual-Fixture-Spec.json`
- Scope: exact source and declared build-contract inspection, not runtime or product binary qualification.

## Build target and reachability

The build script `toolchain/build-sharnou-engine.ps1` (blob `506b9595b817e90e5ba48b12d05fcd3d90451547`) declares `src/SharnouEngine.cpp` as its entry and forwards it through `--entry`. It requires the self-contained Sharnou compiler, which is fail-closed if missing. The contract file (blob `2fff6bb8420991a87e7a0797580d362df9b3c2d7`) prohibits external compiler downloads. The inspected Git tree has no checked-in approved compiler binary in the configured locations.

The checked-in `.github/workflows/windows-build.yml` (blob `91e7618babff8269b8f541908761dffc68e87344`) executes policy/contract checks and invokes `--self-test` only if an already-present runtime binary exists. It does not call `toolchain/build-sharnou-engine.ps1`; therefore the workflow does not establish a fresh product build, object/link map, or final executable.

The declared primary translation unit directly includes the asset-intake header, which includes the KTX2 header. It does not directly include the render helper headers. The separate `src/RuntimeSelfTest.cpp` includes several render and streaming helpers, but is not the declared entry argument in the product build script. Until the proprietary compiler's source enumeration and emitted build/link map are produced, helper-header inclusion in a product binary remains **unproven**. Do not count a header file or self-test as evidence of a shipping feature.

## Primary renderer observations

At the exact baseline, `src/SharnouEngine.cpp` (blob `41eed35c2f676d9e65d2b7184718728264ea1243`) includes D3D11, DXGI, D3DCompiler and AVIF headers, and declares D3D11/DXGI/D3DCompiler/User32 link pragmas. The inline renderer compiles one VS and one PS using two `D3DCompile` calls (`vs_5_0` and `ps_5_0`). The pixel shader samples a single albedo texture and applies a single diffuse dot-product factor with a low clamp. This is a basic textured Lambert path, not the requested anime/watercolor renderer.

The swap chain is two-buffer, windowed, flip-discard, single-sample `DXGI_FORMAT_R8G8B8A8_UNORM`, with `Present(1,0)`. The call requests `D3D_DRIVER_TYPE_HARDWARE`. That source setting is not proof of the actual adapter, feature level, driver, format support, or successful hardware execution. The SDR UNORM target does not establish an HDR intermediate, tone mapping, bloom or HDR presentation path. The inspected primary source does not establish outline generation, four-band toon diffuse, screen-space AO, bloom, temporal anti-aliasing, or LOD-stable outlines.

The compute/visibility helpers are real source implementations but are separate from the declared main translation unit: `GpuDrivenScene.hpp`, `GpuHiZPyramid.hpp` and `ProductionGpuVisibility.hpp` each include D3DCompiler and contain compute shader compilation/resource code. `GpuSkinning.hpp` contains HLSL text but no dispatch/binding path in that header. The CPU LOD/frustum, batching, shadow culling and Hi-Z helpers are not GPU implementations. In particular, the CPU Hi-Z occlusion method samples the final pyramid's single scalar and ignores the rectangle arguments. The transient allocator is a CPU byte vector; the frame graph is CPU dependency scheduling; neither establishes GPU heap allocation, resource hazards, queue execution or fences.

## Asset and streaming observations

- `RuntimeAssetIntake.hpp` is a constrained bootstrap scene intake, not demonstrated full glTF 2.0 / GLB support for accessors, buffer views, sparse accessors, material extensions, animation and scene graphs.
- `Ktx2Container.hpp` checks the identifier and selected basic header values. It does not validate the full KTX2 header/level index/DFD/SGD/layout or carry out Basis transcoding and GPU format selection.
- AVIF code decodes to CPU RGBA8. A D3D11 immutable texture upload path exists, but decode time, upload completion, mip generation and actual GPU residency are not measured.
- `AsyncWorldStreaming.hpp` runs CPU file jobs and may mark a cell Resident after checking a file path. That is not proof of parsed geometry, uploaded GPU textures/buffers or fence-completed residency.
- `StreamingUploadQueue.hpp` queues CPU byte vectors; it exposes no D3D resource creation, copy queue, completion fence, resource state or deferred destruction contract.
- The baseline asset tree contains branding/readme contract files but no hand-painted scene/material fixture, glTF/GLB, KTX2 or AVIF sample assets. The visual fixture below therefore remains a contract, not a built scene corpus.

## Visual fixture and acceptance lock

`GFX-0.1-Visual-Fixture-Spec.json` sets the deterministic 1920x1080 reference camera, coordinate system, character/armor/foliage/architecture/transparency geometry recipe, warm-sun pastel palette, four toon thresholds, stylized PBR, outline widths, AO/bloom reference controls, explicit color-space policy, three hardware capability tiers and a reproducible performance measurement protocol.

The contract deliberately labels authored watercolor source maps and final geometry files as **not materialized**. This is not an excuse to use random procedural noise or synthetic textures as a substitute for human-authored art. Before any image-based acceptance, the source assets, ownership/license provenance, source SHA-256, conversion pipeline, KTX2 profile, mip data and output hashes must be included in a closed manifest.

Performance is to be measured on named hardware rather than assigned one universal FPS requirement. Raw CPU/GPU frame samples, GPU pass timestamps, cold/warm load latency, CPU decode/transcode time, upload completion latency and GPU memory peaks must be retained; report P50/P95/P99 across repeatable runs.

## Dependency boundary

The source's `d3dcompiler.h`, pragma and `D3DCompile` calls prove only source-level references. They do **not** prove which DLLs the proprietary compiler statically links, dynamically imports, delays loads, forwards through another module or strips from the final `SharnouEngine.exe`. The final executable and every distributed DLL must be parsed after a real build, including normal/delay/bound imports and runtime-loaded dependencies. Until that exists, `D3DCompiler_47.dll` is a **source-level dependency risk, not a verified import-table fact**.

The required boundary remains: Sharnou-owned shader compiler output, no external compiler fallback, no mandatory third-party toolchain installation on user PCs, and no blanket claim of D3D12/DirectStorage support until the actual binaries and execution paths prove it.

## Remaining evidence gates

1. **Build graph:** produce the approved Sharnou compiler binary through the existing Sharnou-owned route, perform the pinned build, emit compiler/build logs, complete object/translation-unit inclusion map and exact output hashes. No downloaded external toolchain.
2. **Import closure:** inspect the resulting `SharnouEngine.exe` and all distributed DLLs, including imports, delay imports, bound imports, TLS/CLR, dynamic-load evidence and the actual module set.
3. **Hardware capture:** execute the exact product on a real hardware adapter; capture vendor/device/driver, feature level, display mode/format, resolution, CPU/GPU timing distributions and VRAM. Software/WARP can be separately retained as fallback evidence only.
4. **Fixture materialization:** create actual deterministic geometry and obtain authored watercolor maps; freeze source/output assets and a closed manifest.
5. **Independent rerun:** a separately implemented reviewer must reproduce source hashes, build map, import evidence, fixture hashes and captures, and report zero unexplained differences.

## Decision

GFX-0.1 remains **OPEN / NOT ACCEPTED**. The source-only partial evidence is useful and exact, but cannot replace the missing product build, import table, hardware run, authored scene assets or independent runtime reproduction. GFX-0.2 through GFX-0.6 already exist as the subsequent roadmap gates; this work does not duplicate or promote them.


## Source-baseline subgate execution record — 2026-12-11

Workflow run `48807000616` completed with all three jobs successful: source-only pinned audit, independent Git object identity inventory, and exact-head path/blob reconciliation. The downloaded primary ZIP (artifact `16535035369`, 2,451 bytes, SHA-256 `e7467c883ae36a8a499b46b1bb9bfe0c21ce5d05ae305f1179f79e975f283e86`) passed CRC inspection; its SHA256SUMS record matched the 5,346-byte JSON source audit report. The downloaded independent ZIP (artifact `16532963573`, 1,253 bytes, SHA-256 `fa578cc3cc88ea824f3eb00d1fcf46fbf8fc295aa733afc79e1a08109cbe09c4`) passed CRC inspection. Their 24 source path/blob records matched exactly.

The verified source-level counts are: 2 `D3DCompile` calls in `src/SharnouEngine.cpp`, 1 AVIF decoder creation call, 0 direct render-helper includes in that production entry, and 10 render-helper includes in the separate self-test translation unit. The baseline has no approved Sharnou compiler executable in the pinned tree, its current Windows build workflow does not invoke the product build script, and its asset tree contains no authored texture or scene fixture.

**Source-baseline subgate ACCEPT; GFX-0.1 overall remains NOT ACCEPTED.** The workflow did not build the proprietary compiler or product executable, did not produce an object/link map or final EXE/DLL import inventory, did not execute on a real adapter, and did not materialize authored visual assets. Those are hard remaining gates; source references alone do not establish runtime imports or product capabilities.
