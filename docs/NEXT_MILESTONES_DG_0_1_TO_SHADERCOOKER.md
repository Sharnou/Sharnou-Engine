# DG-0.1 Execution Submilestones and Gated ShaderCooker Roadmap

**Programme:** Sharnou graphics dependency and ShaderCooker qualification  
**Baseline branch:** `build/e0-4-runtime-boundary-audit`  
**Current exact-binary audit:** DG-0.1  
**Governance:** each submilestone is separately evidence-qualified; no later stage is released by documentation, a green unrelated build, or a partial parser pass.

## Current implementation boundary

The DG-0.1 PowerShell parser and live-process integration have been added to the branch. The CI workflow invokes positive/negative parser fixtures and captures the exact `D3DCompiler_47.dll` path from the live interactive Engine process, when the inventory can run.

This is implementation-in-progress, not an accepted audit. The first test execution exposed a PowerShell parse error; a repair exposed a byte-buffer/local-variable collision; the next exact-head Windows run is checking the repair. Until that run and all downstream evidence are inspected, parser correctness and DG-0.1 acceptance remain pending.

The current workflow deliberately treats the separate DG-0.1 inventory as non-gating for the already-established E0.3 Engine build. A DG-0.1 `DEFER` must not be mistaken for E0.3 failure, and an E0.3 green result must not be mistaken for DG-0.1 success.

## DG-0.1A — General PE parser and fixture qualification

**Purpose:** prove the parser is safe and correct on synthetic byte fixtures before it is trusted against a real system DLL.

**Implementation surface:** `toolchain/audit-dg-0.1.ps1 -SelfTest`; workflow step `Run DG-0.1 PE parser positive and negative fixtures`.

**Required positive fixtures:**
- AMD64 PE32+ image.
- Named and ordinal-only export slots, including a non-default ordinal base.
- Forwarded export string.
- Normal import descriptor with named and ordinal thunks.
- Delay-import descriptor in RVA form.

**Required negative fixtures:**
- Invalid DOS signature.
- Invalid PE signature.
- Out-of-bounds PE header offset.
- PE32 instead of PE32+.
- Invalid export address-table RVA.
- Export name ordinal outside the function table.
- Invalid delay-import attributes.

**Acceptance:** the fixture runner executes to completion; every positive fixture yields the expected table contents; every malformed fixture is rejected with the expected error category; no exception is swallowed; exact test count and per-test results are written as machine-readable evidence. The independent verifier must agree on export names, ordinals, forwarders, static import modules/symbols and delay-import modules.

**Known scope limits:** this initial fixture suite does not yet cover every malformed directory, resource/version tree, section overlap, certificate table, API-set host resolution or recursive forwarded dependency. These must be added before aggregate DG-0.1 can be accepted.

## DG-0.1B — Exact loaded binary identity

**Purpose:** tie the audit to the exact AMD64 DLL the Engine process used, rather than an arbitrary same-named file.

**Execution:** during the interactive Engine liveness interval, enumerate the target process modules; require exactly one `D3DCompiler_47.dll`; record the full module path and process identity; hash the resolved bytes before/after parsing; record VERSIONINFO and Windows build details.

**Acceptance:** exact module path and process ID are tied to the exact interactive Engine executable SHA and source SHA; the target is AMD64 PE32+; the before/after DLL hashes match; path classification is computed from canonical paths; version fields with no value stay unknown; no SDK or alternate DLL copy is substituted.

**Defer conditions:** no module, multiple matching modules, inaccessible module path, bitness mismatch, inconsistent hashes, or insufficient OS/process evidence.

## DG-0.1C — Export, import, forwarding, and trust inventory

**Purpose:** turn the exact binary into a complete, version-specific API and dependency record.

**Required inventory:**
- Entire export address table, ordinal base and all slot states.
- Every name-to-ordinal mapping, including ordinal-only slots and forwarded exports.
- Explicit presence/absence and exact table coordinates for `D3DPreprocess`, `D3DCompile`, `D3DReflect`, `D3DGetBlobPart`, `D3DStripShader`, and `D3DDisassemble`.
- Normal import and delay-import descriptors, named and ordinal thunks.
- Direct dependency and forwarder targets, API-set contracts and any unresolved identities.
- VERSIONINFO, certificate directory and Authenticode/catalog trust details.

**Acceptance:** all table records are complete, bounds-checked and preserved in deterministic order; every unresolved item is explicit; no export address is confused with a forwarder string; the Engine's actual `D3DCOMPILER_47.dll!D3DCompile` import is reconciled to the exact target export; trust result and signature source are supported by host verification evidence.

**Important:** loaded modules are not automatically the whole dependency closure. A missing loaded target must remain unresolved until an independent resolver establishes its exact file identity. API-set names require Windows-build-specific host resolution. Recursive closure must not be silently inferred from module basenames.

## DG-0.1D — Independent evidence reconciliation and disposition

**Purpose:** independently verify every acceptance-critical fact and make the DG-0.1 decision.

**Acceptance inputs:**
- Exact source commit and parser SHA-256.
- Exact Engine executable SHA-256 and imported symbol mapping.
- Exact DLL SHA-256, version info, OS build and signature evidence.
- Primary and independently implemented export/import/delay-import summaries.
- Parser test artifacts.
- Complete and explicit dependency/forwarder resolution status.
- Hashes for every evidence artifact.

**Acceptance:** independent table summaries agree field by field; the exact binary is independently re-hashed; the full artifact package is inspected; all unresolved dependencies, signature ambiguity and unsupported metadata are resolved or explicitly dispositioned under the acceptance policy. Only then may DG-0.1 receive ACCEPT for the exact Windows Server 2022 AMD64 lane. It does not qualify Windows 10/11.

**If not:** REVISE correctable parser/evidence defects; DEFER unavailable or inconclusive binary/provenance/trust facts; EXCLUDE a malformed, wrong-architecture or unsuitable binary. No partial acceptance.

## DG-0.2 — API contract, ABI, support, and redistribution qualification

**Prerequisite:** DG-0.1D ACCEPT on the exact target binary.

**Scope:** reconcile exact exports against the approved Microsoft API/header contract; document exact calling convention and AMD64 parameter/return ABI, ordinal mapping and forwarder rules; confirm Windows build support; establish OS-provided versus separately redistributable status; document Microsoft support and licensing terms; record the exact DLL/OS pair allowed for each lane.

**Deliverables:** versioned API/ABI contract, supported-platform matrix, redistribution decision record, loader policy, negative compatibility fixtures and exact DLL/OS hash pins.

**Acceptance:** no undocumented export, ordinal guess, unverified ABI, unsupported OS target or unreviewed redistribution route remains. This milestone does not yet issue any D3DCompiler calls or create COM wrappers.

## GFX-0.1 — Sharnou-owned AMD64 COM and blob ABI

**Prerequisite:** DG-0.2 ACCEPT.

**Scope:** prove the Sharnou compiler/runtime can directly implement the selected COM vtable calls and callback interfaces. Qualify `IUnknown`, `ID3DBlob`, `ID3D11ShaderReflection` and `ID3DInclude` layouts, IIDs, slots, x64 calling convention, pointer ownership, reference counting, string/path lifetimes and HRESULT handling.

**Acceptance:** instrumented positive and negative calls show balanced AddRef/Release ownership, no double-release/use-after-release, no callback-after-free, validated output pointer/size, failure-safe HRESULT/null handling and exact-head Windows evidence.

**Hard stop:** do not add C++, MSVC, a foreign compiler, shim or wrapper if the current Sharnou runtime cannot safely express the ABI. Extend and separately qualify the Sharnou-owned compiler/runtime first.

## GFX-0.2 — HLSL preprocessing

**Prerequisite:** GFX-0.1 ACCEPT.

**Scope:** independent `D3DPreprocess` operation with project-root-confined include resolution, macro identity, canonical paths, cycle/depth/file/byte limits, source/include hashes and diagnostics.

**Acceptance:** valid macro/nested include fixtures and negative traversal, missing, cycle, reparse-point escape, network path, oversized, malformed-encoding and depth-limit tests all produce correct bounded results. It must be callable without `D3DCompile`.

## GFX-0.3 — HLSL compilation

**Prerequisite:** GFX-0.1 and GFX-0.2 ACCEPT.

**Scope:** independent `D3DCompile` call for explicitly selected D3D11 stages, entry points, profiles and flags. Capture bytecode, diagnostics, HRESULT, sizes, hashes and compiler identity.

**Acceptance:** valid vertex/pixel fixtures; syntax/type errors; missing entry; unsupported profiles; warning policy; empty/truncated input; invalid remaining include; output limits; repeatability on the exact pinned DLL/OS image. Compilation success alone does not qualify the renderer bindings.

## GFX-0.4 — Reflection and signature extraction

**Prerequisite:** GFX-0.3 ACCEPT.

**Scope:** independent `D3DReflect` plus `D3DGetBlobPart`; copy stage/version, semantics, signatures, resource bindings, constant-buffer sizes/offsets, variable metadata, and renderer contract into Sharnou-owned metadata.

**Acceptance:** frozen fixtures match exact expected descriptors and signatures; reflection and extracted signatures agree; bytecode and metadata bind to the same hash; unsupported resources fail closed; COM objects release after metadata is copied.

## GFX-0.5 — Release shader stripping

**Prerequisite:** GFX-0.4 ACCEPT.

**Scope:** `D3DStripShader` only after durable reflection/signature sidecars. Debug and release packages remain separate. Test applicable D3D11 strip flags one at a time.

**Acceptance:** debug artifact remains inspectable; stripped release shader creates valid D3D11 shader objects; sidecar hashes bind correctly; indexed-triangle and pixel-capture regressions remain within frozen tolerance. Root-signature stripping remains disabled unless a future D3D12 track qualifies it separately.

## GFX-0.6 — Shader disassembly diagnostics

**Prerequisite:** GFX-0.3 ACCEPT.

**Scope:** optional `D3DDisassemble` operation in authoring/diagnostics only.

**Acceptance:** known bytecode yields bounded, nonempty output; malformed/unsupported bytecode fails safely; output is associated with exact bytecode and compiler identity; game runtime has no disassembly dependency. This operation may be implemented after GFX-0.4 without blocking the core release path, but remains individually qualified.

## GFX-0.7 — Integrated Sharnou ShaderCooker and SHSP

**Prerequisite:** GFX-0.2 through GFX-0.6 individually qualified (GFX-0.6 may be marked not shipped in the release path if explicitly excluded).

**Scope:** Sharnou-IDE/Windows CI orchestration; versioned SHSP parser/writer; immutable compiler DLL/OS provenance; source/include/macro/flag/bytecode/reflection/signature/strip metadata; reproducible output and diagnostic logs.

**Acceptance:** deterministic same-input behavior on the pinned environment; incompatible compiler identity, corrupt package, wrong profile/stage, stale sidecar, missing metadata and binding mismatch are all rejected; every operation remains callable independently.

## GFX-0.8 — Bytecode-only game runtime and compiler-import removal

**Prerequisite:** GFX-0.7 ACCEPT.

**Scope:** Engine validates SHSP bounds/schema/hashes and renderer contract, then uses D3D11 shader-object creation from precompiled bytecode. No HLSL source compilation in game runtime.

**Acceptance:** interactive window, indexed triangle, live GPU capture, pixel scan and repeat-launch regressions pass; valid and invalid package tests pass; independently inspected final `SharnouEngine.exe` import table no longer contains `D3DCompiler_47.dll` or `D3DCompile`; only the authoring/build ShaderCooker consumes the compiler DLL. The import-table proof is taken from the actual final executable, not a build declaration.

## GFX-0.9 — GPU adapter and driver diagnostics

**Prerequisite:** existing native D3D11 lane and device-creation results are available; it may proceed as a separate diagnostics task after DG-0.2 without altering the shader gates.

**Scope:** DXGI adapter enumeration, adapter identity/vendor/device, feature level, format support, driver version where available, hardware versus WARP reporting, device-removed reason and recovery telemetry.

**Acceptance:** device/adapter identity is observed from actual DXGI/D3D11 APIs; software fallback is distinguished from hardware; device loss and unsupported feature cases are covered; no direct graphics-driver DLL import is added.

## Later independent programmes (not released by the DG/GFX sequence)

- IN-0.1 Raw Input keyboard/mouse; IN-0.2 XInput controller; IN-0.3 isolated optional DirectInput 8 only for proven legacy peripherals; IN-0.4 unified device-neutral actions and accessibility.
- CAM-0.1 third-person camera controls, preserving Honour War click-to-move and no WASD character movement.
- MAYA-0.1/0.2 version-pinned Maya authoring export and optional viewport adapter, only after exact SDK/license review.
- GEO-0.1 Sharnou-owned/offline subdivision and LOD cooker, with any third-party alternative separately licensed and qualified.
- IDE-0.1 optional Printing3D/3MF export; never a game runtime dependency.

These programmes cannot bypass the exact-binary, API/ABI, licence or evidence gates relevant to their own target DLLs and runtime boundaries. The older E0.x sequence remains unchanged: E0.4 math/transform, E0.5 resource ownership, E0.6 mesh/camera/depth, E0.7 asset parity, E0.8 scene/runtime.

## Immediate execution rule

Only DG-0.1A is the next active qualification target until its Windows parser fixture run passes. After DG-0.1A, DG-0.1B, DG-0.1C and DG-0.1D proceed sequentially. DG-0.2 is blocked until DG-0.1D ACCEPT. No API-call implementation, runtime import change or later GFX milestone may be promoted by a green E0.3 build alone.
