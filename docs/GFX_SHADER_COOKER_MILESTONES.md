# Sharnou ShaderCooker — GFX Milestone Specifications

**Status:** Future implementation specifications; no shader-toolchain implementation is claimed by this document.  
**Planning branch:** `build/e0-4-runtime-boundary-audit`  
**Planning baseline:** the E0.3 exact-head Windows build/capture evidence for commit `79fda40f8b2e5f2bff19a3b3b2974698c9bd6c2a`.  
**Target:** Windows 10/11 AMD64; D3D11 shader model/profile requirements to be pinned per renderer stage.  
**Toolchain constraint:** Sharnou-owned source, ABI and orchestration; no MSVC, C++ shim, Clang, MinGW, CMake, third-party assembler/linker or automatic tool downloads.

## 1. Engineering decision

The six requested names are functions exported by one Windows component, `D3DCompiler_47.dll`; they are not six separate DLLs. They will be made independently callable as six Sharnou-owned ShaderCooker operations:

1. `D3DPreprocess`
2. `D3DCompile`
3. `D3DReflect`
4. `D3DGetBlobPart`
5. `D3DStripShader`
6. `D3DDisassemble`

They share compiler-owned blob interfaces and COM/callback ABI rules. Independent means each operation has its own explicit input/output contract, callable test mode, failure reporting and acceptance tests—not that each is a stand-alone binary or has an independent DLL.

The ShaderCooker belongs inside the Sharnou-IDE authoring/build workflow and Windows CI. It is not a new user-installed prerequisite and is not part of the gameplay frame loop.

### Required versus optional

| Function | Decision | Why |
|---|---|---|
| `D3DPreprocess` | Required explicit stage when the source pipeline uses macros/includes | Securely resolve and hash the exact HLSL include closure; produce auditable preprocessed source and mapped diagnostics. |
| `D3DCompile` | Required | Produce actual shader bytecode for the supported D3D11 shader profiles. |
| `D3DReflect` | Required | Validate shader inputs/outputs, resources, constant buffers and engine binding contracts. |
| `D3DGetBlobPart` | Required | Extract and verify shader signature parts; avoids reliance on legacy signature helper exports. |
| `D3DStripShader` | Conditional release operation | Reduce final package data only after debug/reflection/signature data is safely retained elsewhere. |
| `D3DDisassemble` | Optional developer diagnostics | Provide readable assembly for shader debugging and failed-build investigation; never needed to run the game. |

Do not indiscriminately call all six on every shader. The cooker uses the selected operation according to the stage and package profile.

## 2. DG-0.1 — Exact D3DCompiler binary identity

**ACCEPTED — BOUNDED SCOPE** for the exact Server 2022 Datacenter AMD64 DLL hash recorded in the [DG-0.1 final inventory](DG_0_1_D3DCOMPILER_BINARY_INVENTORY.md). The 109 transitive delay-only edges are explicitly excluded from the approved target dependency claim; no full transitive closure is asserted. This does not qualify Windows 10/11, API calls, ABI, or redistribution.

### Objective

Establish the exact `D3DCompiler_47.dll` identity used by the supported Windows build/cooking lane. The documented API list is not proof that a particular on-disk Windows build exports the same names, ordinals or forwarders.

### Required inventory

- Exact path and whether the file is a Windows system component or app-local binary.
- File/product version, original filename, company and product metadata.
- PE machine, PE32/PE32+ format, subsystem, image size and section layout.
- SHA-256 and Authenticode signature status/signer.
- Export names, ordinals, name-to-ordinal mappings, forwarded exports and ordinal-only exports.
- Static imports, delay imports and resolved/transitive dependencies.
- Windows edition/build and architecture.
- Availability of all six requested named exports.

### Acceptance

Every inventory fact is derived from the exact binary and supported Windows image. Missing DLL, unsupported architecture, missing export, unknown forwarder, invalid signature or inconclusive provenance is DEFER/REVISE. Do not copy a DLL into the repository or game folder as a shortcut.

## 3. DG-0.2 — API, ABI, support and redistribution qualification

### Objective

Bind documented function contracts to the exact DG-0.1 binary and define the approved Windows support matrix.

### Acceptance

- Confirm exact function names and ordinals from the binary's export directory.
- Confirm supported API declarations and parameter types against the exact Microsoft header/SDK contract used for implementation.
- Record calling convention, pointer width, structure layout, enum values, interface IDs and HRESULT behavior.
- Record the supported Windows versions/builds and whether a binary is OS-provided or has any separately reviewed redistribution route.
- Explicitly identify that the HLSL compiler API is only a shader-authoring/build dependency; it is not the Sharnou language/native executable compiler.
- Record compiler DLL file version and SHA-256 in every ShaderCooker evidence package.

No undocumented export, ordinal guess or version-mismatched interface may be called.

## 4. GFX-0.1 — Sharnou-native ABI and COM/blob ownership

### Objective

Prove Sharnou-native code can call the selected exports and correctly own the interfaces they return.

### Required interfaces

- `ID3DBlob`: verify the inherited COM methods and the exact `GetBufferPointer`, `GetBufferSize` and `Release` slots/calling conventions against the approved interface declaration.
- `ID3D11ShaderReflection`: verify interface ID, returned pointer ownership, methods used for descriptor/resource/constant-buffer inspection, and release behavior.
- `ID3DInclude`: implement the exact `Open`/`Close` callback contract and lifetime needed by preprocessing/compilation. Validate object layout, callback calling convention, path context and output-buffer ownership.
- Any required `IUnknown` operations: exact vtable layout, reference counts and lifetime.

### Acceptance

- ABI probes run on AMD64 Windows.
- Returned pointers and sizes are validated before dereference.
- Each acquired COM reference is released exactly once.
- No use-after-release, double-release, allocator mismatch or callback-after-free.
- Error HRESULTs and null/partial outputs fail closed.
- Positive and negative call fixtures run under memory/lifetime diagnostics available in the approved environment.

**Hard stop:** if current Sharnou compiler/runtime cannot emit safe COM vtable calls or callbacks, do not create a C++ or foreign-compiler shim. Extend and independently qualify the Sharnou-owned compiler/runtime ABI first. No shader milestone beyond GFX-0.1 is authorized until this boundary works.

## 5. GFX-0.2 — Independent HLSL preprocessing

### Function

`D3DPreprocess`.

### Operation contract

Inputs: bounded HLSL source bytes, source identity, explicit macro set and Sharnou-controlled include resolver.

Outputs: preprocessed HLSL bytes, compiler diagnostics, include dependency list, source/include hashes and an operation report.

The include resolver must:
- Canonicalize every source and include path.
- Restrict reads to the approved project/shader roots.
- Reject path traversal, disallowed absolute paths, reparse-point escapes and network paths.
- Detect include cycles and enforce maximum depth, file count and total byte budgets.
- Hash every consumed include and preserve source-to-preprocessed diagnostic mapping.
- Never silently substitute a missing include or fetch remote content.

### Acceptance

Positive macro/nested-include fixtures; missing include; include cycle; duplicate include; path traversal; absolute-path escape; reparse-point escape; oversized source/include; excessive include depth; invalid encoding; and reproducible dependency hashes.

Each invocation must be callable and tested without running `D3DCompile`.

## 6. GFX-0.3 — Independent HLSL compilation

### Function

`D3DCompile`.

### Operation contract

Inputs: preprocessed source bytes, source identity, entry point, exact target profile and explicit compile flags.

Outputs: bytecode blob, diagnostics blob when present, HRESULT, bytecode size/hash, compiler DLL identity and a compile report.

The initial profile matrix must be limited to the actual shader stages the D3D11 renderer uses. Do not claim SM 6.x or DXIL support through the D3D11 compiler path.

### Acceptance

- Valid vertex and pixel shader fixtures.
- Invalid syntax and type fixtures.
- Missing entry point.
- Unsupported profile.
- Deliberate compiler warning.
- Empty/truncated source.
- Include directives remaining after the canonical preprocessing stage.
- Null/empty output blob and failing HRESULT.
- Output size bounds and bytecode hash verification.
- Same compiler binary/OS image repeatability test.

The cooker must distinguish warnings from errors according to an explicit policy. Compiler success does not by itself qualify a shader for the Engine's resource-binding contract.

## 7. GFX-0.4 — Independent reflection and signature extraction

### Functions

`D3DReflect` and `D3DGetBlobPart`.

### Reflection output

Copy the required data into a Sharnou-owned manifest:
- Shader stage/version and entry metadata.
- Input and output signature parameters and semantic information.
- Bound resources, type, dimension, slot/register and count.
- Constant-buffer names, byte sizes and binding points.
- Variable names, types, offsets and sizes.
- Required input-layout contract.
- Any unsupported resource or shader feature that the current renderer cannot consume.

### Signature extraction

Use `D3DGetBlobPart` with explicit supported `D3D_BLOB_PART` values to extract input/output signature blobs. Record the selected enum, returned byte count and SHA-256. Do not rely on the legacy `D3DGetInputSignatureBlob`/`D3DGetOutputSignatureBlob` helper exports for the primary implementation.

### Acceptance

- Frozen reflection fixtures match expected semantics, resource bindings and constant-buffer layout.
- Input/output signature extraction succeeds for the accepted fixtures.
- Signature data and reflection manifest agree.
- Unsupported or absent blob parts fail with explicit classifications.
- Bytecode and reflection are bound to the same hash.
- COM reflection/blob objects are released safely after all required metadata has been copied.

Neither function needs to run in the game frame loop.

## 8. GFX-0.5 — Safe release shader stripping

### Function

`D3DStripShader`.

### Policy

Maintain separate debug and release artifacts. Before stripping:
1. Complete reflection.
2. Extract and hash required signatures.
3. Serialize and validate the Sharnou reflection/binding manifest.
4. Record source, include, compiler and original bytecode hashes.

Test the D3D11-applicable strip flags individually. The `D3DCOMPILER_STRIP_ROOT_SIGNATURE` flag is not part of the initial D3D11 shader profile and must remain disabled unless a separately qualified D3D12/root-signature programme adopts it. In particular, reflection data must not be stripped until the Sharnou metadata sidecar is durable and verified. Preserve debug information for debug packages. Do not strip unrecognized or contractually required private/test data by default.

### Acceptance

- Debug package remains inspectable.
- Release package strips only the explicitly authorized categories.
- The sidecar and bytecode are cryptographically linked by the manifest.
- Final stripped bytecode is accepted by the D3D11 shader-object creation validation path.
- Rendering and pixel capture remain unchanged within the existing test tolerance.
- Package corruption, stale sidecar, wrong flag and hash mismatch fail closed.

This is a conditional release optimization, not a prerequisite for basic shader compilation.

## 9. GFX-0.6 — Independent shader disassembly diagnostics

### Function

`D3DDisassemble`.

### Purpose

Generate readable shader assembly for a developer-facing shader inspection/diagnostics view and failed-build report.

### Acceptance

- Known bytecode fixtures produce bounded nonempty disassembly output.
- Malformed/unsupported bytecode fails without crashing the cooker.
- Output encoding and size limits are validated.
- Disassembly is associated with the exact bytecode/compiler identity.
- Runtime imports and frame execution do not depend on disassembly.

No release game package needs to contain disassembly unless an explicit debugging profile requests it.

## 10. GFX-0.7 — Integrated Sharnou ShaderCooker and SHSP package

### Objective

Orchestrate the independently tested operations inside Sharnou-IDE's existing build/authoring workflow and Windows CI.

### Proposed package

Use a versioned Sharnou Shader Package identifier `SHSP`. The exact binary schema is not frozen until its own implementation specification and parser tests exist.

Minimum package/manifest content:
- Schema version, shader stage, target profile and entry point.
- Source HLSL SHA-256 and preprocessed-source SHA-256.
- Normalized include paths and every include SHA-256.
- Macro/define set and compile flags.
- Exact Windows build and `D3DCompiler_47.dll` version/SHA-256.
- Bytecode size/SHA-256.
- Reflection and signature metadata.
- Strip flags and pre-strip/post-strip hashes.
- Debug/disassembly references for non-release profiles.
- Package hash and Engine shader-contract version.

### Acceptance

- Exact same inputs and pinned compiler environment reproduce the expected output/hash.
- Different compiler or Windows DLL versions are detected and recorded, not silently treated as identical.
- Corrupt package, wrong schema, wrong stage/profile, missing metadata, hash mismatch and incompatible renderer binding are rejected.
- Every one of the six function operations can be invoked/tested independently.
- Integrated cooking produces a complete evidence manifest and logs.

## 11. GFX-0.8 — Runtime bytecode-only loading; remove compiler from game imports

### Objective

Move HLSL compilation entirely out of the shipped game runtime.

### Implementation

- Engine validates the SHSP schema, byte ranges and hashes before use.
- Engine validates shader stage/profile and compatibility with its renderer contract.
- Engine creates D3D11 shader objects from compiled bytecode. D3D11's `CreateVertexShader` and corresponding shader-creation methods consume bytecode; they do not require runtime HLSL source compilation.
- Engine validates the reflection sidecar against the renderer's expected input layout and resource bindings.
- Retain a clear shader-load failure path; do not fall back to silently compiling HLSL in the game.

### Acceptance

- Runtime works with precompiled SHSP packages.
- Positive and negative package tests pass.
- Interactive window, indexed triangle and actual GPU capture tests pass.
- The independent capture/pixel-verification baseline is preserved.
- The final `SharnouEngine.exe` import table no longer contains `D3DCompiler_47.dll` or `D3DCompile`.
- The ShaderCooker/build lane is separately identified as the only HLSL compiler consumer.
- Repeated game launches work without runtime shader compilation.

Do not remove the current runtime `D3DCompile` import before GFX-0.8 has passed on an exact Windows source SHA.

## 12. Qualification and governance

Every milestone uses:
- Exact source commit and implementation diff.
- Exact `D3DCompiler_47.dll` version/hash and OS build where used.
- Actual invocation of the named API, not a simulated marker.
- Positive and negative fixtures.
- Actual HRESULTs, outputs, diagnostics, output sizes and hashes.
- COM/callback lifetime evidence.
- Independent evidence verification.
- Existing Engine rendering regression evidence for changes that affect runtime integration.

Outcomes are ACCEPT / REVISE / DEFER / EXCLUDE. Documentation, API presence or one successful call is not aggregate qualification. GFX milestones remain sequentially gated.

## 13. Immediate next action

**DG-0.2A — Microsoft API declarations and source provenance is ACCEPTED — BOUNDED SCOPE.** Its exact source capture and independent 128/128 verification are recorded in [DG-0.2A API Declaration and Source Pin](DG_0_2A_API_DECLARATION_PIN.md). The next gated prerequisite is **DG-0.2B.1 — Windows AMD64 primitive types and data layout**, defined in [the B.1 specification](DG_0_2B_1_PRIMITIVE_TYPES_LAYOUT.md) and tracked in [issue #6](https://github.com/Sharnou/Sharnou-Engine/issues/6) under parent [issue #5](https://github.com/Sharnou/Sharnou-Engine/issues/5). The complete DG-0.2B–F sequence is specified in [DG-0.2 API/ABI/support milestones](DG_0_2_API_ABI_SUPPORT_MILESTONES.md). No D3DCompiler export call, COM wrapper, callback, runtime integration or Engine import change is authorized until DG-0.2F is independently ACCEPTED.

## 13A. DG-0.2A qualification boundary

DG-0.2A closed the source/declaration question only. It pinned six Microsoft API prototypes and the supporting headers/interfaces and bounded enum/input semantics. It did **not** qualify call frames, primitive layouts, COM vtable slots, any Windows client DLL, redistribution, module loading, or runtime functionality. ShaderCooker milestones remain blocked; the next authorized work is DG-0.2B.1 only, not GFX-0.1.

## 14. Primary references

- D3DCompiler function index: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/
- `D3DCompile`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- `D3DPreprocess`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess
- `D3DReflect`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect
- `D3DGetBlobPart`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart
- `D3DStripShader`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader
- `D3DCOMPILER_STRIP_FLAGS`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3dcompiler_strip_flags
- `D3DDisassemble`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble
- D3D11 `CreateVertexShader`: https://learn.microsoft.com/en-us/windows/win32/api/d3d11/nf-d3d11-id3d11device-createvertexshader
