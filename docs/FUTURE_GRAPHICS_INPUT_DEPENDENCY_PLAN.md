# Future Graphics and Input Dependency Plan

**Status:** Proposed future architecture; no runtime integration authorized by this document.  
**Repository:** `Sharnou/Sharnou-Engine`  
**Planning base:** `79fda40f8b2e5f2bff19a3b3b2974698c9bd6c2a`  
**Primary target:** Windows 10/11 AMD64, PE32+, D3D11/DXGI  
**Architecture rule:** Sharnou-owned engine contracts; versioned optional adapters; no unreviewed DLL imports.

## 1. Purpose and decision

The goal is to add useful graphics, content-authoring and input capabilities—not to enlarge the executable's import table. Each candidate below is classified independently.

**Evidence status updated 2026-12-07:** the exact Windows Server 2022 Datacenter AMD64 `D3DCompiler_47.dll` was inspected and DG-0.1 was ACCEPTED within a bounded scope. Exact file SHA-256: `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`; workflow run #265 / ID `47821218401`; source `a96d915f4076075bb7292a8442bf6a2b9b062e16`. The accepted scope includes the target DLL's full PE/export/import inventory, valid catalog signature, all direct static imports and forwarder dependencies. It does not claim a fully resolved transitive Windows-module delay-import graph: 89 delay edges were not loaded and 20 API-set host mappings remained unresolved, and all 109 are explicitly excluded from the target dependency support claim. See `docs/DG_0_1_D3DCOMPILER_BINARY_INVENTORY.md` for the exact boundary.

**DG-0.2A evidence status updated 2026-12-07:** ACCEPTED — BOUNDED SCOPE. Source commit `83deaafdc75b5c65cd34626cf17db55e865050d1`; Windows Server 2022 AMD64 workflow #23 / ID `47837342802` SUCCESS; artifact `16065459632`, SHA-256 `189c528cd8e867823d533db9bf4caaa771f65702c880485302be3272de19a68e`; independent verifier `PASS_DG_0_2A_ACCEPTANCE_CRITERIA_BOUNDED_SCOPE`, 128/128. The bounded declaration scope includes six D3DCompiler prototypes, exact Microsoft SDK source headers, shared types/interfaces/enums/flags/IID and two documented discrepancies explicitly retained and resolved within the supported domain. D3DGetBlobPart is supported only for a D3DCompile-produced ppCode ID3DBlob; D3D_INCLUDE_TYPE is LOCAL=0 / SYSTEM=1 and the D3D10 names are aliases to those same values. See `docs/DG_0_2A_API_DECLARATION_PIN.md`.

**DG-0.2B evidence status updated 2026-12-07:** B.1–B.7 are all ACCEPTED — QUALIFIED; aggregate static ABI baseline complete. B.7 final exact head `004ecc327235905137ac83e4eea0f5381b5943b3`; Windows run #13 / ID `47904639915`; Native Engine run #437 / ID `47904639767`; artifact #16096718124 SHA-256 `bcd912476bebc618926cc0e35e323fbf67c5d82b797ea8dcb484d0331e9fa587`; external ZIP/manifest/source-span audit passed. All 14 stack labels explicitly use `0x` hexadecimal notation. The B-series work remained static; no D3DCompiler function, COM method, callback or DLL load occurred.

**Next authorized target:** DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility ([issue #14](https://github.com/Sharnou/Sharnou-Engine/issues/14)), within parent DG-0.2C ([issue #13](https://github.com/Sharnou/Sharnou-Engine/issues/13)). C.1 is READY FOR EXECUTION — SPECIFICATION ONLY; C.2 per-image DLL inventory is blocked until C.1 is accepted. DG-0.2D, DG-0.2E and DG-0.2F remain sequential gates. No D3DCompiler function, COM method or callback call is authorized until DG-0.2F receives independent ACCEPT. The current Engine executable still imports D3DCompile; GFX-0.8 remains the future gate for runtime bytecode-only loading and actual import-table removal.

**Remaining evidence limitation:** other Windows 10/11 images, Maya versions, Printing3D components and all other candidate DLLs remain uninspected at the byte/export level. Their exact paths, versions, PE identities, exports, imports, signatures, licensing and ABI cannot be certified from filenames or documentation. Autodesk C++ class methods and WinRT interface methods are not equivalent to a flat PE export list. Every other binary requires its own exact-target inventory before implementation.

## 2. Independent candidate assessment

### 2.1 D3DCompiler_47.dll — ISOLATE TO SHADER COOKER; REMOVE FROM GAME RUNTIME AFTER GFX-0.8

**Known use in current Engine baseline:** the E0.3 PE import inventory reported `D3DCompile`. This confirms an HLSL compiler dependency in the current interactive executable; it does not mean every function below is imported or called.

The documented `d3dcompiler.h` function surface includes:

| Function | Capability | Planned disposition |
|---|---|---|
| `D3DCompile` | Compile HLSL/effect source into target bytecode | Mandatory isolated ShaderCooker operation; remove game-runtime import after GFX-0.8 |
| `D3DCompile2` | HLSL compilation with extra options | Optional cooker |
| `D3DCompileFromFile` | Compile HLSL from a file | Optional cooker |
| `D3DPreprocess` | Macro/include preprocessing without compilation | Explicit secure preprocessing operation when macros/includes are used |
| `D3DReflect` | Reflect compiled shader inputs, outputs, resources and constant-buffer metadata | Mandatory isolated cooker validation operation |
| `D3DReflectLibrary` | Reflect HLSL function libraries | Defer until shader libraries exist |
| `D3DCreateBlob` | Allocate a compiler blob | Utility |
| `D3DGetBlobPart` | Extract a selected compiled-shader part | Mandatory signature/metadata extraction operation |
| `D3DSetBlobPart` | Attach/update private shader data | Optional metadata packaging |
| `D3DGetInputSignatureBlob` | Extract input signature | Prefer generic blob-part API where supported |
| `D3DGetOutputSignatureBlob` | Extract output signature | Prefer generic blob-part API where supported |
| `D3DGetInputAndOutputSignatureBlob` | Extract both signatures | Legacy compatibility only; verify availability |
| `D3DStripShader` | Remove selected non-runtime shader data | Conditional release-only operation after metadata is persisted; retain debug bytecode |
| `D3DDisassemble` | Disassemble compiled shader bytecode | Optional isolated developer diagnostic; never required by runtime |
| `D3DDisassembleRegion` | Disassemble a bytecode region | Advanced diagnostics |
| `D3DDisassemble10Effect` | Disassemble legacy D3D10 effect bytecode | Exclude from initial pipeline |
| `D3DGetDebugInfo` | Retrieve shader debug information | Debug-only |
| `D3DGetTraceInstructionOffsets` | Map instructions to byte offsets | Profiling/debug-only |
| `D3DCompressShaders` | Compress a shader set | Optional package optimization after measurements |
| `D3DDecompressShaders` | Decompress shader sets | Optional; only if packaging uses this format |
| `D3DCreateLinker` | Create an HLSL function linker | Defer; no current requirement |
| `D3DCreateFunctionLinkingGraph` | Construct function-linking graph | Defer; no current requirement |
| `D3DLoadModule` | Load a shader module interface | Defer with shader-library work |
| `D3DReadFileToBlob` | Read a file into a compiler blob | Cooker utility; not required in shipped runtime |
| `D3DWriteBlobToFile` | Write a blob to disk | Cooker utility; not required in shipped runtime |

**Decision for the six requested functions:** all six are important enough to add to the future Sharnou shader toolchain, but they have different criticality and must not all become game-runtime dependencies.

| Function | Sharnou-owned stage | Priority | Independent invocation rule |
|---|---|---|---|
| `D3DPreprocess` | Preprocess HLSL, resolve approved macros/includes, preserve diagnostic line mapping | REQUIRED pipeline capability | Expose a standalone preprocess/validate operation. Use a Sharnou-owned `ID3DInclude` resolver with project-root containment, path canonicalization, include-cycle/depth/size limits and per-include SHA-256. Do not accept arbitrary working-directory or network includes. |
| `D3DCompile` | Compile the already-preprocessed HLSL into the selected D3D11 shader profile (initially the profiles required by the active D3D11 renderer) | REQUIRED | Expose a compile-only operation taking source bytes, source identity, entry point, profile and explicit flags. Capture HRESULT, compiler diagnostics and bytecode. |
| `D3DReflect` | Inspect compiled shader stage, input/output parameters, resource bindings, constant buffers, variables and sizes | REQUIRED | Expose a reflection-only operation over existing bytecode. Copy all required reflection data into a Sharnou-owned manifest before releasing the COM reflection interface. |
| `D3DGetBlobPart` | Extract input/output signature blobs and other specifically approved compiler blob parts | REQUIRED | Expose a signature-extraction operation over compiled bytecode. Prefer this generic API over the legacy input/output signature helper exports; record the exact `D3D_BLOB_PART` selected. |
| `D3DStripShader` | Produce release bytecode with explicitly selected debug/test/private/reflection data removed | CONDITIONAL RELEASE STEP | Expose a strip operation, but only after reflection/signature metadata has been captured, validated and persisted. Retain an unstripped debug package. Never strip reflection before the Sharnou manifest is safely written and verified. |
| `D3DDisassemble` | Produce readable shader assembly for IDE diagnostics and failed-build investigation | OPTIONAL DEVELOPER TOOL | Expose a disassemble-only operation over bytecode. It is not required to build or launch the game and must not be called in the normal frame loop. |

**These are six exports from one compiler DLL, not six independent DLLs.** They are independently callable stages behind six Sharnou-owned operations, but share the compiler's blob and COM ABI contracts. They are not six separately redistributable runtime components.

### Independent execution boundary

Implement a Sharnou-owned `ShaderCooker` capability as part of the existing Sharnou-IDE build pipeline and Windows CI. Do not introduce a new user-installed prerequisite. The cooker must have its own input/output contract, logs, versioned test fixtures and failure isolation; it must run separately from the game process.

The current E0.3 native executable imports `D3DCompile`. That is accepted only as a temporary bootstrap arrangement. The intended final boundary is:

- The build/authoring shader-cooking lane may call the audited Windows `D3DCompiler_47.dll` exports.
- The shipped `SharnouEngine.exe` consumes only a verified Sharnou shader package and creates D3D11 shader objects from bytecode.
- The game runtime must not import or load `D3DCompiler_47.dll` after the bytecode-only migration is qualified.
- The compiler DLL is not a replacement for, or an external compiler for, the Sharnou language/native executable toolchain. Its approved scope is HLSL shader authoring/cooking only.
- No C++, MSVC, Clang, MinGW, CMake, external assembler/linker, generated C++ shim or hidden toolchain may be introduced to bridge the calls.

### ABI and ownership prerequisite

Before calling any of the six exports from Sharnou-native code, qualify the actual AMD64 ABI for:

- `ID3DBlob` buffer-pointer, buffer-size and `Release` vtable calls.
- `ID3D11ShaderReflection` interface identity, method slots, descriptors and `Release`.
- `ID3DInclude` callback object layout, `Open`/`Close` calling convention, callback lifetime and error propagation.
- HRESULT handling, null output pointers, byte-length bounds, allocation ownership and COM reference counts.

All compiler-created blobs/interfaces must be released exactly once. Copy bytes/metadata into Sharnou-owned bounded storage before releasing their COM objects. Never free compiler-owned memory with an unrelated allocator. If the current Sharnou compiler cannot safely implement the required COM interfaces or callbacks, stop at the ABI milestone and extend the Sharnou compiler/runtime itself; do not work around it with a C++ wrapper.

### Package and pipeline contract

Create a versioned Sharnou shader package (proposed identifier: `SHSP`; schema/version must be frozen by its own milestone) with at least:

- Shader stage, target profile, entry point and declared feature requirements.
- Original HLSL source SHA-256 and canonical preprocessed-source SHA-256.
- Complete include manifest with normalized project-relative paths and each include SHA-256.
- Macro/define set and compiler flags.
- Exact `D3DCompiler_47.dll` file version, PE identity, SHA-256, OS build and architecture used for cooking.
- Compiled bytecode length and SHA-256.
- Reflection manifest: input/output signatures, resource slots/types, constant-buffer sizes, variable offsets/types and stage.
- Extracted signature-part hashes and the exact `D3D_BLOB_PART` values.
- Strip flags, original-bytecode hash and final-bytecode hash.
- Debug/disassembly references where applicable, without requiring them in release packages.
- Package hash, schema version and explicit compatibility policy.

Do not promise bit-for-bit determinism across different compiler DLL versions or Windows builds. First prove repeatability under an exact pinned compiler binary and OS image, then record the environment identity in every build result.

### Function-specific acceptance

1. `D3DPreprocess`: positive macro/include fixtures, nested include fixture, duplicate/cycle fixture, path traversal rejection, missing include, oversized input and deterministic include hash report.
2. `D3DCompile`: valid vertex/pixel shader fixtures, invalid syntax/type fixtures, missing entry point, unsupported profile, compiler warnings, nonzero HRESULT and empty/null output handling.
3. `D3DReflect`: exact expected stage, semantics, resource bindings, constant-buffer sizes and offsets compared against frozen fixtures; malformed bytecode rejected without crash.
4. `D3DGetBlobPart`: input/output signature extraction, unsupported/absent part, byte-count/hash checks and agreement with reflection metadata.
5. `D3DStripShader`: debug and release variants; each allowed strip flag tested individually; reflection sidecar persisted before stripping; final bytecode revalidated by D3D11 shader-object creation and pixel regression.
6. `D3DDisassemble`: expected readable output for known fixtures, bounded output size, malformed-bytecode handling and confirmation that disassembly is never required at runtime.

**Criticality adjustment:** `D3DCompile`, `D3DReflect` and `D3DGetBlobPart` are required for the first production shader cooker. `D3DPreprocess` is required for the explicit, secure preprocessing/include stage when that stage is used; the pipeline must not preprocess the same source inconsistently. `D3DStripShader` is a release optimization only. `D3DDisassemble` is a developer diagnostic only.

**Runtime transition:** D3D11 shader creation accepts compiled shader bytecode. After the Sharnou package loader has passed independent Windows tests, the runtime should create the required shader objects from validated bytecode, remove the `D3DCompile` import, and prove that the interactive window, indexed triangle, GPU capture and all pixel checks remain unchanged.

### 2.2 Windows.Graphics.Printing3D — OPTIONAL IDE/CONTENT EXPORT, NOT GAME RUNTIME

The documented API is the WinRT namespace **`Windows.Graphics.Printing3D`** (not evidence that a file named exactly `Windows.Graphics.Printing.3D.dll` exists on every target). Verify the real component/package identity on the intended Windows image.

Documented capability groups include:

- `Print3DManager`, `Print3DTask`, print-task request/completion and source-request event types.
- `Printing3D3MFPackage` for a 3MF package.
- `Printing3DModel`, meshes, components, matrices, textures and material groups.
- Material variants: base, color, composite, multiple-property and texture-coordinate materials.
- Mesh verification results, face-reduction options, buffer descriptions, units, package compression and texture-edge behavior.

Candidate operations to validate against the exact SDK/API contract:
- `Print3DManager.GetForCurrentView` and `ShowPrintUIAsync` for print-task handoff.
- `Printing3D3MFPackage.LoadAsync`, `LoadModelFromPackageAsync`, `SaveAsync` and `SaveModelToPackageAsync`.
- `Printing3DMesh.GetVertexPositions`, `GetVertexNormals`, `GetTriangleIndices`, `GetTriangleMaterialIndices` and corresponding `Create*` buffer methods.
- `Printing3DMesh.VerifyAsync` for manifold-edge and normal-triangle validation; inspect `Printing3DMeshVerificationResult.IsValid`, `NonmanifoldTriangles` and `ReversedNormalTriangles`.
- `Printing3DModel.RepairAsync`, `RepairWithProgressAsync`, `TryPartialRepairAsync` and `TryReduceFacesAsync` overloads.
- `Printing3DModel.Clone`.

**Decision:** add only as an optional Sharnou IDE 3MF export/print extension. Useful for printable figurines, character maquettes, props and physical prototypes. It is unrelated to GPU frame rendering, PBR or in-game input. It must not be a launch dependency of `SharnouEngine.exe`.

### 2.3 d3ddrv.dll — EXCLUDE

The filename does not establish a supported modern Windows user-mode graphics API or stable application import contract. Available historical Microsoft Q&A is insufficient to establish an authoritative modern export surface. Do not import it, copy it into the game folder, load it by name, or call undocumented exports.

**Replacement:** use the supported D3D11/DXGI device and adapter interfaces already used by the Engine. Use DXGI adapter enumeration and description, D3D11 device creation and feature support, HRESULT/device-removed reporting, and driver/version telemetry where supported. Let the operating system and vendor driver stack own driver loading.

### 2.4 3dGraphics.dll — EXCLUDE; LEGACY AUTHORING IDENTITY ONLY

Available file-location evidence associates the lowercase filename `3dgraphics.dll` with an old Alias Maya 8.0 installation path. This is not a Microsoft system graphics API and is not enough to establish its exports, version, vendor licence or ABI.

**Decision:** no Engine import and no runtime loading. If an exact historical binary is later provided, inspect it only for provenance/legacy migration research. Prefer a Maya-version-matched supported authoring SDK and canonical glTF/GLB export.

### 2.5 OpenMaya.dll — OPTIONAL MAYA AUTHORING ADAPTER

Autodesk documents OpenMaya as the common Maya C++ API module. Its interfaces are class/function-set based, not a stable engine DLL function table that can be copied into Sharnou.

Candidate authoring operations:
- Mesh geometry: `MFnMesh` for vertex positions, polygon topology, triangles, normals, UV sets, color sets and shader-set assignments.
- Transform/hierarchy: `MFnTransform`, DAG traversal and matrix extraction.
- Animation: `MFnAnimCurve` for creating, querying, editing and evaluating key/tangent curves.
- Skinning: `MFnSkinCluster` for influence-object and per-component weight extraction.
- Scene/object metadata: dependency-node and attribute function sets, DAG iterators and typed attributes.

**Decision:** implement a version-specific Maya export plug-in that runs inside the matching Maya installation and exports a Sharnou intermediate plus canonical glTF/GLB/SPP manifest. Preserve source scene identity, units, axis/handedness conversion, hierarchy, mesh topology, UVs, normals/tangents, materials/textures, animation curves, skeletons, skin weights and dependency references. Never load Maya libraries inside the shipped Engine. Autodesk SDK version, licence and redistribution conditions must be reviewed for each supported Maya release.

### 2.6 OpenMayaRender.dll — OPTIONAL MAYA VIEWPORT PREVIEW ADAPTER

Autodesk documents this module as the Maya rendering/Viewport 2.0 API. The documented surface includes:

- Frame/context and pass access: `MFrameContext`, `MDrawContext`, `MPassContext`.
- Geometry submission: `MGeometry`, `MGeometryRequirements`, `MVertexBuffer`, `MIndexBuffer`, `MRenderItem`, `MGeometryExtractor`.
- Custom viewport integration: `MPxDrawOverride`, `MPxGeometryOverride`, `MPxSubSceneOverride`, `MPxRenderer`, `MRenderOverride`.
- Shader/material preview: `MShaderManager`, `MShaderInstance`, `MPxShaderOverride`, `MPxShadingNodeOverride`, fragment management.
- State and targets: `MStateManager`, blend/rasterizer/depth-stencil/sampler state objects, `MRenderTargetManager`, `MTextureManager`.
- Render operations and diagnostics: scene/quad/clear/present operations, render callbacks, `MRenderView`, `MRenderUtilities`, shadow/render-pass information, selection and intersection utilities.

**Decision:** optional Maya plug-in only. Potential value is a Sharnou material/asset preview inside Maya and validation of exported mesh/material contracts. Do not reuse Maya's internal renderer or GPU objects in the Engine. Implement Sharnou's own D3D11 renderer and shader/material contracts.

### 2.7 Subdiv.dll — EXCLUDE LEGACY BINARY; ADD SUBDIVISION AS A SHARNOU CONTENT FEATURE

Available file-location evidence associates lowercase `subdiv.dll` with old Alias Maya 8.0. Its exact product build, exports, supported ABI and redistribution rights are unverified. Do not link it or load it.

The related modern Maya API documentation exposes `MFnSubd` capabilities for hierarchical Catmull-Clark subdivision surfaces, topology and components, creases, vertex positions/normals/valence, boundary and crease queries, subdivision conversion and collapse operations. These are **Maya SDK method capabilities**, not proof that the legacy `Subdiv.dll` exports the same functions.

**Decision:** add a Sharnou-owned offline subdivision/cooking milestone. Evaluate a separately approved subdivision implementation (including a licence and compatibility review of OpenSubdiv if considered). Cook subdivision surfaces into deterministic triangle meshes and LODs for glTF/GLB. Runtime tessellation is deferred until profiling proves it is needed.

### 2.8 vcruntime140.dll — EXCLUDE UNDER CURRENT TOOLCHAIN POLICY

This is a Microsoft Visual C++ runtime implementation component, not a game graphics or input feature. Its contents include compiler/runtime support such as C++ exception handling, runtime initialization, type information/RTTI and related support routines; the exact PE export set is version-specific.

**Decision:** do not add it merely to obtain C++ features. The current Sharnou toolchain policy prohibits making MSVC/Visual Studio a product prerequisite. Any future external plug-in requiring this runtime must be isolated behind a documented C ABI and optional plug-in boundary, and must not become a core Engine dependency. Do not invent a replacement ABI or copy undocumented runtime exports.

### 2.9 dinput.dll — EXCLUDE LEGACY DIRECTINPUT ENTRY POINT

The legacy DirectInput DLL family exposes versioned creation/COM activation entry points (commonly including `DirectInputCreateA`, `DirectInputCreateW`, `DirectInputCreateEx`, and COM server exports). Exact names/ordinals must be confirmed from the target binary.

DirectInput interfaces cover device enumeration, acquisition, state/data reading, device properties, action maps, event notifications, joystick objects and force-feedback effects.

**Decision:** do not use legacy `dinput.dll` for mouse camera rotation or keyboard input. Do not add it to the core import table.

### 2.10 dinput8.dll — OPTIONAL LEGACY DEVICE BACKEND ONLY

Documented entry point:
- `DirectInput8Create`.

Common COM server exports observed in Microsoft DirectInput 8 binaries include `DllCanUnloadNow`, `DllGetClassObject`, `DllRegisterServer`, `DllUnregisterServer`; some analyzed versions also expose `GetdfDIJoystick`. This is a provisional list, not a substitute for exact target-binary export inspection.

Documented `IDirectInput8` methods:
- `ConfigureDevices`, `CreateDevice`, `EnumDevices`, `EnumDevicesBySemantics`, `FindDevice`, `GetDeviceStatus`, `Initialize`, `RunControlPanel`, plus `IUnknown` methods.

Documented `IDirectInputDevice8` methods:
- `Acquire`, `Unacquire`.
- `BuildActionMap`, `GetImageInfo`, `SetActionMap`.
- `GetCapabilities`, `GetDeviceData`, `GetDeviceInfo`, `GetDeviceState`, `Poll`, `SetDataFormat`, `SetEventNotification`.
- `EnumObjects`, `GetObjectInfo`.
- `GetProperty`, `SetCooperativeLevel`, `SetProperty`.
- `CreateEffect`, `EnumCreatedEffectObjects`, `EnumEffects`, `EnumEffectsInFile`, `Escape`, `GetEffectInfo`, `GetForceFeedbackState`, `SendForceFeedbackCommand`, `WriteEffectToFile`.
- `Initialize`, `RunControlPanel`, `SendDeviceData`, plus `IUnknown` methods.

**Decision:** optional, dynamically isolated backend for demonstrated legacy joysticks, wheels, pedals, flight sticks or force-feedback hardware. Do not use for ordinary mouse/keyboard. Device enumeration and acquisition must be bounded; focus loss must unacquire/reset; malformed or disconnected devices must fail safely. Do not allow DLL proxy/hook behavior or community modification loaders to become a required game dependency.

## 3. Native Windows APIs preferred for game controls

Use documented Windows APIs directly through Sharnou-owned input interfaces:

### Raw Input — preferred keyboard/mouse source

Candidate APIs:
- `RegisterRawInputDevices`
- `GetRawInputData`
- `GetRawInputBuffer`
- `GetRawInputDeviceInfo`
- `GetRawInputDeviceList`
- `GetRegisteredRawInputDevices`
- `DefRawInputProc`
- `WM_INPUT` and `WM_INPUT_DEVICE_CHANGE`

Use device enumeration and device-change messages for hot-plug; use `RAWMOUSE` deltas for camera rotation and mouse-look; use `RAWKEYBOARD` for physical-key input. Separate device collection from gameplay action mapping. Handle focus loss, background-input policy, raw-input cleanup and high polling rates without unbounded queues.

### XInput 1.4 — preferred Xbox-compatible controller backend

Documented functions:
- `XInputGetState`
- `XInputSetState`
- `XInputGetCapabilities`
- `XInputEnable`
- `XInputGetKeystroke`
- `XInputGetBatteryInformation`
- `XInputGetAudioDeviceIds`
- `XInputGetDSoundAudioDeviceGuids`

Adopt state, capabilities, vibration and optional battery support first. Headset audio IDs are optional and are not required for core controls. Use correct disconnected-device handling and bounded polling. Windows may automatically handle controller input enablement around focus on current Windows versions; do not add redundant focus logic without verifying the target XInput implementation.

### Unified Sharnou Input Manager

Expose engine-owned device-neutral actions rather than leaking OS APIs into game code:
- `LookDelta`, `PointerPosition`, `PrimaryAction`, `SecondaryAction`, `Confirm`, `Cancel`.
- `MoveToWorldPoint` and `CameraZoom` for Honour War's click-to-move design.
- Combat actions: `LightAttack`, `HeavyAttack`, `Dodge`, `Interact`, `TargetNext`, `TargetPrevious`.
- Controller axes, triggers, buttons, dead zones, response curves, vibration and remapping.
- Accessibility: sensitivity, invert axes, hold/toggle, remap, input buffering, repeat rate and reduced camera motion.

No WASD movement is introduced into Honour War's game movement contract. Keyboard keys can still control UI and other explicitly mapped actions.

## 4. GPU and adapter capability work without d3ddrv.dll

Use existing D3D11/DXGI contracts:
- `IDXGIFactory1::EnumAdapters1` and `IDXGIAdapter1::GetDesc1` to enumerate/name adapters.
- D3D11 device creation and feature-level result to record the actual selected device.
- Device feature checks, supported formats and shader-profile selection.
- `GetDeviceRemovedReason` and structured device-loss recovery.
- Capture GPU vendor/device IDs, driver version when obtainable, feature level, output/resolution and whether the selected device is hardware or software.

Do not claim “hardware GPU” if only a generic successful device-create marker exists. The runtime evidence must identify the selected adapter and driver path.

## 5. Approved future milestone sequence

These are future specification targets only. They are not implemented, tested or accepted by this document.

| Order | Milestone | Scope | Main dependencies |
|---|---|---|---|
| DG-0.1 | Exact DLL identity and PE/API inventory | **ACCEPT — BOUNDED SCOPE** for `D3DCompiler_47.dll` SHA `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7` on Windows Server 2022 Datacenter AMD64 build 20348 UBR 5870; exact target PE/export/import/signature and direct static/forwarder path inspected. 109 transitive delay-only edges explicitly excluded. | Completed on workflow #265; other OS/DLL candidates remain unqualified |
| DG-0.2 | API/ABI, Windows support, redistribution and loader qualification | DG-0.2A ACCEPTED — BOUNDED SCOPE; DG-0.2B.1–B.7 ACCEPTED — QUALIFIED; next DG-0.2C.1 issue #14 only | DG-0.1 bounded ACCEPT; aggregate DG-0.2B static baseline complete; no API call before DG-0.2F |
| GFX-0.1 | Sharnou shader ABI and COM ownership | AMD64 call ABI; `ID3DBlob`, `ID3D11ShaderReflection`, `ID3DInclude`; callback lifetime, vtable slots, HRESULT and reference-count tests; no foreign-language shim | DG-0.2 |
| GFX-0.2 | Independent HLSL preprocessing | Separate `D3DPreprocess` operation, secure include resolver, macros, canonical source and include hashes, traversal/cycle/size rejection | GFX-0.1 |
| GFX-0.3 | Independent HLSL compilation | Separate `D3DCompile` operation, explicit stage/profile/entry/flags, diagnostics, compiler identity and bounded bytecode output | GFX-0.1, GFX-0.2 |
| GFX-0.4 | Shader reflection and signature extraction | Separate `D3DReflect` and `D3DGetBlobPart` operations; frozen reflection/signature manifest; input-layout/resource/constant-buffer validation | GFX-0.3 |
| GFX-0.5 | Shader release stripping | Separate `D3DStripShader` operation; debug/release packages; strip only after metadata is externalized and verified | GFX-0.4 |
| GFX-0.6 | Shader disassembly diagnostics | Separate `D3DDisassemble` operation; diagnostic artifacts and malformed-bytecode tests; never a runtime dependency | GFX-0.3 |
| GFX-0.7 | Integrated Sharnou ShaderCooker | Orchestrate independently callable stages inside Sharnou-IDE/Windows CI; versioned SHSP package, compiler/environment provenance and reproducibility report | GFX-0.2 through GFX-0.6 |
| GFX-0.8 | Runtime bytecode-only shader loading | Load verified bytecode, create D3D11 shader objects, preserve indexed-triangle/pixel capture behavior, remove `D3DCompile` from game executable imports only after parity | GFX-0.7 |
| GFX-0.9 | GPU adapter and driver report | DXGI adapter enumeration, D3D11 feature/format support, selected-device provenance, hardware/software distinction and device-loss diagnostics | Existing native D3D11 path |
| IN-0.1 | Raw Input keyboard/mouse backend | Raw mouse, high-rate deltas, keyboard, device list/hot-plug, focus/reset and queue bounds | DG-0.2, current WndProc |
| IN-0.2 | XInput controller backend | State, capabilities, connection changes, vibration, dead zones and controller tests | IN-0.1, DG-0.2 |
| IN-0.3 | Optional DirectInput 8 compatibility backend | Isolated joystick/wheel/flight-stick/force-feedback support only where device tests demonstrate need | DG-0.1, DG-0.2, IN-0.2 |
| IN-0.4 | Unified action mapping and accessibility | Device-neutral actions, remapping, sensitivity, invert, response curves, input buffering and UI/game contexts | IN-0.1, IN-0.2 |
| CAM-0.1 | Third-person camera control | Orbit/look, zoom, smoothing, collision-aware camera, target tracking, sensitivity, inversion and controller mapping; does not replace click-to-move | IN-0.4, GFX-0.9 |
| MAYA-0.1 | Maya OpenMaya asset export adapter | Version-specific Maya plug-in, meshes, transforms, UV/material data, animation, skeleton/skin weights, deterministic glTF/GLB/SPP manifests | Maya SDK version and licence review |
| MAYA-0.2 | Maya Viewport 2.0 Sharnou preview | Optional OpenMayaRender plug-in to preview Sharnou export/material contracts inside Maya; no sharing of Maya GPU internals with game | MAYA-0.1, GFX-0.7 |
| GEO-0.1 | Subdivision and LOD content cooker | Sharnou-owned or separately approved/licensed subdivision processing; bake Catmull-Clark output to deterministic triangles/LODs | DG-0.2, asset pipeline |
| IDE-0.1 | Optional 3MF export/print extension | Convert selected authoring models to 3MF; verify/repair/reduce faces and print-task handoff; entirely optional | DG-0.1, IDE integration, Windows capability checks |

The older E0.x migration numbering in `docs/E0_2_INDEXED_TRIANGLE_ACCEPTANCE.md` is retained. These DG/GFX/IN/CAM/MAYA/GEO/IDE tracks are cross-cutting capability tracks and do not silently renumber or bypass the existing E0.4 math/transform, E0.5 resource lifecycle, E0.6 mesh/camera/depth, E0.7 asset parity and E0.8 scene/runtime sequence.

## 6. Security, compatibility and dependency gates

For every DLL or system API considered for use, record:

1. Exact on-disk filename and full path; distinguish system component, vendor SDK, plug-in and app-local binary.
2. Product/company/original filename/file version/product version and OS/Maya build.
3. PE machine, subsystem, timestamp, image size, sections, export directory, export names/ordinals/forwarders and any gaps.
4. Static imports, delay imports, API-set forwarding and recursively resolved transitive dependencies.
5. Authenticode signer and signature status where applicable; SHA-256 of the exact file.
6. Public documented API version and exact calling convention/interface ABI.
7. Licensing, redistribution and vendor support status.
8. Security exposure, safe loading path, search-order hijacking risk, plug-in isolation and uninstall behavior.
9. Positive/negative tests on each supported Windows configuration.
10. Actual final executable import table and runtime module-load evidence after implementation.

Do not use DLL names as proof of feature support. Do not add a DLL just because it contains a useful symbol. Do not load untrusted binaries to “see what happens.” A parser/metadata inspection must precede any controlled test.

### Dependency class policy

- **Core runtime:** only dependencies essential to launch/render/gameplay, with supported Windows contracts and verified compatibility.
- **Optional OS capabilities:** loaded only when requested and available; no game launch failure when absent.
- **Authoring adapters:** isolated to Sharnou IDE or the relevant authoring application; never shipped as game dependencies.
- **Legacy/unverified:** excluded until exact provenance, ABI, support, licensing and security are established.

## 7. Acceptance and evidence

Each milestone requires an exact source commit, exact executable SHA-256 where applicable, implementation diff, reproducible test command, actual test output, actual import/module-load inventory, negative tests, resource-leak checks and independent evidence verification.

For shader work, evidence must include shader package hashes, reflection/layout validation, bytecode-load results and proof that runtime compilation can be removed without regression.

For input work, evidence must include device identities/capabilities, hot-plug, disconnect, focus loss, high-rate mouse, controller dead-zone, vibration and remapping tests.

For authoring adapters, evidence must include supported application/SDK version, licence record, export fixtures, round-trip/geometry parity and proof that no authoring DLL appears in the final game runtime imports.

Missing binaries, unknown versions, unsupported API calls, inconclusive hardware lanes or absent evidence remain DEFER/REVISE. Documentation alone does not qualify implementation.

## 8. Primary references

- Microsoft D3DCompiler header/function list: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/
- Microsoft D3DCompile: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- Microsoft D3DPreprocess: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess
- Microsoft D3DReflect/compile targets: https://learn.microsoft.com/en-us/windows/win32/direct3dhlsl/
- Microsoft D3DReflect: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect
- Microsoft D3DGetBlobPart: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart
- Microsoft D3DStripShader: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader
- Microsoft D3DCOMPILER_STRIP_FLAGS: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3dcompiler_strip_flags
- Microsoft D3DDisassemble: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble
- Microsoft D3D11 CreateVertexShader from compiled bytecode: https://learn.microsoft.com/en-us/windows/win32/api/d3d11/nf-d3d11-id3d11device-createvertexshader
- Microsoft Windows.Graphics.Printing3D namespace: https://learn.microsoft.com/en-us/uwp/api/windows.graphics.printing3d
- Microsoft Raw Input: https://learn.microsoft.com/en-us/windows/win32/inputdev/raw-input
- Microsoft Raw Input functions: https://learn.microsoft.com/en-us/windows/win32/api/winuser/
- Microsoft XInput header/functions: https://learn.microsoft.com/en-us/windows/win32/api/xinput/
- Microsoft DirectInput/XInput comparison: https://learn.microsoft.com/en-us/windows/win32/xinput/xinput-and-directinput
- Autodesk Maya C++ API reference: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/
- Autodesk OpenMayaRender module: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/group___open_maya_render.html
- Autodesk MFnMesh: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/class_m_fn_mesh.html
- Autodesk MFnAnimCurve: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/class_m_fn_anim_curve.html
- Autodesk MFnSkinCluster: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/class_m_fn_skin_cluster.html
- Autodesk MFnSubd: https://help.autodesk.com/cloudhelp/2026/ENU/MAYA-API-REF/cpp_ref/class_m_fn_subd.html
- Microsoft CRT deployment/runtime overview: https://learn.microsoft.com/en-us/cpp/c-runtime-library/crt-library-features

**Final decision:** adopt the Sharnou-owned shader package/cooker, Raw Input, XInput, unified action mapping, camera controls, GPU adapter diagnostics, Maya-to-glTF authoring adapter and offline subdivision cooking as future capabilities. Keep Printing3D optional IDE functionality. Keep DirectInput 8 optional and isolated. Exclude `d3ddrv.dll`, legacy Alias `3dgraphics.dll`/`subdiv.dll`, and `vcruntime140.dll` from the core runtime unless a new independently evidenced decision changes their status.
