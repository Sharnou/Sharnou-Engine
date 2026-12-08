# C.1-REA.5 — Sharnou-Owned Shader Compiler Replacement Design

**State:** DESIGN CANDIDATE — NOT QUALIFIED  
**Predecessor:** C.1-REA.4 ACCEPTED, exact-head evidence in run #14  
**Branch:** design/dg-0.2c1-rea5-shader-compiler-20261208  
**Design baseline source head:** 3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4

## 1. Purpose and non-negotiable boundary

Design a distinct Sharnou-owned Windows AMD64 DLL that can replace the required Engine shader-compilation service currently obtained from D3DCompiler_47.dll, without loading, importing, calling, copying, impersonating, renaming, or side-loading the Microsoft DLL.

The target is not operating-system independence. The Engine remains a Windows/Direct3D 11 application and retains its legitimate Windows graphics/runtime requirements. The replacement's independence requirement is narrower and testable:

- the Sharnou DLL contains its own source front end, compiler intermediate representation and DXBC code-generation implementation;
- it has no static, delay-load, dynamic-load or transitive runtime dependency on D3DCompiler_47.dll or another D3DCompiler implementation;
- its DLL identity and export names are unmistakably Sharnou-owned;
- it emits bytecode accepted by the existing Direct3D 11 shader-creation path;
- its memory objects, ABI, errors and lifetime rules are specified independently and are not backed by objects allocated by the Microsoft compiler.

This is a design work package. It creates no DLL, makes no Engine source or executable change, runs no replacement compiler, and does not qualify final Engine imports. Implementation belongs to REA.6 and equivalence/integration evidence belongs to REA.7.

## 2. Evidence baseline — what REA.4 actually established

The accepted REA.4 source head is 3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4. Windows run #14 completed all three jobs:

- run: https://github.com/Sharnou/Sharnou-Engine/actions/runs/47962046112
- exact DLL specimen SHA-256: e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7
- exact specimen path: C:\Windows\System32\D3DCompiler_47.dll
- specimen size: 4,575,232 bytes; version: 10.0.20348.5773; AMD64 PE32+
- runtime: Windows Server 2022 Datacenter build 20348, AMD64, image win22 / 20261129.381.1
- eight calls executed in an isolated child; exact specimen hash was rechecked under a read-only lease immediately before loading; loaded path and D3DCompile export were checked; child exited 0.

The downloaded runtime artifact was ID 16123193446, SHA-256 52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5. The final independent-review artifact was ID 16124875029, SHA-256 5424ad0c9afca33bdd021121b20dd60c01a692a57be83094ba9cc077b66b6cc7. Issue #15 records the final ACCEPT disposition. These are fixed predecessor inputs for this design; the original DLL itself is not part of the design package.

### 2.1 Observed successful consumer cases

The exact Engine HLSL source was 603 bytes, SHA-256 fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1.

| Case family | Target | Repetitions | HRESULT | Bytecode size | SHA-256 |
|---|---|---:|---:|---:|---|
| Engine vertex | VS / vs_5_0 | 3 | 0x00000000 | 1,152 | 7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0 |
| Engine pixel | PS / ps_5_0 | 3 | 0x00000000 | 1,336 | 7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2 |
| Macro probe | PS / ps_5_0 | 1 | 0x00000000 | 488 | e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa |

The macro input was 357 bytes, SHA-256 4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f. It required REA4_TINT_MODE=7, used a two-entry macro array and an all-null terminator, and changed the emitted shader branch.

### 2.2 Observed controlled failure

The missing-entrypoint probe returned 0x80004005, no code blob, and a 69-byte diagnostics blob with SHA-256 c3aa071929a578de9b1ee28bb251d336e8c9668bb8aefba5c021c29ab02fc4ac. The captured bytes were:

    error X3501: 'REA4_ENTRYPOINT_DOES_NOT_EXIST': entrypoint not found\n\0

This is one observed case, not a universal HRESULT or required Microsoft diagnostic-text contract. The Sharnou replacement must provide its own stable diagnostics and may use a different wording.

### 2.3 The observed DXBC container shape

All three successful captured outputs begin with DXBC, report container version 1.0, and contain five chunks. Their observed chunk order is RDEF, ISGN, OSGN, SHEX, STAT.

| Fixture | RDEF | ISGN | OSGN | SHEX | STAT |
|---|---:|---:|---:|---:|---:|
| Engine VS | 396 | 108 | 108 | 300 | 148 |
| Engine PS | 472 | 108 | 44 | 472 | 148 |
| Macro PS | 100 | 44 | 44 | 60 | 148 |

These sizes and hashes are golden reference observations for those exact three inputs and one predecessor compiler specimen. They are not a complete DXBC specification and do not establish that each chunk is mandatory for every shader. The output digest in the DXBC header is a separately identified format risk (see §8).

### 2.4 Exact consumer call shape

The accepted source call sites use:

- source bytes and explicit byte length;
- pSourceName = NULL;
- pDefines = NULL for the Engine VS/PS calls;
- pInclude = NULL;
- pEntrypoint = "VS" / "PS";
- pTarget = "vs_5_0" / "ps_5_0";
- Flags1 = 0, Flags2 = 0;
- non-null addresses for both output slots: &v, &e and &p, &e.

The successful baseline calls left the diagnostic interface pointer null. This does not mean the diagnostic-output slot address was null. The controlled failure populated that output slot with a diagnostics blob.

## 3. Architecture decision

### ADR-REA5-001 — distinct Sharnou DLL and export, independent compiler core

**Decision candidate:**

- DLL file identity: SharnouShaderCompiler.dll.
- Main export: ShnCompileHlslV1.
- Capability export: ShnGetShaderCompilerCapabilitiesV1.
- C linkage, explicit export names, Windows AMD64 ABI and WINAPI calling convention.
- No export named D3DCompile; no Microsoft system DLL filename; no system-DLL replacement or search-order manipulation.

The Engine integration will call ShnCompileHlslV1 by its Sharnou-owned symbol. The binary's actual import table must later prove the dependency. A source declaration, import-library directive or build log is not sufficient.

### 3.1 Versioned compile request

The first version deliberately supports only the REA.4 consumer contract. It does not pretend to implement the entire Microsoft compiler API.

Candidate logical signature (declarations to be pinned and layout-checked during REA.6):

    struct SHN_SHADER_MACRO_V1 {
        const char* Name;
        const char* Definition;
    };

    HRESULT WINAPI ShnCompileHlslV1(
        const void* pSrcData,
        SIZE_T SrcDataSize,
        const char* pSourceName,
        const SHN_SHADER_MACRO_V1* pDefines,
        const void* pInclude,
        const char* pEntrypoint,
        const char* pTarget,
        UINT Flags1,
        UINT Flags2,
        ID3DBlob** ppCode,
        ID3DBlob** ppDiagnostics);

The input parameter order and 64-bit AMD64 placement are intentionally aligned with the accepted REA.3 eleven-argument shape. The function name, DLL name and macro structure name are new Sharnou names. The macro record retains the two-pointer layout (16 bytes on AMD64); the new ABI uses a bounded, all-null-terminated list for V1.

ID3DBlob is retained as the returned byte-buffer interface so the Engine's existing ComPtr<ID3DBlob> ownership idiom can remain usable. The DLL must create and own its own blob objects; it must not forward calls to, wrap, or retain any object allocated by D3DCompiler. The interface's public vtable contract is used as an ABI only. No COM activation, class factory, registration, registry entry or system service is part of this design.

The implementation-owned blob object exposes the five established slots in their established order: QueryInterface, AddRef, Release, GetBufferPointer, GetBufferSize. V1 supports the IUnknown and ID3D10Blob/ID3DBlob interface identities required by the declared contract; unsupported interfaces return E_NOINTERFACE. AddRef/Release use a thread-safe 32-bit reference count. The immutable byte storage remains valid while at least one owning reference exists. The final Release destroys the Sharnou-owned allocation; callers must never use a buffer pointer after final release.

### 3.2 V1 validation and output rules

| Input or output | V1 design rule |
|---|---|
| ppCode | Required output-slot address. If the slot address is valid, initialize *ppCode = NULL before further validation. |
| ppDiagnostics | Optional output-slot address. If non-null, initialize *ppDiagnostics = NULL. |
| pSrcData / SrcDataSize | Non-null data, positive bounded length; source is consumed synchronously and copied/parsed before return. |
| pSourceName | Optional diagnostic label only; never triggers filesystem lookup. |
| pDefines | Null or a bounded list of object-like name/definition pairs with an all-null terminator. Unterminated/invalid lists fail closed. |
| pInclude | Must be NULL in V1. Non-null returns an unsupported-feature error; no callback is invoked. |
| pEntrypoint | Required, non-empty, bounded null-terminated name. |
| pTarget | Only vs_5_0 and ps_5_0 in V1. Other targets fail closed. |
| Flags1, Flags2 | Both must be zero in V1. Nonzero bits fail closed rather than silently changing semantics. |
| success | S_OK, non-null code blob, diagnostics output remains null unless the design later qualifies warning output. |
| invalid argument | E_INVALIDARG, no code blob, Sharnou diagnostic when a valid diagnostics output slot was supplied. |
| unsupported target/feature | E_NOTIMPL, no code blob, Sharnou diagnostic. |
| source/entrypoint/semantic/codegen failure | Failing HRESULT (V1 default E_FAIL), no code blob, Sharnou diagnostic. |
| allocation failure | E_OUTOFMEMORY, no code blob. |

The replacement does not promise Microsoft-identical HRESULT selection, diagnostic wording, debug information, optimization, byte-for-byte DXBC, error ordering or timing beyond the accepted consumer behaviors. It must define stable Sharnou-owned rules and test them.

### 3.3 Capability discovery

ShnGetShaderCompilerCapabilitiesV1 returns a caller-sized, versioned structure with:

- structure size and ABI version;
- compiler implementation/build identifier;
- supported shader stages and target profiles;
- supported macro/preprocessor feature bits;
- source/define limits;
- DXBC output format identifier.

The capability record is descriptive, not a substitute for rejecting unsupported requests at the compile boundary.

Candidate V1 capabilities layout (all fields are fixed-width 32-bit integers/byte arrays; 112 bytes, 4-byte alignment):

    struct SHN_SHADER_COMPILER_CAPABILITIES_V1 {
        uint32_t StructSize;                  // 0
        uint32_t AbiMajor;                    // 4
        uint32_t AbiMinor;                    // 8
        uint32_t CompilerMajor;               // 12
        uint32_t CompilerMinor;               // 16
        uint32_t CompilerPatch;               // 20
        uint32_t StageMask;                   // 24
        uint32_t TargetMask;                  // 28
        uint32_t FeatureMask;                 // 32
        uint32_t MaxSourceBytes;              // 36
        uint32_t MaxMacroCount;               // 40
        uint32_t MaxMacroNameBytes;           // 44
        uint32_t MaxMacroDefinitionBytes;     // 48
        uint32_t MaxOutputBytes;              // 52
        uint32_t MaxNestingDepth;             // 56
        uint32_t MaxTokenCount;               // 60
        uint32_t Reserved[4];                 // 64..79
        char BuildId[32];                     // 80..111
    };

The function requires a non-null structure whose StructSize is at least 112 bytes, writes exactly the V1 structure, sets reserved fields to zero, and returns S_OK. A smaller/null structure returns E_INVALIDARG. Candidate V1 caps are 1 MiB source, 32 macro definitions, 256-byte macro names, 1,024-byte macro definitions, 4 MiB output, nesting depth 32 and 100,000 tokens. They are design limits, not yet implemented facts; REA.6 must exercise boundary and over-limit cases before these limits can be accepted.

The returned blob contract is also explicit: QueryInterface(REFIID, void**) returns HRESULT; AddRef and Release return ULONG; GetBufferPointer returns LPVOID; GetBufferSize returns SIZE_T. On AMD64 the vtable order is the five slots recorded above. The initial reference count is one. QueryInterface supports IID_IUnknown and the IID_ID3D10Blob identity used by the ID3DBlob alias; unsupported identities return E_NOINTERFACE. QueryInterface with a null output pointer returns E_POINTER. Release returning zero destroys the object and backing storage.

## 4. Internal compiler pipeline

The DLL owns the whole pipeline:

1. **Request validation:** validate required pointers/lengths/flags/profile and bounded macro termination before parsing.
2. **Preprocessor:** implement the specifically supported object-like macro and conditional-directive subset. V1 must cover the exact macro probe's #ifndef, #error, #if, #else, and #endif path. Unsupported directives/includes fail closed.
3. **Lexer and parser:** parse the HLSL subset actually used by the pinned Engine shader: scalar/vector/matrix types; constant buffers; structures; semantics; resource/sampler declarations; entry-point functions; constructors; assignments; arithmetic; mul, normalize, dot, max; conditional selection; and the required texture sample expression.
4. **Typed shader IR:** establish types, stage inputs/outputs, register bindings, constant-buffer layout and resource/sampler bindings. Unsupported grammar or type conversions are explicit diagnostics, not silently accepted syntax.
5. **Stage lowering:** lower VS and PS functions separately to a deterministic stage-specific instruction representation.
6. **DXBC backend:** emit the V1 DXBC container and Shader Model 5.0 tokenized program, including the signatures and resource metadata required by the two Engine shaders.
7. **Independent validation:** validate all container bounds, chunk directory/offsets, stage/version metadata, signatures, resource bindings and digest before constructing the returned blob.
8. **Blob construction:** copy final bytes into immutable Sharnou-owned storage and return one owned reference.

No stage may load D3DCompiler_47.dll, call D3DCompile, invoke an include callback, or use compiler results from another implementation at runtime.

## 5. V1 language and feature boundary

V1 is intentionally a small, fail-closed HLSL subset, not an unrestricted HLSL compiler.

**Required V1 compile cases:**
- exact REA.4 Engine VS source with VS / vs_5_0;
- exact REA.4 Engine PS source with PS / ps_5_0;
- the exact macro probe with REA4_TINT_MODE=7 / PS / ps_5_0;
- a deterministic missing-entrypoint error case.

**Explicit V1 exclusions unless a separately qualified extension is added:**
- include files and all include callbacks;
- effect profiles and effect framework;
- shader models 2, 3, 4, 5.1+, and 6+/DXIL;
- geometry, hull, domain and compute stages;
- non-zero compiler flags and undocumented flag combinations;
- half-null macro entries, unterminated pointer arrays, arbitrary callbacks and arbitrary pointer fuzzing;
- source-file lookup, current-directory lookup, environment expansion or registry lookup;
- debug symbol generation and Microsoft diagnostic-text compatibility.

A valid but unsupported program must fail closed with a Sharnou diagnostic. It must never return fabricated or partial shader bytecode marked as successful.

## 6. DXBC and Direct3D 11 output contract

The Engine calls Direct3D 11 shader-creation methods with the compiled bytes. The replacement therefore must generate actual DXBC/SM5 bytecode, not a proprietary pseudo-bytecode that the D3D11 runtime cannot consume.

The REA.4 fixture set gives three known-good compiler outputs and their observed five-chunk layout. These fixtures are regression inputs only; the replacement may not embed them as the general result, use them as a lookup table keyed by source, or treat them as its code generator.

For V1, the backend must produce a valid DXBC container with correct:
- DXBC magic, version and total byte count;
- part count and offset directory;
- chunk headers, bounds and no overlaps/out-of-range references;
- shader-stage/version token stream;
- input/output signatures;
- constant-buffer/resource/sampler reflection metadata used by the tested shaders;
- container digest/checksum accepted by the Direct3D runtime.

The V1 output is not required to match the Microsoft-produced fixture hashes byte-for-byte. It is required to be structurally valid, deterministic for identical inputs/builds, accepted by the D3D11 shader-creation APIs, and functionally equivalent for the pinned draw path.

**Critical validation requirement:** REA.4 observed compiler output only. It did not call ID3D11Device::CreateVertexShader or CreatePixelShader. REA.6/REA.7 must prove D3D11 acceptance and actual rendering. A successful ShnCompileHlslV1 return or a valid-looking DXBC header is insufficient.

## 7. Memory, ownership, concurrency and failure safety

- All input pointers are borrowed only for the duration of the synchronous call.
- All returned blob memory is allocated and freed by the Sharnou DLL; no allocator crosses the DLL boundary.
- Each returned blob starts with one reference. The Engine owns that reference and releases it exactly once through the ID3DBlob-compatible Release slot.
- Returned bytes are immutable. GetBufferPointer/GetBufferSize are valid only while the object is retained.
- The compiler has no mutable process-global compilation state. Every request uses private state; static tables are immutable.
- The blob refcount is atomic. Parallel compile requests must not share request-local IR, diagnostics or output buffers.
- Input size, macro count, identifier length, nesting depth, token count, IR size and output size receive explicit caps. The exact numeric limits must be justified against the REA.4 corpus and documented before implementation acceptance.
- No failure path may leak a blob, return a partially initialized object, leave an output slot containing stale memory, or allow a pointer to survive final release.

## 8. Dependency and build boundary

### Runtime independence target

The Sharnou DLL must not:

- import or delay-import D3DCompiler_47.dll or any D3DCompiler DLL;
- import D3DCompile, D3DCompile2, D3DCompileFromFile or another compiler entrypoint;
- use LoadLibrary/GetProcAddress to find a Microsoft compiler;
- delegate compilation to a helper executable, PowerShell, a compiler service or a third-party shader compiler;
- rely on a copied or modified Microsoft DLL.

It may retain ordinary Windows runtime dependencies required by its own implementation. The exact set must be measured from the completed PE import table and runtime module observations, not guessed here. The Engine continues to use the Windows Direct3D 11 runtime. No OS-independence or complete Windows dependency-closure objective is introduced.

### Build-system prerequisite — explicitly unresolved

The implementation must respect the established Sharnou toolchain boundary: no MSVC, Visual Studio, MSBuild, Clang, CMake, downloaded compiler toolchain, or third-party native wrapper.

This design does not assume that the current Sharnou Compiler already supports producing, linking and relocating an AMD64 Windows DLL with exports, imports, relocations, writable/read-only sections, and required unwind metadata. REA.6 must prove that capability with an exact-head Windows artifact before selecting it as the build path. If the capability is absent, the implementation remains DEFERRED; it must not silently introduce a rejected external toolchain.

### Final Engine import identity

The final SharnouEngine.exe import table remains a separate evidence requirement. REA.5 does not infer it from this design, existing source calls, declarations, or an import-library directive. REA.6/REA.7 must inspect the actual final PE and prove the intended Sharnou-owned compiler dependency while showing that no D3DCompiler dependency is present in the executable/DLL closure claimed by that test.

## 9. Engine integration boundary

The expected source-level change in a later integration stage is limited to the shader compile call and the required import/header changes:

- use the Sharnou-owned header and ShnCompileHlslV1 symbol;
- keep source bytes, entry points, target profiles and zero flags identical for the pinned Engine shaders;
- keep returned blobs owned by the established ComPtr<ID3DBlob> idiom, if the public interface implementation passes REA.6 object-layout and lifetime tests;
- pass GetBufferPointer() and GetBufferSize() into the existing D3D11 CreateVertexShader / CreatePixelShader calls;
- preserve all unrelated rendering behavior.

These are later-stage design constraints only. This REA.5 branch does not modify Engine source or binaries. The final SharnouRbxAbi.dll is explicitly excluded and must remain byte-identical.

## 10. Required REA.6/REA.7 proof plan

The design will be considered implementable only when the later evidence plan includes:

1. Sharnou native AMD64 DLL build proof and PE structure/import/export/unwind verification.
2. Export table proves only the documented Sharnou API names; no D3DCompile export or Microsoft DLL identity.
3. Static and dynamic dependency scans show no D3DCompiler load/import/delegation.
4. ABI tests for the 11-argument request shape, macro layout/terminator, ID3DBlob vtable/IID, reference count, returned pointer lifetime and error outputs.
5. Exact three successful REA.4 fixtures recompiled by the Sharnou implementation, with deterministic outputs over repeated calls.
6. An independent DXBC container validator; no reliance on a successful HRESULT alone.
7. Real Windows AMD64 D3D11 device acceptance of the produced VS and PS bytecode through CreateVertexShader and CreatePixelShader.
8. A controlled render using the same geometry, constants, resources and sampler setup as the Engine path; compare against a pinned golden image with a documented numeric tolerance.
9. Controlled negative and macro cases; stable Sharnou diagnostics; balanced releases.
10. Runtime proof on the exact selected Windows target(s), with no unsupported cross-version claim.
11. Final SharnouEngine.exe PE import-table inspection and an independently verified final package.
12. Evidence that Engine source/runtime behavior changed only as authorized and SharnouRbxAbi.dll is unchanged.

## 11. Design risks and disposition

| Risk | Current state | Required resolution |
|---|---|---|
| DXBC container format and signature structures | Partially observed in three accepted golden fixtures; external format documentation exists | Pin relevant documented structures, independently implement the serializer and validate with D3D11 |
| DXBC header digest algorithm | Not established by REA.4; LLVM documentation describes the digest as proprietary | Obtain a lawful, independently justified algorithm/validation route before claiming a functioning emitter; no copied implementation |
| SHEX token encoding and SM5 semantics | Only the container/chunk boundary is observed here | Define a minimal instruction set and prove every emitted token with independent validation and D3D11 execution |
| RDEF/signature metadata | Chunk sizes are observed; full layouts not qualified in REA.4 | Specify exact fields/offsets/types and add independent parser/verifier fixtures |
| Sharnou Compiler DLL linking support | Unknown | Separate AMD64 PE DLL capability qualification before selecting the build path |
| Engine final import table | Deferred | Inspect actual final PE after implementation/integration |
| Other Windows builds and exports | Outside REA.4/REA.5 scope | Keep excluded unless separately authorized and qualified |

The digest and token backend risks are genuine implementation feasibility gates. A design document cannot mark them solved. If a public/documented and independently validated implementation route cannot be established without the rejected dependencies or copied code, REA.6 must be DEFERRED rather than faking successful compilation.

## 12. REA.5 acceptance gates

REA.5 can be accepted only after:
- the design package is pinned to the accepted REA.4 artifact and exact case/source hashes;
- the API/export/structure and ownership contracts are internally consistent and separately reviewed; the machine-readable ABI is pinned in tests/rea5/REA5-API-Contract.json;
- the compiler scope is fail-closed and tied to the real Engine shader and macro test;
- the DXBC format/checksum/token risks and resolution plan are explicit;
- the Windows dependency policy and toolchain constraints are preserved;
- an exact-head Windows design-validation job passes;
- the downloaded design evidence artifact is independently inspected, including ZIP integrity, manifest closure, exact file hashes and all validation outputs.

No REA.6 implementation, Engine source edit, DLL build, PR, or later milestone is authorized by a plan alone. Final disposition remains evidence-only: ACCEPT / REVISE / DEFER / EXCLUDE.

## 13. Reference material

- REA.4 acceptance and complete evidence ledger: https://github.com/Sharnou/Sharnou-Engine/issues/15
- Microsoft Learn — D3DCompile public parameter/return contract: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- Microsoft Learn — Direct3D 11 CreateVertexShader accepts compiled shader bytecode: https://learn.microsoft.com/en-us/windows/win32/api/d3d11/nf-d3d11-id3d11device-createvertexshader
- Microsoft Learn — Direct3D 11 CreatePixelShader accepts compiled shader bytecode: https://learn.microsoft.com/en-us/windows/desktop/api/d3d11/nf-d3d11-id3d11device-createpixelshader
- LLVM — DirectX Container/DXBC header and part-directory documentation: https://llvm.org/docs/DirectX/DXContainer.html

External format documentation is used to understand public container structures, not as a linked compiler dependency or code to be copied into Sharnou's implementation.
