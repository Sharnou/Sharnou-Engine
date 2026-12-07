# DG-0.2A — Microsoft D3DCompiler API Declaration and Source Pin

**Milestone:** DG-0.2A  
**Status:** SPECIFICATION GENERATED — IMPLEMENTATION NOT STARTED  
**Programme gate:** DG-0.1 ACCEPTED — BOUNDED SCOPE; see DG_0_1_D3DCOMPILER_BINARY_INVENTORY.md  
**Target declaration set:** Microsoft d3dcompiler.h, d3dcommon.h, and d3d11shader.h contracts for Windows AMD64  
**Next submilestone:** DG-0.2B — AMD64 ABI and interface layout  
**No-call rule:** No D3DCompiler export, COM method or ID3DInclude callback may be invoked in DG-0.2A.

## 1. Objective

Create a versioned, source-provenance-backed declaration manifest for the six named D3DCompiler functions already found in the exact DG-0.1 Server 2022 binary. Reconcile each documented prototype to an authoritative Microsoft header declaration and current API documentation.

This phase resolves what must be called and how the parameters are declared. It does not prove that Sharnou can safely call the functions. Calling-convention, structure-layout, vtable-slot, pointer-lifetime and callback correctness remain DG-0.2B / GFX-0.1 gates.

## 2. Fixed binary reference

DG-0.1 observed these name/ordinal/RVA tuples in the exact file:
- Path: C:\Windows\System32\D3DCompiler_47.dll
- SHA-256: e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7
- OS: Windows Server 2022 Datacenter AMD64, build 20348 UBR 5870
- Export set: 29 named exports, no forwarded exports

| Function | Observed ordinal | Observed RVA |
|---|---:|---:|
| D3DPreprocess | 22 | 958544 |
| D3DCompile | 3 | 953680 |
| D3DReflect | 24 | 32048 |
| D3DGetBlobPart | 15 | 960800 |
| D3DStripShader | 28 | 962464 |
| D3DDisassemble | 11 | 31776 |

These coordinates are traceability evidence for this exact file only. Do not encode ordinals or RVAs in Sharnou source. Future binding must use documented symbol names.

## 3. Source provenance requirements

Pin the Microsoft declaration for every item from the following source families:

| Header | Required contract |
|---|---|
| d3dcompiler.h | Six function declarations, D3D_BLOB_PART, D3DCOMPILER_STRIP_FLAGS, shader compile/disassembly flags |
| d3dcommon.h | ID3DBlob alias, ID3D10Blob, ID3DInclude, D3D_SHADER_MACRO, D3D_INCLUDE_TYPE |
| d3d11shader.h | ID3D11ShaderReflection, exact IID, reflection descriptors and methods used by the intended reflection subset |

The exact Microsoft header version/build must be recorded. Use an already available official header/reference source where possible; do not install a Windows SDK or use it as a build toolchain. If the exact header cannot be obtained from an authoritative source, mark the relevant declaration UNVERIFIED and stop rather than substitute a third-party header mirror.

For each header or captured declaration record:
- Header filename and source/package identity.
- Microsoft SDK/revision/version where available.
- Original source URL or local authoritative source path.
- SHA-256 of exact local header bytes or captured declaration file.
- Relevant line span and extracted declaration text.
- Date/time captured in UTC.
- Hash of the extracted declaration block.
- Differences between Microsoft Learn rendering and the exact header declaration.

A web page's display name or a DLL file version is not a header version pin. Never infer a header revision from the DLL version.

## 4. Function declarations to verify

The following are expected Microsoft declaration forms for this target API family. DG-0.2A evidence must compare them field-by-field against pinned authoritative headers and record any annotation differences without changing the semantic type contract.

### 4.1 D3DPreprocess

Expected declaration:

    HRESULT D3DPreprocess(
        LPCVOID pSrcData,
        SIZE_T SrcDataSize,
        LPCSTR pSourceName,
        const D3D_SHADER_MACRO* pDefines,
        ID3DInclude* pInclude,
        ID3DBlob** ppCodeText,
        ID3DBlob** ppErrorMsgs
    );

Record:
- pSrcData and SrcDataSize exact byte pointer/length pair.
- pSourceName optional source-name string; exact null/encoding semantics.
- pDefines optional macro array and its exact terminator.
- pInclude optional include interface; null is not a safe default if source contains #include.
- ppCodeText output blob pointer-to-pointer.
- ppErrorMsgs optional error/diagnostic blob pointer-to-pointer.
- HRESULT return semantics and whether output blobs may be null on failure/success.

Microsoft documents that D3DPreprocess emits #line directives to preserve source line association. It also documents that a null include handler causes an error when an include directive is encountered. The special standard file include handler resolves relative to the current directory and/or source file directory; it is not approved as the Sharnou project include policy. Sharnou must later provide its own root-confined ID3DInclude implementation.

### 4.2 D3DCompile

Expected declaration:

    HRESULT D3DCompile(
        LPCVOID pSrcData,
        SIZE_T SrcDataSize,
        LPCSTR pSourceName,
        const D3D_SHADER_MACRO* pDefines,
        ID3DInclude* pInclude,
        LPCSTR pEntrypoint,
        LPCSTR pTarget,
        UINT Flags1,
        UINT Flags2,
        ID3DBlob** ppCode,
        ID3DBlob** ppErrorMsgs
    );

Record:
- Exact source pointer/length, source-name and optional macro array types.
- Include interface declaration and its lifetime constraints.
- Entry-point nullability by target profile; ordinary shader profiles require a valid entry point.
- Target profile string declaration and actual D3D11 stages/profiles approved for the current renderer.
- Exact compile flag/enum declaration and allowed bitmask.
- Flags2 contract; for shader (not effect) compilation Microsoft documents it as ignored and recommends zero.
- Required ppCode output and optional diagnostic ppErrorMsgs.
- HRESULT, output pointer and output blob ownership rules.

The supported target list must remain limited to the actual renderer contract. Microsoft documents D3DCompile targets through shader model 5 and effect profiles; this is not evidence of Shader Model 6, DXIL or a DXC pipeline. Do not claim SM 6.x through this D3D11 compiler path.

### 4.3 D3DReflect

Expected declaration:

    HRESULT D3DReflect(
        LPCVOID pSrcData,
        SIZE_T SrcDataSize,
        REFIID pInterface,
        void** ppReflector
    );

Record:
- Exact REFIID declaration and pointer/reference representation at the ABI boundary.
- Exact IID_ID3D11ShaderReflection value and the official header/source containing it.
- void** output-pointer semantics, null initialization and failure handling.
- Exact reflection interface that the Sharnou D3D11 cooker intends to request.
- Why ID3D11ShaderReflection is chosen over a D3D10/10.1 alternative.

The IID literal must be copied from the pinned Microsoft header and independently checked; it must not be reconstructed from memory or guessed from an interface name.

### 4.4 D3DGetBlobPart

Expected declaration:

    HRESULT D3DGetBlobPart(
        LPCVOID pSrcData,
        SIZE_T SrcDataSize,
        D3D_BLOB_PART Part,
        UINT Flags,
        ID3DBlob** ppPart
    );

Record:
- Exact D3D_BLOB_PART enum width and values from the pinned declaration.
- Exact enum members for input signature and output signature extraction.
- Flags contract; Microsoft currently documents no flags as defined for this function.
- Output blob pointer and HRESULT handling.

Use generic D3DGetBlobPart for signatures. Microsoft marks legacy D3DGetInputSignatureBlob, D3DGetOutputSignatureBlob and D3DGetInputAndOutputSignatureBlob helpers as potentially altered or unavailable in releases after Windows 8.1. They are not the primary Sharnou signature interface.

### 4.5 D3DStripShader

Expected declaration:

    HRESULT D3DStripShader(
        LPCVOID pShaderBytecode,
        SIZE_T BytecodeLength,
        UINT uStripFlags,
        ID3DBlob** ppStrippedBlob
    );

Pin every supported D3DCOMPILER_STRIP_FLAGS value from the exact header. Microsoft currently documents:
- D3DCOMPILER_STRIP_REFLECTION_DATA = 0x00000001
- D3DCOMPILER_STRIP_DEBUG_INFO = 0x00000002
- D3DCOMPILER_STRIP_TEST_BLOBS = 0x00000004
- D3DCOMPILER_STRIP_PRIVATE_DATA = 0x00000008
- D3DCOMPILER_STRIP_ROOT_SIGNATURE = 0x00000010

The root-signature flag is documented as supported by D3DCompiler_47 or later, but relates to Direct3D 12 root-signature data. Keep it disabled for the initial D3D11 renderer track. Reflection data may not be stripped until the Sharnou reflection/signature manifest has been copied, hashed, validated and durably written. This milestone only pins the flag declarations; it does not execute stripping.

### 4.6 D3DDisassemble

Expected declaration:

    HRESULT D3DDisassemble(
        LPCVOID pSrcData,
        SIZE_T SrcDataSize,
        UINT Flags,
        LPCSTR szComments,
        ID3DBlob** ppDisassembly
    );

Record:
- Exact disassembly flag values and allowed combinations from the pinned header.
- Comment string nullability and encoding.
- Output blob type, text encoding/size bounds and ownership.
- Diagnostics-only policy: it is not part of the game runtime contract.

## 5. Shared declarations to pin

### D3D_SHADER_MACRO

Record exact two-pointer field names/types and array terminator semantics. Require the terminating entry to have both pointer fields null. A missing terminator is malformed input and must be rejected by a future Sharnou-owned argument validator before the API is called.

### ID3DBlob

Pin the Microsoft alias that defines ID3DBlob as ID3D10Blob, and pin the parent/interface relation and full declaration of:
- QueryInterface
- AddRef
- Release
- GetBufferPointer
- GetBufferSize

Record that the returned data pointer belongs to the blob object and cannot outlive the final COM release.

### ID3DInclude

Pin exact method declarations and interface form:
- Open(D3D_INCLUDE_TYPE, LPCSTR, LPCVOID, LPCVOID*, UINT*)
- Close(LPCVOID)

Record documented semantics: an application implements this interface; a successful Open returns data valid until the corresponding Close; a successful Open is balanced by Close before the compiler API returns; pParentData can be null. Do not assign IUnknown slots unless the exact declaration shows such inheritance. Microsoft describes ID3DInclude through its Open/Close methods; it is not an ordinary reference-counted COM object.

### ID3D11ShaderReflection

Pin the exact IID, full interface declaration, inheritance and descriptor structures required for the initial renderer reflection contract. DG-0.2A may list method names; DG-0.2B will calculate and independently check vtable slot order/layout.

## 6. Exact declaration comparison protocol

Implement a documentation/source extraction record, not a callable program:
1. Capture exact Microsoft declaration text and its originating page/header.
2. Normalize only whitespace and annotation formatting for semantic comparison; preserve the untouched source block.
3. Parse or manually structure return type, parameter sequence, parameter direction, constness, pointer depth and typedef names.
4. Compare header declaration against Microsoft Learn syntax.
5. Mark each parameter/type MATCH, DIFFERENCE-EXPLAINED, or UNRESOLVED.
6. Explain all macro expansions and aliases needed to understand the declaration.
7. Keep an approval/signature field out of this evidence; integrity is represented by hashes and reproducible results.

No function prototype may be converted to Sharnou callable code during this phase.

## 7. Negative checks

DG-0.2A must reject:
- Third-party header mirrors treated as authoritative Microsoft source.
- A function prototype inferred only from a matching exported name.
- An ordinal substituted for a named API.
- A SIZE_T/UINT/HRESULT/pointer width inferred from a host compiler's default type layout.
- A guessed IID/GUID.
- A guessed enum value or vtable slot.
- Treating ID3DInclude as if it automatically has normal IUnknown lifetime semantics.
- Omitting nullability, output pointer indirection or macro-array termination.
- Treating the standard include handler's current-directory behavior as acceptable for Sharnou projects.
- Claiming shader model 6/DXIL support from D3DCompile.
- Enabling root-signature stripping for the current D3D11 target without a separately approved D3D12 track.

## 8. Required evidence and acceptance

Create under Build/Evidence/DG-0.2A/:
- DG-0.2A-Declarations.json — six function declarations and shared type records.
- DG-0.2A-HeaderProvenance.json — source, version, paths/URLs and content hashes.
- DG-0.2A-DeclarationDiff.md — parameter-by-parameter reconciliation.
- DG-0.2A-Unresolved.md — all conflicts/unknowns, or explicit NONE.
- DG-0.2A-Hashes.txt — all evidence and local source hashes.
- DG-0.2A-Run.log — reproducible source capture/verification process.

Acceptance requires:
1. Six function declarations fully reconciled with authoritative Microsoft sources.
2. All used shared types, enums and interface declarations captured and version-pinned.
3. Exact macro sentinel, include callback and blob pointer-lifetime rules recorded.
4. Exact D3D_BLOB_PART members and all strip/disassembly flags sourced.
5. IID_ID3D11ShaderReflection sourced from the pinned official header.
6. Every semantic difference between docs and headers explained, not guessed.
7. All evidence hashes independently verified.
8. No code invoking D3DCompiler and no source/runtime import changes.

Outcomes: ACCEPT / REVISE / DEFER / EXCLUDE. Any unresolved prototype, IID, enum, output ownership or source-provenance fact is DEFER for the affected declaration and prevents DG-0.2B from beginning for that interface.

## 9. Downstream gates

- DG-0.2B may begin only after DG-0.2A is ACCEPTED.
- DG-0.2C/D/E may proceed only with the pinned contracts as their source of truth; any new version discrepancy returns to DG-0.2A.
- DG-0.2F requires all A–E acceptance records.
- GFX-0.1 may begin only after aggregate DG-0.2F ACCEPT.
- No API call, COM vtable invocation, callback or ShaderCooker code is authorized by DG-0.2A.

## 10. Microsoft references

- D3DCompiler header: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/
- D3DPreprocess: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess
- D3DCompile: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- D3DReflect: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect
- D3DGetBlobPart: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart
- D3DStripShader: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader
- D3DDisassemble: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble
- D3DCOMPILER_STRIP_FLAGS: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3dcompiler_strip_flags
- ID3D10Blob / ID3DBlob: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3d10blob
- ID3DInclude: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3dinclude
- ID3DInclude::Open: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-open
- ID3DInclude::Close: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-close

**Final state:** DG-0.2A is specified, not implemented or accepted. No callable API declarations, ABI stubs or function-pointer bindings have been added to Sharnou source.
