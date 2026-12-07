# DG-0.2A — Microsoft D3DCompiler API Declaration and Source Pin

**Milestone:** DG-0.2A  
**Status:** ACCEPTED — BOUNDED SCOPE (INDEPENDENTLY VERIFIED)  
**Completed execution issue:** [#4 — DG-0.2A API declaration and source pin (closed)](https://github.com/Sharnou/Sharnou-Engine/issues/4)  
**Programme gate:** DG-0.1 ACCEPTED — BOUNDED SCOPE; see DG_0_1_D3DCOMPILER_BINARY_INVENTORY.md  
**Pinned declaration set:** Microsoft Windows SDK 10.0.26100.0 headers including d3dcompiler.h, d3dcommon.h, d3d11shader.h and supporting COM / D3D10 alias headers for Windows AMD64  
**Next submilestone:** DG-0.2B — AMD64 ABI and interface layout  
**No-call rule:** No D3DCompiler export, COM method or ID3DInclude callback may be invoked in DG-0.2A.

## 1. Objective

Created a versioned, source-provenance-backed declaration manifest for the six named D3DCompiler functions found in the exact DG-0.1 Server 2022 binary. Reconciled each documented prototype to pinned Microsoft Windows SDK headers and current API documentation, preserving and bounding documented presentation differences.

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

The pinned Microsoft d3d11shader.h gives IID_ID3D11ShaderReflection as 8d536ca1-0cca-4956-a837-786963755584. The raw declaration block and UUID are included in the source capture and independently hashed; no IID was reconstructed from memory.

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

Use generic D3DGetBlobPart for signatures. Sharnou’s supported input is bounded to the buffer and byte length returned by the ID3DBlob in ppCode from a successful D3DCompile call for a supported HLSL shader profile. Raw ASCII HLSL, compiled effects, arbitrary external blobs and unclassified byte buffers are excluded from this bounded contract. The Microsoft Learn pSrcData table conflict is retained in DG-0.2A-Declarations.json and explained against the pinned header, Microsoft function index and legacy signature-helper replacement guidance. Legacy D3DGetInputSignatureBlob, D3DGetOutputSignatureBlob and D3DGetInputAndOutputSignatureBlob helpers are not the primary Sharnou interface.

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

### D3D_INCLUDE_TYPE

The pinned Microsoft SDK 10.0.26100.0 `d3dcommon.h` declaration gives:
- `D3D_INCLUDE_LOCAL = 0`
- `D3D_INCLUDE_SYSTEM = (D3D_INCLUDE_LOCAL + 1)` = 1
- `D3D10_INCLUDE_LOCAL = D3D_INCLUDE_LOCAL` = 0
- `D3D10_INCLUDE_SYSTEM = D3D_INCLUDE_SYSTEM` = 1
- `D3D_INCLUDE_FORCE_DWORD = 0x7fffffff` (representation sentinel; not an IncludeType to pass).

The pinned `d3d10shader.h` contains `typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE;`. The pinned `d3d10.h` and `d3d10misc.h` contain no alternative D3D10 include enumerators or enum definition. Microsoft Learn’s syntax rendering omits the explicit alias assignments and its constants table does not state numeric D3D10 alias values; reading those names as sequential values 2 and 3 would contradict the exact SDK header. The discrepancy is retained and resolved in the source evidence. For `ID3DInclude::Open`, the supported values are LOCAL=0 and SYSTEM=1; the D3D10 names are aliases to those same values.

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

## 7A. Microsoft Learn declaration baseline — captured 2026-12-07

This section records the first-party Microsoft Learn syntax/semantic baseline reviewed on 2026-12-07 and reconciled against the exact pinned Microsoft SDK headers. The raw Learn HTML is not claimed to be captured; selected page text excerpts, URLs, Microsoft last-updated dates and UTF-8 excerpt hashes are recorded in DG-0.2A-Declarations.json. The header files themselves are pinned separately by raw bytes and SHA-256.

### Function declaration observations

| Function | Microsoft Learn declaration facts | Current conclusion |
|---|---|---|
| `D3DPreprocess` | `HRESULT`; source `LPCVOID + SIZE_T`; optional `LPCSTR pSourceName`, optional `const D3D_SHADER_MACRO*`, optional `ID3DInclude*`; output `ID3DBlob** ppCodeText`; optional `ID3DBlob** ppErrorMsgs`. | Syntax and directions documented; authoritative header bytes still required. |
| `D3DCompile` | Same source/name/defines/include inputs; optional `LPCSTR pEntrypoint`; required `LPCSTR pTarget`; `UINT Flags1`, `UINT Flags2`; required `ID3DBlob** ppCode`; optional `ID3DBlob** ppErrorMsgs`. | Correct the entrypoint policy below; authoritative header bytes still required. |
| `D3DReflect` | `HRESULT`; `LPCVOID`, `SIZE_T`, `REFIID`, `void**`. Microsoft Learn describes `pInterface` as the reference GUID and names `IID_ID3D11ShaderReflection` as an example. | IID symbol is documented; the literal IID and header guard/conditional must come from the pinned header. |
| `D3DGetBlobPart` | `HRESULT`; `LPCVOID`, `SIZE_T`, `D3D_BLOB_PART`, `UINT Flags`, `ID3DBlob**`. The page says currently no Flags are defined. | Exact prototype shape pinned. Learn’s parameter table conflicts with its own summary/header comments; the accepted Sharnou input is deliberately limited to a D3DCompile-produced ppCode ID3DBlob, with raw HLSL/effects/arbitrary buffers excluded. |
| `D3DStripShader` | `HRESULT`; `LPCVOID pShaderBytecode`, `SIZE_T BytecodeLength`, `UINT uStripFlags`, `ID3DBlob** ppStrippedBlob`. | Syntax documented; header bytes still required. |
| `D3DDisassemble` | `HRESULT`; `LPCVOID`, `SIZE_T`, `UINT Flags`, optional `LPCSTR szComments`, `ID3DBlob**`. | Syntax and flag names documented; exact flag values still need header reconciliation. |

### Corrections and source-backed details qualified by DG-0.2A

1. **D3DCompile entry point is profile-dependent.** Microsoft marks `pEntrypoint` optional. For effect profiles such as `fx_4_0` / `fx_5_0`, it is ignored and Microsoft recommends NULL. For other shader profiles, a valid entry point is required. The initial Sharnou D3D11 graphics pipeline will likely use shader entry points, but the declaration record must not incorrectly make the parameter universally mandatory.
2. **D3DCompile target boundary.** The Microsoft page describes shader model 2, 3, 4 and 5 targets and effect profiles. This D3DCompiler API is not evidence of Shader Model 6, DXIL or DXC support.
3. **D3DCompile Flags2.** Microsoft says Flags2 is ignored for shader compilation (as opposed to effect compilation) and recommends zero for shader compilation.
4. **Macro array termination.** Microsoft’s D3DCompile page states that the last D3D_SHADER_MACRO entry is a terminator and both members must be NULL. The structure contains `LPCSTR Name` and `LPCSTR Definition`; each non-terminator definition is a null-terminated string.
5. **Standard include sentinel.** Microsoft documents `D3D_COMPILE_STANDARD_FILE_INCLUDE` as `((ID3DInclude*)(UINT_PTR)1)`. It is a special sentinel, not a dereferenceable interface pointer. Its current-directory/source-directory search behavior is not approved for Sharnou. A future Sharnou include handler must be an explicitly owned object with controlled root resolution.
6. **Include callback lifetime.** `ID3DInclude::Open` takes `D3D_INCLUDE_TYPE`, `LPCSTR`, `LPCVOID`, `LPCVOID*`, and `UINT*`; the returned data pointer is valid until the matching Close. Microsoft documents that if Open succeeds, Close is guaranteed before the calling compiler API returns. Open and Close implementations should return `S_OK` on success. These are documented behavioral contracts; vtable/ABI layout remains DG-0.2B.
7. **ID3DBlob inheritance and alias.** Microsoft documents that `ID3D10Blob` inherits `IUnknown` and that `ID3DBlob` is typedef-defined as `ID3D10Blob`. Its additional methods are `GetBufferPointer` and `GetBufferSize`. Exact declaration, vtable slot indices, return types and ABI remain to be sourced from the pinned header.
8. **ID3D11ShaderReflection inheritance.** Microsoft documents that `ID3D11ShaderReflection` inherits `IUnknown`. This does not supply the IID literal or a header version pin.
9. **D3D_BLOB_PART scope.** Microsoft Learn lists input, output, input-and-output, patch-constant and all-signature parts; debug info; legacy shader; XNA prepass/shader; PDB; private data; root signature; debug name; and test-only alternate/details/performance/report parts. The test alternate value is explicitly `0x8000`; subsequent test values are listed in order. Do not freeze numeric values inferred from list order as a header pin. The D3DCompiler_47 root-signature and debug-name parts are documented as version-specific. The initial Sharnou D3D11 path should only request the exact signature part(s) it needs.
10. **D3DCOMPILER_STRIP_FLAGS.** Microsoft documents reflection `0x1`, debug `0x2`, test blobs `0x4`, private data `0x8`, root signature `0x10`, and `FORCE_DWORD = 0x7fffffff`. The root-signature strip flag is specifically Direct3D 12-related and remains out of the D3D11 cooker profile.
11. **Disassembly flags.** Microsoft Learn lists color code, default-value prints, instruction numbering, instruction cycle (documented as no effect), disabling debug info, instruction offsets, instruction-only, and hex literals. Microsoft’s D3DDisassembleRegion page publishes numeric values for the first seven common flags (`0x01` through `0x40`); do not assume this establishes every flag’s exact declaration or the omitted hex-literal value for this header. Pin all values against the header.
12. **No guessed IID.** Microsoft Learn examples use `IID_ID3D11ShaderReflection` but do not provide the literal IID. Multiple third-party headers/search results show different IID definitions/conditional forms; those results are not acceptable source evidence. Record the IID literal as UNRESOLVED until sourced from the exact Microsoft-origin header and its preprocessor conditions are understood.

### Provisional Microsoft Learn sources

| Contract | First-party Microsoft Learn source |
|---|---|
| D3DPreprocess | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess |
| D3DCompile | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile |
| D3DReflect | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect |
| D3DGetBlobPart | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart |
| D3D_BLOB_PART | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3d_blob_part |
| D3DStripShader | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader |
| D3DCOMPILER_STRIP_FLAGS | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3dcompiler_strip_flags |
| D3DDisassemble | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble |
| D3DDisassembleRegion flag values (cross-check only) | https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassembleregion |
| D3D_SHADER_MACRO | https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/ns-d3dcommon-d3d_shader_macro |
| D3D_INCLUDE_TYPE | https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/ne-d3dcommon-d3d_include_type |
| ID3D10Blob / ID3DBlob | https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3d10blob |
| ID3DInclude::Open / Close | https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-open ; https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-close |
| ID3D11ShaderReflection | https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection |

**Provenance boundary:** These sources are first-party API documentation, not header files. Their content can pin the documented syntax/behavior but cannot prove exact SDK header revision, conditional declarations, IID literal, macro expansions, typedef definitions omitted by the page, or compiler-specific layout. The header-source requirement remains an explicit DG-0.2A blocker until satisfied.

## 8. Required evidence and acceptance

Create under Build/Evidence/DG-0.2A/:
- DG-0.2A-Declarations.json — six function declarations, shared types, bounded contracts and documented discrepancies.
- DG-0.2A-HeaderProvenance.json — source, version, paths/URLs and content hashes.
- DG-0.2A-DeclarationDiff.md — parameter-by-parameter reconciliation.
- DG-0.2A-Unresolved.md — all conflicts/unknowns, or explicit NONE.
- DG-0.2A-Hashes.txt — all evidence and local source hashes.
- DG-0.2A-Run.log — reproducible source capture process and independent verifier result.
- DG-0.2A-IndependentVerification.json — independently generated verification checks and final bounded-scope disposition.
- Headers/10.0.26100.0/ — 13 raw Microsoft SDK headers with SHA-256 and provenance records.

Acceptance requires:
1. Six function declarations fully reconciled with authoritative Microsoft sources.
2. All used shared types, enums and interface declarations captured and version-pinned.
3. Exact macro sentinel, include callback and blob pointer-lifetime rules recorded.
4. Exact D3D_BLOB_PART members and all strip/disassembly flags sourced.
5. IID_ID3D11ShaderReflection sourced from the pinned official header.
6. Every semantic difference between docs and headers explained, not guessed.
7. All evidence hashes independently verified.
8. No code invoking D3DCompiler and no source/runtime import changes.

Outcomes: ACCEPT / REVISE / DEFER / EXCLUDE. DG-0.2A is ACCEPTED — BOUNDED SCOPE because every required declaration/source item is resolved within the recorded supported input and enum domain. ABI sizes, alignments, call-frame details and vtable indexes remain outside DG-0.2A and are not inferred here.

## 8A. Executed evidence and final disposition

**Outcome: ACCEPT — BOUNDED SCOPE.** The specification was executed on an exact Windows Server 2022 AMD64 hosted runner and independently verified.

| Evidence item | Recorded result |
|---|---|
| Exact source SHA | `83deaafdc75b5c65cd34626cf17db55e865050d1` |
| Windows workflow | Run #23 / ID `47837342802` — SUCCESS |
| Artifact | ID `16065459632`, 118,316 bytes |
| Artifact SHA-256 | `189c528cd8e867823d533db9bf4caaa771f65702c880485302be3272de19a68e` |
| SDK source | Windows SDK include `10.0.26100.0`; registered product `10.1.26100.9457` |
| Runner image | Windows Server 2022 build 20348 / X64 |
| Independent result | `PASS_DG_0_2A_ACCEPTANCE_CRITERIA_BOUNDED_SCOPE`; 128/128 checks; zero failures |
| Source evidence | 13 raw Microsoft SDK headers, 21 extracted declaration blocks, 10 first-party Microsoft Learn excerpt snapshots |

All 13 raw headers and 21 extracted declaration blocks/source spans were independently re-hashed and inspected. All ten captured Microsoft Learn excerpt hashes were independently recomputed. The uploaded archive SHA-256 matched the GitHub artifact digest. The six prototypes, reflection IID, COM declaration forms, blob/include contracts, enums and flag declarations are recorded in the evidence package.

**D3DGetBlobPart bounded input:** only the byte pointer and byte count from the ID3DBlob returned as `ppCode` by a successful D3DCompile invocation for a supported HLSL shader profile. Raw ASCII HLSL, effect blobs, arbitrary external blobs and unclassified byte buffers are outside this supported contract.

**D3D_INCLUDE_TYPE:** canonical LOCAL=0 and SYSTEM=1. D3D10_LOCAL/SYSTEM are explicit aliases to the same values; no values 2/3 are assigned.

The raw header files are not individually Authenticode-signed. Microsoft origin is tied to the pre-installed Windows SDK source tree, exact hosted-runner image manifest and registered Microsoft SDK product metadata. No claim of per-header Authenticode signing is made.

**Strict exclusions:** DG-0.2A did not measure ABI layout/alignment, call frames or vtable slots; did not establish Windows 10/11 binary compatibility, redistribution permission or loader safety; and did not invoke a D3DCompiler function, COM method or include callback. No Engine source, import table or executable changed.

Evidence archive: `DG-0.2A-Microsoft-Headers-Run23.zip`.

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

**Final state:** DG-0.2A is **ACCEPTED — BOUNDED SCOPE** with independent 128/128 verification. DG-0.2B — AMD64 ABI and Interface Layout Qualification — is the next gated target ([issue #5](https://github.com/Sharnou/Sharnou-Engine/issues/5)). No callable API implementation, ABI stub, COM dispatch or function-pointer binding was added to Sharnou runtime source.
