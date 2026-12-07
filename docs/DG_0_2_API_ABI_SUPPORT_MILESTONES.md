# DG-0.2 — D3DCompiler API, ABI, OS Support, and Redistribution Qualification

**Status (updated 2026-12-07):** DG-0.2A ACCEPTED — BOUNDED SCOPE; DG-0.2B.1–B.7 ACCEPTED — QUALIFIED; aggregate DG-0.2B static ABI baseline complete. DG-0.2C.1 is READY FOR EXECUTION — SPECIFICATION ONLY; C.2/C.3 and DG-0.2D–F remain separately gated and unaccepted.  
**Next gated target:** DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility ([issue #14](https://github.com/Sharnou/Sharnou-Engine/issues/14)), within parent DG-0.2C ([issue #13](https://github.com/Sharnou/Sharnou-Engine/issues/13)); specification only.  
**Accepted target lane inherited from DG-0.1:** Windows Server 2022 Datacenter AMD64, build 20348 UBR 5870  
**Exact target DLL inherited from DG-0.1:** `C:\Windows\System32\D3DCompiler_47.dll`, SHA-256 `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`  
**DG-0.1 source evidence:** commit `a96d915f4076075bb7292a8442bf6a2b9b062e16`, workflow run #265 / ID `47821218401`, artifact digest `sha256:17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b`.

This document is a specification, not an API implementation or approval to call the DLL. DG-0.2 must decide which documented exports, interface contracts, operating-system configurations and distribution paths Sharnou can safely support. The six exports were found in the exact DG-0.1 target binary, but their presence does not prove an AMD64 call is safe, that COM objects can be owned correctly, that every Windows version contains an identical file, or that a Windows system DLL can be redistributed.

## 1. Governing scope and hard boundaries

DG-0.2 must qualify the exact API and binary contract for the Sharnou ShaderCooker authoring/build lane.

In scope:
- `D3DPreprocess`, `D3DCompile`, `D3DReflect`, `D3DGetBlobPart`, `D3DStripShader`, and `D3DDisassemble`.
- Their exact Microsoft declarations, parameters, structures, enums, HRESULT behavior and output ownership.
- `ID3DBlob` / `ID3D10Blob`, `ID3D11ShaderReflection`, `ID3DInclude`, `IUnknown`, IID/GUID and AMD64 ABI contracts.
- Target Windows editions/builds, exact per-image DLL identity, signature status and API availability.
- Windows loader/search policy, side-by-side/application-local deployment conditions, licensing and redistribution provenance.
- The separation between the current game's runtime DLL import and the eventual IDE/build-time shader compiler service.

Explicitly out of scope:
- Actually invoking any of the six exports.
- Creating callable function pointers, import thunks, COM vtables, callback shims or wrappers.
- Compiling HLSL or making shader bytecode.
- Implementing reflection, preprocessing, stripping or disassembly.
- Any change to the current Engine PE import table.
- Bundling or copying `D3DCompiler_47.dll` into the repository, game directory or final artifact.
- Declaring Windows 10 support on the basis of a Windows Server 2022 result.
- Installing Visual Studio, MSVC, Clang, MinGW, CMake, MSBuild, a Windows SDK, Python, Node or a third-party compiler/parser.
- C++ shims, foreign compiler wrappers, DLL proxying or undocumented ordinal calls.

Sharnou implementation remains Sharnou-owned. Official Microsoft docs and header declarations are reference material only; they do not introduce an installed build-tool prerequisite.

## 2. Exact export set and policy

DG-0.1 independently found the following named exports in the exact Server 2022 DLL. These are the observed Server 2022 ordinals and RVAs; **implementation must import by documented symbol name, not by ordinal**.

| API | Server 2022 ordinal | Server 2022 RVA | Planned role | Policy |
|---|---:|---:|---|---|
| `D3DPreprocess` | 22 | 958544 | HLSL preprocessor | Required only when macro/include preprocessing is used; Sharnou-controlled include handling |
| `D3DCompile` | 3 | 953680 | HLSL bytecode compiler | Required |
| `D3DReflect` | 24 | 32048 | Shader metadata reflection | Required |
| `D3DGetBlobPart` | 15 | 960800 | Input/output signature extraction | Required |
| `D3DStripShader` | 28 | 962464 | Release shader metadata stripping | Conditional release-only |
| `D3DDisassemble` | 11 | 31776 | Developer shader diagnostics | Optional; never game runtime |

Ordinals and RVAs are binary-version-specific inventory facts. They are not ABI declarations, and they must not be compiled into the Engine or ShaderCooker. Every other OS image requires its own exact file/version/hash/export inventory before this table can be reused.

## 3. DG-0.2A — Microsoft declaration and source provenance

Detailed execution checklist: [DG-0.2A API Declaration and Source Pin](DG_0_2A_API_DECLARATION_PIN.md).

### Objective

Pin authoritative Microsoft declarations for the six exports and all directly used shared types. Record the exact source/version of every structure, enum, IID and interface contract before building Sharnou-side representations.

### Required sources

- `d3dcompiler.h` declarations for all six functions, `D3D_BLOB_PART`, compiler flags and strip flags.
- `d3dcommon.h` declarations for `ID3DBlob` / `ID3D10Blob`, `ID3DInclude`, `D3D_SHADER_MACRO`, `D3D_INCLUDE_TYPE`, `HRESULT` and shared COM declarations.
- `d3d11shader.h` or the exact official header defining `ID3D11ShaderReflection`, its IID, descriptors and methods used by the intended reflection subset.
- Microsoft Learn function/interface pages listed in Section 12.
- The exact reference-header version/date and the source/obtaining path, if an already available official Windows header is used as reference material. A header copy must not silently enter the build toolchain.

### Required declaration records

Record for each export:
- Exact exported symbol name and the matching documented API page.
- Full parameter order, pointer indirection, constness, optionality and integer/pointer types.
- Return type and documented return/error behavior.
- Header name and authoritative declaration source.
- Which parameters are nullable, sentinel-terminated, required, input-only or output-only.
- Which output objects or buffers are caller-owned and must be released.
- Any documented Windows minimum-client/server requirement and version caveat.

### Acceptance and execution result

DG-0.2A is **ACCEPTED — BOUNDED SCOPE**. Its six declarations, shared interface/types, enums, flags, IID and bounded input domains are pinned to exact Microsoft Windows SDK 10.0.26100.0 header bytes and independently checked Microsoft Learn excerpts. The accepted boundaries and the two documented presentation discrepancies are recorded in [DG-0.2A API Declaration and Source Pin](DG_0_2A_API_DECLARATION_PIN.md).

Execution evidence: source commit `83deaafdc75b5c65cd34626cf17db55e865050d1`; Windows workflow run #23 / ID `47837342802` SUCCESS; artifact ID `16065459632`, 118,316 bytes, SHA-256 `189c528cd8e867823d533db9bf4caaa771f65702c880485302be3272de19a68e`; independent verifier `PASS_DG_0_2A_ACCEPTANCE_CRITERIA_BOUNDED_SCOPE`, 128/128 checks, zero failures. The evidence contains 13 raw Microsoft SDK headers, 21 extracted declaration blocks and ten captured Microsoft Learn excerpts.

DG-0.2A does not qualify ABI layout, call frames, vtable indexes, Windows 10/11 support, redistribution or loader security. It did not invoke a D3DCompiler export, COM method or callback, and did not change Engine runtime source/imports/executable.

## 4. DG-0.2B — AMD64 ABI, structures, IID and interface contract

### 4.0 Sequential DG-0.2B submilestones

DG-0.2A was the accepted predecessor. DG-0.2B.1 through B.7 executed strictly in sequence; each child passed its exact-head Windows gate and required independent artifact inspection. All seven B children are now ACCEPTED — QUALIFIED. The aggregate baseline remains static source/layout/call-frame qualification only.

| Order | Submilestone | Required qualification | Exit gate |
|---|---|---|---|
| B.1 | Primitive types and data layout | Pin exact Microsoft definitions for fixed-width, pointer-sized, Windows base, GUID and HRESULT types; calculate widths, signedness, alignment, structure offsets and enum representation | Independent type/layout verifier passes with no unexplained assumptions |
| B.2 | Windows x64 call ABI | Map all six function calls, integer/pointer registers, stack-passed arguments, 32-byte shadow store, stack alignment, caller/callee ownership and volatile/nonvolatile register constraints | Each declaration has a complete call-frame map, independently reproduced |
| B.3 | GUID, REFIID and HRESULT | Pin GUID field order/byte representation, IID_ID3D11ShaderReflection, pointer semantics for REFIID, signed HRESULT success/failure classification | Exact source-to-layout and signedness checks pass |
| B.4 | IUnknown and blob interfaces | Pin IUnknown, ID3D10Blob/ID3DBlob inheritance, method order, signatures, vtable indexes, borrowed buffer and Release lifetime rules | Full supported vtable map and ownership model independently verified |
| B.5 | Shader reflection interface | Pin ID3D11ShaderReflection IID, complete declaration order, required descriptor layouts and only the reflection subset proposed for Sharnou | Each selected method slot derives from exact declaration order; unsupported methods remain excluded |
| B.6 | Include callback ABI and lifetime | Pin ID3DInclude::Open/Close signatures, non-IUnknown interface form, calling convention, UINT byte count, include enum and borrowed-buffer lifetime | Parameter/callback maps and balanced lifetime invariants independently verified |
| B.7 | Aggregate ABI evidence | Re-hash source and per-stage artifacts; independent verifier re-evaluates arithmetic, source spans, call frames and vtable maps | ACCEPT / REVISE / DEFER / EXCLUDE recorded for the exact source head and evidence package |



### B.7 actual acceptance record (2026-12-07)

- Final exact head: `004ecc327235905137ac83e4eea0f5381b5943b3`.
- Windows AMD64 run #13 / ID `47904639915` and Native Engine run #437 / ID `47904639767`: both SUCCESS at that same head.
- Artifact #16096718124; 895,710 bytes; SHA-256 `bcd912476bebc618926cc0e35e323fbf67c5d82b797ea8dcb484d0331e9fa587`.
- 53 ZIP entries; CRC PASS; 52/52 non-manifest records independently rehashed; packaged verifier 13/13 PASS; external post-download audit completed.
- Six function prototypes/call frames, B.1–B.6 types and interface/vtable contracts, and the static D3DCompile/D3DPreprocess ID3DInclude pointer boundary reconcile to exact accepted predecessors.
- B.1's historical 32-entry/24-row manifest limitation (seven additional outputs not declared) is explicitly retained; no manifest coverage is overstated.
- All 14 stack-location labels explicitly include the `0x` hexadecimal prefix; the external verifier and downloaded-artifact inspection report zero label or offset mismatches.
- No API/callback/COM/compiler/DLL/runtime-vtable invocation or Engine source/runtime/import/EXE mutation occurred. The accepted scope is static source-to-contract evidence only.
- Final external post-inspection report: `DG-0.2B.7-PostInspection-Review.md`; SHA-256 `1318b360b6e4e9c0473f511d584038e3110a8ca25782a71ecc4b7647fa8d9d4b`.

**B authorization boundary:** no D3DCompiler export call, COM method dispatch, ID3DInclude callback invocation, API wrapper, function pointer binding, runtime integration or executable/import change is authorized in DG-0.2B. The work is source/layout/call-frame qualification only. Actual runtime probes, if later approved, belong after the full DG-0.2F aggregate gate.

**Completed execution tracker:** [DG-0.2B — AMD64 ABI and Interface Layout Qualification, issue #5](https://github.com/Sharnou/Sharnou-Engine/issues/5). B.1–B.7 are all ACCEPTED — QUALIFIED; no B child remains active.

**Next authorized child specification:** [DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility](https://github.com/Sharnou/Sharnou-Engine/issues/14), under parent [DG-0.2C](https://github.com/Sharnou/Sharnou-Engine/issues/13). C.1 is READY FOR EXECUTION — SPECIFICATION ONLY. C.2 per-image DLL inventory remains blocked until C.1 is independently accepted.

### 4.1 Primitive Windows AMD64 ABI facts

Create a versioned Sharnou ABI table for the Windows x64/LLP64 target. At minimum verify, from official declarations:
- Data pointers and function pointers are 64-bit.
- `SIZE_T`, `ULONG_PTR` and `UINT_PTR` are 64-bit.
- `UINT`, `ULONG`, `DWORD` and `HRESULT` are 32-bit.
- `HRESULT` is interpreted as a signed 32-bit result for success/failure classification.
- `LPCVOID`, `LPCSTR`, `LPVOID` and all double-pointers have the exact pointer indirection required by the header.
- `REFIID` is passed with the ABI representation of the referenced GUID; do not pass a GUID value where a GUID pointer is required.
- Function/callback calling-convention annotations and stack/register/shadow-space requirements follow the Microsoft x64 ABI.

The table must include byte size, alignment, signedness, register/pointer semantics and the authoritative source. Do not rely on C/C++ compiler defaults to generate a Sharnou layout.

### 4.2 Function declarations to reconcile

The following declarations are a readable contract checklist, not code to paste into an implementation. DG-0.2A has verified their declaration spelling, parameter order and types against the pinned Microsoft headers. Their Windows AMD64 call-frame mapping remains DG-0.2B.2.

```text
HRESULT D3DPreprocess(
    LPCVOID pSrcData,
    SIZE_T SrcDataSize,
    LPCSTR pSourceName,
    const D3D_SHADER_MACRO* pDefines,
    ID3DInclude* pInclude,
    ID3DBlob** ppCodeText,
    ID3DBlob** ppErrorMsgs
);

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

HRESULT D3DReflect(
    LPCVOID pSrcData,
    SIZE_T SrcDataSize,
    REFIID pInterface,
    void** ppReflector
);

HRESULT D3DGetBlobPart(
    LPCVOID pSrcData,
    SIZE_T SrcDataSize,
    D3D_BLOB_PART Part,
    UINT Flags,
    ID3DBlob** ppPart
);

HRESULT D3DStripShader(
    LPCVOID pShaderBytecode,
    SIZE_T BytecodeLength,
    UINT uStripFlags,
    ID3DBlob** ppStrippedBlob
);

HRESULT D3DDisassemble(
    LPCVOID pSrcData,
    SIZE_T SrcDataSize,
    UINT Flags,
    LPCSTR szComments,
    ID3DBlob** ppDisassembly
);
```

### 4.3 Shared structures and enums

Pin the declaration, size, alignment and sentinel rules for:
- `D3D_SHADER_MACRO`: array of name/definition string pointers; record exact terminator requirements. Do not scan past a missing terminator.
- `D3D_INCLUDE_TYPE`: exact enum width and supported values. DG-0.2A pins `D3D_INCLUDE_LOCAL=0`, `D3D_INCLUDE_SYSTEM=1`; the D3D10 names alias those same values, not 2/3.
- `D3DGetBlobPart`: supported input is limited to the `ID3DBlob` returned through `D3DCompile`'s `ppCode` for a supported HLSL profile; raw HLSL, compiled effects and arbitrary external buffers are outside the supported contract.
- `D3D_BLOB_PART`: exact enum width and the exact input-signature/output-signature members selected by the Sharnou contract.
- Compile flags and disassembly flags: exact integer width and accepted bit masks.
- `D3DCOMPILER_STRIP_FLAGS`: exact constants and restrictions below.

### 4.4 COM/blob and callback interfaces

**ID3DBlob / ID3D10Blob**
- Microsoft defines `ID3DBlob` as the `ID3D10Blob` interface.
- It inherits `IUnknown`, then exposes `GetBufferPointer` and `GetBufferSize`.
- Pin exact vtable order, interface identity, return types, calling convention, pointer lifetime and `Release` behavior from the official declaration.
- A returned pointer is borrowed from the blob and is invalid after final release. Sharnou must copy bytes before release when the data outlives the blob.

**ID3D11ShaderReflection**
- Pin its exact IID, inheritance, complete vtable and descriptor layouts from the selected header.
- Identify only the methods needed by the renderer contract. Unused methods must not be assumed safe or assigned guessed slot numbers.
- The interface is returned through `D3DReflect`'s `void**` output and has COM lifetime semantics.

**ID3DInclude**
- It is an interface implemented by the caller for include open/close handling; it is not to be assumed to have an ordinary `IUnknown` reference-counting contract.
- Pin exact `Open` and `Close` signatures and calling convention.
- The `Open` result buffer must remain valid until the corresponding `Close`; successful open must have exactly one balanced close before the calling compiler API returns.
- `pParentData` may be null.
- The `Open` byte count is a `UINT`, not a `SIZE_T`; validate the size conversion before exposing a buffer.
- No callback pointer may outlive the Sharnou include resolver context.

### Acceptance

- Every primitive type, structure, enum, IID and vtable declaration is sourced and version-pinned.
- All offsets/sizes/alignments are explicitly tabulated and independently cross-checked.
- AMD64 pointer indirection, x64 calling convention and HRESULT handling are unambiguous.
- COM reference ownership and callback buffer lifetimes are specified.
- Any interface layout not supported by the evidence remains unqualified.

**No actual interface call, vtable dispatch or callback implementation is authorized by DG-0.2B.** That runtime proof belongs to GFX-0.1.

## 5. DG-0.2C — Windows OS/version support matrix

DG-0.1 establishes only one exact Windows Server 2022 image. DG-0.2C must not propagate that file hash, export set or signature conclusion to other systems.

### Sequential DG-0.2C child gates

1. **C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility** ([issue #14](https://github.com/Sharnou/Sharnou-Engine/issues/14)). Capture and independently verify complete official Microsoft lifecycle/edition sources; classify product/service eligibility per edition. No DLL capture or PE parsing.
2. **C.2 — Per-image D3DCompiler binary identity, exports, dependencies and trust.** Not authorized until C.1 is accepted. Independently inventory exact D3DCompiler_47.dll identity, exports, imports/delay imports, bounded dependencies and Authenticode/catalog trust for each selected exact OS image. No DLL load or API invocation.
3. **C.3 — Consolidated OS/API support matrix.** Not authorized until C.2 is accepted. Reconcile edition servicing eligibility with per-image binary, export and trust evidence; issue per-lane/per-API ACCEPT / DEFER / EXCLUDE decisions.

Each child must pass exact-head qualification and independent downloaded-artifact inspection before the next child is authorized. A Server 2022 hosted runner validates evidence tooling only; it does not stand in for a separate image test for a client OS lane.

### Required candidate lanes

| Candidate lane | Servicing position as of 2026-12-07 | Required Sharnou action |
|---|---|---|
| Windows Server 2022 Datacenter AMD64, build 20348 | Exact DG-0.1 audit image; mainstream support ended 2026-10-14; extended support ends 2031-10-15 PT | Retain as reference; preserve DG-0.1 DLL SHA and OS UBR, but do not infer current product support |
| Windows 11 26H2 | Home/Pro updates through 2028-10-10; Enterprise/Education/IoT Enterprise through 2029-10-09 | Exact image/DLL/export/signature and independent static verification required; API calls remain prohibited |
| Windows 11 26H1 | Home/Pro through 2028-03-14; Enterprise/Education through 2029-03-13; IoT Enterprise is not supported on this release | Candidate only for eligible deployment paths; EXCLUDE IoT Enterprise 26H1 |
| Windows 11 25H2 | Home/Pro through 2027-10-12; Enterprise/Education/IoT Enterprise through 2028-10-10 | Exact image/DLL/export/signature and independent static verification required; API calls remain prohibited |
| Windows 11 24H2 | Supported-versions table: Home/Pro ended 2026-10-13; Enterprise/Education/IoT Enterprise through 2027-10-12. Home/Pro lifecycle page has 2026-10-14 06:59:59 PT | EXCLUDE Home/Pro; preserve source-specific timestamp representation; retain Enterprise-class only as a candidate |
| Windows 10 22H2 general availability channel | End of updates for ordinary Home/Pro/Enterprise/Education editions | Not a normal security-supported release baseline; no blanket Windows 10 22H2 support claim |
| Windows 10 Enterprise LTSC 2021 | Supported-version table lists 2027-01-12; dedicated lifecycle page timestamps Mainstream End Date 2027-01-13 06:59:59 PT | Short remaining window; preserve source-specific difference; only include with explicit product/customer decision |
| Windows 10 IoT Enterprise LTSC 2021 | Servicing through 2032-01-13 | Special-purpose lane only; requires new license via authorized Windows IoT distributor; not generic consumer Windows 10 |

Dates above are candidate lifecycle facts, not approval. Re-snapshot the exact official pages at C.1 execution. Windows Server 2022 extended support ends 2031-10-15 PT and Server 2025 extended support ends 2034-11-15 PT. Preserve source-specific Pacific Time and table-vs-product-page date discrepancies. Product eligibility must be edition-specific, not just “Windows 10” or “Windows 11.”

### Per-image evidence

For every selected lane:
- Exact OS name, edition, release/version, build, revision/UBR and architecture.
- Actual resolved module path for the Engine/ShaderCooker process.
- Exact DLL file size, SHA-256, VERSIONINFO, PE machine/magic, complete export names/ordinals/forwarders and normal/delay imports.
- Authenticode/catalog status, signer chain and whether the signature is embedded or catalog-based.
- Static module-resolution and loader-policy analysis for the intended process environment; no DLL load, DllMain execution or runtime path test in DG-0.2C.
- Per-export presence; a missing export blocks that API on that lane.
- Exact workflow run/source commit and artifact digest.

Do not compare version strings as a substitute for binary hashes. Different Windows images may legitimately contain different servicing builds of the same DLL name.

### API availability boundary

Microsoft's Windows API-set documentation lists the D3DCompiler functions as available in the `d3dcompiler_47.dll` API set beginning with Windows 10 API version `10.0.10240`. This describes API availability, not byte-for-byte binary identity or support for every Windows edition/build. Exact per-image verification remains mandatory.

## 6. DG-0.2D — Redistribution, packaging and licensing

### Core rule

The catalog-signed `C:\Windows\System32\D3DCompiler_47.dll` inspected in DG-0.1 is a Windows system image component. Its valid Microsoft signature does **not** by itself grant Sharnou permission to copy or redistribute that exact system file.

Microsoft documentation distinguishes a Windows SDK-sourced `D3DCompiler_47.dll` side-by-side redistributable from a system component and states that a redistributable copy must not be installed into the Windows system directory. More recent GDK guidance also describes D3DCompiler as present in Windows 10 and discusses app-local use for non-Store apps. The exact applicable product/package/license must be reconciled; these statements must not be collapsed into an assumption that the Server 2022 catalog file is freely redistributable.

### Required decision

- Identify the exact Microsoft redistributable package/source applicable to the intended Windows desktop application, if app-local distribution is needed.
- Record that source file's product version, architecture, SHA-256, Authenticode/catalog signer, package identity and associated redistribution terms.
- Verify whether the selected license allows the intended commercial product distribution, update/patch model and installer packaging.
- Distinguish system-provided runtime use from app-local side-by-side distribution.
- Prohibit copying a system DLL from `System32` into the repo or game folder.
- Prohibit replacing any Windows system component.
- Prohibit automatic download/installation by the Engine or IDE.
- If no explicit source/package/license can be qualified, mark app-local distribution **DEFER/EXCLUDE** and do not ship the DLL.

### Preferred deployment direction

The HLSL compiler belongs to Sharnou IDE/build/authoring workflow, not the game frame loop. GFX-0.8 is intended to make the shipped game runtime bytecode-only. No new game runtime dependency or end-user compiler installation is authorized by DG-0.2.

## 7. DG-0.2E — Loader, search-order and security policy

Qualify how the Sharnou authoring/build lane will access the exact approved binary without DLL search-order ambiguity.

Required controls:
- Prefer a documented system component resolution path or explicitly approved app-local path, as selected by DG-0.2D.
- Never search the current working directory for the compiler DLL.
- Never accept a DLL located beside an untrusted project or HLSL source.
- Do not trust the DLL filename, VERSIONINFO or signer string without exact path/hash/signature evidence.
- If dynamic loading is selected, use a secure, constrained Windows loader search policy and validate the resolved module path after load.
- Reject unexpected module paths, architecture mismatch, hash mismatch, unsupported OS build, missing named exports or invalid signature status.
- Record the actual module path and hash in every ShaderCooker build record.
- Keep the current Engine runtime import unchanged until GFX-0.8 actually removes HLSL compilation from the runtime.

No DLL proxy, hook layer, search-path fallback or same-name substitution is permitted.

## 8. DG-0.2F — Aggregate API/ABI/support decision

### Deliverables

Under `Build/Evidence/DG-0.2/`:
- `DG-0.2-APIABI-SupportDecision.json`
- `DG-0.2-Report.md`
- `DG-0.2-HeaderContract.json`
- `DG-0.2-InterfaceLayout.json`
- `DG-0.2-WindowsSupportMatrix.json`
- `DG-0.2-RedistributionDecision.json`
- `DG-0.2-LoaderPolicy.json`
- `DG-0.2-Hashes.txt`
- `DG-0.2-Run.log`

The evidence package must bind to the DG-0.1 source commit, artifact and exact DLL hash for each image. All header/document sources are versioned and hashed where locally represented; dynamic online pages retain their exact source URL, last-reviewed date and captured contract text hash.

### Acceptance

DG-0.2 receives **ACCEPT** only when:
1. All six function declarations and relevant shared type declarations are source-pinned and reconciled.
2. The AMD64 ABI, primitive widths, structures, enum values, IIDs, vtable declarations and callback lifetime contracts are unambiguous.
3. Every supported Windows lane has an exact image/DLL identity, required export presence and trust result.
4. The support policy does not claim an out-of-servicing Windows edition as a currently serviced baseline.
5. Redistribution is either specifically authorized for an exact package/file or explicitly excluded; no ambiguous permission is treated as approval.
6. The loader path and search-order defense are fixed and testable.
7. The evidence and hash manifest are independently inspected.
8. No API call, wrapper, COM invocation or runtime import change has been smuggled into this specification.

Outcomes: ACCEPT / REVISE / DEFER / EXCLUDE. An unavailable Windows lane is DEFERRED, not implicitly passed. A forbidden or unsupported redistribution source is EXCLUDED.

## 9. Post-DG-0.2 implementation sequence

Only after DG-0.2 aggregate ACCEPT:

1. **GFX-0.1 — Sharnou-native AMD64 COM/blob/callback ABI.** Implement the proven ABI directly in Sharnou; verify `IUnknown`, `ID3DBlob`, `ID3D11ShaderReflection` and `ID3DInclude` ownership/callback lifetime with positive and negative probes.
2. **GFX-0.2 — independent HLSL preprocessing.** Use `D3DPreprocess` with Sharnou-controlled include resolution; never use the current-directory default include handler.
3. **GFX-0.3 — independent HLSL compilation.** Use `D3DCompile` for the actual D3D11 profiles needed by the renderer.
4. **GFX-0.4 — reflection/signature extraction.** Use `D3DReflect` and `D3DGetBlobPart`; persist verified renderer contract metadata.
5. **GFX-0.5 — safe release stripping.** Use only approved D3D11-compatible strip flags after sidecar metadata is durable.
6. **GFX-0.6 — optional disassembly diagnostics.** Keep `D3DDisassemble` outside runtime.
7. **GFX-0.7 — integrated Sharnou ShaderCooker/SHSP.** Versioned package, source provenance, bytecode and reflection manifest.
8. **GFX-0.8 — runtime bytecode-only loading.** Prove final executable imports no `D3DCompiler_47.dll` / `D3DCompile`, using actual import-table inspection and the existing D3D11 render/capture regressions.
9. **GFX-0.9 — DXGI adapter/driver diagnostics.** Separate capability report; no direct driver DLL imports.

The older E0.x Engine sequence is unchanged. Input, camera, Maya, subdivision and IDE-printing plans remain independent and cannot bypass their own exact binary, platform, ABI and licensing gates.

## 10. Primary Microsoft references

### Function contracts
- `D3DPreprocess`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess
- `D3DCompile`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- `D3DReflect`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect
- `D3DGetBlobPart`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart
- `D3DStripShader`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader
- `D3DDisassemble`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble
- D3DCompiler header: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/

### AMD64 ABI and COM layout references
- Microsoft x64 calling convention: https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention
- Microsoft x64 software conventions/register usage: https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions
- Microsoft IUnknown interface and vtable prefix: https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nn-unknwn-iunknown
- Microsoft IUnknown and interface inheritance: https://learn.microsoft.com/en-us/windows/win32/com/iunknown-and-interface-inheritance

### Interface and flags
- `ID3DInclude`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3dinclude
- `ID3DInclude::Open`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-open
- `ID3DInclude::Close`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-close
- `ID3D10Blob` / `ID3DBlob`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3d10blob
- `D3DCOMPILER_STRIP_FLAGS`: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/ne-d3dcompiler-d3dcompiler_strip_flags

### OS and packaging
- Windows API presence: https://learn.microsoft.com/en-us/uwp/win32-and-com/win32-apis
- Supported Windows client versions: https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client
- Windows 11 release information: https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- DirectX SDK redistribution note: https://learn.microsoft.com/en-us/windows/desktop/directx-sdk--august-2009-
- GDK Framework Packages: https://learn.microsoft.com/en-us/gaming/gdk/docs/gdk-dev/overviews/gdk-framework-packages

**Final state (updated 2026-12-07):** DG-0.2A is ACCEPTED — BOUNDED SCOPE and DG-0.2B.1 through B.7 are ACCEPTED — QUALIFIED; the aggregate static DG-0.2B baseline is complete. DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility ([issue #14](https://github.com/Sharnou/Sharnou-Engine/issues/14)) is the sole next active child under DG-0.2C ([issue #13](https://github.com/Sharnou/Sharnou-Engine/issues/13)). C.2 per-image binary inventory and C.3 consolidated support decision remain sequentially blocked. DG-0.2D redistribution/licensing, DG-0.2E loader/security and DG-0.2F aggregate decision remain separately gated. No D3DCompiler function, COM method or callback has been called; no API/ABI wrapper or runtime import change is authorized.
