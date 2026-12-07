# DG-0.1 Final Disposition and Next DG/GFX Milestones

**Snapshot date:** 2026-12-07  
**Current branch:** `build/e0-4-runtime-boundary-audit`  
**Latest qualified DG-0.1 evidence source:** `a96d915f4076075bb7292a8442bf6a2b9b062e16`  
**Windows workflow:** run #265 / ID `47821218401` — completed success  
**Evidence artifact:** `SharnouEngine-native-bootstrap-a96d915f4076075bb7292a8442bf6a2b9b062e16` (artifact ID `16060880059`)  
**Artifact size/digest:** 453,085 bytes / `sha256:17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b`

## 1. Engineering decision

**DG-0.1: ACCEPT — BOUNDED SCOPE.** The accepted object is the exact Windows Server 2022 Datacenter AMD64 `D3DCompiler_47.dll` identity, PE metadata, all exports, direct static imports, direct forwarder facts, trust result, and the direct dependency resolution path observed on this exact OS image.

The approval does **not** claim a fully resolved dependency graph for every Windows module loaded in the process. The inventory includes 109 transitive delay-only edges that do not originate in the target DLL:
- 89 were not loaded during the audited process snapshot.
- 20 have API-set host mappings unresolved on this exact Server 2022 image, across 15 contract names.

These edges remain recorded and are explicitly **excluded from the approved D3DCompiler target dependency claim**. No host module was guessed. `delayImportTargetResolutionComplete=false` and `allDependencyTargetsResolved=false` remain true in the evidence. This exclusion is not a claim that every optional feature in the transitive Windows subsystem is supported.

DG-0.2A is **ACCEPTED — BOUNDED SCOPE** and DG-0.2B.1 through B.7 are now **ACCEPTED — QUALIFIED**. The aggregate DG-0.2B static ABI baseline is complete. The sole next active child is DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility (issue #14), under parent DG-0.2C (issue #13), specification only. The full DG-0.2 programme must complete through DG-0.2F before any D3DCompiler export, COM method or callback is invoked.

## 2. Exact DG-0.1 evidence inspected

### 2.1 Test results

| Evidence | Result |
|---|---:|
| Primary Sharnou PE parser fixtures | **26/26 PASS** |
| Independent PE parser self-tests | **5/5 PASS** |
| Independent PE comparisons | **12/12 equal** |
| Exact dependency node files rehashed by independent verifier | **28/28** |
| Final artifact/source hash manifest checked by CI | **18/18 PASS** |
| Manual re-hash of the artifact's 18 internal hash entries | **18/18 match** |
| GitHub Actions job steps | **10/10 success** |
| Sharnou compiler Stage 7A regressions | **23/23 PASS** |
| Existing E0.3 interactive window/WndProc close probe | **PASS** |
| D3D11 indexed-triangle GPU capture | **PASS** |
| Independent captured-pixel scan | **100,776 triangle pixels; PASS** |

The independent comparison re-parsed and matched PE machine, optional-header magic, timestamp, characteristics, optional-header size, section records, data directories, export slots, named export mapping, static import descriptors, delay-import descriptors and resource inventory.

The artifact archive SHA-256 was recomputed from the downloaded ZIP and matched the GitHub artifact digest. All 18 internal hash-manifest entries were rehashed against the actual ZIP entry bytes.

### 2.2 Exact target DLL facts

| Field | Observation |
|---|---|
| Resolved module | `C:\Windows\SYSTEM32\D3DCOMPILER_47.dll` |
| SHA-256 | `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7` |
| Size | 4,575,232 bytes |
| File version | `10.0.20348.5773 (WinBuild.160101.0800)` |
| PE | AMD64 `0x8664`, PE32+ `0x020B` |
| Sections | 6 |
| Exports | 29 slots; 29 named |
| Direct normal import descriptors | 31 |
| Direct delay-import descriptors | 0 |
| Authenticode trust | `Valid`, Catalog signature, no embedded PE certificate |
| Signer thumbprint | `667BBA1E1F478221AA65DE4F75187A751B03A453` |
| OS image | Windows Server 2022 Datacenter 21H2, build 20348, UBR 5870, AMD64 |

The six required names are present as non-forwarded exports. Their exact ordinals/RVAs from this binary are:

| Function | Ordinal | RVA |
|---|---:|---:|
| `D3DCompile` | 3 | 953680 |
| `D3DDisassemble` | 11 | 31776 |
| `D3DGetBlobPart` | 15 | 960800 |
| `D3DPreprocess` | 22 | 958544 |
| `D3DReflect` | 24 | 32048 |
| `D3DStripShader` | 28 | 962464 |

These are version-specific inventory values; future implementation must resolve named functions, not ordinals.

### 2.3 Direct dependency versus transitive delay graph

- All 31 direct import descriptors from the target DLL were parsed.
- All normal static-import and forwarder edges in the captured graph resolved to exact module paths and SHA-256 identities.
- The target DLL has zero direct delay-import descriptors.
- The broader graph contained 28 exact module nodes and 1,528 edges: 1,419 resolved edges; 89 delay edges with targets not loaded at capture; 20 delay-only API-set host edges unresolved.
- No unresolved static import or forwarded-export edge remains.
- The 109 delay-only edges are retained in the evidence and excluded from the supported target-DLL dependency claim; no complete transitive dependency closure is asserted.

### 2.4 Current Engine baseline preserved

The current `Build/Runtime/SharnouEngine.exe` is 11,776 bytes, AMD64 PE32+, SHA-256:

`403E2079FD3559FA484B2B8C52C30F95AA85E5F6C2E1B74E45AA0CFBF523DB70`

Its actual import table contains 5 DLLs / 28 APIs, including `D3DCOMPILER_47.dll!D3DCompile`. The GPU capture SHA-256 is `f005d8eaf0d0db083cd0f589a8b5509665c142af1a7e1c465180cb105410e4e5`.

DG-0.1 did not change the Engine executable, its import table, or runtime behavior. No D3DCompiler export was invoked.

## 3. Repair history and final exact-head rule

The earlier fixture failures were retained as REVISE evidence:
- Run #263 found that section-overlap fixtures had not set the second PE section-count field; the fixture constructor was corrected.
- Run #264 found the resource-cycle test expected a different diagnostic name from the parser's explicit `RESOURCE_DIRECTORY_CYCLE` classification; the expected classification was corrected.
- Run #265 supersedes those failed runs on the exact final source SHA and passed all 26 primary fixtures, 5 independent self-tests, complete independent inventory comparison and final artifact hash verification.

A later successful run does not erase the earlier failures; it qualifies the repaired final head. Only run #265 is used for the current bounded DG-0.1 decision.

## 4. DG-0.1 submilestone disposition

| Submilestone | Disposition | Boundary |
|---|---|---|
| DG-0.1A — PE parser and fixtures | **ACCEPT** | 26 primary and 5 independent tests passed on exact head |
| DG-0.1B — exact loaded binary identity | **ACCEPT** | Live AMD64 process path and before/after file hashes match |
| DG-0.1C — PE/API/import/trust inventory | **ACCEPT** | Complete target DLL records and direct static/forwarder dependency evidence |
| DG-0.1D1 — independent verification | **ACCEPT** | 12 PE comparisons, 28 node hashes and final artifact evidence rechecked |
| DG-0.1D2 — transitive delay-edge disposition | **EXCLUDE** | 109 optional/transitive delay-only edges excluded from the target DLL's approved dependency claim; still explicitly recorded |
| DG-0.1D3 — artifact/source reconciliation | **ACCEPT** | Exact source, workflow, archive digest, contents and hashes reconciled |
| Aggregate DG-0.1 | **ACCEPT — BOUNDED SCOPE** | Exact Server 2022 DLL SHA and direct dependency path only |

The complete record is in [DG-0.1 inventory and final disposition](DG_0_1_D3DCOMPILER_BINARY_INVENTORY.md).

## 5. DG-0.2 — API, ABI, support and redistribution qualification

**Programme status (2026-12-07):** DG-0.2A ACCEPTED — BOUNDED SCOPE; DG-0.2B.1–B.7 ACCEPTED — QUALIFIED; DG-0.2C.1 is READY FOR EXECUTION — SPECIFICATION ONLY; C.2/C.3 and DG-0.2D–F remain sequentially gated and unaccepted.  
**Next active target:** **DG-0.2C.1 — Windows Edition, Servicing and Deployment-Lane Eligibility** ([issue #14](https://github.com/Sharnou/Sharnou-Engine/issues/14)), under parent [DG-0.2C](https://github.com/Sharnou/Sharnou-Engine/issues/13); READY FOR EXECUTION — SPECIFICATION ONLY. C.2/C.3 remain sequentially blocked.

**Completed tracker:** [GitHub issue #4 — DG-0.2A](https://github.com/Sharnou/Sharnou-Engine/issues/4) (closed after bounded acceptance).  
**Active execution tracker:** [GitHub issue #5 — DG-0.2B AMD64 ABI and Interface Layout Qualification](https://github.com/Sharnou/Sharnou-Engine/issues/5).

The completed source-pin report is [DG-0.2A API Declaration and Source Pin](DG_0_2A_API_DECLARATION_PIN.md). The complete sequential programme is [DG-0.2 API/ABI/support milestone specification](DG_0_2_API_ABI_SUPPORT_MILESTONES.md).

| Order | Milestone | Required proof | Exit gate |
|---|---|---|---|
| 1 | **DG-0.2A — API declaration/source pin** | 13 pinned Microsoft SDK headers, 21 declaration blocks, ten Microsoft Learn excerpts; six prototypes and bounded discrepancy reconciliation | **ACCEPT — BOUNDED SCOPE**; issue #4 closed; independent verifier 128/128 PASS |
| 2 | **DG-0.2B — AMD64 ABI and interface contract** | LLP64 widths, layouts, six call frames, GUID/REFIID/HRESULT, IUnknown/blob/reflection vtables and ID3DInclude ABI/lifetime | **ACCEPTED — QUALIFIED**; B.1–B.7 complete; static-only scope, no calls |
| 3 | **DG-0.2C — Windows support matrix** | Exact DLL/OS/build/edition/signature/export inventory on each intended Windows lane | Support is edition-specific and each accepted OS image is independently qualified |
| 4 | **DG-0.2D — redistribution/licensing** | Exact allowed source/package/license for any app-local deployment; separate system-component and redistributable identities | No permission inferred from signature; unresolved license means DEFER/EXCLUDE |
| 5 | **DG-0.2E — loader/security policy** | System-only or approved app-local location, safe search policy, resolved path/hash enforcement and tamper rejection | No CWD/project-directory search or same-name substitution |
| 6 | **DG-0.2F — aggregate decision** | Complete API/ABI/platform/redistribution/loader report and hash package | ACCEPT only when A–E pass; otherwise REVISE/DEFER/EXCLUDE |

Full acceptance details: [DG-0.2 API/ABI/support milestone specification](DG_0_2_API_ABI_SUPPORT_MILESTONES.md).

### DG-0.2A — completed acceptance record

| Evidence | Result |
|---|---|
| Source commit | `83deaafdc75b5c65cd34626cf17db55e865050d1` |
| Windows run | #23 / ID `47837342802`, SUCCESS |
| Artifact | ID `16065459632`, 118,316 bytes |
| Artifact SHA-256 | `189c528cd8e867823d533db9bf4caaa771f65702c880485302be3272de19a68e` |
| Independent verifier | `PASS_DG_0_2A_ACCEPTANCE_CRITERIA_BOUNDED_SCOPE`, 128/128 PASS |
| Source set | 13 raw Microsoft SDK headers; 21 source-traceable extraction blocks; ten first-party Learn excerpt snapshots |
| SDK identity | Include 10.0.26100.0; registered Windows SDK product 10.1.26100.9457; hosted Windows Server 2022 build 20348 / X64 |

**Qualified boundary:** six function declarations and related types/interfaces/enums/flags/IID; bounded D3DGetBlobPart input to the D3DCompile ppCode ID3DBlob; D3D_INCLUDE_TYPE LOCAL=0 / SYSTEM=1 with D3D10 names proven aliases to those same values.

**Not qualified by A:** Windows AMD64 ABI/layout, vtable indexes, Windows 10/11 binary support, redistribution/licensing, loader/security policy, or any runtime function/COM/callback invocation. These remain B through F gates.

### OS support constraint

The accepted DG-0.1 binary is a Server 2022 image, not a Windows 10/11 support matrix. As of 2026-12-07, ordinary Windows 10 22H2 servicing has ended; Windows 10 Enterprise LTSC 2021 ends 2027-01-12 and Windows 10 IoT Enterprise LTSC 2021 continues through 2032-01-13. The currently serviced Windows 11 candidate versions include 26H2, 26H1, 25H2 and Enterprise 24H2, with edition-specific support dates. Actual target-image DLL hashes and export inventories are mandatory; lifecycle dates do not prove binary compatibility. See Microsoft's [supported Windows client versions](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) and [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information).

### Redistribution constraint

The tested system DLL's catalog signature is not a redistribution license. Microsoft documentation describes Windows SDK-sourced D3DCompiler files as side-by-side components and warns against copying them into the Windows system directory; GDK guidance also addresses Windows 10 system presence and app-local use for non-Store applications. DG-0.2D must reconcile the exact applicable package and license before any copy is shipped. No app-local DLL will be created or added to the repository by assumption.

## 6. GFX ShaderCooker sequence — locked behind DG-0.2

No API call, COM wrapper or ShaderCooker implementation may begin until DG-0.2F is ACCEPTED.

| Milestone | Scope | Key acceptance |
|---|---|---|
| GFX-0.1 | Sharnou-owned AMD64 COM/blob/callback ABI | Safe vtable calls, exact ownership, balanced releases, callback lifetime |
| GFX-0.2 | Independent HLSL preprocessing | Secure root-confined include resolver, macro/source/include hashes |
| GFX-0.3 | Independent HLSL compilation | Exact profiles/entry/flags, output bytecode, HRESULT/diagnostics and hashes |
| GFX-0.4 | Reflection and signature extraction | Sharnou-owned reflection manifest and signature parity |
| GFX-0.5 | Conditional release shader stripping | Externalized metadata remains durable; final D3D11 object creation and pixel regression pass |
| GFX-0.6 | Optional shader disassembly | Development diagnostics only; malformed bytecode fails safely |
| GFX-0.7 | Integrated ShaderCooker and SHSP package | Versioned schema, reproducible cooker evidence and metadata binding |
| GFX-0.8 | Runtime bytecode-only loading | Actual final Engine import table no longer contains D3DCompiler_47.dll/D3DCompile; GPU regression preserved |
| GFX-0.9 | GPU adapter/driver diagnostics | DXGI hardware/WARP, feature level, driver and device-loss evidence |

The six APIs remain separate operations in one authoring/build service, not six separate DLLs. `D3DCompile` is the required compiler operation; `D3DPreprocess` is explicit when macros/includes are used; `D3DReflect` and `D3DGetBlobPart` are required metadata/signature operations; `D3DStripShader` is conditional release-only; `D3DDisassemble` is optional diagnostics.

## 7. Independent later programmes

These do not advance automatically when DG-0.2/GFX advances:
- IN-0.1 Raw Input keyboard/mouse; IN-0.2 XInput; IN-0.3 optional isolated DirectInput 8 only for proven device need; IN-0.4 action mapping/accessibility.
- CAM-0.1 third-person camera, preserving Honour War click-to-move and no WASD character movement.
- MAYA-0.1/0.2 version-pinned Maya export and optional viewport preview, only after SDK/license qualification.
- GEO-0.1 Sharnou-owned offline subdivision/LOD cooking.
- IDE-0.1 optional 3MF/Printing3D integration.

The older E0.4 math/transform, E0.5 resource ownership, E0.6 mesh/camera/depth, E0.7 asset parity and E0.8 scene/runtime milestones remain unchanged.

## 8. Current authorization matrix

| Work | Status |
|---|---|
| DG-0.1 exact Server 2022 binary inventory | **ACCEPT — BOUNDED SCOPE** |
| DG-0.1 109 transitive delay-only edges | **EXCLUDED from target dependency approval; recorded unresolved/not-loaded** |
| DG-0.2 specification | **GENERATED** |
| DG-0.2A implementation | **ACCEPTED — BOUNDED SCOPE** |
| DG-0.2B.1–B.7 aggregate implementation | **ACCEPTED — QUALIFIED** | Static source/type/interface/call-frame baseline complete; B.7 exact-head and external artifact inspection passed |
| Any D3DCompiler function invocation | NOT AUTHORIZED |
| COM/vtable/callback implementation | NOT AUTHORIZED |
| HLSL compile/preprocess/reflection | NOT AUTHORIZED |
| Current Engine D3DCompiler import removal | NOT AUTHORIZED; GFX-0.8 gate |
| Windows 10/11 DLL compatibility claim | NOT QUALIFIED |
| App-local DLL redistribution | NOT QUALIFIED |
| PR creation/merge | NONE |

**Final decision (updated 2026-12-07):** DG-0.1 remains ACCEPT — BOUNDED SCOPE; DG-0.2A remains ACCEPTED — BOUNDED SCOPE; DG-0.2B.1–B.7 are ACCEPTED — QUALIFIED. The aggregate DG-0.2B static ABI baseline is complete, but the broader DG-0.2 programme remains unaccepted. Advance only to DG-0.2C.1 issue #14, specification-only, for official-source edition/servicing/deployment eligibility. C.2 exact per-image D3DCompiler inventory is blocked until C.1 is accepted. DG-0.2D/E/F remain separately gated behind their immediate predecessors. The Engine runtime/import table remains unchanged; the current executable retains the previously observed 5 DLL / 28 API imports, including D3DCompile. No runtime call, COM dispatch or callback was executed.
