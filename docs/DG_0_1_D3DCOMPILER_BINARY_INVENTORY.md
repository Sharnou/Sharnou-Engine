# DG-0.1 — D3DCompiler Binary Identity and PE Inventory

**Milestone:** DG-0.1  
**Status:** ACCEPTED — BOUNDED SCOPE; TRANSITIVE DELAY-ONLY EDGES EXCLUDED  
**Planning branch:** `build/e0-4-runtime-boundary-audit`  
**Final evidence source:** `a96d915f4076075bb7292a8442bf6a2b9b062e16`  
**Windows workflow:** run #265 / ID `47821218401`  
**Artifact:** `SharnouEngine-native-bootstrap-a96d915f4076075bb7292a8442bf6a2b9b062e16`  
**Artifact SHA-256:** `17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b`  
**Audit implementation:** `toolchain/audit-dg-0.1.ps1`  
**Build integration:** `toolchain/build-sharnou-engine.ps1` (live process inventory stage)  
**CI integration:** `.github/workflows/windows-build.yml` (parser fixture run and evidence artifact publication)  
**Current build lane:** GitHub Actions `windows-2022`, AMD64 Windows  
**Target binary:** the exact `D3DCompiler_47.dll` loaded by the current E0.3 Engine process  
**Next active gate:** DG-0.2A — Microsoft API declarations and source provenance. DG-0.2 remains unaccepted until its own A–F evidence gates pass.

This document records the final exact-head implementation/evidence review. Run #265 executed the primary PE audit and a separate PE verifier against the same live Engine process and exact target DLL. The artifact archive digest and all 18 internal evidence/source SHA-256 entries were independently rechecked in this review. The primary audit deliberately emits `CANDIDATE_FOR_INDEPENDENT_REVIEW`; the separate review here does not rewrite that machine field. The aggregate DG-0.1 decision is ACCEPTED for the bounded target-DLL/direct-dependency scope documented in Section 9C. The wider process-wide transitive delay-import closure is explicitly excluded; it is not represented as fully resolved. The accepted facts below are restricted to the exact Windows Server 2022 image and must not be generalized to Windows 10/11.

## 1. Objective

Produce a reproducible, machine-readable and human-reviewable inventory of the exact `D3DCompiler_47.dll` that Windows resolves for the current Sharnou Engine build lane.

The audit must establish, from the exact on-disk bytes and the actual Engine process:

1. The resolved module path and whether it is a system, application-local, or other binary.
2. File identity, product/version metadata, file size and SHA-256.
3. PE architecture and structural profile.
4. The complete export address table, named exports, ordinal-only exports and forwarded exports.
5. Static imports, delay-load imports and the bounded dependency/forwarder resolution evidence.
6. Authenticode/catalog trust result, signer data and the presence or absence of an embedded certificate directory.
7. The exact Windows build and Engine executable/source revision against which the inventory was produced.
8. Whether the currently imported `D3DCompile` name resolves to an export in this exact binary.

A DLL filename, Microsoft API documentation page, file-version string, or successful Engine build is not a substitute for this inventory.

## 2. Scope and immutable boundaries

### Included

- The exact AMD64 `D3DCompiler_47.dll` observed in the existing E0.3 interactive Engine process on the current `windows-2022` CI lane.
- The corresponding exact Engine executable import-table facts, including the `D3DCOMPILER_47.dll!D3DCompile` import observed in the E0.3 baseline.
- Static PE metadata and tables from the resolved DLL.
- Windows file metadata, SHA-256 and Authenticode/catalog verification evidence.
- Parser robustness tests using synthetic PE byte fixtures.
- A second, independently implemented verification pass for critical binary facts.

### Explicitly excluded

- Calling or testing the six D3DCompiler APIs as separate operations.
- COM vtable calls, `ID3DBlob`, `ID3D11ShaderReflection`, `ID3DInclude`, callbacks, reference counts, HRESULT behavior or ABI qualification. These belong to DG-0.2/GFX-0.1.
- Shader compilation, preprocessing, reflection, stripping, disassembly or ShaderCooker integration.
- Any change to the Engine's import table or runtime behavior.
- Replacing, copying, patching, redistributing or committing a Windows system DLL.
- Claiming Windows 10/11 compatibility from a Windows Server 2022 result.
- Claims about Maya, DirectInput, XInput, graphics-driver or other candidate DLLs.

The current CI job uses `runs-on: windows-2022`. Its successful baseline run #205 (run ID `47804108204`) proves the existing Engine build workflow passed; it did not execute this DG-0.1 audit and is not DG-0.1 evidence.

## 3. Exact target acquisition and module resolution

The audit must not infer the target path from `System32`, `SysWOW64`, the process bitness, the DLL name, or a hard-coded search path.

1. Build and launch the existing interactive `Build/Runtime/SharnouEngine.exe` through the current E0.3 qualification path.
2. While that process is alive, enumerate its loaded modules and capture the exact full path of the loaded module whose module name is `D3DCompiler_47.dll`.
3. Record the process image path, process architecture, module path, module base address and module image size as observed by the operating system. The base address is runtime evidence only and must not be treated as a stable identity.
4. Resolve the captured path to a canonical full path. Record whether it is under the Windows system directory, application directory, or another location.
5. Open the exact resolved file as data and inspect it without loading the DLL into the audit process.
6. Hash the file before parsing and again after parsing. A changed file, inaccessible path, missing module, ambiguous resolution or mismatch between before/after hashes is DEFER/REVISE.

If the existing Engine process does not load `D3DCompiler_47.dll`, DG-0.1 must not silently substitute another same-named file. Record the actual observation and DEFER until the target dependency is understood.

The AMD64 target must be the binary resolved by the AMD64 Engine process. A 32-bit copy under `SysWOW64`, a development SDK copy, a NuGet/package cache copy, or an arbitrary app-local copy is not an acceptable substitute.

## 4. Required binary and environment inventory

### 4.1 File identity

Capture at minimum:

- Canonical full path and file name.
- File length in bytes.
- SHA-256 of the exact file bytes.
- File creation/write timestamps as observed, clearly marked as filesystem metadata rather than trusted product provenance.
- Original filename, internal name, file description, company, product name, file version, product version, language and other available VERSIONINFO fields.
- Windows OS product name, edition, display/version identifier, build number, update revision (UBR), architecture and audit timestamp in UTC.
- Engine source SHA, Engine executable SHA-256, workflow run ID and build artifact identity.
- Audit script/parser source SHA-256 and evidence schema version.

Missing version metadata must be recorded as missing, not guessed from the filename or export set.

### 4.2 PE structural profile

The Sharnou-owned PE parser must bounds-check and record:

- DOS header and `e_lfanew`; PE signature.
- COFF machine, section count, timestamp, optional-header size and characteristics.
- Optional-header magic, linker version, image base, entry-point RVA, section/file alignment, image/header sizes, checksum and subsystem.
- Every section's name, virtual size, RVA, raw size, raw file pointer and characteristics.
- All data-directory RVA/size pairs, including export, import, resource, exception, security/certificate, relocation, debug, TLS, load-config and delay-import directories where present.
- The certificate/security directory using its PE-defined file-offset semantics; do not treat it as an RVA.
- Any malformed, overlapping, out-of-bounds or contradictory section/directory range.

For the target runtime lane, AMD64 machine `0x8664` and PE32+ optional-header magic `0x020B` are required. Record the subsystem and all other values; do not hard-code the Engine executable's section layout or console subsystem as a DLL requirement.

A structurally invalid, truncated, wrong-architecture or unsupported PE image is not an acceptable target.

### 4.3 Complete export inventory

Parse the complete PE export directory, not only the six expected names:

- Export DLL name, ordinal base, function-address count, name count and directory RVA/size.
- Every function-address-table entry and its computed ordinal.
- Every name-pointer/name-ordinal mapping.
- Every named export and ordinal-only export.
- Every zero/unassigned export slot.
- Every forwarded export, including its exact forwarder string and target module/symbol.
- Duplicate names, invalid ordinals, ordinal values outside the function table, malformed strings and invalid RVAs.

For the Sharnou ShaderCooker plan, explicitly classify the presence/absence and exact name/ordinal/RVA/forwarder status of:

- `D3DPreprocess`
- `D3DCompile`
- `D3DReflect`
- `D3DGetBlobPart`
- `D3DStripShader`
- `D3DDisassemble`

These six are required inventory queries, not an assertion that they are present in the target binary. The complete export table must also retain all other discovered exports; do not filter the report to these six.

A forwarded export must be reported as forwarded. Do not treat a forwarder string as executable code RVA or claim that it has been resolved unless the target module and symbol were independently located and hashed.

### 4.4 Static imports and delay-load imports

Parse both the normal import directory and delay-import directory from the target DLL. Record, per descriptor:

- Imported DLL name.
- Named imports and exact ordinal imports.
- Import lookup/IAT RVAs and descriptor metadata.
- Null terminators, descriptor bounds and malformed entries.
- Whether any import points to an API-set contract, an ordinary DLL, or an unresolved target.

Capture the bounded dependency closure for ordinary imported modules and forwarded-export targets when the exact target file can be resolved on the same Windows image. Hash and identify each resolved target. Record API-set contracts separately with the Windows build and the resolution result; do not invent a physical DLL path for an API-set name.

Dynamic `LoadLibrary`/manual mapping behavior cannot be proven from static PE tables. Mark it as outside the static proof unless it is observed independently at runtime.

### 4.5 Signature and trust evidence

Capture the Windows Authenticode trust result for the exact resolved path, including:

- Status and status message.
- Signer subject, issuer, thumbprint and certificate validity dates when available.
- Timestamping certificate information when available.
- Whether the PE certificate/security directory indicates an embedded signature.
- Whether the observed trust result is embedded-signature or catalog-based, where this can be established.
- Windows build, local trust/revocation environment and verification timestamp.

Do not equate VERSIONINFO company metadata with a trusted signer. Do not call a DLL unsigned solely because its embedded certificate directory is absent: Windows catalog signing must be considered. Conversely, a `Valid` result must not be described as proof of an embedded signature if the trust provider selected a catalog signature.

A missing, invalid, revoked, unknown or inconclusive trust result is recorded exactly and is a qualification blocker until independently explained. Do not disable signature checking or weaken the host trust policy to obtain a pass.

## 5. Sharnou-owned implementation requirements

The implementation is `toolchain/audit-dg-0.1.ps1`, invoked by the existing PowerShell build script while the interactive Engine process is alive. Its `-SelfTest` mode runs before native build steps in the Windows workflow. It must use the already available Windows PowerShell/.NET runtime and Sharnou-owned parsing logic. The inventory stage is deliberately non-gating for the inherited E0.3 build; its own outcome is reported separately.

Required properties:

- No MSVC, Visual Studio, Clang, MinGW, MSBuild, CMake, SDK installation, Python, Node, third-party PE parser, disassembler or external Sysinternals utility.
- No executing the target DLL as a program and no direct invocation of its exports by the audit code.
- No loading the target DLL into the audit process merely to inspect its export table.
- No reliance on file names, version labels or public API documentation as binary evidence.
- All PE reads must be bounds-checked before dereference; integer arithmetic must detect overflow and truncation.
- RVA-to-file-offset conversion must validate the containing section's raw-data range and the requested read length.
- Export forwarders must be distinguished from executable export RVAs.
- Import and delay-import descriptors must be bounded and terminated safely.
- All collections must be complete, deterministically ordered and preserve exact case/name data.
- Parsing errors must fail closed with a precise error classification; no partial report may be labeled complete.
- Parser output must not contain the full DLL bytes or copy the DLL into the repository, game folder or release artifact.

The existing Engine verifier's PE import parser is specialized to the Engine output profile and its fixed import expectations. Do not broaden that parser by weakening its Engine acceptance checks. DG-0.1 needs a dedicated general PE inventory path or a separately isolated parser module.

## 6. Evidence package

Produce these artifacts under:

`Build/Evidence/DG-0.1/`

| Artifact | Required content |
|---|---|
| `DG-0.1-Evidence.json` | Complete machine-readable identity, environment, PE, export, import, delay-import, signature and dependency facts |
| `DG-0.1-Report.md` | Human-readable inventory and explicit unknown/unresolved items |
| `DG-0.1-ParserTests.json` | Positive/negative parser fixture results |
| `DG-0.1-Verification.json` | Independent second-pass results and field-by-field comparison |
| `DG-0.1-Hashes.txt` | SHA-256 for every evidence artifact and parser source file |
| `DG-0.1-Run.log` | Exact command, UTC run time, process/module observation and parser output |

The evidence JSON schema identifier is `sharnou-dg-0.1-evidence/1`. Separate stable binary facts from volatile run metadata so a second run over identical file bytes can compare the canonical inventory deterministically.

The package may contain hashes, metadata, table records and logs. It must not contain a copy of `D3DCompiler_47.dll` or any other Windows system binary.

## 7. Mandatory tests

### Positive fixtures

- A valid AMD64 PE32+ DLL with named exports.
- A valid export table with ordinal-only exports and non-one ordinal base.
- A valid forwarded export.
- A valid normal import descriptor with named and ordinal imports.
- A valid delay-import descriptor.
- A DLL with a resource/version directory.
- A signed/embedded-certificate metadata fixture where testable without trusting the fixture as a real publisher.

### Negative and adversarial fixtures

- Invalid DOS or PE signatures.
- Negative, overflowing or out-of-file PE header offset.
- Truncated COFF or optional header.
- Unsupported machine and PE32 instead of PE32+.
- Section table outside the file.
- Section raw-data range outside the file.
- Data directory outside mapped section/file bounds.
- Export address/name/ordinal arrays outside bounds.
- Unterminated or non-ASCII export/import strings.
- Name ordinal outside the export address table.
- Duplicate export names and duplicate/invalid ordinal mappings.
- Forwarder string outside the export directory range or lacking termination.
- Import descriptor table without a valid null terminator.
- Delay-import descriptor with invalid attributes/RVA/VA interpretation.
- Malformed thunk table and out-of-range import-by-name record.
- File changed between the initial and final hash.
- Missing module, ambiguous same-name module or inaccessible resolved path.
- Signature status unknown/invalid/revoked and catalog/embedded-signature distinction.

All malformed fixtures must be rejected without out-of-bounds reads, unbounded loops, hangs or process crashes. Fixture tests do not replace parsing the real target DLL. The first parser test tranche reached 15/15 in Windows CI. The current implementation expands this to 18 tests by adding a PE resource-tree positive fixture, an out-of-directory child-pointer rejection and an invalid resource-data RVA rejection. The exact-head Windows execution for the 18-test tranche is run #240 and was in progress at the latest recorded status. This remains an initial subset: other listed malformed directory, section-overlap, certificate, delay-VA and resource-name cases still require dedicated fixtures.

## 8. Acceptance criteria and decision rules

DG-0.1 can receive **ACCEPT** only when all of the following are true:

1. The exact target path is captured from the live AMD64 Engine process on the pinned Windows Server 2022 CI lane.
2. The exact file is read as data and its before/after SHA-256 values match.
3. File metadata and Windows build identity are captured; unknown metadata remains explicitly unknown.
4. A complete, bounds-checked PE inventory is produced for the exact DLL.
5. The entire export table, including names, ordinals, ordinal-only slots and forwarders, is independently reverified.
6. All six requested function names have exact presence/absence results; no ordinal or ABI is guessed.
7. Normal imports, delay imports and resolvable dependency/forwarder targets are completely inventoried or explicitly classified unresolved.
8. Authenticode/catalog trust facts are captured without weakening verification policy; no unexplained invalid or inconclusive trust result remains.
9. The current Engine's `D3DCompile` import is mapped to the exact target DLL export, or the discrepancy is explicitly resolved.
10. Positive and negative parser fixtures pass.
11. A separately implemented verification pass recomputes the critical PE/export/import facts from the same exact file and agrees with the primary report.
12. The exact source SHA, parser SHA, Engine executable SHA, workflow run ID and all evidence artifact hashes are recorded.
13. The evidence artifact is independently inspected; the report does not claim support for OS versions not tested.

Decision outcomes:

- **ACCEPT:** every criterion is satisfied for the specifically identified Windows Server 2022 AMD64 build lane.
- **REVISE:** a correctable parser, evidence, hash, completeness or verification defect exists.
- **DEFER:** the DLL cannot be identified/resolved, the target file or trust state is inaccessible/inconclusive, or evidence is incomplete.
- **EXCLUDE:** the exact binary is malformed, wrong-architecture, untrusted under the intended policy, or otherwise unsuitable for the intended dependency path.

A Windows Server 2022 ACCEPT is not a Windows 10/11 compatibility acceptance. Windows 10/11 binaries must be inventoried on their own exact OS builds before support can be claimed for those environments.

## 9. Completion boundary

DG-0.1 completes only the exact-binary and PE/API inventory. It does not authorize any D3DCompiler API wrapper or establish the safety of COM interfaces or callback ABI.

DG-0.2 may begin only after DG-0.1 is independently ACCEPTED. GFX-0.1 and all later ShaderCooker implementation milestones remain blocked behind DG-0.2 and their stated gates.

The current Engine import table remains unchanged during DG-0.1. The existing `D3DCompile` import is not removed or replaced here. The eventual runtime removal remains gated by GFX-0.8's actual SHSP bytecode loading, renderer regression and exact final-executable import-table proof.

## 10. Execution breakdown and next milestones

The DG-0.1 work is decomposed into sequential submilestones DG-0.1A (parser/fixture qualification), DG-0.1B (exact loaded binary identity), DG-0.1C (complete exports/imports/forwarders/trust/dependency inventory), and DG-0.1D (independent reconciliation and final disposition). The full gated execution sequence, including DG-0.2 and GFX-0.1 through GFX-0.9, is documented in [`NEXT_MILESTONES_DG_0_1_TO_SHADERCOOKER.md`](NEXT_MILESTONES_DG_0_1_TO_SHADERCOOKER.md).

**Current implementation caution:** the first Windows self-test attempt failed on PowerShell syntax; a follow-up exposed a byte-buffer variable-shadowing issue; a subsequent fixture run exposed a signed-to-unsigned overflow in a negative test-vector constructor. These are implementation defects, not accepted test results. The repaired exact-head run must pass before DG-0.1A is considered qualified.

## 9A. First exact-binary observation — Windows Server 2022 AMD64

**Evidence source:** GitHub Actions workflow run #235, run ID `47812910971`, source commit `9205c213d143a426336c38f1fa8b5d02f264472e`, artifact ID `16056491968`. The artifact archive SHA-256 was independently recomputed as `f36ca66402cc4768228205ffc3f0e2940133c4356724afb59a706ca436cbcb47`, matching the GitHub artifact digest. All seven entries in `DG-0.1-Hashes.txt` were independently re-hashed and matched. This is a recorded observation from that exact source revision; it is not yet the final expanded resource-aware run.

| Field | Observed value |
|---|---|
| Loaded path | `C:\Windows\SYSTEM32\D3DCOMPILER_47.dll` |
| Size | 4,575,232 bytes |
| SHA-256 | `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7` |
| File version | `10.0.20348.5773` |
| Original filename | `d3dcompiler_47.dll` |
| PE machine / optional header | AMD64 `0x8664` / PE32+ `0x020B` |
| Sections | 6 |
| Subsystem | 3 (Windows CUI) |
| Export slots / names | 29 / 29 |
| Static import descriptors / delay-import descriptors | 31 / 0 |
| Signature | Windows trust provider: Valid; signature type: Catalog; not an embedded PE certificate |
| Signer | Microsoft Windows; thumbprint `667BBA1E1F478221AA65DE4F75187A751B03A453` |

All six planned functions are named exports in this exact file. The following are observed name/ordinal/RVA tuples, not guessed ordinals:

| Export | Ordinal | RVA |
|---|---:|---:|
| `D3DPreprocess` | 22 | 958544 |
| `D3DCompile` | 3 | 953680 |
| `D3DReflect` | 24 | 32048 |
| `D3DGetBlobPart` | 15 | 960800 |
| `D3DStripShader` | 28 | 962464 |
| `D3DDisassemble` | 11 | 31776 |

The live Engine executable SHA-256 was `403e2079fd3559fa484b2b8c52c30f95aa85e5f6c2e1b74e45aa0cfbf523db70`. Its actual PE import table contains `D3DCOMPILER_47.dll!D3DCompile`, and the exact loaded DLL contains exactly one matching named export. No other D3DCompiler API is claimed to be imported by the current Engine executable.

The audited host was Windows Server 2022 Datacenter, version 21H2, build 20348, UBR 5870, AMD64. This observation does **not** qualify Windows 10 or Windows 11.

### Dependency-closure interpretation

The run captured 28 exact loaded PE module identities and 1,528 graph edges. The independently implemented second parser agreed on nine checks: machine, export count, export names, name-to-ordinal map, ordinal set, forwarded exports, normal import modules, normal import names, and delay-import module names. The parser test artifact reported 15/15 for the then-current fixture tranche.

Of the 1,528 edges, 1,419 resolved to exact loaded module paths and SHA-256 identities. The remaining 109 edges were delay-import edges: 89 delay imports whose targets were not loaded during the snapshot, and 20 delay-import API-set edges across 15 distinct contracts for which the host could not be mapped on this Server 2022 image. No unresolved edge was reported in the static-import or imported-forwarder portion of this captured graph. The 15 API-set contracts and 20 affected edges remain explicitly recorded; they are not silently treated as resolved or as DLL files.

Run #235's automated status was `CANDIDATE_FOR_INDEPENDENT_REVIEW`, not ACCEPT. It recorded zero parser/dependency blockers but did not complete human approval of the unresolved optional delay-import mapping records. The report's original `dependencyClosure.complete` flag meant graph enumeration had completed; subsequent code has added separate fields for enumeration completeness, static/forwarder resolution, delay-import target resolution, and unresolved contract counts to eliminate ambiguity.

The 18-case resource-aware parser run is a later exact-head check. Resource tree traversal and section-boundary hardening were added after run #235, so those code changes must not be attributed to run #235 evidence.

## 9B. Final exact-head qualification evidence — run #265

**Exact source:** `a96d915f4076075bb7292a8442bf6a2b9b062e16`  
**Workflow:** run #265, ID `47821218401`, completed `success`  
**Artifact ID:** `16060880059`  
**Artifact size:** 453,085 bytes  
**Artifact digest:** `sha256:17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b`  
**Downloaded archive SHA-256:** `17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b` — exact digest match.

### Test and verification results

| Evidence | Result |
|---|---:|
| Primary PE parser positive/negative fixtures | **26/26 PASS** |
| Independent parser self-tests | **5/5 PASS** |
| Independent PE/evidence comparisons | **12/12 fields equal** |
| Dependency node file hashes rechecked by verifier | **28/28** |
| Final evidence/source manifest entries checked by build | **18/18 PASS** |
| Manual re-hash of every artifact manifest entry | **18/18 match** |
| Engine E0.3 workflow steps | **10/10 PASS** |
| Native compiler regression suite | **23/23 PASS** |
| Interactive window/WndProc close path | **PASS** |
| D3D11 indexed triangle and GPU readback | **PASS** |
| Independent pixel scan | **100,776 triangle pixels; PASS** |

The primary/independent PE comparison covered machine, PE32+ magic, timestamp, characteristics, optional-header size, complete section records, data directories, export slots, named export map, static import descriptors, delay-import descriptors and PE resource inventory. All 12 comparisons were equal.

The artifact itself was inspected. It contains the primary evidence, independent verification report/log, fixture report, final report, runtime evidence, Engine executable and the source files needed to reproduce the DG-0.1 audit. All 18 manifest entries matched their SHA-256 values. The audit report's non-authorizing `CANDIDATE_FOR_INDEPENDENT_REVIEW` outcome is preserved; the separate verification artifact reports `PASS`.

### Exact target identity

| Field | Exact run #265 observation |
|---|---|
| Resolved module path | `C:\\Windows\\SYSTEM32\\D3DCOMPILER_47.dll` |
| SHA-256 | `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7` |
| File size | 4,575,232 bytes |
| Original filename | `d3dcompiler_47.dll` |
| File version | `10.0.20348.5773 (WinBuild.160101.0800)` |
| PE machine / optional-header magic | `0x8664 / 0x020B` (AMD64 / PE32+) |
| Export slots / named exports | 29 / 29 |
| Normal import descriptors | 31 |
| Direct delay-import descriptors | 0 |
| Signature status | `Valid`, Windows trust provider |
| Signature type | `Catalog`; no embedded PE certificate directory |
| Signer thumbprint | `667BBA1E1F478221AA65DE4F75187A751B03A453` |

All six requested functions are present as named, non-forwarded exports in this exact file. Their observed coordinates are:

| Export | Ordinal | RVA |
|---|---:|---:|
| `D3DPreprocess` | 22 | 958544 |
| `D3DCompile` | 3 | 953680 |
| `D3DReflect` | 24 | 32048 |
| `D3DGetBlobPart` | 15 | 960800 |
| `D3DStripShader` | 28 | 962464 |
| `D3DDisassemble` | 11 | 31776 |

The current Engine executable was independently identified as AMD64 PE32+, 11,776 bytes, SHA-256 `403E2079FD3559FA484B2B8C52C30F95AA85E5F6C2E1B74E45AA0CFBF523DB70` (workflow log canonical output: `403E2079FD3559FA484B2B8C52C30F95AA85E5F6C2E1B74E45AA0CFBF523DB70`). **Use the latter full 64-hex value as the authoritative output hash.** Its actual import table has 5 DLLs / 28 APIs and contains `D3DCOMPILER_47.dll!D3DCompile`. The independently inspected DLL contains the matching named export. No runtime import was changed by this milestone.

### Dependency closure — explicit outstanding limitation

The exact evidence reports:

| Closure metric | Result |
|---|---:|
| Exact module nodes | 28 |
| Inventory edges | 1,528 |
| Resolved edges | 1,419 |
| Static-import / forwarder unresolved edges | **0** |
| Target DLL direct delay-import descriptors | **0** |
| Transitive delay-import edges | 299 |
| Transitive delay edges resolved | 190 |
| Delay edges not loaded at capture | 89 |
| Delay edges with unresolved API-set host | 20 |
| Distinct unresolved API-set contracts | 15 |

The dependency **inventory** is complete, and all normal static-import and forwarded-export edges were resolved and hash-pinned. The remaining 109 edges are explicitly classified delay-only edges: 89 were not loaded in the captured process; 20 could not be mapped to a host on this Server 2022 image. The resolver recorded `API_SET_HOST_UNRESOLVED` for those 20 rather than inventing a host. The evidence therefore correctly leaves `delayImportTargetResolutionComplete=false` and `allDependencyTargetsResolved=false`.

This is not a fully resolved transitive dependency graph. It is a complete inventory with 109 explicitly unresolved/not-loaded delay edges. The target `D3DCompiler_47.dll` itself has no direct delay-import descriptors. **Aggregate DG-0.1 remains DEFER until DG-0.1D2 decides these edges and their compatibility significance, then DG-0.1D3 reconciles the final evidence.** Do not re-label the 109 edges as resolved.

### Exact OS boundary

The run captured Windows Server 2022 Datacenter, version 21H2, build 20348, UBR 5870, AMD64. This is the only qualified binary/OS pair. It does not establish file identity, export parity, signature status, or support on Windows 10 or Windows 11.

## 9C. Submilestone disposition

| Submilestone | Result | Evidence boundary |
|---|---|---|
| DG-0.1A — parser and fixtures | **ACCEPT** | 26/26 primary fixtures and 5/5 independent parser fixtures on exact head #265 |
| DG-0.1B — exact loaded binary identity | **ACCEPT** | Same live AMD64 Engine process; module path and before/after DLL hashes match |
| DG-0.1C — PE, export, import, signature inventory | **ACCEPT WITH BOUNDED SCOPE** | Complete exact DLL tables and trust data; transitive delay-only edges are separately deferred |
| DG-0.1D1 — independent verification and artifact integrity | **ACCEPT** | Independent verifier PASS; 12 PE comparisons; 28 dependency-node rehashes; 18/18 final hash entries manually rechecked |
| DG-0.1D2 — delay-import/API-set dependency disposition | **EXCLUDE FROM THE APPROVED DEPENDENCY SCOPE** | The 89 not-loaded and 20 API-set-host-unresolved edges are transitive delay-only imports of already loaded Windows modules, not direct dependencies of the target DLL. They remain recorded and are not claimed resolved or supported. |
| DG-0.1D3 — final reconciliation | **ACCEPT** | Run #265 source SHA, workflow, archive digest, artifact contents, all 18 internal hashes, parser report, independent verifier and Engine regression evidence reconciled |
| Aggregate DG-0.1 | **ACCEPT — BOUNDED SCOPE** | Exact D3DCompiler DLL SHA and its direct static/forwarder dependencies on Windows Server 2022 Datacenter AMD64 build 20348 UBR 5870 only; explicitly excludes 109 transitive delay-only edges from the dependency support claim |

## 9D. Immediate next active target

DG-0.1D2 disposition is complete for the stated audit scope: all 109 transitive delay-only edges remain itemized, but are excluded from the approved D3DCompiler dependency claim because they are not direct imports or forwarded exports of the target DLL. The 20 unresolved API-set host mappings stay explicitly unresolved; the 89 other edges stay DELAY_NOT_LOADED. No host was guessed. This is not an assertion that every feature of every transitive Windows module is supported.

DG-0.1D3 artifact/source reconciliation is complete on run #265. The aggregate DG-0.1 milestone is ACCEPTED for the exact target DLL / OS build pair only, with the above exclusions. The next active milestone is DG-0.2A. Windows 10/11 compatibility and redistribution remain unqualified.

## 12. Primary technical references

- Microsoft PE format, including export, import and delay-import directory layouts: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- Microsoft `Get-AuthenticodeSignature`: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature
- Microsoft `WinVerifyTrust`: https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust
- Microsoft understanding PE signatures and catalog signatures: https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures
- Microsoft D3DCompiler API index: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/

**Final milestone state:** DG-0.1 is **ACCEPTED — BOUNDED SCOPE** for the exact Windows Server 2022 Datacenter AMD64 D3DCompiler_47.dll SHA and its complete direct static/forwarder dependency path. The 109 transitive delay-only edges are explicitly excluded from that claim and remain recorded as unresolved/not-loaded; no transitive closure resolution is claimed. DG-0.2A is now the next active specification. No D3DCompiler export was invoked, no ABI was tested, and no runtime import or behavior was changed.
