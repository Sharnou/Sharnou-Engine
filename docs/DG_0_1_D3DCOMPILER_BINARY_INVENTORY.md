# DG-0.1 — D3DCompiler Binary Identity and PE Inventory

**Milestone:** DG-0.1  
**Status:** PARSER/CI IMPLEMENTATION ADDED — WINDOWS QUALIFICATION IN PROGRESS — NOT ACCEPTED  
**Planning branch:** `build/e0-4-runtime-boundary-audit`  
**Initial planning baseline:** `fe6402ed6410e2ae06752d4ee9c888c3032afa46`  
**Audit implementation:** `toolchain/audit-dg-0.1.ps1`  
**Build integration:** `toolchain/build-sharnou-engine.ps1` (live process inventory stage)  
**CI integration:** `.github/workflows/windows-build.yml` (parser fixture run and evidence artifact publication)  
**Current build lane:** GitHub Actions `windows-2022`, AMD64 Windows  
**Target binary:** the exact `D3DCompiler_47.dll` loaded by the current E0.3 Engine process  
**Next gate:** DG-0.2 remains blocked until DG-0.1 is independently ACCEPTED.

This document defines one evidence-producing milestone. The Sharnou-owned parser, synthetic fixtures, and live-process CI hook are present in the branch, but their exact-head Windows execution and resulting evidence are still under qualification. No DLL binary has yet been accepted as inspected, verified, or approved. No version-specific export, ordinal, signature, path, or dependency is asserted here.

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

All malformed fixtures must be rejected without out-of-bounds reads, unbounded loops, hangs or process crashes. Fixture tests do not replace parsing the real target DLL. The first implementation currently contains one composite positive fixture and seven negative fixtures (eight tests total). This is only the initial parser test set: the remaining cases above still have to be added, tested and independently inspected before the full fixture criterion can pass.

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

## 11. Primary technical references

- Microsoft PE format, including export, import and delay-import directory layouts: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- Microsoft `Get-AuthenticodeSignature`: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature
- Microsoft `WinVerifyTrust`: https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust
- Microsoft understanding PE signatures and catalog signatures: https://learn.microsoft.com/en-us/windows/win32/secbp/understanding-pe-signatures
- Microsoft D3DCompiler API index: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/

**Final milestone state:** DG-0.1 is now specified as the next active target. No implementation, binary audit, API call qualification or acceptance is claimed by this document.
