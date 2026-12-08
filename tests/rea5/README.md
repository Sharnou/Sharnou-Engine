# REA.5 design-candidate package

This folder contains the pinned REA.4 runtime baseline, the independently re-inspected Sharnou Compiler synthetic PE32+ DLL/export capability reference, the machine-readable replacement API contract, and static validation/review tools.

## Four-slot ABI decision

The original draft mirrored D3DCompile's 11 parameters. That exceeded the proven Sharnou external DLL profile and was withdrawn. The existing exact-head Sharnou Compiler DLL evidence supports a bounded two-`string` export, lowered to four Win64 integer argument slots:

- RCX: request pointer
- EDX: request byte count
- R8: response pointer
- R9D: response capacity

REA.5 therefore specifies the versioned `SHNQ1` request and `SHNR1` response wire formats over caller-owned byte buffers. No COM blob, DLL-owned result pointer, allocator crossing or retained request/response pointer is required. This is a design target; REA.6 must compile, run and qualify it on an exact selected Sharnou Compiler head.

## Existing Sharnou DLL capability reference

The candidate pins the historical Sharnou Compiler Windows run `47190008723`, exact source head `54d8641a68bf59c6fe583a8a54592aea63b76096`, and artifact `15765848244` (ZIP SHA-256 `114ca84d0bf5aae799cdddcb64449ec6e61717a1b2a25be244d112ff065eaaf9`). The independently downloaded 4,388-byte ZIP passed SHA-256 and CRC checks. Its synthetic PE32+ DLL was 7,168 bytes with 13 test exports; PE DLL/export tests passed 26/26 and PowerShell 5.1 host invocation tests passed 33/33.

This demonstrates a narrow DLL/export/host ABI foundation on that exact feature branch. It does not demonstrate HLSL compilation, DXBC output, Direct3D 11 shader acceptance, or that the feature exists on the currently selected/default compiler head.

## Exact-head validation

The validation workflow runs on an AMD64 Windows Server 2022 runner. It downloads and checks the accepted REA.4 runtime artifact from Actions run 47962046112, verifies the 33-entry SHA-256/size manifest, parses the three golden DXBC container headers/chunk directories, and validates the replacement API, existing DLL evidence record, ownership boundary and unresolved feasibility gates.

No replacement compiler or DLL is built or invoked in REA.5. Validation output must retain:
- `implementation_started = false`
- `dll_built = false`
- `engine_source_or_binary_modified = false`
- `milestone_acceptance = false`

A green workflow is a candidate-validation result only. REA.5 acceptance requires separate inspection of the downloaded candidate artifact, its manifest, CRC, exact file hashes and independent review disposition.

The machine-readable `REA5-Traceability.json` maps every accepted REA.4 shader/macro/negative observation and golden DXBC fixture to the proposed compiler subsystem and required REA.6 proof gate. It distinguishes observed Microsoft behavior from the Sharnou-owned contract; it does not require byte-for-byte output or diagnostic compatibility.
