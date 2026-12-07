# DG-0.2C.1-REA.1 — Unresolved binding ledger

## U-REA1-001 — Complete C++ Engine executable identity
**DEFER.** The C++ Engine source contains two `D3DCompile` calls, but the inspected CI artifact is a native-bootstrap executable and explicitly does not compile the complete C++ source tree. The prior local executable candidate SHA-256 `FBFC8B689D80FAF3D807DE195C1E3F4FFBFDB33CF907FCEAC590941F723C7E2A` is retained as an unverified candidate; its bytes were unavailable. Do not assert that the complete C++ Engine imports this DLL until its exact executable bytes are parsed.

Resolution evidence: exact raw executable bytes, SHA-256, and an independent normal-import plus delay-import report.

## U-REA1-002 — Raw D3DCompiler specimen bytes
**DEFER FOR FRESH RE-PARSING; IDENTITY BOUND.** DG-0.1 binds the historical System32 specimen to SHA-256 `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`, 4,575,232 bytes and version `10.0.20348.5773`. The downloaded artifact contains capture and verification reports, not the raw DLL bytes.

Resolution evidence: reacquire the DLL bytes from a permitted source and verify the SHA-256 exactly. A mismatch is a new specimen.

## U-REA1-003 — Consumer scope
**BOUNDED.** The exact CI bootstrap executable `Build/Runtime/SharnouEngine.exe` has a verified normal import of `D3DCOMPILER_47.dll!D3DCompile`. This is a valid bootstrap consumer binding, not complete C++ Engine qualification.

## U-REA1-004 — Registration semantics
**NO REGISTRATION PREREQUISITE IDENTIFIED.** The captured executable uses a normal PE import for `D3DCompile`; the specimen's 29 named exports do not include standard COM server registration/activation exports. `RegisterClassExA` is imported from `USER32.dll` and registers the process window class. No COM activation was run and no manual `regsvr32` operation is indicated.

## Explicitly settled
- Windows edition registration is out of scope.
- OS-independent execution is not required.
- Windows APIs and Windows system DLLs may remain runtime dependencies.
- Original-DLL independence is required for the future Sharnou replacement.
- `SharnouRbxAbi.dll` remains retained as an existing cross-sector component.
