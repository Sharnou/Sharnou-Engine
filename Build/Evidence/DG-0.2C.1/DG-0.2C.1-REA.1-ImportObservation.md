# DG-0.2C.1-REA.1 — Consumer and specimen binding observation

**Disposition: ACCEPT — BOUNDED CONSUMER/SPECIMEN BINDING.** This accepts the binding of one exact native-bootstrap consumer executable and one exact historical Windows system-DLL specimen fingerprint. It does not claim that the complete C++ Engine executable has been qualified.

## Exact executable consumer observed

A downloaded GitHub Actions artifact was inspected:

- Repository: `Sharnou/Sharnou-Engine`
- Branch: `build/e0-4-runtime-boundary-audit`
- Source commit: `004ecc327235905137ac83e4eea0f5381b5943b3`
- Workflow run: [#437 / 47904639767](https://github.com/Sharnou/Sharnou-Engine/actions/runs/47904639767)
- Artifact: `SharnouEngine-native-bootstrap-004ecc327235905137ac83e4eea0f5381b5943b3` (ID `16098072772`)
- Downloaded archive: 450,265 bytes; SHA-256 `2ed90eac30469d1dddd93c2ed914450a189e0e1d4b9a1b32e04b831ca2ec8712`; GitHub artifact digest matched.
- ZIP integrity: 30 entries; CRC test PASS.

Primary executable `Build/Runtime/SharnouEngine.exe`:

- Size: 11,776 bytes.
- SHA-256: `403e2079fd3559fa484b2b8c52c30f95aa85e5f6c2e1b74e45aa0cfbf523db70`.
- PE: AMD64 (`0x8664`), PE32+ (`0x020B`), four sections (`.text`, `.rdata`, `.idata`, `.reloc`).
- Normal import directory: 10 descriptors.
- Delay-import directory: absent (`RVA=0`, `Size=0`).
- One normal import descriptor names `D3DCOMPILER_47.dll` and imports `D3DCompile`.

The artifact's `EngineBuildEvidence.json` records the same executable SHA, import module and symbol, and `independent_pe_verifier: PASS`. The bundled DG-0.1 independent-verification report records `importsD3DCompiler=true`, `importsD3DCompile=true`, verifies 12 PE field checks, rehashes 28 dependency nodes, and verifies all 14 manifest entries. An additional PE pass over the extracted executable reproduced its SHA-256, AMD64/PE32+ identity, section table, normal imports and absent delay-import directory.

The secondary `Build/Runtime/SharnouEngine.Verify.exe` is also AMD64 PE32+, size 11,776 bytes, SHA-256 `592d4cb2c8a2b935da740ff5fa241d082e83e45b64de1154cf66716f84076b33`, and imports `D3DCOMPILER_47.dll` / `D3DCompile`.

## Important boundary: this is the native bootstrap, not the full C++ Engine

The executable was produced from `src/native/SharnouEngineInteractive.sharnou`, SHA-256 `f625b7e1362a2b6dadd60294dd53b1d4d3aade5f9686e386c95e2b79193da0e0`. The build contract states that the complete C++ Engine sources are reference-only and are not compiled by this pipeline.

- **Confirmed:** this exact bootstrap executable directly imports `D3DCompile` from `D3DCOMPILER_47.dll`.
- **Separately confirmed at source level:** `src/SharnouEngine.cpp` at main HEAD `0fe92007241056f2728dcbb6d3b6f8ffe2a6bf1e` has `d3dcompiler.h`, `d3dcompiler.lib`, and two `D3DCompile` calls in renderer initialization.
- **Not yet confirmed:** the exact imports of a complete C++-built `SharnouEngine.exe` or the previously user-reported local candidate SHA-256 `FBFC8B689D80FAF3D807DE195C1E3F4FFBFDB33CF907FCEAC590941F723C7E2A`. Those exact bytes were not available for this package and must not be conflated with the CI bootstrap binary.

## Exact DLL specimen bound

DG-0.1 evidence identifies `REA-SPEC-0001`:

- Module: `D3DCompiler_47.dll`.
- Historical path: `C:\Windows\System32\D3DCompiler_47.dll`.
- SHA-256: `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`.
- Size: 4,575,232 bytes.
- Version: `10.0.20348.5773 (WinBuild.160101.0800)`.
- Machine: AMD64 (`0x8664`); PE32+ (`0x020B`); six sections.
- 29 named exports. `D3DCompile` is present at ordinal 3 (RVA `0xE8D50` / decimal 953680).
- Recorded catalog-signature status: Valid. The PE security directory has no embedded certificate; that was not misreported as unsigned.

The downloaded artifact contains the DG-0.1 capture and independent-verification reports, but not the raw DLL file. Before a fresh static parse or behavior test, the DLL must be reacquired from a permitted source and hash-matched. A changed hash is a new specimen.

## Registration finding

There is no evidence that `D3DCompiler_47.dll` needs manual DLL registration. The executable uses a normal PE import descriptor for `D3DCompile`; this is the Windows loader's ordinary module/symbol-resolution path. The recorded named exports do not include `DllRegisterServer`, `DllUnregisterServer`, `DllGetClassObject` or `DllCanUnloadNow`. No `regsvr32` step is required or authorized by this evidence.

The executable also imports `RegisterClassExA` from `USER32.dll`. That function registers a Win32 window class, not a DLL, and is unrelated to DLL/COM registration.

## Disposition and next gate

C.1-REA.1 is **ACCEPTED within this bounded binding scope**. The next package is C.1-REA.2 — Static PE and Dependency Characterization. Its entry gate requires reacquiring the exact DLL bytes and matching SHA-256 `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`. The complete C++ Engine executable import identity remains DEFERRED until those exact executable bytes are available and independently parsed.

No OS-edition registration, OS-portability requirement, source/build change, DLL registration, DLL load, API invocation, COM activation, replacement implementation or Engine integration was performed.
