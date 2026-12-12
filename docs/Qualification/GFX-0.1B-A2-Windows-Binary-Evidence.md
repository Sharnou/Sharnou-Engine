# GFX-0.1B-A2 — Windows and Downloaded-Binary Evidence Supplement

**Disposition:** SUPPORTING WINDOWS/BINARY EVIDENCE REPLAYED; #88 remains OPEN / NOT ACCEPTED pending complete independent source-subsystem reconciliation and scope-specific qualification.

## Exact pinned inputs and Windows run

- Compiler repository revision: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Stage0 source blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Windows A1 run: [48839056723](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48839056723), push event, completed success, runner Windows Server 2022 (build 20348), PowerShell 7.6.10.
- Run head: `6c2f82c92a96a23e23e81556e6bcb638f3511f48`. This is the A1 Engine gate head, not the Engine source audit head `4102ae293b1e9fa2c44e271c3f3b4f425603e924`; the compiler revision and Stage0 blob match the #88 pin.
- Primary Actions artifact: `GFX-0.1B-A1-primary`, artifact ID `16552745820`, ZIP SHA-256 `cf7f613addbba88a70bd7f5d1dfb2e7b8ec2474fda6433ecf619b818027f4923`.
- Independent Actions artifact: `GFX-0.1B-A1-independent`, artifact ID `16553191542`, ZIP SHA-256 `4c79a949cc198d59e5a30ad51cf43364f87d4019e04a397fa6f39b11579e632d`.

## Independent inspection of actual A1 executable

Downloaded primary artifact and independently parsed the actual PE bytes (not only the JSON report):

- `Build/SharnouGfx01SolidClear.exe`: 7,680 bytes; SHA-256 `bf64a9eda149713b6fad0866f13e2cf5144589b543599b69f28092459ee35531`.
- AMD64 machine `0x8664`, PE32+ optional header `0x020B`, six sections: `.text`, `.rdata`, `.idata`, `.reloc`, `.pdata`, `.xdata`.
- Eight import descriptors, four unique imported DLLs, 25 named imports: `D3D11.dll`, `DXGI.dll`, `KERNEL32.dll`, `USER32.dll`.
- Confirmed `D3D11CreateDeviceAndSwapChain` and `CreateDXGIFactory`; no `D3DCompiler`, `LoadLibrary`, `GetProcAddress`, `NTDLL`, WinHTTP or WinINet import in this image.
- Exception directory contains one runtime-function row; its referenced UNWIND_INFO header is version 1, flags 0, prolog size 56, code count 4.
- The PE import/section/exception facts above were independently read from the downloaded 7,680-byte image and cross-checked against the manifest and report hashes. The A1 artifact's own primary and independent reports agree on the image hash and canonical import rows.

This proves only the exact A1 fixture's emitted PE/import/unwind shape. The workflow explicitly records `runtime_executed=false` and `hardware_adapter_qualified=false`; therefore it does not prove a running interactive D3D11 window, hardware adapter behavior, or a product Engine build.

## Additional exact-pin Windows ABI evidence

The Compiler repository has a Windows workflow on the exact compiler pin:

- [Compiler run 48169405496](https://github.com/Sharnou/Sharnou-Compiler/actions/runs/48169405496), head `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`, completed success.
- Candidate artifact `StringNullObservation-Candidate`, artifact ID `16222930172`, artifact ZIP SHA-256 `1d63b9d593c937bd0a3a5dce0d84c1670fd76d63cb4b492ff0b5d0d1d1f779aa`; nested candidate package SHA-256 `be5f0b037d51058915c85494b8a15a2cffcd26725b7b084b88e7ecbf1c57d3c8`.
- Independent review artifact `StringNullObservation-Independent-Review`, artifact ID `16222550412`, ZIP SHA-256 `aa08caf06f829eb8c8ad0287998a7fcd2e543a4485b3929aa5c9e4d25548c457`.
- Actual generated DLL: 4,608 bytes, SHA-256 `027fffd76becee44b5f50f729f87f8b89fcc753e2248a45fa2c492603b526ace`, AMD64 PE32+ DLL, explicit export `SharnouStringNullObservationProbe`, no normal imports, delay imports or CLR directory, one runtime-function/unwind record.
- Downloaded independent review records 12/12 checks passing, including independent PE parsing, manifest closure, exact compiler source identity and native replay of 11 pointer/length vectors (11 passed, 0 failed).
- The Windows host log additionally records typed String/Integer compile checks, pointer/length placement in the Microsoft x64 integer argument slots, 32-byte home-area handling, and negative type-mismatch checks.

This supports the narrow compiler-specific String pointer/byte-length representation and its bounded four-slot Windows x64 calling path. It does **not** establish arbitrary pointers, aggregate layouts, general foreign function declarations, arbitrary stack-passed arguments, function pointers/callbacks, general COM, or general FFI.

## What remains unqualified for #88

1. A source-level independent reviewer must replay the full pinned parser/type-checker/lowering/PE-import/builtin paths and tie each positive claim to exact tests. The A1 and StringNullObservation workflows are supporting evidence, not a substitute for that bounded source audit.
2. The A1 solid-clear image is not the Engine product executable and does not qualify shader/geometry draw, resize, device-loss, persistent message-loop or hardware runtime behavior.
3. No general FFI contract is proven. Unsupported capabilities remain unsupported/deferred; no positive claim is inferred from absence of a test failure.
4. The #88 Engine baseline and A1 Engine gate head differ. The exact compiler pin is shared; this evidence must not be described as a build of the #88 Engine source head.

## Disposition

**Windows evidence:** PRESENT / DOWNLOADED / INSPECTED.  
**A1 emitted PE and import boundary:** INDEPENDENT STRUCTURAL REPLAY PASS.  
**Bounded String pointer/length ABI:** exact-pin Windows runtime evidence and independent artifact review present.  
**Interactive graphics runtime / hardware:** NOT RUN / NOT QUALIFIED.  
**General FFI/ABI:** NOT ESTABLISHED.  
**#88:** DEFER.  
**#83 / #89 / #76:** no state change; no compiler or Engine source promotion.
