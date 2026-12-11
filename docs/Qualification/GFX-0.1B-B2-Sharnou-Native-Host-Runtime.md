# GFX-0.1B-B2 — Sharnou Native Host Runtime Qualification

Status at creation: candidate implementation and Windows validation harness. This document does not self-accept the result.

## Host services exercised

- sh_file_exists(String) -> Integer
- sh_file_size(String) -> Integer
- sh_asset_read_count(String, Integer) -> Integer
- sh_asset_read_byte(String, Integer) -> Integer
- sh_window_probe(String) -> Integer
- sh_thread_sync_probe() -> Integer
- sh_d3d11_render_demo(String, Integer) -> Integer

The file operations read only a five-byte fixture in the process working directory for this test. They do not provide a sandbox or selected-root policy. The window probe creates a hidden predefined STATIC window, updates it, pumps at most one queued message and destroys it. The thread probe creates and waits for a worker thread, then creates, waits for, releases and closes a mutex. The D3D11 demo creates a Win32 window, D3D11 device, swap chain and render target, then runs a bounded solid-clear/present loop.

## Pinned build contract

- Compiler pin: 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.
- Stage0 blob: 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469.
- CLI: Stage0/SharnouCompiler.ps1 -Source <source> -Output <exe> -OutputKind Executable.
- Host: Windows PowerShell/.NET Stage0 bootstrap on Windows Server 2022.
- The test runs the emitted executable, asserts each native result and has a separate Windows job parse and re-run the downloaded same-hash executable.

## Qualification boundary

A successful exact-head workflow would qualify only this Sharnou source fixture's Stage0 compile, PE/import structure and bounded native host-service runtime on the hosted Windows runner. D3D11 may select hardware or WARP; the intrinsic does not report which adapter, so physical-GPU identity is not claimed.

It does not qualify the Engine's current C++ translation unit, general FFI, arbitrary native declarations, function pointers/callbacks, general COM, a persistent application WndProc, a production message loop, shaders, geometry drawing, selected-root filesystem sandboxing, capability permissions, a portable Engine package or SharnouEngine.exe.

Normal PE imports are not proof of all runtime-loaded modules. The generated PE is a Sharnou-native test executable, not a product Engine replacement.

## Outcomes

ACCEPT is permitted only for the bounded scope above if primary compile/run, independent downloaded-PE parse/re-run and same-head reconciliation all pass. REVISE applies to reproducible defects. DEFER applies when Windows runtime or adapter evidence is inconclusive. No #83/#88/#89/#76 qualification status changes by implication.
