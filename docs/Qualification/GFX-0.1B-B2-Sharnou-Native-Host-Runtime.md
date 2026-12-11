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


## Exact-head Windows execution result — 2026-12-12

**B2 bounded outcome: ACCEPT.** The three required jobs completed successfully on the same Engine head and pinned compiler:

- Workflow: [48900086049](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48900086049).
- Engine head: `dd791f8b75301c61a96e10f9b1e9741f5d1a8852`.
- Compiler head: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Stage0 source blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Primary compile/run job: SUCCESS.
- Independent downloaded-executable parse/re-run job: SUCCESS.
- Same-head, compiler-pin and byte-identity reconciliation job: SUCCESS.
- No retries were needed after the final fix to the test harness.

### Qualified actual executable

- File: `NativeHostProbe.exe`
- Byte count: **10,752**
- SHA-256: `030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf`
- AMD64 PE32+; six sections: `.text`, `.rdata`, `.idata`, `.reloc`, `.pdata`, `.xdata`.
- Eight import descriptors, 25 named imports, four DLLs: KERNEL32, USER32, D3D11 and DXGI.
- Import table contains the file-read, window/message, thread/mutex and D3D11/DXGI symbols required by the fixture. No D3DCompiler, dynamic loader, WinHTTP or WinINet import was present.
- Exception directory RVA `0x6000`, size 12 bytes, one runtime-function row. Delay-import and CLR directories are zero.
- The independently downloaded executable has exactly the same byte count and SHA-256 as the primary executable.

### Runtime observations

Windows Server 2022 Datacenter, build 20348; PowerShell 7.6.10 Stage0 host.

The primary and independent runs both exited with code 0 and reproduced:
- `sh_file_exists`: 1
- `sh_file_size`: 5
- `sh_asset_read_count`: 5
- `sh_asset_read_byte`: 83 (first byte of the five-byte SHARN fixture)
- `sh_window_probe`: 1
- `sh_thread_sync_probe`: 1
- `sh_d3d11_render_demo`: 3 frames

Actual D3D11 runtime line: `D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms=33`. Standard error was empty. The independently downloaded and re-executed PE returned the same seven values and D3D11 checkpoints.

### Artifact identity

| Artifact | GitHub Actions artifact ID | Size | SHA-256 |
|---|---:|---:|---|
| Primary PE + evidence package | 16582751296 | 12,869 bytes | `4e443d4eee1fb13d48a0f28776a570aaddd3dc872901ed7b2a90cabab27ecb04` |
| Independent review report | 16582681285 | 1,512 bytes | `6c49018e0f95165fbbbf7be6f975872f2a1a9edfae822f97f1d08c2a0dd72083` |
| Exact-head final reconciliation | 16582900128 | 1,587 bytes | `b0e235faeb4a128ad100870e992fdc87f5471a345d9b937e3fce983dd0a3b98c` |

The primary package manifest was independently checked for exact file-set closure, byte counts and SHA-256. The downloaded executable was then parsed using a separate PE reader and launched again in the independent Windows job. A third local raw-byte PE parse also reproduced the machine, section table, import descriptors, imported names and exception directory. That local parse is corroboration; the qualifying independent run is the Windows job above.

### Exact scope of ACCEPT

B2 now ACCEPTS the **bounded Stage0 Sharnou-source-to-AMD64-PE host-service vertical slice** on the tested Windows runner. It proves those seven service results and the D3D11 device/swapchain/render-target/solid-clear/present path. It does not prove which adapter was selected (hardware versus WARP), geometry or shader rendering, an interactive persistent event loop, generic FFI/COM, arbitrary foreign signatures, safe project-root file access, the C++ Engine translation unit, a native self-hosted compiler executable, or the finished SharnouEngine.exe product.

The file-service tests use a five-byte fixture in the process working directory. They do not test hostile paths, symlinks/reparse points, root escape, ACL enforcement or capability revocation. #101 and #102 remain unimplemented and OPEN.

**Overall #88 A2 remains DEFER.** B2 closes one concrete runtime-evidence gap. It does not test every fixed Stage0 intrinsic or satisfy the full source-inventory acceptance criteria. The remaining string/memory/span intrinsic corpus and complete independent source-path reconciliation remain outstanding.
