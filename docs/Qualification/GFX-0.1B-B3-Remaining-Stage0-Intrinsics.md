# GFX-0.1B-B3 — Remaining Stage0 Intrinsic Runtime Conformance

**Current status:** Windows candidate tests and two-artifact harness; acceptance depends on the exact-head workflow and independent replay.

## Why this gate exists

B2 qualified bounded file-read, hidden-window, thread/mutex and D3D11 solid-clear host services. B3 covers the remaining fixed compiler builtins: String semantics, scratch memory, bounded span reads/writes, logging and the one-message window pump.

## The compiler's real output boundary

The pinned compiler enforces an important difference between the two PE output kinds:

- A `DynamicLibrary` cannot contain OS-import call fixups. Its PE verifier rejects a dynamic-library candidate that imports OS APIs. B3 therefore keeps its exported DLL fixture free of OS-importing builtins.
- `sh_log` and `sh_window_pump_once` use fixed OS imports (WriteFile and USER32 message APIs). They are compiled and executed from a separate Sharnou `Executable`, not hidden in the DLL test.

The dynamic-library exports use exactly two String parameters, preserving the actual Stage0 export ABI: pointer+32-bit byte length for each parameter in the four Win64 integer-register slots. Integer test operands are constants inside the Sharnou wrapper functions. This is not a general export signature or arbitrary FFI facility.

## DLL runtime corpus — 30 assertions

- String byte length, null-pointer detection and byte equality, including empty/null distinctions.
- `sh_span_read_u8` 15-byte-window boundary, negative and null cases.
- `sh_span_read_u8_at` span boundary, negative and null cases.
- `sh_span_write_u8` with caller-owned writable unmanaged storage, actual byte mutation, and invalid index/value/null cases.
- `sh_memory_fill` and `sh_memory_byte_at`, including 4096-byte maximum capacity and invalid lengths/values/indices.

Span-write is tested only against host-allocated writable memory. The test never tries to write compiler string literals or arbitrary untrusted addresses.

## EXE runtime probes

A separate Sharnou executable invokes:
- `sh_log`: verifies the marker was written to stdout and the builtin returns 1.
- `sh_window_pump_once`: verifies it returns a bounded 0/1 result.

The EXE PE import table is independently inspected and the downloaded EXE is executed again on the review Windows runner. The DLL and EXE have separately recorded byte counts and SHA-256 hashes.

## Exact build and evidence requirements

- Compiler: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Stage0 blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Host: Windows Server 2022.
- Output A: AMD64 PE32+ DLL with 25 exported two-String test entry points; independent PE export/import inspection and 30 replay assertions.
- Output B: AMD64 PE32+ EXE; independent PE import inspection and successful OS-output/window-pump runtime replay.
- Exact-head primary, independent downloaded-artifact replay and final source/compiler/binary/test-count reconciliation must all pass.

PowerShell/.NET is solely the CI test host for unmanaged buffers and DLL export calls. It is not a product dependency.

## Acceptance boundary

A successful run qualifies only these fixed Stage0 intrinsic semantics plus the already established two-String export ABI on the tested Windows runner. It does not qualify general FFI, arbitrary mixed exported signatures, callbacks, general COM, arbitrary pointers, project-root filesystem containment, capability security, the C++ Engine translation unit, a native self-hosted compiler product, or the full SharnouEngine.exe build.

No production Engine or Compiler source is changed by this gate.
