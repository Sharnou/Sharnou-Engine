# GFX-0.1B-B3 — Remaining Stage0 Intrinsic Runtime Conformance

**Initial status:** candidate Windows DLL execution corpus. The repository contents and workflow definition are not acceptance evidence.

## Why this gate exists

B2 qualified the bounded file-read, hidden-window, thread/mutex and D3D11 solid-clear host services. The corrected A2 inventory also identifies String, scratch-memory, span-read/write, logging and standalone one-message-pump intrinsics. B3 exercises those remaining safe-to-test operations through a DynamicLibrary built by the pinned Stage0 compiler.

## Crucial export ABI constraint

The first Windows attempt rejected mixed-parameter exports. The exact compiler requires each exported function to declare exactly two String parameters, occupying the four Win64 integer-register slots as pointer/length pairs. This is a compiler contract, not a test failure to bypass.

The corrected fixture exports only two-String signatures. Integer operands for the span and scratch-memory builtins are constants inside Sharnou source. The external test host invokes DLL exports using the exact two-String pointer/length ABI. This tests the builtins without falsely claiming arbitrary mixed String/Integer export signatures.

## Tested operations

The 32 independent assertions cover:
- String byte length, null-pointer detection and byte equality, including empty/null distinctions.
- Log host-output operation return.
- sh_span_read_u8 15-byte bounded-window semantics and negative/null checks.
- sh_span_read_u8_at bounds, negative and null-span behavior.
- sh_span_write_u8 against a caller-owned writable unmanaged buffer, including proof of a real byte mutation and rejection of invalid pointer/index/value cases.
- sh_memory_fill and sh_memory_byte_at on the active function's scratch frame, including the full 4096-byte boundary and invalid size/value/index conditions.
- sh_window_pump_once bounded result.

The test does not attempt to write into compiler string literals. Writable buffers are allocated by the Windows test host only and released after execution.

## Exact build and runtime requirements

- Compiler: 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.
- Stage0 source blob: 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469.
- Output: AMD64 PE32+ DynamicLibrary.
- Host: Windows Server 2022.
- Primary job compiles the Sharnou source, validates the DLL, executes 32 assertions and publishes immutable DLL/evidence bytes.
- Independent Windows job parses the downloaded PE's export/import directories and independently replays the same 32 assertions against the same DLL hash.
- Third job reconciles exact Engine/compiler heads, DLL byte count/SHA-256 and test totals.

PowerShell/.NET is only the CI host for allocating writable test memory and invoking the narrow exported ABI. It is not a Sharnou product prerequisite.

## Acceptance boundary

ACCEPT may be assigned only after all three exact-head Windows jobs pass, the independent image has been downloaded and replayed, and all report/hash/manifest identities reconcile. A failed test-runner or fixture assertion is REVISE; incomplete or unavailable Windows evidence is DEFER.

Even on ACCEPT, this qualifies only the tested fixed Stage0 intrinsic behavior on the named runner and the existing two-String export ABI. It does not qualify general FFI, arbitrary mixed export signatures, general COM/vtable APIs, arbitrary pointers, an application WndProc callback, the C++ Engine translation unit, the full SharnouEngine.exe product build, or a self-hosted native compiler executable.

## Explicit exclusions

No generic external declarations, arbitrary calling conventions or aggregate layouts, callback registration, project-root path sandbox, capability permission enforcement, shader/geometry renderer, product source promotion or compiler substitution.
