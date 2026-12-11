# GFX-0.1B-B3 — Remaining Stage0 Intrinsic Runtime Conformance

**Initial status:** candidate Windows DLL execution corpus. No self-acceptance is implied by the presence of the tests.

## Why this gate exists

B2 qualified the file-read, hidden-window, thread/mutex and D3D11 solid-clear host services. The corrected A2 inventory also identifies string, scratch-memory, span-read/write, logging and standalone one-message-pump intrinsics. B3 tests these remaining operations through the exact pinned Stage0 compiler using a DLL whose exports are called by a Windows host test process.

## Tested operations and constraints

- String byte length, null pointer detection and byte equality.
- Log output operation return status.
- sh_span_read_u8 15-byte bounded window and sh_span_read_u8_at span-bounded reads.
- sh_span_write_u8 against a caller-allocated writable unmanaged buffer; the test proves an actual byte mutation and also checks invalid pointers, indices and values.
- sh_memory_fill and sh_memory_byte_at against the active function's bounded 4-KiB scratch region, including negative and oversized boundaries.
- sh_window_pump_once result bounded to 0 or 1.

The test never attempts to write to compiler string literals. Valid span writes are exercised only through a caller-supplied writable buffer passed to an exported test DLL function.

## Build and runtime boundary

- Compiler: 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.
- Stage0 source blob: 23d0dd2a99093f25abae5cc4bf1829f7f0e6a469.
- Output kind: AMD64 PE32+ DynamicLibrary.
- Windows runner: Windows Server 2022.
- PowerShell/.NET is used only as the CI test host to provide unmanaged test buffers and call DLL exports. No such test host is a Sharnou product dependency.

The native import/ABI boundary remains fixed intrinsic only. B3 does not introduce or qualify general FFI or COM.

## Acceptance

Only if the exact-head Windows primary run compiles the Sharnou DLL and all positive/negative vectors pass, an independent Windows job parses the downloaded DLL PE export/import structures and replays the same vectors against the exact same DLL hash, and a third job reconciles source heads, manifest closure and hash identities.

SpanWriteByte is tested with a valid writable buffer and invalid cases; source code can only obtain such writable storage through its bounded host-call interface in this fixture. This test does not authorize direct writes to literals, arbitrary process addresses, or untrusted pointers.

## Explicit exclusions

No generic external declarations, arbitrary calling conventions, aggregate layouts, callback registration, general COM/vtable calls, selected-root filesystem security, product Engine build, self-hosted compiler executable, D3D geometry/shader renderer, or production asset pipeline.
