# GFX-0.1B-B3 — Remaining Stage0 Intrinsic Runtime Conformance

**Current status:** exact-head primary and independent Windows replay completed successfully for the bounded fixed-intrinsic corpus; PR remains open and unmerged. This is not general FFI or Engine product acceptance.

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


## Exact-head Windows execution and downloaded-artifact review — 2026-12-12

- Workflow: [48902368857](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48902368857).
- Engine head: `5d29f2cfefe80a6559f39de45aadea7563a56054`.
- Compiler: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; Stage0 blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Primary compile/runtime, independent downloaded PE inspection and DLL/EXE replay, exact-head reconciliation and repository policy checks: **all completed SUCCESS**.
- Primary corpus: **30 passed, 0 failed**. Independent replay: **30 passed, 0 failed**. Both downloaded outputs were re-executed on the independent Windows Server 2022 runner.

### Actual emitted PE outputs

| Output | Byte count | SHA-256 | PE shape |
|---|---:|---|---|
| `Stage0BuiltinProbe.dll` | 11,264 | `53cca43e4dfb7c43023cc60c60f2b325586cdf48f9202461c3719b40ac62d7da` | AMD64 PE32+, seven sections, 25 named exports, no normal imports; exception directory 300 bytes |
| `Stage0ExeBuiltinProbe.exe` | 6,144 | `f8270ac52292fffa95f8372245491879b14a863f34c08448d3c254279d2db03c` | AMD64 PE32+, six sections, four imported DLLs and 25 named imports; exception directory 12 bytes |

The EXE normal imports are D3D11, DXGI, KERNEL32 and USER32. The imported D3D11/DXGI entries arise from the fixed solid-clear builtin import set; they do not mean the EXE draws geometry or qualifies a hardware adapter.

### Downloaded package identities

| Artifact | GitHub Actions artifact ID | ZIP bytes | ZIP SHA-256 |
|---|---:|---:|---|
| Primary DLL/EXE + evidence package | 16584978338 | 30,028 | `75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460` |
| Independent review report | 16584392474 | 1,701 | `0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa` |
| Final reconciliation | 16583098684 | 988 | `9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3` |

After download, all three ZIP CRC checks passed. The primary 19-file SHA-256/byte-count manifest had no missing, mismatched, unsafe or unmanifested paths. The independent and final packages each passed their one-row manifest checks. An additional local PE parse reproduced the DLL's 25 named exports/no-import shape and the EXE's AMD64 PE32+ identity, 25 named imports, four DLLs and exception-directory state.

### Runtime observations and exact limitations

- The EXE exited with code 0; the log marker appeared and `sh_log` returned 1.
- `sh_window_pump_once` returned 0 in this run: no queued message was observed. No conclusion about interactive message/quit delivery follows.
- Span writes were restricted to host-allocated writable buffers.
- No arbitrary pointer allocation or untrusted memory dereference was attempted.
- No general FFI, general COM, callbacks, product sandbox, product build, persistent event loop, shader or geometry draw, or hardware-adapter identity is qualified.

**Bounded disposition:** B3's exact tested fixed-intrinsic corpus has matching primary/independent runtime and artifact evidence. The branch remains a review candidate; the result does not change #88 A2, #83, #89 or #76.
