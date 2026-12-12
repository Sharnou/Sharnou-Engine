# GFX-0.1B-A2 — Sharnou Compiler FFI/ABI Capability Inventory

**Disposition:** STATIC SOURCE INVENTORY COMPLETE AS A REVIEW CANDIDATE; #88 remains OPEN / NOT ACCEPTED.  
**Engine repository:** `Sharnou/Sharnou-Engine`  
**Engine inspection head:** `4102ae293b1e9fa2c44e271c3f3b4f425603e924`  
**Compiler revision required by #88:** `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`  
**Compiler Stage 0 source blob:** `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`  
**Compiler README blob:** `cb43aaddc6a11438e74e8bd93deca5118f38e215`  
**Engine source blob:** `41eed35c2f676d9e65d2b7184718728264ea1243`  
**Engine build-script blob:** `506b9595b817e90e5ba48b12d05fcd3d90451547`  
**Engine toolchain-contract blob:** `2fff6bb8420991a87e7a0797580d362df9b3c2d7`

## 1. Scope and evidence discipline

This is a bounded static inspection of the exact Stage 0 compiler revision cited by #88. It is not a Windows execution, new compiler test, native FFI qualification, product build, or Engine runtime test. The current Compiler default-branch tip observed separately was `a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3`; the inventory below deliberately stays on the pin that #88 names and must be refreshed if that pin changes.

The Stage 0 product entry is `Stage0/SharnouCompiler.ps1`. Its parameters (lines 1–12) are `-Source`, `-Output`, `-OutputKind` (`Executable` or `DynamicLibrary`) plus explicitly scoped internal ABI/SEH test switches. The compiler is a PowerShell/.NET bootstrap that emits AMD64 PE32+ images; it is not a C++ compiler and is not a native self-hosted compiler executable.

## 2. Source-language and ABI findings

### 2.1 Types and values

The accepted language model visible in the pinned Stage 0 parser/type paths is restricted to `Integer` and `String`. Function parameters may be untyped/default integer or explicitly `int` / `string`; a string consumes two Windows x64 integer argument-register slots (pointer plus 32-bit byte length). The `Collect-FunctionHeaders` path enforces no more than four integer-register slots (lines 368–427). Function return expressions are integer-only; a return must be the final top-level statement in the function body (lines 548–562), and a `return` inside a nested block is rejected (lines 486–493).

A `String` is a narrow compiler-managed pointer/length representation. It is not a general-purpose pointer type, general slice type, arbitrary span descriptor, or evidence of a complete memory-safe pointer model. Span/memory access is exposed through named compiler intrinsics, not a general pointer expression or FFI declaration.

### 2.2 Records, aggregates and memory layout

No Sharnou source-level record/struct, union, enum-layout, array, slice, arbitrary aggregate, packed layout or user-defined alignment declaration is present in the inspected Stage 0 source language. Stack-frame slots and 16-byte String storage pairs are compiler implementation details; they do not constitute a public C ABI aggregate-layout contract. General `sizeof`/`offsetof` or cross-module structure-layout reflection is not established by this source inventory.

### 2.3 Function declarations and calls

Sharnou functions are source-language functions. Code generation for a call evaluates and stores arguments, moves values into the Microsoft x64 integer argument registers, allocates the 32-byte caller home/shadow area, emits the call, then restores the stack (lines 1420–1463). The bounded register-slot rule is enforced before emission. This is a narrow implemented calling path, not a general signature-driven foreign-call marshaller.

No general source syntax for `extern` functions, arbitrary imported function signatures, `DllImport`, variadic calls, alternate calling conventions, function pointers, callback registration, or foreign aggregate returns was found in the pinned Stage 0 source. Searches for `extern` and `DllImport` returned no matches. Absence in this bounded source tree is reported as unsupported/deferred; it is not generalized into a claim about every future compiler revision.

### 2.4 Imports and module loading

The source `import "relative-module.sharnou";` facility loads Sharnou source modules and rejects rooted module paths (lines 330–367). It is not a native DLL import declaration. The executable linker's Windows import map is hard-coded: KERNEL32.dll, USER32.dll, D3D11.dll and DXGI.dll plus fixed named APIs (lines 2115–2125). `Emit-CallIat` addresses fixed import slots (lines 606–615); no general dynamic loader or runtime resolution interface is exposed by the inspected source. No `LoadLibrary` / `GetProcAddress` implementation was identified.

### 2.5 Windows x64 ABI

The compiler has explicit internal code paths for the Microsoft x64 integer-register argument convention and caller shadow space. A String uses two slots. The normal Sharnou function path is limited to four integer-register slots; this means it does not establish general stack-passed foreign arguments or arbitrary mixed scalar/vector/aggregate signatures. Function code generation uses dedicated prologue/epilogue and frame-slot logic. A public generic ABI descriptor, externally consumable struct packing/alignment contract, vector ABI, aggregate return convention, or full foreign exception boundary is not established by this Stage 0 interface.

### 2.6 Windows APIs, COM and callbacks

The built-in `sh_d3d11_render_demo` intrinsic is declared in the built-in table with exactly `(String, Integer) -> Integer` (lines 1813–1830). Its implementation is a hard-coded backend routine (`Emit-D3D11RenderDemo`, lines 1135–1343): it emits a fixed Win32 window/DXGI/D3D11 device/swap-chain path, calls selected COM methods through literal vtable slot offsets, sets a render target, clears it, presents frames, and manually releases the COM references in that routine. It retries WARP after the hardware device path fails. This is `HARD_CODED_INTRINSIC_ONLY`, not general COM, GUID, vtable, callback or graphics FFI support.

The window probe uses the predefined `STATIC` class (lines 1070–1094); the inspected path does not register a Sharnou callback/WndProc function pointer. The D3D11 routine is limited to clear/present. The compiler's final warning explicitly states that shader/geometry rendering, device-loss recovery, resize handling and persistent window/event loops are unsupported in this demo path (line 2405). The accepted A1 solid-clear PE test does not extend this feature set.

### 2.7 Ownership, error and lifecycle semantics

The built-in graphics path manually owns/releases the COM pointers it creates; this does not establish general ownership annotations, RAII, COM smart-pointer semantics, callback lifetime, or exception-safe cleanup for user-defined FFI. Most builtin status/return paths use integer values. This does not establish a typed `Result`/error ABI, arbitrary OS status mapping, cross-language exception propagation, or general callback error semantics.

## 3. Capability matrix

| Capability | Source disposition | Evidence location / qualification limit |
|---|---|---|
| Sharnou source frontend | IMPLEMENTED_NOT_TESTED by this static audit | `Stage0/SharnouCompiler.ps1`; no new Windows run in this task |
| Integer and String types | IMPLEMENTED_NOT_TESTED by this static audit | Header collection/type checks and expression paths |
| String pointer + byte-length pair | IMPLEMENTED_NOT_TESTED; compiler-specific only | Function parameter slots and call lowering |
| Microsoft x64 register slots + 32-byte shadow space | IMPLEMENTED_NOT_TESTED; bounded call path | Lines 406–408, 1439–1461 |
| General pointer type | UNSUPPORTED in inspected language surface | No first-class pointer declaration/type path; only String/intrinsic bridges |
| General arrays/slices/spans | UNSUPPORTED / DEFERRED | No source aggregate/slice type; named span intrinsics are not a slice type |
| Struct/union/enum ABI layout | UNSUPPORTED / DEFERRED | No source declaration or public layout contract identified |
| Function pointers/callbacks | UNSUPPORTED / DEFERRED | No source-level callable pointer or callback registration path identified |
| General `extern` / FFI signatures | UNSUPPORTED / DEFERRED | No `extern` / `DllImport` source path found |
| Static PE imports | IMPLEMENTED_NOT_TESTED by this audit | Hard-coded linker import sets, lines 2115–2125 |
| Dynamic DLL loading / symbol lookup | UNSUPPORTED / DEFERRED | No `LoadLibrary` / `GetProcAddress` path identified |
| General COM / vtable calls | UNSUPPORTED; specific intrinsic only | `sh_d3d11_render_demo` emits literal vtable slots |
| General Windows API binding | UNSUPPORTED; named builtins/import map only | Fixed API/import tables and intrinsic dispatch |
| D3D11 clear/present probe | HARD_CODED_INTRINSIC_ONLY | `sh_d3d11_render_demo`; no geometry/shader draw qualification |
| Generic error/result ABI | UNSUPPORTED / DEFERRED | Integer returns and compiler runtime-failure branches only |
| General ownership/lifetime model for foreign handles | UNSUPPORTED / DEFERRED | Local builtin cleanup is not a general type/ownership system |

## 4. Engine/compiler mismatch

The Engine build script at the inspected head requests `sharnou-cxx.exe` / `sharnoucc.exe` and supplies a C++ translation unit plus GNU-like options such as `--target`, `--subsystem`, `--source-root`, `--entry` and `--output`. The pinned Sharnou Compiler entry instead accepts `-Source`, `-Output` and `-OutputKind` and compiles Sharnou source. The two interfaces are incompatible. Placing an arbitrary AMD64 PE at the Engine's configured compiler path cannot repair this mismatch.

This report therefore does **not** authorize, recommend or claim a full Engine C++ build. #83 and its A3 child #89 remain the required Sharnou-native source/build route decision. #76 remains blocked until the exact compiler/Engine compatibility prerequisite passes.

## 5. Required next proof before #88 can ACCEPT

1. Re-pin/reconcile the exact Engine source tree and compiler source tree used for this inventory; confirm the compiler pin remains the intended one.
2. Reproduce the listed parser, call-lowering, import-map and builtin findings using an independent source inventory (not a copied table or owner assertion).
3. Attach exact positive/negative test files for every capability marked implemented; run the relevant pinned Windows tests on an exact source head and record exit code/totals.
4. Inspect actual emitted PEs for the fixed builtin import map and ABI probes; the A1 solid-clear executable only qualifies its narrow fixture.
5. Keep every missing generic FFI primitive explicitly unsupported/deferred. Derive minimum future compiler milestones from the demonstrated Engine requirements, not from generic feature wishlists.
6. Preserve the existing Engine source and compiler regression baselines; no external compiler, assembler, linker, C++ wrapper or hidden toolchain substitution.

## 6. Disposition

**A2 static inventory:** REPOSITORY PRESENT / STATIC REVIEWED.  
**Native Windows execution in this task:** NOT RUN.  
**General native FFI/ABI qualification:** NOT ESTABLISHED.  
**Recommended #88 outcome:** DEFER pending independent exact-head replay and Windows/binary evidence.  
**#83 / #89 / #76:** unchanged; #76 stays blocked.


## 7. Corrective inventory — complete fixed host-intrinsic surface

**Correction to sections 2.6 and 3:** the prior summary over-focused on the D3D11 intrinsic and did not enumerate the other compiler-recognized host-service intrinsics in the pinned Stage0 builtin table. The general-FFI conclusion remains unchanged, but the prior capability table was incomplete as an inventory of native host services. The following list is derived from the pinned `Stage0/SharnouCompiler.ps1` builtin table and the corresponding `Emit-BuiltinCall` lowering dispatch (blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`).

| Sharnou builtin | Signature | Lowering / behavior | Boundaries |
|---|---|---|---|
| `sh_string_length` | String -> Integer | Returns the stored byte length | Byte count; not Unicode scalar count |
| `sh_string_is_null` | String -> Integer | Tests pointer slot for null | Compiler String representation only |
| `sh_string_equal` | String, String -> Integer | Length check then byte comparison | No locale/culture semantics |
| `sh_log` | String -> Integer | Writes String to standard output | Fixed host output path |
| `sh_memory_fill` | Integer, Integer -> Integer | Fills bounded compiler scratch memory | Not arbitrary process memory allocation |
| `sh_memory_byte_at` | Integer -> Integer | Reads one byte from compiler scratch memory | Bounded scratch slot |
| `sh_span_read_u8` | String, Integer -> Integer | Bounds-checks String pointer/length and reads byte | Narrow byte access only |
| `sh_span_read_u8_at` | String, Integer -> Integer | Related bounded byte-read intrinsic | Narrow byte access only |
| `sh_span_write_u8` | String, Integer, Integer -> Integer | Bounds-checks and writes byte through String pointer | Caller-provided span; not general pointer API |
| `sh_file_exists` | String -> Integer | Uses fixed `CreateFileA` path and closes handle | Caller path; no selected-root containment or sandbox |
| `sh_file_size` | String -> Integer | Uses `CreateFileA` / `GetFileSizeEx` | Integer result contract is bounded; no safe workspace API |
| `sh_asset_read_count` | String, Integer -> Integer | Reads bounded byte count into compiler scratch storage | Capacity bounded to 4096; read-only; no root containment |
| `sh_asset_read_byte` | String, Integer -> Integer | Reads prefix through requested index and returns byte | Index bounded to 0..4095; read-only; no root containment |
| `sh_window_probe` | String -> Integer | Creates hidden predefined `STATIC` window, updates, pumps one message, destroys | No app-defined WndProc/callback; not a persistent event loop |
| `sh_window_pump_once` | () -> Integer | Performs one bounded `PeekMessageA` / translate / dispatch operation | No persistent event loop or callback registration |
| `sh_thread_sync_probe` | () -> Integer | Creates/waits/closes worker thread and creates/waits/releases/closes mutex | Fixed probe; not a task scheduler, async runtime or general synchronization ABI |
| `sh_d3d11_render_demo` | String, Integer -> Integer | Hard-coded Win32/DXGI/D3D11 device/swapchain/RTV solid-clear/present loop | Fixed intrinsic; bounded 1..240 frames; hardware/WARP mode not surfaced; no geometry/shader draw |

### Native service security consequence

The file intrinsics open the caller-provided path directly through the fixed `CreateFileA` lowering. They do not receive a workspace root, capability token, path policy, reparse-point policy or authorization context. They therefore **must not** be treated as the implementation of #101 project-root-safe workspace I/O or #102 capability security. They are a narrow read-only host bridge for compiler fixtures and simple probes; project workspace operations still require a root-confined API and independently tested authorization boundary.

The hidden-window probe and single-message pump are not a production message subsystem. The thread/mutex intrinsic is not a reusable scheduler. The D3D11 intrinsic is not general COM or renderer binding and can fall back to WARP without exposing selected adapter identity. These limits are part of the API contract, not unimplemented guarantees.

### Updated capability classification

The compiler has a useful but **hard-coded fixed host-intrinsic surface** across console output, bounded compiler scratch/span memory, read-only file access, a limited hidden-window probe, a thread/mutex probe and D3D11 solid-clear. This surface is more than the D3D11 intrinsic alone, but it is not a generic FFI capability. There is still no general source declaration for external API signatures, no arbitrary pointer/struct layout, no function pointers or callbacks, no dynamic DLL loader, and no general COM/vtable binding interface.

### B2 bounded native host runtime evidence — ACCEPT

A separate Engine branch `gfx-0-1b-b2-native-host-runtime-20261212` and draft PR #137 now qualify a bounded Sharnou source-to-PE host-service vertical slice.

- Exact-head Windows workflow [48900086049](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48900086049): primary compile/run PASS, independent downloaded-PE parse/re-run PASS, exact-head/compiler/binary reconciliation PASS.
- Engine source head: `dd791f8b75301c61a96e10f9b1e9741f5d1a8852`; exact compiler source head: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; Stage0 source blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Actual executable: 10,752 bytes; SHA-256 `030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf`; AMD64 PE32+; six sections, 25 imports, four DLLs, one runtime-function record; no delay import or CLR directory.
- Exact executed source calls file existence/size/read count/read byte, hidden window probe, thread/mutex probe, and D3D11 render-demo. Primary and independent execution both exited 0 and reproduced all seven expected values. The D3D11 output recorded window/device/swapchain/RTV PASS and three presented frames.
- Primary artifact ID `16582751296`; independent review artifact ID `16582681285`; final reconciliation artifact ID `16582900128`. Artifact archive hashes and actual PE identity are recorded in the B2 evidence report.

**B2 disposition: ACCEPT for its explicit narrow scope only.** It proves a pinned Stage0 Sharnou-source-to-AMD64-PE compile and runtime host binding for those file-read, window, thread/mutex and D3D11 solid-clear services on Windows Server 2022. It does not establish general FFI/COM, callback ABI, arbitrary signatures, safe project-root filesystem I/O, geometry/shader rendering, hardware-adapter identity, a native self-hosted compiler EXE, or the full Engine product build.

**Overall #88 disposition remains DEFER.** The corrected static intrinsic inventory includes additional string, memory and span builtins not exercised by B2. Complete positive-test coverage and independent full source-path reconciliation are still required before #88 can ACCEPT. A successful B2 run must not be promoted into an A2/general-FFI claim.

## 8. Current compiler candidate reconciliation — 2026-12-12

The original #88 pin remains **exactly** `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`. The following newer compiler work must be recorded separately; it does not retroactively change the pinned Stage0 source findings above.

### A4 typed native-import candidate

- Compiler PR: `Sharnou/Sharnou-Compiler#222` (open, unmerged).
- Exact candidate head: `d6436064489b72dd973598776ac8b8d4b222b5bb`; base is the #88 pin.
- Exact-head Windows runs: `48908208226` (push) and `48908225392` (PR), both reported SUCCESS.
- Bounded fixture: 59 ABI-planner assertions; four registered KERNEL32 imports (`GetCurrentProcess`, `GetProcessId`, `GetCurrentProcessId`, `IsProcessorFeaturePresent`); live Windows execution; two negative compile cases; independent final-PE import-directory parse.
- Executable: 6,144 bytes; SHA-256 `98264cbbc0e16bde856c44839aed7dacce5b586b0233c1891c79af980c310785`. PR artifact ID `16587128660`; ZIP SHA-256 `ac043f6ca40ff1666c0446e238c15504de9813b11676b06000a6131f3e9e7303`.
- Bounded A4 disposition is ACCEPT for those four named imports and the tested zero/one-argument signatures only.

A4 is a **new compiler candidate based on the pin**, not part of the original pinned source snapshot and not yet merged into the compiler branch. It introduces a closed manifest/registry and typed call path, but does not prove arbitrary user-defined imports, arbitrary DLLs, callback/function-pointer ABI, aggregate layouts, COM/vtable binding, output-buffer lifetime safety, or executed stack-passed arguments. Its presence does not make the original Stage0 pin FFI-capable and does not by itself establish Engine integration.

### Updated evidence interpretation

1. The original pinned Stage0 inventory remains valid for commit `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67` / Stage0 blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
2. A4 provides a credible next compiler-native binding route, but the Engine still needs its own exact-head source binding, native-call execution, memory/output contract, PE/import closure, and product runtime evidence.
3. B2 qualifies only its bounded host-service corpus; A1 qualifies only its static-clear PE structure; the String ABI workflow qualifies only its tested pointer/length vectors. None is an aggregate A2 acceptance substitute.
4. The original A2 positive-claim matrix is still incomplete for every fixed builtin (notably full edge-case coverage of string, scratch-memory, span, file/asset and event/window intrinsics). A2 therefore remains DEFER pending a single reconciled evidence matrix and independent source replay.
5. The A4 candidate is a separate compiler-side track. Do not change the #88 compiler pin implicitly; any re-pin must explicitly identify the exact merged compiler head and refresh every compiler source/test blob identity.

**Current disposition:** #88 A2 = DEFER / NOT ACCEPTED. The inventory is corrected and candidate-aware; complete exact-pin independent review and per-capability positive evidence reconciliation remain open. #89 and #76 remain blocked.

## 9. B3 complete fixed-intrinsic runtime corpus — 2026-12-12

**Correction / superseding evidence:** the previous statement in sections 7–8 that the string, scratch-memory and span builtins were still untested is superseded by the B3 exact-pin Windows corpus below. The historical statements describe the inventory before B3 ran; they are not the current state.

### Exact source and workflow identities

- Engine fixture/test run head: `5d29f2cfefe80a6559f39de45aadea7563a56054`.
- Compiler head: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.
- Stage0 source blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.
- Workflow run: [48902368857](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48902368857).
- Primary, independent downloaded-package replay and exact-head reconciliation jobs: all SUCCESS.
- B3 workflow/test source blobs:
  - `tests/stage0-builtin/Invoke-Stage0BuiltinProbe.ps1`: `b5bb0c2b6b447393f34b4b244c316860e9b0b848`
  - `tests/stage0-builtin/Inspect-Stage0BuiltinPackage.ps1`: `8bdf66567e93a7641ecdd06482fb2284090cfe3c`
  - `tests/stage0-builtin/Stage0BuiltinProbe.sharnou`: `56e9d3fdba7caa1ded0576cd9bd17a5c87fb28a7`
  - `tests/stage0-builtin/Stage0ExeBuiltinProbe.sharnou`: `b368b723b7a38d8f76206a7b8968438af4979973`
  - `.github/workflows/gfx-0-1b-b3-stage0-intrinsics.yml`: `9b8f78f6ba9169e427cda6fe5c71b630500c551f`
- These five blobs are unchanged between the tested Engine head `5d29f2cfefe80a6559f39de45aadea7563a56054` and the current documentation-only head of draft PR #138 `a0322c50df8b158f25bb810f72120e617f7060b2`. The B3 run therefore binds to the exact test/workflow/source files still present in the current PR candidate; its report continues to name the original run head, not the later documentation head.

### B3 actual outputs and downloaded evidence

| Output | Bytes | SHA-256 | Independently reported PE facts |
|---|---:|---|---|
| `Stage0BuiltinProbe.dll` | 11,264 | `53cca43e4dfb7c43023cc60c60f2b325586cdf48f9202461c3719b40ac62d7da` | AMD64 PE32+, 7 sections, 25 named exports, no normal imports, exception directory 300 bytes |
| `Stage0ExeBuiltinProbe.exe` | 6,144 | `f8270ac52292fffa95f8372245491879b14a863f34c08448d3c254279d2db03c` | AMD64 PE32+, 6 sections, 4 DLLs / 25 named imports, exception directory 12 bytes |

The independently downloaded DLL was parsed and re-executed by the workflow's independent Windows job. The independently downloaded EXE was separately parsed and re-executed. The report records **30 primary assertions passed, 0 failed; 30 independent assertions passed, 0 failed**. The DLL's 25 named exports are the B3 fixture functions, not 25 generic compiler-provided foreign functions. Each exported fixture wrapper has the Stage0-required two-String pointer/length entry signature.

Artifact archives were downloaded and checked locally in addition to the workflow replay:

| Artifact | ID | ZIP bytes | SHA-256 |
|---|---:|---:|---|
| Primary DLL/EXE and evidence | `16584978338` | 30,028 | `75cb09124f30090fb6704879cf4b84b61ba8613fa8628d6d4532d19acadc3460` |
| Independent review | `16584392474` | 1,701 | `0f4dcd26685c6814d7f7484224100b63898c38d4a9f4620e3fbb5355383d46aa` |
| Final reconciliation | `16583098684` | 988 | `9a823948389f891aa766e09005bc18ad18c441beedf17037881010eace3694a3` |

All three downloaded ZIP archives passed CRC validation and their archive SHA-256 values matched the Actions artifact digests. The primary package's 19-file manifest had exact file-set closure, matching byte counts and SHA-256 values. The independent report confirms the source heads, DLL and EXE hashes, 30/30 runtime checks and no DLL imports. Final reconciliation records matching binary identities and zero failures.

The EXE runtime output included `B3_LOG_MARKER`, `log_result = 1`, and `window_pump_result = 0`. The last value means no queued message was observed; it is not evidence of interactive event delivery or a persistent message loop. The EXE's 25 named import rows across KERNEL32, USER32, D3D11 and DXGI reflect Stage0's static executable import table. This is not evidence that all imports are exercised by the tiny fixture, nor that geometry/shader rendering is implemented.

### Exhaustive fixed Stage0 builtin evidence matrix

The pinned source's ordinary fixed builtin table contains 17 entries (Stage0 lines 1813–1830). B2 and B3 now provide a positive runtime corpus for every entry:

| Builtin | Runtime evidence | Exact behavior exercised | Boundary still in force |
|---|---|---|---|
| `sh_string_length` | B3, 30-vector corpus | Nonempty and empty byte lengths | UTF-8 byte count, not Unicode scalar count |
| `sh_string_is_null` | B3, 30-vector corpus; prior String-null workflow | Null pointer vs non-null empty String | Stage0 String pair only |
| `sh_string_equal` | B3, 30-vector corpus | Equal, unequal and null/empty cases | Byte equality; no locale semantics |
| `sh_log` | B3 EXE replay | Marker reaches stdout; return value 1 | Fixed stdout host service |
| `sh_memory_fill` | B3, 30-vector corpus | Fill/read, negative length, 4,097 rejection, 4,096 maximum, invalid byte value | Compiler-owned 4 KiB scratch buffer, not general allocation |
| `sh_memory_byte_at` | B3, 30-vector corpus | Valid read, negative index and index 4,096 rejection | Same scratch buffer only |
| `sh_span_read_u8` | B3, 30-vector corpus | Offsets 0/14; 15-byte ceiling; negative and null rejection | Architectural 15-byte window |
| `sh_span_read_u8_at` | B3, 30-vector corpus | Offset 15; end, negative and null rejection | Caller String's declared byte span; not a first-class slice type |
| `sh_span_write_u8` | B3, 30-vector corpus | Valid one-byte mutation; negative/end index; values outside 0–255; null rejection | Only host-allocated writable fixture buffers in the harness; still not general pointer/dereference support |
| `sh_file_exists` | B2, run 48900417355 | Existing five-byte working-directory fixture | No selected-root, reparse-point or capability boundary |
| `sh_file_size` | B2, run 48900417355 | Five-byte fixture size | Narrow 32-bit integer status/size result |
| `sh_asset_read_count` | B2, run 48900417355 | Bounded read of five-byte fixture | Capacity-limited scratch bridge; no workspace confinement |
| `sh_asset_read_byte` | B2, run 48900417355 | First byte of fixture (83 / `S`) | Bounded byte read only |
| `sh_window_probe` | B2, run 48900417355 | Hidden predefined STATIC window create/update/one-message-pump/destroy | Not an app WndProc or persistent event loop |
| `sh_window_pump_once` | B3 EXE replay | One bounded message-pump call; observed return 0 | No message was queued; no interactive quit-delivery qualification |
| `sh_thread_sync_probe` | B2, run 48900417355 | Fixed worker thread and mutex lifecycle probe | Not general callbacks, task scheduler or async runtime |
| `sh_d3d11_render_demo` | B2, run 48900417355 | Window/device/swapchain/RTV solid-clear/present, 3 frames | Hardware vs WARP not surfaced; no geometry, shaders, resize or device-loss path |

**B2 evidence identity:** latest recorded PR replay run `48900417355`, Engine head `cef47b0d778e4f94b96b324f00b8bca093c6e8e8`, compiler pin and Stage0 blob as above. The actual `NativeHostProbe.exe` is 10,752 bytes, SHA-256 `030e3f99db720857e5ca1446c5b6485af60c3843c1181aa301762ab853cab4bf`; primary, downloaded-PE independent re-execution and reconciliation passed. Its exact scope is the seven B2 services in the matrix, not a product Engine.

**Updated positive-test coverage:** the statement that fixed String/memory/span builtins remain untested is no longer current. Between B2 and B3, all 17 ordinary Stage0 fixed builtins have positive runtime fixture evidence on the unchanged compiler pin. A2 still has to independently review the complete source paths, test semantics, unsupported-language boundaries, compiler/Engine gap analysis and binary/evidence mapping. B3's passing fixture corpus does not itself establish general FFI or accept #88.

## 10. Pinned Stage0 source-path replay — primary audit record

The following implementation path was checked against compiler commit `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`, Stage0 blob `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`:

| Subsystem | Exact source path | Decision established by the source |
|---|---|---|
| Builtin name resolution and signature check | `Parse-Primary`, lines 200–226 | Calls resolve only to a declared Sharnou function or the compiler's fixed builtin dictionary; argument count and language types are checked before AST construction |
| Language module imports | `Load-Module`, lines 350–366 | `import "relative-module.sharnou";` loads relative Sharnou source modules, not native DLLs |
| Function signature grammar | `Collect-FunctionHeaders`, lines 368–427 | Function parameters are Integer or String; a String consumes pointer + 32-bit length register slots; at most four GP argument slots |
| Function result subset | `Parse-Statement` / function body parsing, lines 486–493 and 548–562 | Returns are Integer-only, top-level and final in the function body |
| Builtin registry | lines 1813–1840 | Seventeen ordinary fixed builtins plus one separately gated internal RBX test intrinsic |
| Internal call lowering | lines 1420–1463 | Evaluates arguments once, stages them, marshals String pointer/length through RCX/RDX/R8/R9, reserves/restores 32-byte shadow space |
| Builtin lowering | `Emit-BuiltinCall`, lines 783–1097 | Each fixed host service is a compiler-emitted special case; it is not a general source-authored native call |
| D3D11 intrinsic | `Emit-D3D11RenderDemo`, lines 1135–1343 | Fixed window/DXGI/D3D11 code emission and literal COM vtable offsets for a clear/present demonstration only |
| Dynamic-library export policy | lines 1847–1863 | Explicit exports only; each exported language function must have exactly two String parameters |
| Dynamic-library native-import exclusion | lines 1971–1975 | DynamicLibrary output rejects any OS-import call fixup; OS-importing builtins therefore belong to EXE fixtures |
| PE import set and IAT | lines 2112–2173 | Executables receive a compiler-owned static KERNEL32/USER32/D3D11/DXGI import map and fixed IAT offsets |

The compiler's PE executable import list is a static union of API names selected by the compiler implementation. It is not a source-level arbitrary import manifest. The DynamicLibrary path is an export-focused profile without normal OS imports; this design explains why B3 exports its String/memory/span tests from a DLL but separately executes `sh_log` and `sh_window_pump_once` from an EXE.

**Primary source-audit result:** the Stage0 implementation and all 17 fixed builtins are now mapped to tested fixtures. General `extern`, arbitrary DLL import declaration, dynamic loader, general function pointer/callback, general COM interface binding, source-level aggregate layout and a generic foreign ownership/error ABI remain unsupported or unqualified in this exact pin. This is a primary bounded source review; it does not represent a second independent reviewer adjudication.

**Current #88 outcome: DEFER / NOT ACCEPTED.** The previous missing-builtin-test gap is resolved by B3 evidence. The remaining acceptance gate is now narrower: independent reproduction of the exact source-path decision table and Engine capability-gap mapping, followed by review of the consolidated artifact evidence. #140 remains the dedicated closure/review milestone. #83 stays IN PROGRESS; #89 and #76 stay BLOCKED.
