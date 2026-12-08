# C.1-REA.5 — Sharnou-Owned Shader Compiler Replacement Design

**State:** DESIGN CANDIDATE — NOT QUALIFIED  
**Predecessor:** C.1-REA.4 ACCEPTED, exact-head evidence in run #14  
**Branch:** design/dg-0.2c1-rea5-shader-compiler-20261208  
**Design baseline source head:** 3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4

## 1. Purpose and non-negotiable boundary

Design a distinct Sharnou-owned Windows AMD64 DLL that can replace the required Engine shader-compilation service currently obtained from D3DCompiler_47.dll, without loading, importing, calling, copying, impersonating, renaming, or side-loading the Microsoft DLL.

The target is not operating-system independence. The Engine remains a Windows/Direct3D 11 application and retains its legitimate Windows graphics/runtime requirements. The replacement's independence requirement is narrower and testable:

- the Sharnou DLL contains its own source front end, compiler intermediate representation and DXBC code-generation implementation;
- it has no static, delay-load, dynamic-load or transitive runtime dependency on D3DCompiler_47.dll or another D3DCompiler implementation;
- its DLL identity and export names are unmistakably Sharnou-owned;
- it emits bytecode accepted by the existing Direct3D 11 shader-creation path;
- its memory objects, ABI, errors and lifetime rules are specified independently and are not backed by objects allocated by the Microsoft compiler.

This is a design work package. It creates no DLL, makes no Engine source or executable change, runs no replacement compiler, and does not qualify final Engine imports. Implementation belongs to REA.6 and equivalence/integration evidence belongs to REA.7.

## 2. Evidence baseline — what REA.4 actually established

The accepted REA.4 source head is 3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4. Windows run #14 completed all three jobs:

- run: https://github.com/Sharnou/Sharnou-Engine/actions/runs/47962046112
- exact DLL specimen SHA-256: e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7
- exact specimen path: C:\Windows\System32\D3DCompiler_47.dll
- specimen size: 4,575,232 bytes; version: 10.0.20348.5773; AMD64 PE32+
- runtime: Windows Server 2022 Datacenter build 20348, AMD64, image win22 / 20261129.381.1
- eight calls executed in an isolated child; exact specimen hash was rechecked under a read-only lease immediately before loading; loaded path and D3DCompile export were checked; child exited 0.

The downloaded runtime artifact was ID 16123193446, SHA-256 52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5. The final independent-review artifact was ID 16124875029, SHA-256 5424ad0c9afca33bdd021121b20dd60c01a692a57be83094ba9cc077b66b6cc7. Issue #15 records the final ACCEPT disposition. These are fixed predecessor inputs for this design; the original DLL itself is not part of the design package.

### 2.1 Observed successful consumer cases

The exact Engine HLSL source was 603 bytes, SHA-256 fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1.

| Case family | Target | Repetitions | HRESULT | Bytecode size | SHA-256 |
|---|---|---:|---:|---:|---|
| Engine vertex | VS / vs_5_0 | 3 | 0x00000000 | 1,152 | 7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0 |
| Engine pixel | PS / ps_5_0 | 3 | 0x00000000 | 1,336 | 7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2 |
| Macro probe | PS / ps_5_0 | 1 | 0x00000000 | 488 | e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa |

The macro input was 357 bytes, SHA-256 4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f. It required REA4_TINT_MODE=7, used a two-entry macro array and an all-null terminator, and changed the emitted shader branch.

### 2.2 Observed controlled failure

The missing-entrypoint probe returned 0x80004005, no code blob, and a 69-byte diagnostics blob with SHA-256 c3aa071929a578de9b1ee28bb251d336e8c9668bb8aefba5c021c29ab02fc4ac. The captured bytes were:

    error X3501: 'REA4_ENTRYPOINT_DOES_NOT_EXIST': entrypoint not found\n\0

This is one observed case, not a universal HRESULT or required Microsoft diagnostic-text contract. The Sharnou replacement must provide its own stable diagnostics and may use a different wording.

### 2.3 The observed DXBC container shape

All three successful captured outputs begin with DXBC, report container version 1.0, and contain five chunks. Their observed chunk order is RDEF, ISGN, OSGN, SHEX, STAT.

| Fixture | RDEF | ISGN | OSGN | SHEX | STAT |
|---|---:|---:|---:|---:|---:|
| Engine VS | 396 | 108 | 108 | 300 | 148 |
| Engine PS | 472 | 108 | 44 | 472 | 148 |
| Macro PS | 100 | 44 | 44 | 60 | 148 |

These sizes and hashes are golden reference observations for those exact three inputs and one predecessor compiler specimen. They are not a complete DXBC specification and do not establish that each chunk is mandatory for every shader. The output digest in the DXBC header is a separately identified format risk (see §8).

### 2.4 Exact consumer call shape

The accepted source call sites use:

- source bytes and explicit byte length;
- pSourceName = NULL;
- pDefines = NULL for the Engine VS/PS calls;
- pInclude = NULL;
- pEntrypoint = "VS" / "PS";
- pTarget = "vs_5_0" / "ps_5_0";
- Flags1 = 0, Flags2 = 0;
- non-null addresses for both output slots: &v, &e and &p, &e.

The successful baseline calls left the diagnostic interface pointer null. This does not mean the diagnostic-output slot address was null. The controlled failure populated that output slot with a diagnostics blob.

## 3. Architecture decision

### ADR-REA5-001 — distinct Sharnou DLL and export, independent compiler core

**Decision candidate:**

- DLL file identity: SharnouShaderCompiler.dll.
- Main export: ShnCompileHlslV1.
- Capability export: ShnGetShaderCompilerCapabilitiesV1.
- C linkage, explicit export names, Windows AMD64 ABI and WINAPI calling convention.
- No export named D3DCompile; no Microsoft system DLL filename; no system-DLL replacement or search-order manipulation.

The Engine integration will call ShnCompileHlslV1 by its Sharnou-owned symbol. The binary's actual import table must later prove the dependency. A source declaration, import-library directive or build log is not sufficient.

### 3.1 Four-slot versioned compile API

**ABI feasibility correction:** the Sharnou Compiler has a separately qualified synthetic DLL/export candidate at exact source head `54d8641a68bf59c6fe583a8a54592aea63b76096`. Its documented supported external signature is exactly two Sharnou `string` parameters lowered to four Win64 integer slots: `input pointer, input byte length, output pointer, output capacity`. It explicitly does not establish fifth/stack arguments, varargs or arbitrary C ABI signatures. REA.5 therefore does **not** use the D3DCompile-shaped eleven-argument signature. The new API is deliberately designed around the already-evidenced four-slot ABI.

Candidate C declaration:

    int32_t WINAPI ShnCompileHlslV1(
        const void* requestData,
        uint32_t requestBytes,
        void* responseData,
        uint32_t responseCapacity);

The Sharnou source-level exported declaration is a two-string function:

    export fn ShnCompileHlslV1(string request, string response) {
        // Parse the bounded SHNQ1 request span and write the SHNR1 response span.
    }

Each `string` is a pointer plus a 32-bit byte length. On Windows AMD64 the two pairs occupy RCX/EDX and R8/R9D; the return HRESULT is in EAX. This keeps the exported interface within four GP argument slots, with no fifth argument, no stack-passed parameters, no varargs, no FP/vector arguments and no C++ name mangling. Exact compiler acceptance of this API source and all required implementation operations remains a REA.6 proof requirement.

The request and response are caller-owned byte spans. Their contents are versioned, offset-based binary records; no process-local pointers are serialized inside the request. No allocator, COM object, C++ object, callback, string object or memory owner crosses the DLL boundary. The DLL may use private internal allocations during the synchronous call, but it retains no pointer into either caller buffer after return.

### 3.2 SHNQ1 compile-request wire format

All integers are unsigned little-endian except HRESULT fields. Offsets are relative to the beginning of the request buffer. Strings are counted UTF-8 byte spans without NUL terminators. The fixed request header is 80 bytes and is laid out as follows:

| Offset | Field | Type | V1 rule |
|---:|---|---|---|
| 0 | Magic | uint32 | ASCII `SHNQ` (`0x514E4853`) |
| 4 | HeaderBytes | uint32 | Exactly 80 |
| 8 | AbiVersion | uint32 | `0x00010000` |
| 12 | Flags1 | uint32 | Must be zero |
| 16 | Flags2 | uint32 | Must be zero |
| 20 | SourceOffset | uint32 | Offset of HLSL source bytes |
| 24 | SourceBytes | uint32 | 1..1,048,576 |
| 28 | SourceNameOffset | uint32 | Zero when source name is absent |
| 32 | SourceNameBytes | uint32 | Zero when source name is absent; otherwise ≤1,024 |
| 36 | EntryPointOffset | uint32 | Required counted ASCII entrypoint |
| 40 | EntryPointBytes | uint32 | 1..128 |
| 44 | TargetOffset | uint32 | Required counted ASCII target |
| 48 | TargetBytes | uint32 | 1..32 |
| 52 | MacroTableOffset | uint32 | Zero when MacroCount is zero |
| 56 | MacroCount | uint32 | 0..32 |
| 60 | MacroEntryBytes | uint32 | Exactly 16 when MacroCount > 0; zero otherwise |
| 64 | RequestFlags | uint32 | Must be zero in V1 |
| 68 | Reserved[3] | uint32[3] | All zero |

Each 16-byte macro entry contains four uint32 fields: `NameOffset`, `NameBytes`, `DefinitionOffset`, `DefinitionBytes`. Macro names are bounded ASCII identifiers; definitions are counted UTF-8 text. A macro list uses the explicit MacroCount, not a pointer terminator. MacroCount zero means no definitions. This is a new Sharnou wire format; REA.4's terminated D3D_SHADER_MACRO probe remains the golden semantic test input, which the request packer translates into one counted macro entry.

Before reading any range, the DLL must validate the complete request length, header version/size, offset-plus-length overflow, table-size multiplication, and every span against `requestBytes`. Structural header and macro-table bytes cannot overlap variable payload spans. Variable payload spans must be pairwise non-overlapping in V1. The source and response buffer ranges must not overlap. Unsupported encodings, unknown flags, nonzero reserved fields, duplicate macro names or malformed ranges fail closed before parsing.

V1 request binding:

- Engine VS: source fixture, entrypoint `VS`, target `vs_5_0`, no macros, flags zero.
- Engine PS: same source fixture, entrypoint `PS`, target `ps_5_0`, no macros, flags zero.
- Macro probe: frozen macro fixture, entrypoint `PS`, target `ps_5_0`, one `REA4_TINT_MODE=7` entry.
- Negative probe: same frozen Engine source and missing entrypoint name, to validate Sharnou-owned diagnostics rather than to require Microsoft-identical text.

Only `vs_5_0` and `ps_5_0` are supported. The V1 format contains no include-handler pointer or callback field. SourceName is a diagnostic label only and never initiates a file lookup.

### 3.3 SHNR1 response wire format and output ownership

The fixed response header is 40 bytes. The caller supplies the response buffer and owns it for its full lifetime:

| Offset | Field | Type | Meaning |
|---:|---|---|---|
| 0 | Magic | uint32 | ASCII `SHNR` (`0x31524853`) |
| 4 | HeaderBytes | uint32 | Exactly 40 |
| 8 | AbiVersion | uint32 | `0x00010000` |
| 12 | CallStatus | int32 | HRESULT returned by the export |
| 16 | CompileStatus | int32 | Actual compile/validation HRESULT |
| 20 | PayloadKind | uint32 | 0 none, 1 DXBC bytecode, 2 UTF-8 diagnostics |
| 24 | PayloadOffset | uint32 | 40 when payload is present; otherwise zero |
| 28 | PayloadBytes | uint32 | Counted payload length copied into response |
| 32 | RequiredBytes | uint32 | 40 + full required payload bytes |
| 36 | Reserved | uint32 | Zero |

The response buffer must be non-null and at least 40 bytes. A smaller/null response returns `E_POINTER`/`E_INVALIDARG` without writing. The request must be non-null and at least 80 bytes. When the response is at least 40 bytes but too small for the complete payload, the DLL writes the complete header, sets `CallStatus = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`, reports the actual compile HRESULT in `CompileStatus`, sets `PayloadBytes=0`, and reports the total required size in `RequiredBytes`. The caller can allocate that size and retry the exact request. On a successful full-size call, both returned HRESULT and CompileStatus are `S_OK`, PayloadKind is DXBC and the payload is the bytecode. On a compile error, the function returns the Sharnou-owned compile HRESULT; PayloadKind may contain Sharnou UTF-8 diagnostics. The response bytes remain valid until the caller reuses or frees its response buffer.

The API never returns a DLL-owned blob, interface pointer, memory pointer, allocator token, callback or opaque object. The Engine passes `response + PayloadOffset` and `PayloadBytes` directly to the D3D11 shader-creation call while the response buffer remains alive. D3D11 device/context COM objects remain managed through the Engine's existing COM ownership code; the compiler result itself is not a COM object.

### 3.4 Capability-query API

The second export uses the same tested four-slot request/response shape:

    int32_t WINAPI ShnGetShaderCompilerCapabilitiesV1(
        const void* requestData,
        uint32_t requestBytes,
        void* responseData,
        uint32_t responseCapacity);

The request is a fixed 16-byte `SHNC` header containing Magic, HeaderBytes=16, AbiVersion=`0x00010000`, and a zero reserved field. The response is the 112-byte `SHN_SHADER_COMPILER_CAPABILITIES_V1` structure with 4-byte alignment:

| Offset | Field | Type |
|---:|---|---|
| 0 | StructSize | uint32 |
| 4 | AbiMajor | uint32 |
| 8 | AbiMinor | uint32 |
| 12 | CompilerMajor | uint32 |
| 16 | CompilerMinor | uint32 |
| 20 | CompilerPatch | uint32 |
| 24 | StageMask | uint32 |
| 28 | TargetMask | uint32 |
| 32 | FeatureMask | uint32 |
| 36 | MaxRequestBytes | uint32 |
| 40 | MaxSourceBytes | uint32 |
| 44 | MaxMacroCount | uint32 |
| 48 | MaxMacroNameBytes | uint32 |
| 52 | MaxMacroDefinitionBytes | uint32 |
| 56 | MaxOutputBytes | uint32 |
| 60 | MaxNestingDepth | uint32 |
| 64 | MaxTokenCount | uint32 |
| 68 | MaxResponseBytes | uint32 |
| 72 | Reserved[2] | uint32[2] |
| 80 | BuildId | char[32] |

A response capacity smaller than 112 returns `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`; malformed request/version or nonzero reserved fields return `E_INVALIDARG`.

The capability record is descriptive, not a substitute for rejecting unsupported requests at the compile boundary. Candidate caps are 1,100,000 request bytes, 1 MiB source bytes, 32 macro entries, 256-byte names, 1,024-byte definitions, 4 MiB output payload, 4 MiB + 40 response bytes, nesting depth 32 and 100,000 tokens. These limits are design values, not yet implemented facts; REA.6 must exercise exact-boundary and over-limit cases.


## 4. Internal compiler pipeline

The DLL owns the whole pipeline:

1. **Request validation:** validate required pointers/lengths/flags/profile, SHNQ1 headers, counted macro-table ranges and span separation before parsing.
2. **Preprocessor:** implement the specifically supported object-like macro and conditional-directive subset. V1 must cover the exact macro probe's #ifndef, #error, #if, #else, and #endif path. Unsupported directives/includes fail closed.
3. **Lexer and parser:** parse the HLSL subset actually used by the pinned Engine shader: scalar/vector/matrix types; constant buffers; structures; semantics; resource/sampler declarations; entry-point functions; constructors; assignments; arithmetic; mul, normalize, dot, max; conditional selection; and the required texture sample expression.
4. **Typed shader IR:** establish types, stage inputs/outputs, register bindings, constant-buffer layout and resource/sampler bindings. Unsupported grammar or type conversions are explicit diagnostics, not silently accepted syntax.
5. **Stage lowering:** lower VS and PS functions separately to a deterministic stage-specific instruction representation.
6. **DXBC backend:** emit the V1 DXBC container and Shader Model 5.0 tokenized program, including the signatures and resource metadata required by the two Engine shaders.
7. **Independent validation:** validate all container bounds, chunk directory/offsets, stage/version metadata, signatures, resource bindings and digest before marking a response payload as successful.
8. **Response writing:** copy final bytecode or UTF-8 diagnostics into the caller-owned SHNR1 response span only after verifying the entire payload fits; never return a pointer into DLL-owned storage.

No stage may load D3DCompiler_47.dll, call D3DCompile, invoke an include callback, or use compiler results from another implementation at runtime.

## 5. V1 language and feature boundary

V1 is intentionally a small, fail-closed HLSL subset, not an unrestricted HLSL compiler.

**Required V1 compile cases:**
- exact REA.4 Engine VS source with VS / vs_5_0;
- exact REA.4 Engine PS source with PS / ps_5_0;
- the exact macro probe with REA4_TINT_MODE=7 / PS / ps_5_0;
- a deterministic missing-entrypoint error case.

**Explicit V1 exclusions unless a separately qualified extension is added:**
- include files and all include callbacks;
- effect profiles and effect framework;
- shader models 2, 3, 4, 5.1+, and 6+/DXIL;
- geometry, hull, domain and compute stages;
- non-zero compiler flags and undocumented flag combinations;
- half-null macro entries, unterminated pointer arrays, arbitrary callbacks and arbitrary pointer fuzzing;
- source-file lookup, current-directory lookup, environment expansion or registry lookup;
- debug symbol generation and Microsoft diagnostic-text compatibility.

A valid but unsupported program must fail closed with a Sharnou diagnostic. It must never return fabricated or partial shader bytecode marked as successful.

## 6. DXBC and Direct3D 11 output contract

The Engine calls Direct3D 11 shader-creation methods with the compiled bytes. The replacement therefore must generate actual DXBC/SM5 bytecode, not a proprietary pseudo-bytecode that the D3D11 runtime cannot consume.

The REA.4 fixture set gives three known-good compiler outputs and their observed five-chunk layout. These fixtures are regression inputs only; the replacement may not embed them as the general result, use them as a lookup table keyed by source, or treat them as its code generator.

For V1, the backend must produce a valid DXBC container with correct:
- DXBC magic, version and total byte count;
- part count and offset directory;
- chunk headers, bounds and no overlaps/out-of-range references;
- shader-stage/version token stream;
- input/output signatures;
- constant-buffer/resource/sampler reflection metadata used by the tested shaders;
- container digest/checksum accepted by the Direct3D runtime.

The V1 output is not required to match the Microsoft-produced fixture hashes byte-for-byte. It is required to be structurally valid, deterministic for identical inputs/builds, accepted by the D3D11 shader-creation APIs, and functionally equivalent for the pinned draw path.

**Critical validation requirement:** REA.4 observed compiler output only. It did not call ID3D11Device::CreateVertexShader or CreatePixelShader. REA.6/REA.7 must prove D3D11 acceptance and actual rendering. A successful ShnCompileHlslV1 return or a valid-looking DXBC header is insufficient.

## 7. Memory, ownership, concurrency and failure safety

- Both request and response storage are caller-owned. The DLL borrows the request span only for the duration of the synchronous export call and writes only within the supplied response capacity.
- No allocation, deallocation, reference count, interface object, callback, exception or compiler-owned pointer crosses the DLL boundary.
- Request strings and macro data are counted byte spans. No read occurs until every relevant offset and length has passed overflow-safe bounds checks.
- Response data is immutable from the DLL's perspective after return; the Engine owns the response storage and must keep it alive through the D3D11 shader-creation call. It may then release/reuse the buffer.
- No DLL function retains pointers to request or response storage after return.
- The compiler has no mutable process-global compilation state. Every call uses private request, parser, IR, diagnostics and output state; immutable lookup tables may be shared.
- The four-slot ABI is re-entrant. Concurrent callers use disjoint response buffers and independent per-call state.
- The exact scratch/workspace allocator is not assumed by this design. REA.6 must demonstrate either a per-call Sharnou-owned bounded arena or a caller-buffer-backed workspace, with no unsynchronized global arena and no allocator crossing the DLL boundary. Its byte limits, cleanup behavior and concurrency rules must be measured and tested.
- The blob refcount/COM lifetime mechanism from the first design draft is removed. This avoids an unproven compiler-side COM object implementation and avoids cross-module allocation ownership.
- The implementation may use private internal allocation, but every failure path must clean up all compiler-owned temporary memory before returning. The DLL must not leak request pointers or produce a partially initialized caller response.
- Request size, source bytes, macro count, identifier/definition length, nesting depth, token count, IR size and output size receive explicit caps. The exact numeric limits must be exercised by REA.6 boundary tests.
- On invalid input, the export writes a valid SHNR1 error header if the caller supplied at least 40 response bytes. It never writes past responseCapacity or assumes input termination beyond counted spans.
- A response buffer that aliases/overlaps the request span is rejected. Unaligned wire-format fields must be read safely; no unaligned typed pointer dereference is permitted.

## 8. Dependency and build boundary

### Runtime independence target

The Sharnou DLL must not:

- import or delay-import D3DCompiler_47.dll or any D3DCompiler DLL;
- import D3DCompile, D3DCompile2, D3DCompileFromFile or another compiler entrypoint;
- use LoadLibrary/GetProcAddress to find a Microsoft compiler;
- delegate compilation to a helper executable, PowerShell, a compiler service or a third-party shader compiler;
- rely on a copied or modified Microsoft DLL.

It may retain ordinary Windows runtime dependencies required by its own implementation. The exact set must be measured from the completed PE import table and runtime module observations, not guessed here. The Engine continues to use the Windows Direct3D 11 runtime. No OS-independence or complete Windows dependency-closure objective is introduced.

### Existing Sharnou Compiler DLL evidence — bounded capability, not shader-compiler qualification

The existing Sharnou Compiler has already produced and hosted a native AMD64 PE32+ DLL in a separate Windows qualification candidate:

- Repository: `Sharnou/Sharnou-Compiler`
- Exact source branch/head: `audit/h4-e36-2-decoder-contract` / `54d8641a68bf59c6fe583a8a54592aea63b76096`
- Windows run: [47190008723](https://github.com/Sharnou/Sharnou-Compiler/actions/runs/47190008723)
- Downloaded artifact: ID `15765848244`, ZIP SHA-256 `114ca84d0bf5aae799cdddcb64449ec6e61717a1b2a25be244d112ff065eaaf9`
- DLL: `Sharnou.dll`, 7,168 bytes, SHA-256 `0455aaa4d42f8497c84fb52d1bf6b0ce972e14e7ccd66811b35090ad429f4bbf`
- DLL export profile: 26/26; PowerShell 5.1 host invocation: 33/33.
- DLL PE inspection: AMD64 `0x8664`, PE32+ `0x020B`, five sections (`.text`, `.rdata`, `.idata`, `.reloc`, `.edata`), `IMAGE_FILE_DLL` set, 13 named Sharnou test exports, and an empty PE import directory (RVA/size zero).
- The actual PowerShell 5.1 host used `LoadLibraryW` and `GetProcAddress` to invoke those exact exports. The DLL itself did not import D3DCompiler.

The synthetic exported functions have the exact demonstrated Sharnou signature shape `string input, string output -> int32`, lowered to two pointer/length pairs and four Win64 integer argument slots. The source design explicitly excludes fifth/stack parameters, varargs, FP/vector arguments, C++ name mangling and exceptions across this external ABI. The host tests covered pointer/length mapping, a high 64-bit pointer, deterministic repeated calls, concurrent read calls, bounded span read/write and guard-page boundaries.

**Strict limits of that evidence:** this is a historical candidate branch and exact-head result, not proof that the same DLL-output implementation is present on the current default branch or any later compiler head. It proves the compiler can emit and host-invoke a narrow synthetic PE32+ DLL/export profile; it does not prove that it can compile this HLSL compiler, implement the DXBC backend, implement the new SHNQ1/SHNR1 parser, or meet the REA.5 function's full runtime behavior. It is therefore a relevant prerequisite capability, not an acceptance of the replacement implementation.

The REA.5 API deliberately uses the already-demonstrated four-slot pointer/length function shape. The initial eleven-argument D3DCompile-mirroring draft was withdrawn because the existing Sharnou external DLL profile did not establish five-or-more arguments or stack-passed parameters.

### Build-system prerequisite — bounded and still gated

The implementation must respect the established Sharnou toolchain boundary: no MSVC, Visual Studio, MSBuild, Clang, CMake, downloaded compiler toolchain, or third-party native wrapper.

The existing DLL evidence shows a usable PE32+ writer/export/verifier/host-invocation foundation for one synthetic two-string ABI. REA.6 must first requalify that capability on the exact Sharnou Compiler source head selected for implementation and prove that it can produce this exact two-span API, its request/response validation, and every required HLSL/DXBC operation. Required import, relocation, section and unwind requirements must be measured from the actual emitted DLL. No source-code or compiler extension support beyond the cited four-slot synthetic profile is presumed.

If the selected Sharnou Compiler head cannot generate the required implementation without the rejected native toolchains or wrappers, REA.6 remains DEFERRED. The historical 26/26 and 33/33 results are not generalized into a blanket claim that arbitrary DLLs or arbitrary export signatures are supported.

### Final Engine import identity

The final SharnouEngine.exe import table remains a separate evidence requirement. REA.5 does not infer it from this design, existing source calls, declarations, or an import-library directive. REA.6/REA.7 must inspect the actual final PE and prove the intended Sharnou-owned compiler dependency while showing that no D3DCompiler dependency is present in the executable/DLL closure claimed by that test.

## 9. Engine integration boundary

The expected source-level change in a later integration stage is limited to the shader compile boundary and the required Sharnou-owned header/import:

- use the Sharnou-owned header and `ShnCompileHlslV1` symbol;
- serialize the exact Engine HLSL source, entrypoint, target profile and zero flags into the fixed SHNQ1 request format;
- pass a caller-owned response byte buffer using the four-slot pointer/length ABI; no COM blob or compiler-owned output allocation crosses the boundary;
- read and validate the SHNR1 response header, HRESULT, payload kind, payload offset and payload length before consuming any bytecode;
- pass the response payload pointer and exact byte count to the existing D3D11 `CreateVertexShader` / `CreatePixelShader` methods while the response buffer remains alive;
- retain the existing Engine COM ownership for D3D11 devices, contexts, shaders, buffers and other graphics objects; only the compiler-result blob path is replaced;
- preserve all unrelated rendering behavior.

The existing Engine source passes both non-null output-slot addresses to D3DCompile. REA.5 does not preserve that legacy output-slot shape because the new Sharnou interface is deliberately a four-slot counted-buffer protocol. This is an API redesign, not a claim of binary compatibility with D3DCompile.

These are later-stage design constraints only. This REA.5 branch does not modify Engine source or binaries. The final `SharnouRbxAbi.dll` is explicitly excluded and must remain byte-identical.

## 10. Required REA.6/REA.7 proof plan

The design will be considered implementable only when the later evidence plan includes:

1. Sharnou native AMD64 DLL build proof and PE structure/import/export/unwind verification.
2. Export table proves only the documented Sharnou API names; no D3DCompile export or Microsoft DLL identity.
3. Static and dynamic dependency scans show no D3DCompiler load/import/delegation.
4. ABI tests for the exact four-slot two-span request/response shape, SHNQ1/SHNR1 offsets and bounds, macro table encoding, status and required-size behavior, caller-owned output lifetime, and error responses.
5. Exact three successful REA.4 fixtures recompiled by the Sharnou implementation, with deterministic outputs over repeated calls.
6. An independent DXBC container validator; no reliance on a successful HRESULT alone.
7. Real Windows AMD64 D3D11 device acceptance of the produced VS and PS bytecode through CreateVertexShader and CreatePixelShader.
8. A controlled render using the same geometry, constants, resources and sampler setup as the Engine path; compare against a pinned golden image with a documented numeric tolerance.
9. Controlled negative and macro cases; stable Sharnou diagnostics; strict response-buffer bounds, no retained caller pointers, and safe concurrent invocation.
10. Runtime proof on the exact selected Windows target(s), with no unsupported cross-version claim.
11. Final SharnouEngine.exe PE import-table inspection and an independently verified final package.
12. Evidence that Engine source/runtime behavior changed only as authorized and SharnouRbxAbi.dll is unchanged.

## 11. Design risks and disposition

| Risk | Current state | Required resolution |
|---|---|---|
| DXBC container format and signature structures | Partially observed in three accepted golden fixtures; external format documentation exists | Pin relevant documented structures, independently implement the serializer and validate with D3D11 |
| DXBC header digest algorithm | Not established by REA.4; LLVM documentation describes the digest as proprietary | Obtain a lawful, independently justified algorithm/validation route before claiming a functioning emitter; no copied implementation |
| SHEX token encoding and SM5 semantics | Only the container/chunk boundary is observed here | Define a minimal instruction set and prove every emitted token with independent validation and D3D11 execution |
| RDEF/signature metadata | Chunk sizes are observed; full layouts not qualified in REA.4 | Specify exact fields/offsets/types and add independent parser/verifier fixtures |
| Sharnou Compiler DLL/export foundation | Historical synthetic two-string PE32+ DLL/export and host-call profile is qualified at one exact branch head; not a general shader DLL | Revalidate exact selected compiler head and prove the SHNQ1/SHNR1 implementation requires no unsupported ABI/codegen capability |
| Per-call compiler workspace | Exact Sharnou compiler allocation/arena behavior for HLSL and DXBC workloads is not yet qualified | Prove bounded, re-entrant, leak-free per-call workspace on the selected compiler head without a global scratch race or external allocator dependency |
| Engine final import table | Deferred | Inspect actual final PE after implementation/integration |
| Other Windows builds and exports | Outside REA.4/REA.5 scope | Keep excluded unless separately authorized and qualified |

The digest and token backend risks are genuine implementation feasibility gates. A design document cannot mark them solved. If a public/documented and independently validated implementation route cannot be established without the rejected dependencies or copied code, REA.6 must be DEFERRED rather than faking successful compilation.

## 12. REA.5 acceptance gates

REA.5 can be accepted only after:
- the design package is pinned to the accepted REA.4 artifact and exact case/source hashes, and the historical Sharnou synthetic DLL capability artifact is independently hash-pinned without treating it as a shader compiler;
- the API/export/structure and ownership contracts are internally consistent and separately reviewed; the machine-readable ABI is pinned in tests/rea5/REA5-API-Contract.json;
- the compiler scope is fail-closed and tied to the real Engine shader and macro test; the case-to-component and REA.6 proof mapping is pinned in `tests/rea5/REA5-Traceability.json`;
- the historical synthetic Sharnou Compiler DLL capability is pinned in `tests/rea5/REA5-Compiler-DLL-Capability-Evidence.json` and is not generalized to HLSL/DXBC implementation capability;
- the DXBC format/checksum/token risks and resolution plan are explicit;
- the Windows dependency policy and toolchain constraints are preserved;
- an exact-head Windows design-validation job passes;
- the downloaded design evidence artifact is independently inspected, including ZIP integrity, manifest closure, exact file hashes and all validation outputs.

No REA.6 implementation, Engine source edit, DLL build, PR, or later milestone is authorized by a plan alone. Final disposition remains evidence-only: ACCEPT / REVISE / DEFER / EXCLUDE.

## 13. Reference material

- REA.4 acceptance and complete evidence ledger: https://github.com/Sharnou/Sharnou-Engine/issues/15
- Microsoft Learn — D3DCompile public parameter/return contract: https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile
- Microsoft Learn — Direct3D 11 CreateVertexShader accepts compiled shader bytecode: https://learn.microsoft.com/en-us/windows/win32/api/d3d11/nf-d3d11-id3d11device-createvertexshader
- Microsoft Learn — Direct3D 11 CreatePixelShader accepts compiled shader bytecode: https://learn.microsoft.com/en-us/windows/desktop/api/d3d11/nf-d3d11-id3d11device-createpixelshader
- LLVM — DirectX Container/DXBC header and part-directory documentation: https://llvm.org/docs/DirectX/DXContainer.html

External format documentation is used to understand public container structures, not as a linked compiler dependency or code to be copied into Sharnou's implementation.
