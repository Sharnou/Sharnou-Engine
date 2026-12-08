# REA.6 — Sharnou-Owned Shader Compiler Implementation

**Status:** STARTED; implementation qualification pending.  
**Accepted predecessor:** REA.5 issue #16, bounded design ACCEPT.  
**Implementation branch base:** `d96ecb90edd39ff29c4d3e99a498ae43d0132bb0`.

## 1. Product contract

Build a distinct Sharnou-owned Windows AMD64 PE32+ DLL named `SharnouShaderCompiler.dll`. It implements only the V1 HLSL subset required by the accepted Engine vertex and pixel shaders, the REA.4 macro probe, and the controlled missing-entrypoint case.

Required exports:

- `ShnCompileHlslV1`
- `ShnGetShaderCompilerCapabilitiesV1`

Each export uses the accepted four-slot ABI:

```c
int32_t WINAPI Export(
    const void* requestData,
    uint32_t requestBytes,
    void* responseData,
    uint32_t responseCapacity);
```

Register mapping: RCX=request pointer, EDX=request length, R8=response pointer, R9D=response capacity. The return value is a signed 32-bit status in EAX. Request pointers are borrowed only for the duration of the call. Response storage is caller-owned. No pointer may be retained after return.

The implementation may use documented Windows APIs and ordinary Windows system DLLs. It must not import, load, forward to, bundle, rename, overwrite or fall back to `D3DCompiler_47.dll`. The original DLL is a behavioral reference only. REA.4 bytecode fixtures are test inputs/expected observations, not a lookup-table implementation.

## 2. First gate: REA6.0 compiler capability requalification

The selected compiler source is immutable commit `3e7d0217ab40f48404d91a00fcd04c31c10c0e01` from `Sharnou/Sharnou-Compiler`. The branch name is not the identity. The Windows job must assert the SHA and the blob IDs of every compiler/test input.

REA6.0 must execute the existing exact-head suites:

| Suite | Expected records |
|---|---:|
| PE32+ DLL export generation and hostile mutations | 26 |
| Real DLL host invocation / four-slot pointer-length ABI | 33 |
| Internal String pointer-length ABI | 11 |
| Native Stage 7A regression | 23 |

It must then compile a fresh Sharnou fixture with exactly the two final export names. The host must load that actual DLL and invoke both exports with distinct high-address request/response buffers. The probe must demonstrate signed EAX results, request pointer plus length, response pointer plus capacity, a caller-buffer write, zero-capacity write rejection, and clean unload.

The evidence package must include the generated DLL bytes, fixture source, test logs, report and a closed SHA-256/byte-count manifest. A separate Windows job must re-download and independently inspect the package, re-hash its members, verify compiler source identities, run the compiler PE verifier against the emitted DLL, and independently re-parse the actual export/import tables.

**REA6.0 is a feasibility gate only.** It does not qualify HLSL parsing, DXBC generation, the DXBC digest/checksum, SM5 tokens, D3D11 shader-object creation or rendering. No HLSL implementation work is allowed to bypass an inconclusive or failed gate.

## 3. Implementation sequence

### REA6.1 — HLSL subset front end
Pin the exact Engine VS/PS inputs and macro case. Specify the accepted grammar, tokens, types, semantics, diagnostics and fail-closed rejection corpus. Do not claim general HLSL compatibility.

### REA6.2 — typed shader IR and DXBC backend
Define typed IR and deterministic lowering. Independently establish every emitted DXBC header, digest, chunk, RDEF, signature and Shader Model 5 token field before emitting it. The digest/checksum algorithm and token semantics are hard blockers until evidenced. A container that merely begins with `DXBC` is not a valid compiler output.

### REA6.3 — request processing and workspace
Implement checked SHNQ1/SHNR1 parsing, overflow-safe range arithmetic, macro handling, bounded per-call arena/workspace, maximum sizes, deterministic cleanup and concurrency isolation. Never retain caller pointers.

### REA6.4 — replacement DLL candidate
Build the actual DLL through the Sharnou compiler. Verify exact export identity and ABI, behavior corpus, deterministic outputs, bounded errors, no source-DLL dependency, and complete artifact provenance.

### REA.7 — independent runtime/equivalence qualification
Separately test original-DLL absence, D3D11 `CreateVertexShader` and `CreatePixelShader`, actual draw/render output, Engine integration, and the actual final `SharnouEngine.exe` normal/delay import table. Keep the final executable import identity deferred until those bytes exist and are inspected.

## 4. Toolchain and preservation rules

- Use only the Sharnou compiler and Windows APIs already present on the disposable Windows CI runner.
- No MSVC, Visual Studio, MSBuild, Clang, CMake, external assembler/linker, C++ wrapper, SDK, package installation or downloaded compiler.
- No program other than `Sharnou Engine.exe` may be required as a user-PC installation.
- Do not modify Engine runtime/source/executable during REA6.0.
- Preserve `SharnouRbxAbi.dll` byte-for-byte, including its location, owner, consumers and functionality.
- Do not promote a design, workflow result, partial test set or source-level expectation to ACCEPT. Inspect actual binaries and evidence packages against the stated criteria.
- Keep the original specimen's Windows dependencies and limits explicit; OS independence and cross-Windows-build support are not requirements.

## 5. Acceptance outcomes

Use evidence-only dispositions: ACCEPT / REVISE / DEFER / EXCLUDE. REA6.0 must pass all inherited suites, the exact-export Windows runtime probe, PE inspection and independent package review before its bounded feasibility gate can be accepted. Even after REA6.0 passes, REA.6 as a whole remains open until the actual shader compiler DLL is built and its implementation scope is qualified.