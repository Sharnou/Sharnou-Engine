# REA.6 — Sharnou-Owned Shader Compiler Implementation

**Programme disposition: OPEN — implementation not yet qualified.**  
**Accepted design predecessor:** REA.5, issue [#16](https://github.com/Sharnou/Sharnou-Engine/issues/16).  
**Current feasibility gate:** REA6.0-E4 requalification, [issue #48](https://github.com/Sharnou/Sharnou-Engine/issues/48).  
**Current engineering base:** E4/B.2 accepted Engine source `2d96f2525d7d57cb4ba0a141af34af666472c701`.

## 1. Verified state and corrections

### 1.1 REA.5 replacement design — ACCEPTED, bounded

Issue #16 records the accepted REA.5 design. It specifies a separately named Sharnou-owned AMD64 DLL, `SharnouShaderCompiler.dll`, with intended exports `ShnCompileHlslV1` and `ShnGetShaderCompilerCapabilitiesV1`, using the accepted Win64 four-slot pointer/length ABI (RCX, EDX, R8, R9D). It does not prove implementation or shader compilation.

### 1.2 Historical REA6.0 capability run — PASS, older baseline only

The prior REA6.0 run [#47970134126](https://github.com/Sharnou/Sharnou-Engine/actions/runs/47970134126) ran on Engine source `677c292d0190577133df1aa86edbaf4079fe13fe` with Compiler source `3e7d0217ab40f48404d91a00fcd04c31c10c0e01`.

The primary candidate package (artifact `16126279699`, 17,355 bytes, SHA-256 `3a1bdd06b2bb8f76c8f71c8f194b3294400d77cd02d2498666b309d61fc712d4`) recorded:
- inherited compiler regressions: 93/93;
- a fresh 5,120-byte synthetic probe DLL, SHA-256 `d424c0b9774f5c4bd2889fec593fccd5aac873d368d8855f7298afe327ec72d5`;
- two exact exports, live four-slot invocation, above-4-GiB request/response pointers, expected signed return values, caller-buffer write, zero-capacity write protection and successful unload;
- no normal or delay imports of D3DCompiler.

The separate independent package-review job succeeded. Its review artifact `16126189380` (2,189 bytes, SHA-256 `9369e9460e99a5e560d9fd46f9b4952b721405ea6fd9cffb612175679cbb5b07`) reported 47/47 checks and zero failures. The primary ZIP and independent ZIP were downloaded and locally checked against their published artifact digests; ZIP CRC and the primary 11-row closed manifest passed.

**Scope correction:** that 5,120-byte DLL is a synthetic compiler-export ABI probe, not an HLSL compiler. The historical report itself sets `shader_compiler_implemented=false`, `hlsl_codegen_qualified=false`, and `d3d11_shader_creation_qualified=false`. The prior run proves feasibility only on its exact old compiler and Engine pins.

### 1.3 Current accepted E4 compiler baseline — REA6.0-E4 feasibility gate ACCEPTED

E4/B.2 acceptance uses:
- Engine product-source base: `2d96f2525d7d57cb4ba0a141af34af666472c701`;
- Compiler source: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`;
- Stage 0 compiler source blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`.

The accepted Compiler pin is 21 commits ahead of the earlier REA6.0 pin and modifies Stage 0; the old feasibility result was therefore not carried forward by assumption.

A fresh requalification branch, `implementation/rea6-0-e4-baseline-20261210`, was based exactly on the E4 Engine source and independently verified that its only delta comprised qualification workflow, specification, matrix and test files. No Engine runtime or product-source files changed.

**Current-pin exact-head run #48588532720**:
- Gate Engine checkout SHA: `75fe9ccf08983b82c04328bf9710cf538827072a`;
- Product-source base SHA: `2d96f2525d7d57cb4ba0a141af34af666472c701`;
- Compiler SHA: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`;
- Primary job and separate downloaded-package review job: SUCCESS;
- inherited suites: PE exports 26/26, host invocation 33/33, string ABI 11/11, Stage 7A 23/23 — 93/93 total;
- synthetic two-export DLL: 5,120 bytes, SHA-256 `d424c0b9774f5c4bd2889fec593fccd5aac873d368d8855f7298afe327ec72d5`;
- actual Win64 calls: compile status -31, capabilities status 58, zero-capacity status 56; valid caller buffer byte 90, zero-capacity sentinel preserved as 17; both request and response pointers above 4 GiB; module unloaded successfully;
- independent PE inspection: AMD64 PE32+ DLL, exactly the two intended exports (ordinals 1 and 2), no normal or delay imports, with Sharnou PE verifier pass;
- primary artifact ID `16426302602`, 17,550 bytes, SHA-256 `f5ddfcf897fe28a5181cad7b97b3780f8e4acd69bb0d225951e85ba84ee425e7`;
- independent-review artifact ID `16426462620`, 2,303 bytes, SHA-256 `042c40ee9869befb771c71ddc3b1f400c8bac86390e8a6086fa4aa286458e49d`; report: 52/52 checks passed, zero failures;
- both downloaded archives independently rehashed; ZIP CRC passed; the primary 11-row manifest was closed and every payload SHA-256/byte count matched. Independent review package CRC and all 52 check outcomes were inspected.

This ACCEPT is strictly **compiler-generation capability/export ABI feasibility plus inherited compiler regressions** for the stated exact pins. The generated DLL is a synthetic ABI probe, not an HLSL compiler. Its own report explicitly sets `shader_compiler_implemented=false`, `hlsl_codegen_qualified=false`, `d3d11_shader_creation_qualified=false`, `milestone_acceptance=false`, and `implementation_qualified=false`. REA.6 shader compiler implementation remains OPEN and unqualified.

### 1.4 Accepted HLSL specification and lexer; parser still not implemented

- The bounded HLSL subset and corpus are ACCEPTED by issue [#18](https://github.com/Sharnou/Sharnou-Engine). The 26 vectors define a limited language contract, not parser behavior.
- The native byte lexer and B.2 integrated lexer are ACCEPTED. E4-A/B/C record 48 primary calls, 48 independent replays, 48 matched pairs, 96 total observations, 28/28 final checks and zero discrepancies on Engine SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`.
- Lexer acceptance is not HLSL parsing, preprocessing, semantic analysis, typed IR, DXBC generation or rendering.

### 1.5 B.3 preprocessor — separately blocked

REA6.1B.3 is tracked by [#43–#47](https://github.com/Sharnou/Sharnou-Engine/issues/43). B3-0 [#44](https://github.com/Sharnou/Sharnou-Engine/issues/44) remains blocked until its separate explicit B.3 execution authorization is granted. No B.3 implementation, workflow, native call or test has started. The REA.5 SHNQ1 macro-table design is not an accepted runtime API; no macro ABI/export may be inferred from it.

## 2. Product contract

Build a distinct Sharnou-owned Windows AMD64 PE32+ DLL named `SharnouShaderCompiler.dll`. The intended V1 scope is limited to the accepted Engine vertex and pixel HLSL fixtures, the separately defined macro scenario once its interface is qualified, and the controlled missing-entrypoint case.

Intended exports:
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

Register mapping: RCX=request pointer, EDX=request length, R8=response pointer, R9D=response capacity. The return value is a signed 32-bit status in EAX. Request pointers are borrowed for the duration of the call only. Response storage is caller-owned. No caller pointer may be retained after return.

The replacement must not import, load, forward to, bundle, rename, overwrite or fall back to `D3DCompiler_47.dll`. The original DLL is a behavioral reference only. Existing DXBC fixtures are analysis/test inputs, not an implementation lookup table. Any generated bytecode must be produced from parsed source and typed intermediate representation.

Windows runtime dependencies may remain where necessary; operating-system independence and cross-Windows-build support are not requirements. The final executable's actual import table—not source includes, pragmas or inferred linker behavior—must determine its dependency claim.

## 3. Qualification sequence and dependency gates

1. **REA6.0-E4 — Current compiler capability requalification (#48).** Sole active gate. Re-run inherited compiler suites against exact E4 Engine and Compiler pins; rebuild and execute the synthetic two-export probe; inspect primary and independent downloaded artifacts. ACCEPT is limited to compiler capability and ABI feasibility.
2. **REA6.2-0 — DXBC binary-format and independent-oracle closure (future issue #49).** After #48 ACCEPT, reverse-engineer the accepted REA4 DXBC fixtures and freeze the checksum/digest algorithm, container boundaries, chunk inventory, RDEF/signature layouts, stage/profile metadata, SM5 token encoding, instruction lengths and operand encodings. Build a separate independent byte parser and adversarial corpus. This gate is analysis/specification only; it must not emit replacement shaders, claim compiler support or invoke D3DCompiler.
3. **B.3 preprocessing track (#43–#47).** Remains on its own authorization path. Only B3-C may accept B.3. Parser integration must not infer unqualified macro behavior or silently implement B.3 semantics inside another milestone.
4. **HLSL parser and semantic front end.** The accepted #18 specification/corpus is its input contract. A separate implementation gate must require accepted preprocessing semantics where applicable, consume the accepted lexer contract, freeze AST/typed-node structures, prove source locations/diagnostics, and execute every positive and negative vector. No parser behavior is accepted by #18 alone.
5. **Typed IR and DXBC lowering contract.** Depends on parser/semantic acceptance and REA6.2-0. Freeze type checking, entrypoint/interface mapping, resource and constant-buffer layouts, semantics, deterministic lowering and exact correspondence to the fixture's shader model.
6. **DXBC emitter implementation.** Begins only after the independent format oracle and typed lowering contract are accepted. It must produce complete deterministic DXBC—not merely a container with a `DXBC` magic value—and pass the frozen byte-level validation corpus.
7. **SHNQ1/SHNR1 request processing and bounded workspace.** Keep request validation, overflow-safe span handling, macro inputs, resource limits, deterministic failure cleanup and per-call isolation separately qualified. The macro table remains DEFERRED until B3's actual interface is accepted.
8. **SharnouShaderCompiler.dll candidate.** Build using the Sharnou Compiler only; prove exact exports/ABI, parser and backend corpus, deterministic outputs, bounded failures, no original DLL dependency, PE/unwind safety and closed provenance.
9. **REA.7 runtime/equivalence.** Separately test absence of the original DLL, D3D11 `CreateVertexShader`/`CreatePixelShader`, rendering output, Engine integration, and the actual final `SharnouEngine.exe` normal/delay import table. No final executable import claim is made before its actual bytes are produced and inspected.

## 4. Required engineering controls

- Only Sharnou Compiler and APIs/tools already provisioned on the disposable Windows CI runner.
- No MSVC, Visual Studio, MSBuild, Clang, CMake, external assembler/linker, C++ wrapper, SDK installation, package installation or downloaded compiler.
- No user-PC installation dependency other than `Sharnou Engine.exe`.
- Preserve `SharnouRbxAbi.dll` byte-for-byte, including its location, ownership, consumers and functionality.
- Keep the accepted E4 `Sharnou.dll` artifact and zero-import runtime profile unchanged. No production replacement or runtime integration occurs in the REA6.0 gate.
- Keep the original specimen's Windows dependencies and limits explicit; do not add OS-independence or servicing goals.
- Pin exact source SHAs and blob IDs for every input. Primary and independent execution may use separate workflow code SHAs, but they must verify the same immutable product-source and candidate-artifact identities.
- Emit downloadable primary and independent artifacts with closed manifests; independently parse the actual DLL bytes. Green workflow status alone is insufficient.
- No PR, merge, release, branch promotion or default-branch promotion is part of these gates.

## 5. Acceptance outcomes

Use evidence-only dispositions: ACCEPT / REVISE / DEFER / EXCLUDE. A milestone may ACCEPT only the exact bounded capability its test corpus and inspected artifacts establish. REA6.0 ACCEPT does not accept REA.6 implementation. REA.6 as a whole remains open until the actual Sharnou-owned HLSL-to-DXBC compiler DLL and its intended implementation scope have been qualified.