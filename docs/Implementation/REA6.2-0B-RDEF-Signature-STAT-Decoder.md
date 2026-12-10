# REA6.2-0B — Frozen RDEF, Signature and STAT Reflection Decoder

## Gate purpose

REA6.2-0B qualifies a bounded, read-only decoder for the exact three SM5.0 DXBC specimens admitted by accepted REA6.2-0A. It decodes the RDEF payload, classic ISGN/OSGN signature payloads, and the 37-DWORD STAT payload. It does not compile shaders, emit bytecode, create a D3D11 device, or change an Engine DLL.

The qualification target is data correctness and parser safety over a frozen corpus. It is not a claim that the implementation supports every valid RDEF or DXBC variant.

## Immutable inputs

The Engine product source base remains 2d96f2525d7d57cb4ba0a141af34af666472c701. The Compiler pin remains 915ca1cfd9b6bd2644744a6964cdb5319ebf4e67.

Phase A is an already accepted, separately executed gate. Phase B must not relabel its source head as the current Phase B head.

| Input | Required identity |
|---|---|
| REA6.2-0A gate head | 0c2196176b0d85e4d3d68d5ee86feea78a2971a0 |
| Immutable GitHub artifact ID | 16428164852 |
| Outer artifact ZIP | 105,260 bytes; SHA-256 57c8cd4ceb779396e51c5fca7602b73a2415bf1a2ba05658f793cc58d2a30a33 |
| Inner REA.4 archive | 44,111 bytes; SHA-256 52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5 |

The Phase A report, package manifest, extracted corpus, and embedded archive are retained under phaseA/ without renaming or rewriting. Their complete file closure and byte identities are verified before parsing.

## Frozen binary specimens

| Case | Bytes | SHA-256 | Stage |
|---|---:|---|---|
| baseline-vs-001 | 1,152 | 7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0 | VS 5.0 |
| baseline-ps-001 | 1,336 | 7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2 | PS 5.0 |
| macro-ps-001 | 488 | e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa | PS 5.0 |

The complete DXBC container must retain the accepted 5-chunk profile (RDEF, ISGN, OSGN, SHEX, STAT), a version-1 container header, exact total size, unique chunk offsets and FourCCs, aligned chunk starts, bounded payloads, and complete non-overlapping physical coverage. Phase A already qualifies the DXBC checksum algorithm; Phase B reuses that accepted fixture identity rather than silently introducing a second checksum implementation.

## RDEF profile

The decoder accepts only the observed 60-byte RD11 header and the frozen record strides:

| Record | Bytes |
|---|---:|
| Header | 60 |
| Constant buffer | 24 |
| Resource binding | 32 |
| Variable | 40 |
| Type | 36 |
| Type member | 12 |

All offsets are relative to the beginning of the RDEF chunk payload. Counts are capped before multiplication and range checks. The parser rejects:
- unaligned or out-of-range offsets;
- invalid stride/header profiles;
- fixed table, type-record, or member-table overlap;
- strings that are out of bounds, unterminated, or non-ASCII;
- a string overlapping any fixed record/table region;
- variables outside their cbuffer, overlapping variable extents, or invalid default-value ranges;
- excessive member/depth limits;
- active recursion cycles in the type graph.

Completed shared type nodes are decoded once and reused. This is distinct from an active recursion cycle, which is rejected. The raw unknown DWORDs in variable and type records are preserved in the canonical evidence.

The three specimens cover a Frame constant buffer (96 bytes) with WVP (float4x4, offset 0, size 64), Tint (float4, offset 64, size 16), and UseTexture (float4, offset 80, size 16), plus the pixel-shader Samp and Albedo resource bindings. The macro pixel-shader specimen has no resources or cbuffers. Every field is checked against frozen expected values, not just names.

## Classic signature profile

Only classic ISGN and OSGN records with a 24-byte stride are admitted. Each record preserves:
- semantic name offset and string;
- semantic index;
- system-value code;
- component type;
- register index;
- component mask;
- read/write mask;
- the final two bytes as raw hexadecimal data.

Those final two bytes are preserved as uninterpreted raw data. The decoder does not assign extended stream or minimum-precision semantics to classic records. ISG1, OSG1, OSG5, PCSG, PSG1, tessellation signatures, and other extended forms remain excluded.

## STAT profile

For this frozen corpus, STAT is exactly 148 bytes: 37 little-endian DWORDs. All 37 values are retained by index and as their raw four-byte little-endian representation. The implementation records source-derived field labels for readability, while retaining the original word as the authoritative evidence.

The labels correspond to the STAT structure used by Wine's D3DCompiler reflection work (including instruction, register, texture, topology, tessellation, barrier, atomic, and store counters). The labels are not treated as a universal or normative Windows semantic contract for every shader model or compiler build. Some DXBC research sources explicitly preserve certain word positions as unknown or version-sensitive. Consequently, this gate does not derive gameplay, optimization, cost, or runtime behaviour from a STAT label; it only qualifies byte layout and exact observed values.

References:
- Wine D3DCompiler STAT structure and field mapping: https://gitlab.winehq.org/wine/wine/-/merge_requests/11304
- Xenia DXBC statistics layout and notes on unresolved/unknown words: https://github.com/xenia-project/xenia/blob/master/src/xenia/gpu/dxbc.h
- Microsoft D3D11_SHADER_DESC is a reflection API description, not the byte layout of this on-disk STAT payload: https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/ns-d3d11shader-d3d11_shader_desc

## Primary and independent evidence

The primary runner is tests/rea6/Invoke-Rea62B.ps1. It validates Phase A provenance, performs bounded parsing, checks all frozen values, and executes ten malformed RDEF/signature/STAT mutations. It writes a complete evidence tree with a SHA-256/byte-count manifest.

The independent reviewer is tests/rea6/Inspect-Rea62BPackage.ps1. It downloads no source code at runtime and does not import or call primary parser functions. It uses a separate C# byte reader/decoder to parse the actual downloaded primary package, reconstruct canonical rows, reconcile all three fixtures, and replay the ten structural mutations. The primary and independent jobs run as separate Windows jobs.

The final reconciliation may ACCEPT only when:
1. the immutable Phase A package and its manifests close exactly;
2. all three frozen fixtures match their fixed byte counts and SHA-256 identities;
3. all primary and independent canonical records match byte-for-byte;
4. ten primary and ten independent malformed-input cases reject at the expected error boundaries;
5. there are zero discrepancies, missing files, extra files, or integrity failures;
6. the same exact Phase B Engine gate head is recorded by the primary and independent runs, with reviewer source identity recorded separately.

A primary runner exit code of zero, by itself, is not aggregate acceptance.

## Explicit exclusions and downstream gates

REA6.2-0B does not decode SHEX; that is REA6.2-0C / issue #53 and remains blocked until this gate is accepted. It does not implement an HLSL parser, macro preprocessor, AST, semantic analysis, typed IR, DXBC code generator, D3DCompile/D3DReflect invocation, shader creation, rendering, production DLL, or Engine runtime integration.

The separate REA6.1B.3 Preprocessor gate (B.3) retains its own explicit authorization boundary. No B.3 execution is implied by Phase A or Phase B work.

No production Engine source or DLL is modified. No PR, merge, release, or default-branch promotion is part of this gate.
