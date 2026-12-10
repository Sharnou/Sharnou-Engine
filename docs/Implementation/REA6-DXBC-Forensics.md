# Sharnou DXBC Forensics and Compiler Replacement Programme

**Current bounded status as of 2026-12-10**

- REA6.0-E4 capability/export ABI feasibility: **ACCEPTED**, issue #48. This is not a shader compiler implementation.
- REA6.2-0 aggregate DXBC forensic qualification: **IN PROGRESS**, issue #49.
- REA6.2-0A container/checksum phase: **READY / sole next executable gate**, issue #51. No phase-A acceptance is claimed until primary and independent Windows executions, package inspection and zero-discrepancy reconciliation are complete.
- REA6.2-0B reflection decoder: issue #52, blocked until #51 ACCEPT.
- REA6.2-0C SM5 instruction/operand decoder: issue #53, blocked until #51 and #52 ACCEPT.
- Parser/AST issue #50, semantics/typed IR #54, DXBC generation #55, real compiler DLL #56, and final Engine integration #57 remain separately gated.
- B.3 preprocessing #43–#47 is explicitly outside this work and remains subject to its own separate authorization at #44.

## Immutable accepted source evidence

REA.4 runtime artifact: Actions run #47962046112, artifact ID `16123193446`, 44,111 bytes, SHA-256 `52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5`. The archived evidence contains 33 manifest payload rows plus the manifest itself (34 ZIP files). The original archive is preserved unchanged by phase-A evidence packages.

Source:
- `tests/rea4/engine_shader.hlsl`: 603 bytes, SHA-256 `fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1`.
- `tests/rea4/macro_probe.hlsl`: 357 bytes, SHA-256 `4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f`.
- Frozen runtime source head: `3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4`.

Three distinct bytecode outputs are present (the three baseline vertex and three baseline pixel repetitions are byte-identical):
| Fixture | Bytes | SHA-256 | Stored DXBC checksum |
|---|---:|---|---|
| VS 5.0 baseline | 1,152 | `7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0` | `3bc77587f48360bf1d3fa1b53ed81e99` |
| PS 5.0 baseline | 1,336 | `7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2` | `0095c8a58d69a079f571e27915cb5ac6` |
| PS 5.0 macro | 488 | `e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa` | `b3959bf49c3db0b289a423c1b77a4b94` |

Initial byte inspection found version 1, a 32-byte fixed header, declared total length equal to file size, five offset-table entries, and the observed chunk sequence `RDEF`, `ISGN`, `OSGN`, `SHEX`, `STAT`. The initial chunk boundaries are contiguous and finish exactly at end-of-file.

## Checksum rule under qualification

The DXBC container checksum is not ordinary RFC MD5 of the complete container and not RFC MD5 of bytes after offset 20. The implementation hashes starting at byte offset 20 using MD5 compression with DXBC-specific finalization:
- omit the first 20 bytes (magic and stored checksum field);
- initialize the standard MD5 compression state;
- process each complete 64-byte block;
- inject the 32-bit byte-tail bit length into the first DWORD of the final block;
- set the final DWORD to `(bit_length >> 2) | 1`;
- when the remainder is 56 bytes or greater, use the additional DXBC final transform block.

This was independently checked against the three frozen stored checksums. The phase-A gate also freezes multiple known-answer vectors for both short-tail and long-tail branches. Support claims remain limited to the observed algorithm and explicitly tested lengths; no broad DXBC-version compatibility claim is inferred.

Reference implementations consulted during analysis include AMD GPUOpen's freely published `DXBCChecksum.cpp` and the vkd3d implementation of DXBC MD5 finalization. Phase-A primary and independent implementations are separately maintained in the qualification branch.

## Exact phase separation

### #51 — REA6.2-0A container/checksum oracle
Validates immutable evidence package provenance, ZIP central-directory CRC for every member, closed manifest, all source/case/output SHA-256 and sizes, DXBC header fields, offset-table bounds, unique/aligned offsets, chunk bounds, physical non-overlap/contiguity, exact end-of-file termination and DXBC checksum. It includes hostile mutation inputs and separate short-/long-tail known-answer vectors.

It does not decode RDEF, signatures, STAT or SHEX token semantics.

### #52 — RDEF, ISGN/OSGN and STAT
Decodes the 60-byte observed RD11 header and every accepted reflection record, signature field and 37-DWORD statistics payload, preserving unknown bytes/fields until positively understood. It follows #51 acceptance.

### #53 — SHEX instruction/operand decoder
Decodes every word of each observed SM5.0 token stream, including opcode length, extensions, operands and register forms, and consumes the declared stream exactly. It follows #51 and #52 acceptance.

Parent #49 accepts only after all three children independently ACCEPT on frozen evidence with separate primary/reviewer execution, downloaded-package inspection and zero discrepancies.

## Future implementation gates
- #50: bounded HLSL parser/AST. It remains blocked until its prerequisites, including B.3 #47, are accepted.
- #54: semantic analysis and typed IR.
- #55: deterministic DXBC generation from source/typed IR, never a whole-file capture lookup table.
- #56: actual Sharnou-owned `SharnouShaderCompiler.dll` product implementation.
- #57: final Engine integration, real D3D11 shader-object creation, render/output equivalence and final executable import-table evidence.

The final executable's actual `SharnouEngine.exe` import table will determine its dependency claim. No source-level inference is sufficient. Windows runtime requirements may remain; operating-system independence is not an objective of this programme.

## Preservation and non-goals
No D3DCompiler loading or invocation is part of #49–#57. No DXC, MSVC, Clang, CMake, third-party shader compiler, SDK installation or external linker. No production DLL replacement, PR, merge, release, branch promotion or default-branch promotion is part of the forensic phases. Preserve the accepted E4 product DLL and `SharnouRbxAbi.dll` byte-for-byte.