# REA6.2-0C-A — Frozen SHEX Corpus and Instruction-Boundary Inventory

## Scope

This gate freezes the exact SHEX payloads extracted from the accepted REA.4 runtime evidence and produces a byte/token-offset and instruction-boundary ledger. It does not decode operand semantics, prove HLSL semantics, or claim general Shader Model 5 support.

## Immutable input chain

The workflow downloads REA6.2-0A artifact **16428164852** by immutable GitHub artifact ID. Its required outer identity is 105,260 bytes and SHA-256 `57c8cd4ceb779396e51c5fca7602b73a2415bf1a2ba05658f793cc58d2a30a33`. The workflow reads every ZIP entry, validates safe unique paths and forces every archive stream to be consumed; it then expands the archive and verifies the exact 40-row top-level payload manifest. The embedded REA.4 ZIP is separately pinned at 44,111 bytes / SHA-256 `52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5`; its 34 ZIP entries and 33-row manifest are also rechecked.

The accepted Phase-A report must bind to gate head `0c2196176b0d85e4d3d68d5ee86feea78a2971a0`, product source base `2d96f2525d7d57cb4ba0a141af34af666472c701`, and Compiler pin `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`. The Phase-A product bytes are input evidence only; this gate does not rebuild or invoke D3DCompiler.

## Frozen SHEX fixtures

| Fixture | Stage | DXBC bytes | SHEX chunk offset | SHEX payload offset | SHEX bytes | DWORDs | Instruction boundaries |
|---|---|---:|---:|---:|---:|---:|---:|
| baseline-vs-001 | VS 5.0 | 1,152 | 688 | 696 | 300 | 75 | 16 |
| baseline-ps-001 | PS 5.0 | 1,336 | 700 | 708 | 472 | 118 | 24 |
| macro-ps-001 | PS 5.0 | 488 | 264 | 272 | 60 | 15 | 4 |

The full SHA-256 values, version tokens, FourCC/chunk coordinates and opcode-ID/name map are frozen in `tests/rea6/REA6.2-0C-A-Token-Corpus.json`. The combined corpus contains 44 instruction boundaries across 208 DWORDs.

The observed program version tokens are `0x00010050` for vertex SM5.0 and `0x00000050` for pixel SM5.0. The baseline pixel fixture contains one SAMPLE instruction at token index 72 with a two-token extended-opcode chain `0x800000c2`, `0x00155543`; both words are retained raw.

## Primary and independent implementations

The primary implementation uses bounded PowerShell byte reads, verifies the exact three DXBC hashes and complete five-chunk coverage, extracts the SHEX bytes, and records:
- program type/model and declared DWORD count;
- each raw DWORD and its byte/token offset;
- opcode ID, documented display name, raw opcode token, declared length, control bits and extended-opcode-present bit;
- every raw extended opcode token and exclusive instruction-end token index.

The independent reviewer is a separate C# reader/decoder compiled inside Windows PowerShell. It parses the actual downloaded primary package, independently verifies its closed manifest, independently reopens the three DXBC binaries and SHEX streams, regenerates canonical rows, and reconciles all rows byte-for-byte. It independently replays the malformed-input boundary corpus. It neither imports nor executes the primary PowerShell parser.

## Required invariants

1. Phase-A outer ZIP size/SHA and ZIP CRC, safe path set and closed manifest pass.
2. Embedded REA.4 ZIP size/SHA and ZIP CRC, 33-row manifest and fixture-source package closure pass.
3. Each DXBC fixture and SHEX payload matches its frozen size and SHA-256.
4. DXBC header/version/total length, exactly five expected FourCCs, unique aligned chunk starts, complete contiguous chunk coverage and non-overlap pass.
5. SHEX version/stage/model and declared DWORD count match.
6. Every instruction length is positive and bounded by the declared stream.
7. Extended opcode chains terminate within their owning instruction; every raw extension token is preserved.
8. Every DWORD is consumed exactly once by the version/length header or exactly one instruction span; no gaps, overlaps or trailing words.
9. The final instruction is RET in each frozen fixture.
10. Primary and independent canonical ledgers, counters, mutation dispositions and exact Engine source head match.
11. Primary, independent and final reconciliation ZIPs are downloaded by immutable artifact ID and independently inspected for CRC, outer digest, safe paths and complete manifest closure before issue #80 can ACCEPT.

## Explicit non-goals

No recursive operand decoding, operand masks/swizzles, register-index interpretation, HLSL/source-semantic interpretation, RDEF crosswalk, code generation, shader creation, D3DCompile/DXC/D3D11 calls, renderer changes or production Engine integration. These remain in REA6.2-0C-B and downstream gates. This milestone qualifies only the observed token-boundary subset of the three frozen SM5.0 fixtures.
