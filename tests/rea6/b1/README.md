# REA6.2-0C-B1 — Observed SM5.0 Operand Grammar and Instruction Arity Matrix

## Disposition

**Matrix construction and local independent replay: PASS. GitHub Windows requalification: NOT YET RUN.**
This package is a completed B1 candidate, not a claim of final B1 ACCEPT. The exact #80 and #52 input archives are embedded and hash-pinned. The B1 gate remains subject to its separate Windows workflow and downloaded-artifact review.

## Frozen scope

- Exact three accepted SM5.0 fixtures: `baseline-vs-001`, `baseline-ps-001`, `macro-ps-001`.
- 44 instruction spans, 208 DWORDs, 68 operands and 22 unique opcode IDs.
- Source-backed field definitions: Microsoft `DirectX-Headers` commit `bd514ce9b0c3504610e27a5d51a2f9c31063c281`, file `include/directx/D3D12TokenizedProgramFormat.hpp`, blob `b95145430ffca8aed30fe57fc9d27ae70908ee05`.
- Independent arity/reference implementation: Valve `vkd3d` commit `061858ee83c486527d1c68bcfbe02e2a9487f376`, `libs/vkd3d-shader/dxbc.c` blob `17be230652f7444d48c182150fef405033f71253` and `sm4.h` blob `fd388c8155ea01fb0d8e916e3106a4973dffbc1d`.

## Deliverables

- `InstructionArityMatrix.json`: per-instruction destination/source arity and declaration payload structure. Version 2 corrects a discovered aggregation defect: arity is a per-instruction signature count, not the sum of operands across repeated occurrences. Repeated counts are represented separately.
- `OperandEncodingMatrix.json`: observed token0 fields, component selection, index representation, immediate and extended-token frequencies.
- `OperandAnnotation.json`: raw DWORD/token annotation, instruction/operand spans, controls, declarations, immediates and extension words.
- `BindingCrosswalk.json`: exact SHEX register declarations/uses reconciled against accepted #52 RDEF and signatures; HLSL sources and hashes are included.
- `DeferredForms.json`: every unobserved or unqualified representation remains DEFERRED/EXCLUDED.
- `SourceProvenance.json`: immutable source and upstream pins.
- `Validate-Matrix.py`: standard-library-only primary verifier; validates exact input ZIP hashes, CRC, nested manifest closure, DXBC/SHEX bytes, every raw token, boundaries, operand spans, matrix counters, HLSL provenance and binding crosswalk.
- `IndependentReview.py`: separate raw-SHEX replay implementation. It parses the actual instruction and operand streams and compares its independently calculated spans/types/arity to the primary annotation.

## Local validation results

Primary validation:
- exact #80 input ZIP: 120,815 bytes, SHA-256 `398caca2e39dd04009575808d98861161b819db43c17152f13d14164abe50cf8`
- exact #52 input ZIP: 235,509 bytes, SHA-256 `01d856ff0f7ce6e64e480a3eb6c781007fba9336f28b4574296ba1405d8caad5`
- manifest closures: #80 10 entries; #52 48; Phase-A 40; REA.4 33
- 3 fixture DXBC/SHEX identities, 44 instruction boundaries, 68 operands, 22 opcode IDs
- 26 register uses resolve to #52 RDEF/signature records
- failures 0; discrepancies 0

Independent replay:
- 3 fixtures
- 44 instructions
- 68 operands
- 22 unique opcodes
- primary/independent discrepancies 0
- failed checks 0

## Important correction

The first matrix draft incorrectly accumulated destination/source arity across repeated instances. That was detected during review and corrected before the current package. The schema is now `sharnou-rea6-2-0c-b1-instruction-arity-matrix/2`; for example, `MOV` is 1 destination + 1 source per instruction (6 observations, 12 total operands), and `MAD` is 1 destination + 3 sources per instruction (2 observations, 8 total operands).

## Deferred boundary

No Immediate64, relative indexing, nested relative operands, operand extensions, custom-data blocks, unobserved extended opcode kinds, SM5.1, DXIL or other shader stages are generalized. The matrix does not implement a production decoder, HLSL parser, code generator, D3DCompiler replacement, shader object creation or Engine integration.

## Reproduction

With Python already available (standard library only, no `pip` packages), run:

```powershell
python Validate-Matrix.py --root .
python IndependentReview.py --root .
```

The scripts do not install toolchains or alter Engine/product sources. The Windows CI workflow must repeat these checks on Windows Server 2022 and the downloaded primary/reviewer packages must be independently inspected before #84 can be ACCEPT.
