# Sharnou Engine compiler provenance and build gate

## Current locked state

The Engine build gate records the following source identity:

- Compiler repository: `Sharnou/Sharnou-Compiler`
- Compiler source commit: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`
- Stage0 entry: `Stage0/SharnouCompiler.ps1`
- Stage0 Git blob: `23d0dd2a99093f25abae5cc4bf1829f7f0e6a469`
- Source language: Sharnou
- Stage0 command profile: `sharnou-stage0-powershell/1`
- Stage0 parameters: `-Source -Output -OutputKind`

The current Engine entry used by the build wrapper is `src/SharnouEngine.cpp`, and the wrapper requests a C++-style native driver profile. The pinned Stage0 profile does not accept C++ and does not implement that driver CLI. The compiler pin also has no published, approved Engine-compatible executable artifact or executable SHA-256.

Consequently the lock records:

- `engine_compatibility.compatible = false`
- `engine_compatibility.disposition = BLOCKED_SOURCE_AND_CLI_MISMATCH`
- `executable.status = NOT_PUBLISHED`
- `executable.sha256 = null`

This is an explicit blocker state, not a failed build that should be bypassed. An arbitrary MZ/AMD64 executable, a probe DLL or a file with a matching filename is not an approved compiler.

## Verification behavior

`toolchain/verify-sharnou-toolchain.ps1` requires the versioned toolchain contract and `toolchain/compiler.lock.json`. It compares the source repository, commit, Stage0 path/blob, source language, CLI profile, Engine source-language requirement, compatibility disposition and executable identity fields. It also checks that the lock has not weakened the prohibition on external compiler downloads or unpinned candidate execution.

Candidate handling is read-only:

1. A missing candidate is reported as `APPROVED_COMPILER_NOT_AVAILABLE`.
2. A malformed PE or wrong-machine PE is rejected.
3. An AMD64 PE with no approved SHA-256 is reported as `COMPILER_EXECUTABLE_NOT_PINNED`. It is not executed.
4. A candidate whose SHA-256 differs from a future approved pin is rejected.
5. Even a matching file hash cannot overcome a source/CLI incompatibility disposition. Compatibility needs separate accepted source and runtime evidence.

Exit codes: `2` missing candidate; `3` invalid or wrong-machine PE; `4` unpinned executable; `5` executable hash mismatch; `6` source/CLI incompatibility; `7` lock, contract or metadata error. These statuses do not qualify the Engine product.

The build wrapper invokes this gate before creating its output directory or launching any compiler process. With the current lock, it must stop and report BLOCKED. It does not download or install a compiler, assembler, linker, SDK, IDE or package manager.

## Future unblocking conditions

The current status may change only after the governing compiler/Engine work establishes a compatible Sharnou-owned source and command-line route, exact compiler executable identity, and independent runtime/build evidence. The lock and contract must then be updated together. The verifier itself does not award compatibility from a PE machine field or SHA-256 alone.

Controlling gates remain #83 (language/CLI compatibility), #88 (native FFI/ABI), #89 (Sharnou-source Engine vertical slice) and #76 (actual product build and import closure). Runtime dependency closure and clean-host packaging remain #95/#96.

## Regression coverage

The Windows PowerShell 5.1 suite `tools/tests/Test-ToolchainGate.ps1` covers the missing compiler, missing explicit path, arbitrary AMD64 PE, wrong-machine PE, missing lock, lock/contract mismatch, and the build wrapper's refusal to create output when the candidate is unpinned. The workflow independently rehashes the source inputs listed in the machine-readable report.
