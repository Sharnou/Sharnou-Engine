# Sharnou Compiler Identity and Build Gate

## Current pinned state

The current compiler pin is source-only, not an approved standalone compiler distribution:

- Repository: \`Sharnou/Sharnou-Compiler\`
- Commit: \`915ca1cfd9b6bd2644744a6964cdb5319ebf4e67\`
- Stage0 entry point: \`Stage0/SharnouCompiler.ps1\`
- Stage0 Git blob SHA-1: \`23d0dd2a99093f25abae5cc4bf1829f7f0e6a469\`
- Source language: Sharnou
- Native C++ frontend: not present in the pin.
- Stage0 CLI: \`-Source\`, \`-Output\`, \`-OutputKind\`.
- Current Engine build wrapper contract: C++-style \`--target\`, \`--subsystem\`, \`--source-root\`, \`--entry\`, \`--output\`.
- Product compatibility disposition: DEFER under Engine issue #83.

The repository lock is deliberately marked \`SOURCE_PIN_ONLY_NOT_DISTRIBUTED\`. It does not invent an executable SHA-256, file size, PE profile, or compiler distribution member. The Stage0 source/CLI pin is not a substitute for the missing standalone product compiler binary.

## Verifier semantics

\`toolchain/verify-sharnou-toolchain.ps1\` now reads \`toolchain/compiler.lock.json\`. It never selects the first MZ/AMD64 executable found in conventional paths.

The verifier returns:
- \`PASS / exit 0\` only when one executable member is pinned by exact path, byte count, SHA-256 and PE profile, and the Engine driver compatibility gate is explicitly ACCEPTED in the versioned lock.
- \`BLOCKED / exit 2\` when the compiler binary distribution or Engine CLI/source compatibility is absent or deferred.
- \`REJECTED / exit 1\` when the lock or executable violates its declared structure/identity.

The JSON report records the lock hash, source pin, driver-gate disposition, selected compiler identity, PE profile and \`engine_build_authorized\` boolean. A PE machine value alone never grants authorization.

The schema is in \`toolchain/compiler-lock.schema.json\`. The lock's APPROVED state is a future evidence-backed contract state; it must not be set until an actual compiler distribution exists, its members are hashed, and #83 establishes that the executable implements the required Engine CLI/source contract.

## Build wrapper

\`toolchain/build-sharnou-engine.ps1\` calls the verifier, reads its structured report and uses only the exact path returned by a PASS report. It no longer searches multiple directories and then independently selects another executable. A BLOCKED or REJECTED result stops the build before compiler execution.

Current expected behavior is **BLOCKED** because:
1. no approved standalone compiler executable distribution is published/pinned; and
2. the current Stage0 Sharnou-language CLI is not the Engine C++ build CLI.

This is a truthful blocker, not a failure to discover an arbitrary PE and not a build pass.

## Windows verification

\`toolchain/tests/Test-SharnouToolchainVerification.ps1\` exercises:
- the actual pinned source-only lock and its BLOCKED result;
- a fake MZ/AMD64 PE that would have passed the old machine-only check;
- a missing lock;
- malformed and wrong-schema locks;
- an approved-state lock with no binary members;
- a path-traversal member;
- the build wrapper refusing the fake PE and producing no Engine executable.

The dedicated \`.github/workflows/toolchain-verifier.yml\` runs these fixtures on Windows PowerShell 5.1 and publishes source-bound structured reports. These are verifier regression tests. They do not build or qualify \`SharnouEngine.exe\`.

## Controlling downstream gates

- #83: compiler/source-language and Engine CLI compatibility.
- #88: independently reviewed native FFI/ABI inventory.
- #89: Sharnou-native Engine-core vertical slice with a real geometry draw path.
- #76: exact product build graph and actual executable import/loaded-module closure.
- #95 / #96: runtime dependency closure and clean-host qualification.

No compiler download, external toolchain, arbitrary PE substitution, compiler shim, or product promotion is permitted.
