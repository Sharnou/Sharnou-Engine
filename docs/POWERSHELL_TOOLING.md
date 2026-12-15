# Sharnou Engine PowerShell Tooling

## Runtime package size guard

\`tools/size_guard.ps1\` validates the exact files beneath a runtime package root against a package manifest stored outside that root.

Default locations:

- Manifest: \`Build/PackageManifest.json\`
- Package root: \`Build/Package/\`
- Limit: \`1,073,741,824\` bytes (1 GiB)

The package manifest uses schema \`sharnou-runtime-package/1\`; its JSON Schema is \`tools/schemas/sharnou-runtime-package-1.schema.json\`.

Example:

\`\`\`json
{
  "schema": "sharnou-runtime-package/1",
  "members": [
    {
      "path": "SharnouEngine.exe",
      "size_bytes": 123456,
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    },
    {
      "path": "Runtime/SharnouGraphics.dll",
      "size_bytes": 654321,
      "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    }
  ]
}
\`\`\`

Every file below the package root must appear exactly once in the manifest. Each path must be relative and safe. The verifier rejects missing files, extra/unmanifested files, path traversal, duplicate paths under Windows case-insensitive comparison, reparse points, size mismatches, malformed hashes and SHA-256 mismatches. The canonical \`SharnouEngine.exe\` member is mandatory.

The guard sums the actual byte lengths of all package members, including the executable, shipped DLLs and other files included in the package. A total equal to the configured limit passes; any value above it fails. Tests use a small configurable limit to exercise the boundary without generating a 1 GiB fixture. The manifest is capped at 16 MiB, at 100,000 members, JSON nesting depth 64, package paths at 1,024 characters, path depth at 64 segments, and each path segment at 255 characters. Package inventory is bounded to the same 100,000-entry ceiling, including directories. The `-MaximumMembers` parameter may lower (never raise) the member/inventory ceiling for deterministic boundary tests.

The guard does not create or qualify a package. Until the compiler/build prerequisites produce a genuine Engine executable and a closed runtime package, the default guard intentionally fails because its manifest/package inputs are absent.

## Deterministic runtime package manifest producer

`tools/new-runtime-package-manifest.ps1` enumerates an existing package directory without following reparse points and writes a deterministic `sharnou-runtime-package/1` manifest. It records each file's exact byte count and SHA-256, requires one root-level `SharnouEngine.exe` path, applies Windows-safe relative-path rules, bounds total filesystem entries and hashes files while holding a non-sharing read handle.

The manifest is written as UTF-8 without BOM with LF line endings through a temporary file in the destination directory. Existing manifests are not replaced unless `-Force` is provided. The generator then invokes `tools/size_guard.ps1` as a separate Windows PowerShell process and verifies the resulting report, including the manifest digest and every reported member path, byte count and SHA-256.

This operation proves only that the observed package inventory is closed, hash-consistent and within the configured size limit. The producer does not inspect the executable's PE format, validate its imports, prove its compiler provenance, or qualify the Engine runtime. A placeholder file named `SharnouEngine.exe` is sufficient for inventory fixtures but is not an Engine product artifact.

## Repository policy validator

\`tools/sharnou-policy.rules.json\` is the versioned rule set used by \`tools/sharnou-policy.ps1\`. The validator consumes the versioned `sharnou-policy-rules/2` file. It checks prohibited build-project filenames, PowerShell command ASTs (including direct invocations and static Start-Process file paths), chained shell/workflow invocations defined by the rules file, selected native-process-launch forms, and the approved runtime model/texture extensions.

Full-line comments and documentation are not treated as command execution. PowerShell scripts are parsed with the Windows PowerShell language AST so executable commands are distinguished from ordinary string literals and comments. The command/batch and workflow checks remain bounded line-based screening. This is not a proof that arbitrary dynamically constructed commands cannot execute prohibited tools: indirect invocation, aliases, generated source, obfuscated command construction, shell expansion and multi-line interprocedural behavior require separate analysis when such code is introduced. A PowerShell parse error is rejected rather than treated as a clean scan.

## glTF gzip transport helper

\`tools/sharnou-gltf-pack.ps1\` is a bounded single-file transport utility only. It compresses \`.gltf\` into \`.gltfz\` and decompresses \`.gltfz\` back to \`.gltf\`. The \`.gltfz\` suffix is not an approved runtime asset format and is not added to \`Docs/FileFormats.md\`.

Decompression defaults to a 512 MiB output limit. Existing output is never replaced unless \`-Force\` is supplied. Conversion uses a temporary output and only publishes it after successful stream completion. This utility does not parse glTF, resolve scene dependencies, verify asset manifests or replace the production asset intake work in issue #129.

## Regression workflow

\`.github/workflows/powershell-regression.yml\` runs \`tools/tests/Test-SharnouPowerShell.ps1\` on Windows Server 2022 using Windows PowerShell 5.1. The test report is written to \`Build/Evidence/PowerShellRegression.json\` and uploaded as a workflow artifact.

This job qualifies only the tested PowerShell utility behavior on its exact source revision. It does not build, execute, package or qualify \`SharnouEngine.exe\`, and it does not supersede the compiler/build gates #83/#88/#89/#76 or the clean-host package gate #96.

## Implementation and verification status — 2026-12-15

The PowerShell guard, policy validator, bounded glTF transport helper, versioned package schema, test fixtures and dedicated Windows PowerShell regression workflow are present on `implementation/ps-eng-0-1-clean-20261215`.

Exact current-head evidence:
- Source commit: `d99af936815f368a00bb82ba57168d350fd3ae8b`.
- Windows run: [#49643925645](https://github.com/Sharnou/Sharnou-Engine/actions/runs/49643925645), Windows PowerShell 5.1.20348.6016, 50/50 cases passed.
- Artifact ID: `16926589901`; downloaded ZIP SHA-256: `c2cd0820cb227320d5ec4eca19cbc4ecb4ab0a624e2e78e6ca8ec399108a5f64`.

The PowerShell tooling gate remains open for separate source/input identity adjudication. The package-manifest producer is being implemented separately under issue #159 and is not yet qualified. No Engine package, executable, PE/import closure, runtime or clean-host qualification is claimed.
