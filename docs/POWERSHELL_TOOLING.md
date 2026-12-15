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

The guard sums the actual byte lengths of all package members, including the executable, shipped DLLs and other files included in the package. A total equal to the configured limit passes; any value above it fails. Tests use a small configurable limit to exercise the boundary without generating a 1 GiB fixture. The manifest is capped at 16 MiB, at 100,000 members, JSON nesting depth 64, package paths at 1,024 characters, path depth at 64 segments, and each path segment at 255 characters. Package inventory is bounded to the same 100,000-file ceiling. The optional `-MaxManifestMembers` parameter may lower the member ceiling for constrained deployments or regression fixtures, but validation limits it to 1–100,000 and can never raise the hard ceiling.

The guard does not create or qualify a package. Until the compiler/build prerequisites produce a genuine Engine executable and a closed runtime package, the default guard intentionally fails because its manifest/package inputs are absent.

## Runtime package manifest producer

`tools/New-SharnouRuntimePackageManifest.ps1` creates a deterministic `sharnou-runtime-package/1` manifest from an already-staged package directory. It enumerates all files, sorts their relative paths ordinally, hashes each file while holding a read-only file handle, and then invokes `tools/size_guard.ps1` as a separate process to validate manifest syntax, file-set closure, byte counts, hashes, path policy and the configured size ceiling before publication. Existing manifest output is never replaced unless `-Force` is supplied. The manifest is published outside the package root.

The producer caps the package filesystem inventory at 100,000 entries and applies the same relative-path bounds as the size guard: 1,024 total characters, 64 segments and 255 characters per segment. It rejects path traversal/absolute forms, reserved Windows device names, reparse points and unsafe package-root/output paths. Each file is hashed from a read-only handle that denies concurrent write/delete opens; the generated manifest is validated by a separate size-guard process before publication. Manifest output is UTF-8 without BOM, ordinally sorted, and contains no timestamps or host-specific metadata.

This is a file-inventory and integrity-manifest producer only. It does not build or inspect the Engine PE, infer required runtime DLLs from source references, resolve imports, create game assets, or qualify a package. The authoritative shipped-module list remains governed by the accepted #76 binary/import closure and #95 dependency contract. Product package use remains blocked until those inputs exist; #96 owns the clean-host/offline runtime qualification.

## Repository policy validator

\`tools/sharnou-policy.rules.json\` is the versioned rule set used by \`tools/sharnou-policy.ps1\`. The validator consumes the versioned `sharnou-policy-rules/2` file. It checks prohibited build-project filenames, PowerShell command ASTs (including direct invocations and static Start-Process file paths), chained shell/workflow invocations defined by the rules file, selected native-process-launch forms, and the approved runtime model/texture extensions.

Full-line comments and documentation are not treated as command execution. PowerShell scripts are parsed with the Windows PowerShell language AST so executable commands are distinguished from ordinary string literals and comments. The command/batch and workflow checks remain bounded line-based screening. This is not a proof that arbitrary dynamically constructed commands cannot execute prohibited tools: indirect invocation, aliases, generated source, obfuscated command construction, shell expansion and multi-line interprocedural behavior require separate analysis when such code is introduced. A PowerShell parse error is rejected rather than treated as a clean scan.

## glTF gzip transport helper

\`tools/sharnou-gltf-pack.ps1\` is a bounded single-file transport utility only. It compresses \`.gltf\` into \`.gltfz\` and decompresses \`.gltfz\` back to \`.gltf\`. The \`.gltfz\` suffix is not an approved runtime asset format and is not added to \`Docs/FileFormats.md\`.

Decompression defaults to a 512 MiB output limit. Existing output is never replaced unless \`-Force\` is supplied. Conversion uses a temporary output and only publishes it after successful stream completion. This utility does not parse glTF, resolve scene dependencies, verify asset manifests or replace the production asset intake work in issue #129.

## Regression workflow

\`.github/workflows/powershell-regression.yml\` runs \`tools/tests/Test-SharnouPowerShell.ps1\` on Windows Server 2022 using Windows PowerShell 5.1. The test report is written to \`Build/Evidence/PowerShellRegression.json\` and uploaded as a workflow artifact.

This job qualifies only the tested PowerShell utility behavior on its exact source revision. It does not build, execute, package or qualify \`SharnouEngine.exe\`, and it does not supersede the compiler/build gates #83/#88/#89/#76 or the clean-host package gate #96.
