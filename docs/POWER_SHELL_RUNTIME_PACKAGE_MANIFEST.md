# Sharnou Runtime Binary Package Manifest v1

**Purpose:** define the member list consumed by `tools/size_guard.ps1`.  
**Schema identifier:** `sharnou-runtime-binary-package/1`  
**Schema file:** `schemas/sharnou-runtime-binary-package-v1.schema.json`

## Scope and limits

This manifest is a package index and integrity record for a dedicated final-runtime binary directory. It lists the complete set of shipped `.exe` and `.dll` files in that directory. The size guard validates each declared member's relative path, actual byte length, SHA-256, package membership and aggregate size.

A passing size-guard report proves only that the declared binary package member set matches the discovered EXE/DLL files and that their bytes match the manifest at inspection time. It does **not** prove that a binary is a valid PE, AMD64, loadable, compatible with Windows, free of undeclared non-binary files, or acceptable for release. Those requirements belong to the separate build, PE/import, loaded-module and clean-host qualification gates.

The manifest must not be used as a substitute for `.sharnouasset` asset manifests. It is not an authoring/project file format, does not add a new runtime asset extension, and does not authorize `.gltfz` as a runtime asset.

## Example

```json
{
  "schema": "sharnou-runtime-binary-package/1",
  "package_id": "honour-war-runtime-win64",
  "members": [
    {
      "path": "SharnouEngine.exe",
      "size_bytes": 123456,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
      "path": "runtime/SharnouGraphics.dll",
      "size_bytes": 654321,
      "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  ]
}
```

The hash strings and sizes above are illustrative and do not identify real binaries.

## Normative rules

1. The root must be an object with exactly `schema`, `package_id` and `members`.
2. `schema` must equal `sharnou-runtime-binary-package/1`.
3. `package_id` is a non-empty, bounded identifier containing letters, digits, period, underscore or hyphen.
4. `members` must be a non-empty array.
5. Every member must contain exactly `path`, `size_bytes` and `sha256`.
6. `path` must be a relative slash-separated path ending in `.exe` or `.dll`. Reject rooted, drive-qualified, UNC, backslash, colon, empty, dot, dot-dot, duplicate and Windows-ambiguous segments.
7. `size_bytes` must be a non-negative JSON integer representable by signed 64-bit storage.
8. `sha256` must contain exactly 64 hexadecimal characters and must match the actual file bytes.
9. Member paths are unique under case-insensitive comparison.
10. Every listed member must exist as a regular file beneath the package root. Reparse-point files or directories are rejected.
11. The package must contain exactly one `SharnouEngine.exe`.
12. Every `.exe` and `.dll` discovered below the package root must appear in `members`; unlisted binaries cause failure.
13. The total of all verified member byte lengths must be less than or equal to the configured byte limit. Exactly-at-limit is allowed; one byte over is rejected.
14. Missing manifests, empty arrays, malformed JSON, duplicate paths, missing files, size/hash mismatches and path escape conditions fail closed.

## Producer requirements

A future approved packager must generate the manifest from the final package directory **after** all executable and DLL files have been finalized. It must compute each SHA-256 from the actual final bytes and must not accept author-supplied hashes or lengths as evidence of those bytes. The producer must emit the manifest outside the binary package root or ensure that it is not treated as a binary member.

The current Engine C++/Sharnou compiler route and final product package are not qualified. This repository change supplies the manifest contract and guard only; it does not claim that a production package producer or final runtime exists.

## Invocation

```powershell
pwsh -NoProfile -File .\tools\size_guard.ps1 `
  -ManifestPath .\Build\Evidence\runtime-package.manifest.json `
  -PackageRoot .\Build\Runtime\Package `
  -LimitBytes 1073741824 `
  -ReportPath .\Build\Evidence\runtime-size-guard.report.json
```

Run the guard only after the package directory and manifest have been generated from one frozen package revision. Preserve the input manifest, machine-readable report, raw console output and exact source SHA in the evidence bundle.
