# Sharnou Runtime Package Manifest

**Schema:** `sharnou-runtime-package-manifest/1`  
**Consumer:** `tools/size_guard.ps1`  
**Default manifest path:** `Build/Package/package.manifest.json`

## Purpose and trust boundary

The manifest describes the exact files staged for a Sharnou runtime package. It is an input to the package-size guard, not proof that the Engine was built, that the listed files are valid PE images, or that the package is approved for release. Those remain separate build, import-closure and clean-host qualification gates.

The directory containing `package.manifest.json` is the package root. Every staged payload file below that root, other than the manifest itself, must be declared exactly once in `files`. Missing files, unlisted files, reparse points/symbolic links, path escapes, byte-count differences and SHA-256 differences are hard failures.

## Version 1 JSON shape

```json
{
  "schema": "sharnou-runtime-package-manifest/1",
  "required_runtime_members": [
    "SharnouEngine.exe"
  ],
  "files": [
    {
      "path": "SharnouEngine.exe",
      "size_bytes": 123456,
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    },
    {
      "path": "Runtime/SharnouRbxAbi.dll",
      "size_bytes": 654321,
      "sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    }
  ]
}
```

The values in this example are illustrative only; real manifests must contain hashes and byte counts computed from the actual staged files.

## Field requirements

| Field | Requirement |
|---|---|
| `schema` | Exact string `sharnou-runtime-package-manifest/1`. Unknown versions fail closed. |
| `required_runtime_members` | Non-empty array of unique relative paths. Must include `SharnouEngine.exe`. Every required member must also be present in `files`. |
| `files` | Non-empty array of file records. Must describe every payload file in the package root exactly once. |
| `files[].path` | Relative path using `/` separators. Absolute, drive-qualified, UNC/device, traversal, empty-segment and invalid Windows paths are rejected. |
| `files[].size_bytes` | Non-negative integer equal to the actual file byte length. |
| `files[].sha256` | Exactly 64 hexadecimal characters, equal to SHA-256 of the actual file bytes. |

Paths are resolved beneath the package root. A file or intermediate directory that is a Windows reparse point or symbolic link is rejected. Path comparisons are case-insensitive on Windows, matching the target filesystem semantics.

## Manifest production

`tools/New-SharnouRuntimePackageManifest.ps1` generates this manifest from a finalized staging directory. Example:

```powershell
powershell.exe -NoProfile -File tools/New-SharnouRuntimePackageManifest.ps1 -PackageRoot Build/Package
```

The producer requires a real `SharnouEngine.exe`, enumerates every payload file below the package root, rejects reparse points and unsafe/ambiguous paths, and records byte lengths and SHA-256 values. It writes a UTF-8-no-BOM LF-only manifest and refuses to replace an existing manifest unless `-Force` is explicitly supplied. Additional critical runtime members can be named through `-RequiredRuntimeMember`; all package files are listed regardless of whether they are marked required.

The producer and size guard have separate responsibilities: the producer creates the hash manifest, while `tools/size_guard.ps1` independently reopens and re-verifies the package before computing its total size. Neither tool builds or validates the Engine executable.

## Package-size calculation

The guard sums the verified `size_bytes` values for all declared payload files. The manifest file itself is not included. The default maximum is **1 GiB = 1,073,741,824 bytes**. A total equal to the configured limit is accepted; a total greater than the limit is rejected.

The guard does not create or repair manifests, change file hashes, normalize paths into acceptance, or infer missing package contents. The packaging stage must generate a new manifest after the package files are finalized, then run the guard over that immutable staging directory.

## Explicit limitations

This manifest does not replace:
- Native compiler/build evidence for `SharnouEngine.exe`.
- PE32+ parsing, normal/delay import and loaded-module closure verification.
- Runtime DLL identity and system-component compatibility checks.
- Clean-host/offline installation and launch tests.
- Independent review of the final executable and package evidence.

A passing size guard means only that the staged package's declared membership, paths, byte counts, hashes and configured aggregate size are consistent.
