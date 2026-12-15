# Sharnou Runtime Package Manifest v1

The PowerShell size guard consumes a manifest outside the package directory. The manifest is a build/evidence input; it is not copied into the shipped package.

## Schema

```json
{
  "schema": "sharnou-runtime-package/1",
  "primaryExecutable": "SharnouEngine.exe",
  "members": [
    {
      "path": "SharnouEngine.exe",
      "role": "primary-executable",
      "bytes": 1048576,
      "sha256": "<64 lowercase hexadecimal characters>"
    },
    {
      "path": "Runtime/SharnouRbxAbi.dll",
      "role": "runtime-dll",
      "bytes": 65536,
      "sha256": "<64 lowercase hexadecimal characters>"
    }
  ]
}
```

## Rules

- `primaryExecutable` identifies the one primary `.exe` member.
- Every file in the package root must appear exactly once in `members`; unlisted and missing files are rejected.
- Member paths are relative to `PackageRoot`; rooted paths, drive prefixes, alternate streams, `.` or `..` segments, and reparse points are rejected.
- Supported roles are `primary-executable`, `runtime-dll` and `runtime-data`.
- `bytes` must equal the actual file length. `sha256` must equal SHA-256 of the actual file bytes.
- The package total is the sum of all verified members. The default limit is 1,073,741,824 bytes (1 GiB); a package exactly at the configured limit is accepted, and any larger package is rejected.
- The manifest and optional report remain outside `PackageRoot` so evidence files are not counted as shipped package content.
- This guard does not prove PE validity, import approval or clean-host execution. Those remain separate qualification gates.

## Invocation

```powershell
.\tools\size_guard.ps1 `
  -ManifestPath .\Build\Evidence\RuntimePackageManifest.json `
  -PackageRoot .\Build\Package `
  -ReportPath .\Build\Evidence\SizeGuardReport.json
```

No external build tools or runtime components are installed or downloaded by this validator.