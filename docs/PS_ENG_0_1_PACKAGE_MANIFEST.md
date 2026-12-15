# Sharnou Runtime Package Manifest v1

The runtime package manifest producer and size guard use one versioned contract. The manifest is a build/evidence input stored outside the package directory; it is not copied into the shipped package.

## Generation

Create the manifest from the actual candidate package directory:

~~~powershell
.\tools\new-runtime-package-manifest.ps1 -PackageRoot .\Build\Package -OutputPath .\Build\Evidence\RuntimePackageManifest.json -PrimaryExecutable SharnouEngine.exe
~~~

The producer hashes every file, records its exact byte length, assigns the primary-executable/runtime-dll/runtime-data role, and rejects missing primary executables, extra executable files, package reparse points, empty packages, manifest destinations inside the package root, and transport-only .gltfz files. Existing manifest files are replaced atomically using a same-directory temporary file and a cleanup-verified backup.

## Schema

~~~json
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
~~~

## Rules

- primaryExecutable identifies the one primary .exe member.
- Every file in the package root must appear exactly once in members; unlisted and missing files are rejected.
- Member paths are relative to PackageRoot; rooted paths, drive prefixes, alternate streams, dot or dot-dot segments, and reparse points are rejected.
- Supported roles are primary-executable, runtime-dll and runtime-data.
- bytes must equal the actual file length. sha256 must equal SHA-256 of the actual file bytes.
- The package total is the sum of all verified members. The default limit is 1,073,741,824 bytes (1 GiB); a package exactly at the configured limit is accepted, and any larger package is rejected.
- The manifest and optional report remain outside PackageRoot so evidence files are not counted as package content.
- The producer records candidate bytes; the guard independently rechecks the manifest schema, primary executable, closed file set, byte counts and hashes before calculating the total.
- The producer and guard both reject .gltfz. It is a bounded gzip transport/cache intermediate only, not an approved runtime asset or a member of the Sharnou runtime package.
- This guard does not prove PE validity, import approval or clean-host execution. Those remain separate qualification gates.

## Verification

~~~powershell
.\tools\size_guard.ps1 -ManifestPath .\Build\Evidence\RuntimePackageManifest.json -PackageRoot .\Build\Package -ReportPath .\Build\Evidence\SizeGuardReport.json
~~~

## glTF transport utility

The gzip helper remains explicitly transport-only. It performs bounded byte-preserving compression/decompression, validates the GZIP header and uncompressed-size (ISIZE) trailer on decompression, uses temporary files and atomic replacement, and requires -Force to overwrite an existing output. Its machine report explicitly states that GZIP CRC32 is not independently verified; the helper is not an integrity authority. It does not validate glTF semantics, parse the scene, or cook a production runtime asset. A package manifest SHA-256 remains the separate byte-integrity check for packaged files.

~~~powershell
.\tools\sharnou-gltf-pack.ps1 -Mode compress -Path .\Assets\Source\scene.gltf
.\tools\sharnou-gltf-pack.ps1 -Mode decompress -Path .\Assets\Source\scene.gltfz -MaxExpandedBytes 536870912
~~~

The .gltfz intermediate must remain outside the runtime package. Production glTF/GLB intake and KTX2/AVIF asset processing remain separate Engine gates.

No external build tools or runtime components are installed or downloaded by these utilities.
