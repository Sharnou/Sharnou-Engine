# glTF Gzip Transport Helper

`tools/sharnou-gltf-pack.ps1` is a bounded convenience utility for transporting authored `.gltf` text through gzip. It writes `.gltfz` during compression and restores `.gltf` during decompression.

**`.gltfz` is not an approved Sharnou native or runtime asset format.** It is not listed as a shipping scene, model, texture or project format in `Docs/FileFormats.md`. The Engine runtime asset path must continue to use the separately governed `.gltf`/`.glb`, `.ktx2` and `.avif` roles.

## Safety behavior

- The helper defaults to a 1 GiB uncompressed input/output ceiling. Callers may select a smaller or larger positive `-MaximumOutputBytes` value for a controlled transport job.
- Compression rejects an input `.gltf` whose byte length exceeds the configured ceiling.
- Decompression counts output bytes as they are written and aborts before writing a chunk that would exceed the ceiling.
- Output is written to a temporary file in the destination directory. It is published only after the stream has completed successfully.
- Existing output is not overwritten unless `-Force` is supplied.
- Failed operations remove their temporary output and preserve the original input.
- The helper does not parse or validate glTF JSON, resolve external buffers/images, enforce project-root path policy, verify asset SHA-256 values, create a runtime package manifest, or cook production geometry.

## Usage

Run these commands from the repository root in Windows PowerShell 5.1:

```powershell
# Compress an authored glTF text file into a transport-only .gltfz file.
powershell.exe -NoProfile -File tools/sharnou-gltf-pack.ps1 -Mode compress -Path Assets/World/scene.gltf

# Restore the source file with a 256 MiB decompression ceiling.
powershell.exe -NoProfile -File tools/sharnou-gltf-pack.ps1 -Mode decompress -Path Assets/World/scene.gltfz -MaximumOutputBytes 256MB

# Replace an existing transport output explicitly.
powershell.exe -NoProfile -File tools/sharnou-gltf-pack.ps1 -Mode compress -Path Assets/World/scene.gltf -Force
```

Use the native asset intake and cooker gates for production runtime packages. In particular, GFX-0.3A (#129) governs glTF/GLB scene intake, and GFX-0.4 (#72) governs KTX2/AVIF processing and asset-to-GPU streaming. A successful gzip operation is not evidence that a scene is valid or runtime-ready.
