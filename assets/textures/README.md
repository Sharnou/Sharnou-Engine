# Sharnou Engine Texture Policy

## 3D texture source and cook input — KTX2

KTX 2.0 (`.ktx2`) is the canonical 3D texture intake/cook container, including explicitly supported Basis Universal/KHR_texture_basisu profiles. It is not automatically a shipped/runtime GPU sampling format.

KTX2 source content may represent:
- Albedo/base color
- Normal
- Roughness/metallic
- Ambient occlusion
- Emissive
- Other GPU-facing 3D material textures

The Engine must separately qualify:
1. KTX2 container/header/level/DFD/payload validation.
2. Format/profile selection and Basis transcoding when needed.
3. Mip, color-space and semantic validation.
4. Engine resource creation.
5. GPU upload and fence completion.
6. Publication of the versioned Engine-native/GPU-native cooked texture resource.

A header parser or source classifier does not prove decode, transcode, upload, GPU residency or final rendering. Direct KTX2 sampling is not assumed.

## Raster/2D/UI imagery — AVIF

AVIF (`.avif`) is the approved shipped raster format for:
- UI images
- Menu/background artwork
- 2D icons
- 2D promotional/distribution artwork
- Other non-material raster imagery

AVIF is not a replacement for KTX2 3D material inputs, normal maps, roughness/metallic maps or other GPU-facing material data.

## Geometry and conditional model-source inputs

- glTF/GLB provide scene/geometry source and bootstrap data; production content is cooked into a versioned Sharnou-native geometry package.
- FBX/OBJ are conditional intake only through a registered, independently qualified Sharnou-owned importer. No qualified importer is currently established.
- Original source payloads remain immutable and cook receipts bind source/output hashes, adapter/version and settings.

Do not ship unconverted source containers as final runtime assets. Unsupported or unknown required payloads fail closed.
