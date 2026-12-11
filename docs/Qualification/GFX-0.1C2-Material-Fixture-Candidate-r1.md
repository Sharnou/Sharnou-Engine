# GFX-0.1C2 — Watercolor and Stylized-PBR Material Fixture, Candidate r1

**Status:** MATERIALIZED / LOCAL STRUCTURAL VALIDATION PASS / NOT INDEPENDENTLY ACCEPTED.  
**Related child:** #91.  
**Parent:** #77, #69.  
**Engine base inspected:** `4102ae293b1e9fa2c44e271c3f3b4f425603e924`.

## Immutable package identity

- Archive: `Sharnou-GFX-0.1C2-AuthoredMaterials-r1.zip`
- Bytes: `56349`
- SHA-256: `0affe475a4c2c6d4644d85efa784a458381e5c32f0de54f1cf2649bba8887c82`
- Editable material source: `materials/GFX_C2_Material_Source.json`, 15,853 bytes, SHA-256 `84148b613235855d3206d334ef437d87f50b582fe88baae4cfb9fb7a6a7f7f09`
- Generator SHA-256: `85d3d7525c320372dfbe67f4663f7f53879279751b97ccd47c831261a516dada`
- Structural verifier SHA-256: `58ec24916fbc7ccbb30350181378c71978cd3e021b7bfae81b472e1b99593ed0`

## Materialized contents

Six distinct material families:
- Skin / warm porcelain.
- Hair / deep chestnut.
- Cloth / pastel teal.
- Armor / soft gold.
- Stone / warm limestone.
- Foliage / painted sage.

Each family contains:
- Editable vector watercolor source SVG.
- Base-color KTX2 map.
- Tangent-space normal KTX2 map.
- Packed ORM KTX2 map.

Total: six SVG source files and 18 KTX2 maps. Every file is hash-bound in the material source manifest and the ZIP package manifest.

## Explicit texture semantics

- Resolution: 64×64 RGBA8, one mip level.
- Base color: `VK_FORMAT_R8G8B8A8_SRGB` (`vkFormat=43`), sRGB color interpretation, straight alpha.
- Normal: `VK_FORMAT_R8G8B8A8_UNORM` (`vkFormat=37`), linear tangent-space RGB, OpenGL +Y convention, alpha 1.
- ORM: `VK_FORMAT_R8G8B8A8_UNORM` (`vkFormat=37`), linear; R=AO, G=roughness, B=metallic, A=1.
- KTX2 payload is uncompressed RGBA8 (`supercompressionScheme=0`), no Basis ETC1S/UASTC encoding.
- The authored source uses explicit brush marks, washes and semantic value ranges; it does not use random/noise texture generation or stock/watermarked image assets.

## Structural validation executed locally

The package verifier reported:
- ZIP path safety/CRC and package manifest hash closure: PASS.
- All 18 KTX2 container headers and 64×64 level ranges: PASS.
- DFD descriptor bounds and RGBA8 sample/channel declarations: PASS.
- sRGB/linear transfer declarations agree with vkFormat assignments: PASS.
- Six source SVG files parse as XML: PASS.
- Every file matches its source manifest byte count and SHA-256: PASS.

This was a local structural verification of the admitted uncompressed RGBA8 KTX2 profile. It is not a third-party Khronos validator, Basis transcoder test, adapter format-support test, GPU upload test or independent external reviewer acceptance.

## Explicit limits

- 64×64 maps are small qualification fixtures, not final production character/environment textures.
- Only one mip level is present; mip-chain generation/validation is deferred to the asset cooker.
- The KTX2 data is not Basis-compressed and does not qualify `KHR_texture_basisu` decoding/transcoding.
- No KTX2-to-DXGI format mapping, adapter support, AVIF decoding, GPU upload/residency, streaming, renderer shading or visual image-quality pass is claimed.
- Full KTX2 parsing/transcoding and asynchronous GPU asset streaming remain under #72.
- The source does not prove that the Engine's current material runtime can consume these files.

## Disposition

**#91:** remain OPEN / NOT ACCEPTED pending reviewer inspection of the 18 maps, SVG source, licensing/authorship/provenance, color-space/channel correctness, resolution and independent KTX2 replay. The package hash is integrity evidence only.
