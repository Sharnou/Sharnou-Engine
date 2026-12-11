# GFX-0.1C1 — Deterministic Geometry Fixture, Candidate r1

**Status:** MATERIALIZED / LOCAL STRUCTURAL VALIDATION PASS / NOT INDEPENDENTLY ACCEPTED.  
**Related child:** #90.  
**Parent:** #77, #69.  
**Engine base inspected:** `4102ae293b1e9fa2c44e271c3f3b4f425603e924`.

## Immutable package identity

- Archive: `Sharnou-GFX-0.1C1-AuthoredGeometry-r1.zip`
- Bytes: `67620`
- SHA-256: `960175616897719e66a65039ba4e1eb1fa61243307cdf9bcf8f3929034a0ef07`
- GLB: `geometry/HonourWar_VisualFixture_C1.glb`, 289,224 bytes, SHA-256 `8298efca4423bfd6af8d2f6ac859d18bae50ae05a384dba98142d7ea692b5acb`
- Editable geometry source: `geometry/HonourWar_VisualFixture_C1.source.json`, 18,267 bytes, SHA-256 `2460a6010a362e8a61e118637078c1c698c33667cc10bc4b9d837f49d67c5922`
- Inner asset manifest: SHA-256 `9680defab54b13e6314d840f016ad9fb9d70599cf97d0e3b43bdf107be738da3`
- Generator SHA-256: `85d3d7525c320372dfbe67f4663f7f53879279751b97ccd47c831261a516dada`
- Structural verifier SHA-256: `58ec24916fbc7ccbb30350181378c71978cd3e021b7bfae81b472e1b99593ed0`

## Materialized contents

- 43 named mesh objects.
- 4,955 vertices and 22,716 uint32 triangle indices.
- 46 scene nodes, 43 meshes, 7 material classes, 172 accessors and 172 buffer views.
- Character fixture has semi-chibi proportions and separately identifiable skin, hair, cloth and gold armour regions, plus sword geometry.
- Environment includes ground, stone plinth/arch/pillars/steps and near/far foliage elements.
- Includes opaque and transparent reference surfaces.
- Fixed camera and warm-sun reference parameters are captured in the source JSON.
- Object dimensions, transforms, material assignment and primitive generation parameters are preserved in editable JSON.

## Structural validation executed locally

The independent structural verifier reported:
- ZIP safety/CRC/manifest/hash closure: PASS.
- GLB header/chunk structure: PASS.
- Node/mesh/material/accessor/bufferView reference bounds: PASS.
- Mesh index-locality and index bounds: PASS.
- All 43 mesh geometries and all index references are within their declared per-mesh vertex ranges.

A defect was found in the first geometry export: per-mesh index streams used global vertex indices. The generator was corrected to subtract each mesh's own vertex start before export. A second defect in the initial GLB JSON padding was corrected to use legal JSON whitespace padding rather than NUL bytes. The r1 package was built and validated after these corrections.

A separate `trimesh` load was also used to check that the GLB's 43 geometry objects parse and that face indices are bounded. This is an additional local parser cross-check, not an independent external reviewer acceptance.

## Explicit limits

- This is a static deterministic visual test fixture, not a production player character asset.
- No skeleton, skin weights, rig, animation clips or combat motion are included.
- C1 does not bind C2 textures; it contains seven material classes and explicit material factors only.
- The GLB declares `KHR_lights_punctual` as required for its reference light. An Engine importer must explicitly support that extension or reject/defer it; do not silently ignore the required extension.
- Transparent material correctness and render sorting are not qualified.
- The existence of a valid GLB does not qualify the Engine's bootstrap parser, production glTF/GLB implementation (#129), KTX2/AVIF pipeline (#72), renderer or GPU upload path.

## Disposition

**#90:** remain OPEN / NOT ACCEPTED pending reviewer inspection of the actual archive, source/provenance, fixture quality, independent parser replay and any required geometry revisions. The package hash is integrity evidence only.
