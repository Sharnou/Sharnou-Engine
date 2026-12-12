# Sharnou Engine

Sharnou Engine is the canonical custom engine for **Honour War**, a 3D HD MMORPG/ARPG.

## Permanent integration

**SharnouEngine.exe (direct developer entry point) -> local Honour War workspace**

Sharnou-IDE is an optional authoring, migration and review client; it is not required to launch the Engine or to run a completed standalone game.

- Canonical game project: honour-war
- Game repository: https://github.com/Sharnou/Honour-War
- Optional IDE client: https://github.com/Sharnou/Sharnou-IDE
- Required Engine product entry point: `SharnouEngine.exe`
- Engine ID: SharnouEngine
- Movement contract: Ragnarok Online-style click-to-move; no WASD
- Geometry source inputs: .gltf / .glb; cook to versioned Sharnou-native geometry
- 3D texture source/cook input: .ktx2 using approved KHR_texture_basisu/Basis profiles
- Cooked runtime textures: versioned Engine-native/GPU-native resources
- Raster/2D/UI visuals: .avif

SharnouEngine.exe is the required developer product entry point and owns local workspace/runtime authority. Sharnou-IDE is optional; its SPP and runtime bridge is a convenience workflow only. Local-folder operation must work offline without GitHub authorization.

## Rejected development dependencies

Honour War/SharnouEngine does not use or bootstrap Visual Studio, MSBuild, Windows SDK development installations, CMake, vcpkg, Unity, Unreal Engine, or automatic external programming-tool downloads.

No compiler, SDK, IDE, or build system is downloaded automatically.

## Engine-first product model

SharnouEngine.exe must directly open a local project and own project/workspace/runtime validation. It must not require a Sharnou-IDE session. The IDE may author SPP or request Engine operations when the user chooses that optional workflow. A completed HonourWar.exe package is a separate delivery target and must run without Engine or IDE. Direct Engine workspace and standalone player capabilities remain not yet qualified until real executable evidence exists.

## Asset source and cooked-runtime roles

- glTF/GLB are authored/interchange/bootstrap geometry and scene source inputs. Validated content is cooked into a versioned Sharnou-native geometry package; glTF/GLB are not final runtime containers.
- KTX2 is the canonical 3D texture intake/cook container. Validation, format selection/transcoding, mip/color-space policy, Engine resource creation and GPU upload are separate stages; direct KTX2 sampling is not assumed.
- AVIF is raster/2D/UI imagery only; it is not a 3D material-texture substitute.
- FBX/OBJ are conditional source/interchange inputs only after a Sharnou-owned importer is registered and independently qualified. No qualified importer is currently established; preserve them as archive/reference inputs until then.
- Source bytes remain immutable. Each cook records input/output SHA-256, adapter/compiler identity, version, settings and diagnostics. Unknown required content fails closed.

The current C++ source still classifies glTF/GLB and KTX2 as runtime assets in `AssetFormatPolicy.hpp`. That code-level drift remains NOT FIXED/NOT QUALIFIED pending a compatible Sharnou build route and exact-head tests; geometry intake #129 and KTX2 streaming #72 remain the existing gates.

## Validation sequence

1. Sharnou-IDE canonical project identity check.
2. SPP validation/compilation.
3. SharnouEngine contract validation.
4. Existing-runtime self-test.
5. Actual runtime gameplay test.
6. Real gameplay screenshot only after executable runtime evidence exists.
