# Sharnou Engine

Sharnou Engine is the canonical custom engine for **Honour War**, a 3D HD MMORPG/ARPG.

## Permanent integration

**Sharnou-IDE -> SPP -> SharnouEngine -> Honour War**

- Canonical game project: honour-war
- Game repository: https://github.com/Sharnou/Honour-War
- Authoritative IDE: https://github.com/Sharnou/Sharnou-IDE
- Engine ID: SharnouEngine
- Movement contract: Ragnarok Online-style click-to-move; no WASD
- Runtime 3D scenes: .gltf / .glb
- Runtime 3D textures: .ktx2 using KHR_texture_basisu
- Runtime 2D/raster visuals: .avif

Sharnou-IDE is the sole project-authoring and runtime-control entry point. Existing IDE/project metadata is migration input and is converted to the Sharnou-IDE SPP contract. Legacy IDEs are not runtime controllers.

## Rejected development dependencies

Honour War/SharnouEngine does not use or bootstrap Visual Studio, MSBuild, Windows SDK development installations, CMake, vcpkg, Unity, Unreal Engine, or automatic external programming-tool downloads.

No compiler, SDK, IDE, or build system is downloaded automatically.

## Runtime-first model

Sharnou-IDE validates the canonical project and engine contracts, compiles SPP authoring data to engine-consumable bytecode, then launches only an already-existing approved SharnouEngine runtime. Runtime evidence must come from the actual executable; static validation is not runtime evidence.

## Asset roles

The IDE intake boundary may accept registered source formats. Canonical runtime delivery uses glTF/GLB for 3D scene/model structure, KTX2 for GPU-facing 3D textures, and AVIF for shipped 2D/raster visuals. FBX/OBJ remain source/interchange inputs and are converted before runtime packaging.

## Validation sequence

1. Sharnou-IDE canonical project identity check.
2. SPP validation/compilation.
3. SharnouEngine contract validation.
4. Existing-runtime self-test.
5. Actual runtime gameplay test.
6. Real gameplay screenshot only after executable runtime evidence exists.


## Native Sharnou build pipeline — E0.1 bootstrap

The first executable build path is defined around a pinned Sharnou-language source file rather than the C++ prototype:

- Entry source: src/native/SharnouEngine.sharnou
- Pinned compiler source: Sharnou/Sharnou-Compiler commit a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3
- Build command on a Windows runner: .\toolchain\build-sharnou-engine.ps1
- Canonical output: Build/Runtime/SharnouEngine.exe
- Independent evidence check: .\toolchain\verify-sharnou-engine-build.ps1 -VerifyEvidence
- CI: .github/workflows/windows-build.yml

The Windows build runs the vendored Stage 7A compiler regression corpus (23 assertions), compiles the .sharnou entry point into an AMD64 PE32+ executable, independently verifies the PE structure and actual import table, then executes the generated executable under a bounded watchdog. The initial runtime probe creates a Win32 window, creates a D3D11 device (hardware preferred with WARP fallback), creates the DXGI swap chain and render-target view, and completes three clear/present frames. CI uploads the executable and machine-readable evidence only after both build and re-verification pass.

This is an executable bootstrap, not yet the complete Sharnou Engine. The pinned Stage0 frontend is PowerShell-hosted and emits native AMD64 machine code; it is not yet a self-hosted native compiler executable. The existing C++23 Engine source tree remains reference-only and is not compiled by this pipeline. No C++ frontend, geometry/mesh rendering, shader pipeline, PBR, full game loop, dedicated server, or Sharnou-IDE runtime command compatibility is claimed. The D3D11 bootstrap currently does not report whether the hardware device or WARP fallback was selected.

Build qualification is evidence-scoped. A green policy-only run is not a build, and no generated binary is promoted to a release or merged into main by this bootstrap branch.
