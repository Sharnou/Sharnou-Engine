# E0.2 — Native indexed-triangle rendering and captured-frame verification

## Status

IMPLEMENTATION CANDIDATE RECORDED — WINDOWS QUALIFICATION PENDING — NOT ACCEPTED.

The implementation is confined to a feature branch. No pull request, merge, release, or promotion is authorized until all exact-head acceptance evidence is inspected.

## Implementation candidate (2026-12-06)

The current feature branch adds a D3D11 triangle-list path with three clip-space vertices, three 32-bit indices, D3DCompile-generated vertex/pixel shaders, an input layout, and an indexed draw call. It copies the swap-chain render target to a CPU-readable staging texture, maps the staging resource, and writes an RGBA8 capture with dimensions and driver-reported row pitch in its header. The independent verifier checks interior/background samples and scans the complete image for triangle coverage and bounds.

These are implementation claims only. They become qualified only after Windows exact-head build execution, actual capture inspection, independent pixel-verifier success, artifact hash review, and successful second evidence verification.

## Objective

Replace the E0.1 clear-only demonstration with the first genuine native Sharnou indexed-geometry path. The resulting Engine application must remain interactive, while a separate bounded verification executable exercises the exact same renderer path and exits predictably for CI.

## Implementation sequence

### E0.2A — D3D11 graphics contract

Define and pin Sharnou-owned interfaces for:

- Vertex and index buffer creation.
- Immutable buffer initialization.
- Vertex shader and pixel shader creation.
- Input-layout creation and binding.
- Vertex-buffer and index-buffer binding.
- Triangle-list topology.
- Indexed draw submission.
- Render-target readback.

The ABI, structure layouts, vtable offsets, calling conventions, HRESULT checks, pointer lifetimes, and cleanup behavior must be recorded and independently reviewed before implementation.

### E0.2B — Indexed triangle

Implement a deterministic test scene with three vertices and three 32-bit indices. The draw must use:

- A real D3D11 vertex buffer.
- A real D3D11 index buffer.
- A validated input layout.
- Compiled or pinned shader bytecode.
- `IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST)`.
- `DrawIndexed(3, 0, 0)`.

A clear-only frame, a GDI drawing, a CPU-generated triangle image, or a success log without the indexed draw does not satisfy this milestone.

### E0.2C — GPU render-target readback and capture

After the indexed draw and presentation:

1. Copy the render target into a D3D11 staging resource.
2. Map it for CPU readback using the documented read-only mapping mode.
3. Validate the returned row pitch and dimensions.
4. Capture the pixel bytes as a documented image file.
5. Record the exact dimensions, pixel format, row orientation, byte count, and SHA-256.

The capture must originate from the rendered D3D11 target, not from a fabricated image or a hard-coded expected pixel buffer.

### E0.2D — Independent pixel verifier

Create a verifier that does not trust the renderer's own PASS markers. It must parse the captured image and check:

- File signature, dimensions, pixel format, and exact expected payload length.
- A non-empty triangle interior region with the expected color range.
- Background samples outside the triangle with the expected clear-color range.
- A minimum count and spatial distribution of triangle-colored pixels.
- No malformed row pitch, out-of-range pixels, or truncated image.
- Recomputed SHA-256 matching the evidence manifest.

Verification tolerances and sample coordinates must be versioned and deterministic. The verifier must fail closed when the image is missing, stale, malformed, or inconsistent with the renderer's expected geometry profile.

### E0.2E — Shared renderer path and interactive application

The bounded CI verification executable and the interactive `SharnouEngine.exe` must compile from the same renderer implementation and graphics contract. Only their runtime mode may differ.

The interactive window must display the indexed triangle continuously until the user closes the window. A normal close must release the staging resource, index/vertex buffers, shaders, input layout, render target, swap chain, device context, device, and window in a safe order.

### E0.2F — Exact-head Windows qualification

Run the full build on Windows Server 2022 x64 for one exact source SHA. Collect:

- Compiler regression output.
- PE verification output and actual import-table facts.
- Bounded verification executable and interactive executable.
- Runtime output and exit code.
- Captured image.
- Independent pixel-verifier report.
- SHA-256 evidence manifest.
- A second independent evidence verification against the same exact source SHA.

All checks must pass on the same head. Any missing, stale, skipped, or inconclusive evidence means REVISE or DEFER.

## Explicit exclusions

E0.2 does not claim a general-purpose mesh renderer, camera system, materials, texture sampling, depth testing, PBR, animation, scene loading, or game rendering. Those are subsequent Engine milestones.

## Following migration sequence

Only after E0.2 has been qualified should native Sharnou subsystem migration advance:

- E0.3: platform/window/input lifecycle.
- E0.4: math and transform foundation.
- E0.5: graphics resource ownership and lifetime.
- E0.6: mesh submission and camera/depth pipeline.
- E0.7: glTF/GLB asset ingestion parity.
- E0.8: scene/runtime integration.
- E0.9: integrated native Engine execution.

Each subsystem migration must compare against the existing C++ reference behavior using independent reproducible evidence. The C++ source remains reference-only until a separately qualified native build path proves otherwise.
