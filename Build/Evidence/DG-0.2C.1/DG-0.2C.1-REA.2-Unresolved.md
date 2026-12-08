# DG-0.2C.1-REA.2 — Unresolved and scoped findings

## U-REA2-001 — Raw DLL distribution in artifact
**BOUNDED / NOT A BLOCKER FOR THIS HISTORICAL SPECIMEN ANALYSIS.** The raw DLL was read into a byte array on the Windows runner by the DG-0.1 parser, SHA-256 was taken before and after parsing, and the values matched the bound specimen digest. The raw DLL file itself is not included in the downloaded artifact. A future replay must reacquire bytes and require exact SHA-256 equality.

## U-REA2-002 — Full C++ Engine executable import table
**DEFER.** The exact CI bootstrap binary is confirmed to import `D3DCOMPILER_47.dll!D3DCompile`. The complete C++ Engine executable was not built by that pipeline. The previously user-reported local candidate SHA-256 `FBFC8B689D80FAF3D807DE195C1E3F4FFBFDB33CF907FCEAC590941F723C7E2A` is not available as bytes in the inspected GitHub artifact. Do not conflate the two executable identities.

## U-REA2-003 — Transitive delay-only dependency closure
**PARTIALLY RESOLVED; DO NOT CLAIM COMPLETE.** The captured static/forwarder dependency closure has zero unresolved edges. For delay-only edges in transitive dependencies, 109 of 299 were not loaded/resolved and 20 API-set host mappings across 15 contracts remain unresolved in this capture. These edges remain explicitly classified.

## U-REA2-004 — ABI and structure contracts
**NOT IN THIS PACKAGE.** PE exports and ordinals do not reveal complete callable signatures, ownership rules, pointer lifetimes, `ID3DBlob` behavior, or all structure layouts. Proceed only in C.1-REA.3 using authoritative header declarations and evidence.

## U-REA2-005 — Behavior equivalence
**NOT IN THIS PACKAGE.** No D3DCompiler exports were called by the static analysis. Behavioral characterization remains C.1-REA.4.

## Settled static facts
- `REA-SPEC-0001` has PE32+ AMD64 identity and 29 named export slots.
- `D3DCompile` is exported at ordinal 3.
- The target has 31 normal import descriptors and no delay-import descriptor.
- All 31 direct dependency edges were resolved in the captured environment.
- No forwarded exports were recorded.
- Catalog signature verification was Valid; no embedded certificate directory is present.
- There is no evidence that manual DLL registration is required.
- Windows APIs and system DLL dependencies are explicitly allowed to remain in a Sharnou-owned replacement.
