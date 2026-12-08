# DG-0.2C.1-REA.2 — Static PE and Dependency Characterization

**Disposition: ACCEPT — BOUNDED STATIC CHARACTERIZATION OF REA-SPEC-0001.**

This package uses the exact bytes read on the Windows runner during the previously qualified DG-0.1 capture. The runner read the DLL from its actual System32 path, hashed it before and after parsing, parsed those bytes, and ran a separate verifier. The raw DLL was not copied into the downloaded artifact; the hash and source artifact bind the specimen. Therefore a user-uploaded DLL is not required to proceed, provided the exact historical evidence is accepted as the specimen source.

## Specimen

- Identifier: `REA-SPEC-0001`
- Module: `D3DCompiler_47.dll`
- Path at capture: `C:\Windows\SYSTEM32\D3DCOMPILER_47.dll`
- SHA-256: `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`
- Size: 4,575,232 bytes
- Version: `10.0.20348.5773 (WinBuild.160101.0800)`
- PE machine/magic: `0x8664` / `0x020B`
- Capture run: [47821218401](https://github.com/Sharnou/Sharnou-Engine/actions/runs/47821218401)
- Artifact ID: `16060880059`; artifact SHA-256: `17e40bc56e641b09144fba126128801ef5e1a4cfc1575af077f43fbbbe3ab81b`
- Runner: Windows Server 2022 Datacenter build 20348, UBR 5870, AMD64

The parser's `hashBefore` and `hashAfter` are both `e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7`. The source artifact ZIP passes CRC validation and matches the GitHub artifact digest.

## PE layout

- COFF machine `0x8664`; optional-header `PE32+` (`0x020B`).
- 6 sections: `.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc`.
- Image base `0x180000000`; entry point RVA `0x26D450`; image size 4,612,096 bytes.
- Exception/unwind directory: RVA `0x43E000`, size 121,512; corresponding `.pdata` section present.
- Base relocation directory present; resource inventory has 3 directories and 1 data entry.
- TLS directory absent; CLR directory absent; target delay-import directory absent.
- Embedded PE certificate directory absent. `Get-AuthenticodeSignature` reports **Valid / Catalog**, with Microsoft signer thumbprint `667BBA1E1F478221AA65DE4F75187A751B03A453`. Absence of an embedded certificate was not misclassified as an unsigned file.

## Exports

The export directory contains 29 named exports and 29 function slots. No forwarded export was observed. The six requested APIs all exist, including `D3DCompile` at ordinal 3 (RVA `0xE8D50`).

The full 29-name export map and RVAs are preserved in `DG-0.2C.1-REA.2-StaticPE.json` in the attached evidence package. The specimen's export map does not include `DllRegisterServer`, `DllUnregisterServer`, `DllGetClassObject`, or `DllCanUnloadNow`; no manual DLL registration is indicated by this static evidence.

## Imports and dependencies

- 31 normal import descriptors, 212 named/ordinal import thunks.
- Zero delay-import descriptors in this DLL.
- 31 direct dependency edges; all 31 were resolved to loaded modules/API-set hosts in the capture environment. Direct edge resolution: 29 API-set mappings and 2 physical-module imports.
- Transitive graph: 28 nodes / 1,528 edges. All 1,419 resolved edges are accounted for; 0 unresolved static/forwarder edges.
- Delay-only transitive dependencies: 299 edges; 190 resolved and 109 unresolved/not-loaded. 20 unresolved API-set host edges across 15 unique contracts.

The unresolved delay-only edges remain explicit. **This package does not claim full transitive dependency closure.** Windows system DLL dependencies remain valid dependencies and are not required to be removed from a Sharnou-owned implementation.

## Independent verification

The source primary/secondary verifiers report PASS. The independent report confirms 12/12 PE field checks, 28/28 dependency-node files rehashed, zero unresolved static/forwarder edges, 14/14 evidence-manifest entries verified, and 26/26 parser positive/negative fixtures. This package reran cross-checks over both the primary and independent JSON results; 18/18 derived checks passed.

## Technical meaning for the Sharnou consumer

The captured bootstrap executable's normal import of `D3DCOMPILER_47.dll!D3DCompile` is consistent with the source-level chain: `d3dcompiler.h` provides compile-time declarations; `d3dcompiler.lib` supplies the link-time import-library mapping; the PE import table names `D3DCOMPILER_47.dll` and `D3DCompile`; Windows loads the module and resolves the export. The C++ source's own final executable still requires its own exact import-table proof.

## Boundaries and unresolved items

1. This is static PE/dependency characterization, not ABI or data-structure reconstruction. C.1-REA.3 remains separate.
2. No export function was called by this static-analysis package; no COM activation or `regsvr32` operation was performed.
3. The raw DLL file is not in the downloadable artifact; it was read on the runner and bound by stable before/after SHA-256. A fresh independent replay on a future runner must reacquire a DLL with the same hash or create a new specimen.
4. The complete C++ Engine executable import identity remains DEFERRED. The prior user-reported local executable hash is not present as bytes in the evidence bundle.
5. Behavioral equivalence and a Sharnou replacement are not qualified by this package.
