# DG-0.2B.1 — Windows AMD64 Primitive Types and Data Layout

**Status:** READY FOR EXECUTION — SPECIFICATION ONLY.  
**Predecessor:** DG-0.2A ACCEPTED — BOUNDED SCOPE.  
**Active target:** DG-0.2B.1 only.  
**Execution tracker:** [GitHub issue #6 — DG-0.2B.1](https://github.com/Sharnou/Sharnou-Engine/issues/6).  
**Parent gate:** [GitHub issue #5 — DG-0.2B](https://github.com/Sharnou/Sharnou-Engine/issues/5).

## 1. Objective

Pin the exact Microsoft Windows SDK declarations and source-backed AMD64/LLP64 representation rules for the primitive types and concrete layouts consumed by the six DG-0.2A D3DCompiler declarations. Build a reproducible machine-readable type/layout contract and independently verify the calculations without compiling or invoking target code.

This is declaration and static-layout qualification only. It does not create Sharnou API wrappers or prove runtime interoperability.

## 2. Predecessor evidence

DG-0.2A was accepted for bounded declaration/source scope at exact source SHA `83deaafdc75b5c65cd34626cf17db55e865050d1`, Windows Server 2022 AMD64 run #23 / ID `47837342802`, artifact ID `16065459632`, artifact ZIP SHA-256 `189c528cd8e867823d533db9bf4caaa771f65702c880485302be3272de19a68e`. Its independent verifier reported 128/128 checks PASS and zero failures.

DG-0.2A pinned the six API prototypes, key supporting COM and D3D declarations, the reflection IID, enum/flag definitions and the bounded D3DGetBlobPart / D3D_INCLUDE_TYPE contracts. It did not qualify type layouts or the Windows AMD64 calling convention.

## 3. Source acquisition

Use only Windows SDK headers already installed on the immutable `windows-2022` hosted runner. Discover the exact SDK include version and the source locations; preserve raw bytes, original relative paths, byte lengths, SHA-256, SDK product registration and runner image identity.

Required header families, subject to exact-path and dependency inspection:

| Header family | Reason |
|---|---|
| `basetsd.h` | Pointer-precision and fixed-width aliases |
| `minwindef.h`, `windef.h` | Windows scalar and pointer typedef chain |
| `winnt.h`, `winerror.h` | Base integer, HRESULT and OS type declarations |
| `guiddef.h` | GUID / IID / REFIID representation |
| `rpcndr.h`, `wtypesbase.h` | RPC/COM primitive dependencies, where used by the exact declarations |
| `sal.h`, `specstrings.h` | Source annotation definitions only where needed to interpret declarations |
| Existing DG-0.2A headers | `d3dcompiler.h`, `d3dcommon.h`, `d3d11shader.h`, COM and D3D10 alias headers |

The list is a minimum discovery set, not permission to assume a file exists at a particular path. Every extra header used by the analysis must also be captured and hashed. No SDK package download, installation, repair or SDK tool invocation is permitted.

## 4. Type inventory

The extracted type graph must retain typedef chains and signedness. At minimum resolve:

| Family | Required names |
|---|---|
| Fundamental Windows scalars | `CHAR`, `BYTE`, `WORD`, `SHORT`, `USHORT`, `INT`, `UINT`, `LONG`, `ULONG`, `DWORD`, `BOOL`, `HRESULT` |
| Fixed-width | `INT8/16/32/64`, `UINT8/16/32/64` |
| Pointer precision | `SIZE_T`, `SSIZE_T`, `INT_PTR`, `UINT_PTR`, `LONG_PTR`, `ULONG_PTR`, `DWORD_PTR` |
| Pointer forms | `LPCSTR`, `LPCVOID`, `LPVOID`, interface pointers, pointer-to-pointer outputs, and C/C++ `REFIID` source forms |
| Concrete structures | `GUID`, `D3D_SHADER_MACRO` |
| Enums in the six-function surface | `D3D_BLOB_PART`, `D3D_INCLUDE_TYPE`; document `D3DCOMPILER_STRIP_FLAGS` constants but preserve that D3DStripShader's declared parameter is `UINT` |

Record each typedef as a source graph: declared alias, immediate target type, resolved target type, conditional compilation guard, architecture condition, width, signedness, alignment and any unresolved dependency. Do not flatten away the original typedef spelling.

## 5. Layout rules and derivation

The target is the Windows AMD64 LLP64 data model. Microsoft documents that 64-bit Windows widens pointers and pointer-precision types while the ordinary integer and long types remain 32 bits. Microsoft x64 documentation describes scalar storage, enum representation, aggregate layout, natural alignment and structure alignment. The evidence package must capture the exact reviewed rule text/URLs and the source/header version used.

Derive layouts from declaration order and field types. For each member, record:
- field declaration and resolved type;
- field size and natural alignment;
- computed byte offset;
- any internal padding before the field;
- final structure alignment and tail padding;
- total size and calculation trace.

Inspect target headers for `#pragma pack`, explicit alignment attributes and included directives that can affect each declaration. Record the active pack state at each target declaration; never assume it from a generic compiler default. The SDK's target layout is governed by Microsoft's documented x64 platform rules, not by a third-party compiler.

### 5.1 Required layouts

**GUID**
- Preserve the exact source field order and scalar field typedefs for Data1, Data2, Data3 and Data4.
- Derive each field offset, width and array element count, then total size and alignment.

**D3D_SHADER_MACRO**
- Preserve exact source declaration for Name and Definition.
- Derive each pointer field width/alignment, field offsets, overall structure alignment and total size.

**Enums**
- Reconcile the Windows x64 enum representation rule against the exact declarations.
- Record every enum member and explicit/implicit numeric value.
- For D3D_INCLUDE_TYPE retain DG-0.2A's source-pinned contract: LOCAL=0, SYSTEM=1; D3D10_LOCAL and D3D10_SYSTEM are aliases to those same values. FORCE_DWORD is not a legal IncludeType to pass.
- D3DCOMPILER_STRIP_FLAGS enumerates named bits, but D3DStripShader's prototype parameter is UINT. Do not type-substitute the parameter.

**Pointer/interface forms**
- Resolve pointer width, pointer alignment, pointer-to-pointer representation and C/C++ REFIID declaration form without dispatching or dereferencing any interface.

## 6. Independent verification

The verifier must be a separate Sharnou-owned PowerShell script, not a function reused from the capture script. It must:
1. Re-hash every copied source header and compare exact byte length and SHA-256 to the source provenance manifest.
2. Confirm every extracted type/declaration block occurs verbatim at the recorded source span.
3. Recalculate scalar sizes, alignments, structure offsets, internal padding, tail padding and total sizes from the recorded rule set.
4. Verify enum member assignments and typedef alias equality, including the D3D10 IncludeType aliases.
5. Compare source graph resolution for every typedef to its final resolved type.
6. Reject an unsupported conditional compilation branch or unexplained pack/alignment directive rather than assuming it away.
7. Emit PASS only when the full B.1 acceptance surface is complete; otherwise emit FAIL with a per-check reason. A successful script exit or a capture-only run is not milestone acceptance.

No compiler, linker, MSVC, Clang, MinGW, CMake, MSBuild, C++ shim, Wine or runtime probe may be used to manufacture `sizeof` or `offsetof` results.

## 7. Required evidence outputs

Under `Build/Evidence/DG-0.2B.1/`:

- `DG-0.2B.1-TypeDefinitions.json`
- `DG-0.2B.1-LayoutCalculations.json`
- `DG-0.2B.1-SourceProvenance.json`
- `DG-0.2B.1-DeclarationDiff.md`
- `DG-0.2B.1-Unresolved.md`
- `DG-0.2B.1-IndependentVerification.json`
- `DG-0.2B.1-Hashes.txt`
- `DG-0.2B.1-Run.log`
- Raw Microsoft source headers under `Headers/<SDK-version>/`, preserving source relative paths.

Every evidence object must include schema version, source SHA, runner image identity and relevant hashes. No document-only milestone claim may be promoted as an implementation result.

## 8. Acceptance criteria

B.1 is ACCEPT only when all the following hold on one exact source SHA:

1. Every target typedef, alias, structure field, enum and pointer form is tied to pinned Microsoft-origin header bytes and exact source spans.
2. Microsoft SDK product identity and runner-image provenance are evidenced, with no SDK installation or mutation.
3. Every required primitive's width, signedness and alignment is supported by source declarations and the pinned Microsoft AMD64/LLP64 data-model rules.
4. GUID and D3D_SHADER_MACRO layouts have fully derived member offsets, member sizes, overall alignment, internal/tail padding and total size.
5. Enum representation/values are source- and rule-backed; D3D_INCLUDE_TYPE's D3D10 names remain aliases of LOCAL=0 / SYSTEM=1.
6. Relevant packing/alignment directives are traced through the include/declaration scope; no default is guessed.
7. The independent verifier reproduces all source hashes, extraction spans and layout arithmetic with zero failures.
8. The evidence ZIP is inspected and SHA-256 matches the artifact digest.
9. No unresolved type/layout item remains inside the bounded B.1 scope. Unsupported types or conditional branches are explicitly excluded.

Outcomes are ACCEPT / REVISE / DEFER / EXCLUDE. Unknown, incomplete or stale evidence is not ACCEPT.

## 9. Explicit non-claims and next gate

B.1 does not qualify function argument registers, shadow space, stack argument offsets or register preservation; those belong exclusively to DG-0.2B.2. It does not qualify COM vtable order (B.4/B.5), callback execution (B.6), operating-system compatibility (DG-0.2C), redistribution (DG-0.2D), loader safety (DG-0.2E), aggregate DG-0.2 acceptance (DG-0.2F), or runtime functionality.

No D3DCompiler function, COM method or include callback is invoked. No Engine runtime source, import table or executable is changed.

**Only after independent B.1 ACCEPT:** advance to DG-0.2B.2 — Windows x64 call-frame mapping for the six source-pinned prototypes.

## 10. First-party Microsoft references

- Abstract Data Models / LLP64: https://learn.microsoft.com/en-us/windows/win32/winprog64/abstract-data-models
- x64 software conventions / scalar types and aggregate layout: https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions
- Storage and alignment of structures: https://learn.microsoft.com/en-us/cpp/c-language/storage-and-alignment-of-structures
- Structure member alignment and packing: https://learn.microsoft.com/en-us/cpp/build/reference/zp-struct-member-alignment
- Windows pointer-precision types: https://learn.microsoft.com/en-us/windows/win32/learnwin32/windows-coding-conventions
