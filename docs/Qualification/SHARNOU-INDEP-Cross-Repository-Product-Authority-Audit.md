# SHARNOU-INDEP — Cross-Repository Product Authority and Implementation-Truth Audit

**Disposition:** STATIC SOURCE/DOCUMENT AUDIT COMPLETE AS A REVIEW CANDIDATE; no product capability accepted.  
**Related gate:** #119 SHARNOU-BASELINE-TRUTH-0.  
**Engine pin:** `Sharnou/Sharnou-Engine` main `4102ae293b1e9fa2c44e271c3f3b4f425603e924`.  
**IDE pin:** `Sharnou/Sharnou-IDE` main `ae596680806e7534feddd0889150874fb32fee49`.  
**Game pin:** `Sharnou/Honour-War` main `6608c5607e187f05b39b198eeb595c2e89af595b`.  
**Compiler pin relevant to the native build path:** `Sharnou/Sharnou-Compiler` `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`.

## 1. Executive result

The repositories are not yet consistent with the user-facing direct-Engine and fully standalone-game target in #94. This audit identifies a documentation/contract contradiction and a source-level implementation gap. It does not change product source and does not certify an executable.

Three separate concepts must remain distinct:

1. **Engine authoring surface:** SharnouEngine.exe should provide its own startup/project-selection, local-folder, workspace, REA and creator-workbench paths.
2. **Optional IDE authoring client:** Sharnou-IDE can remain a rich optional authoring, migration and review client. It can launch the Engine for convenience but cannot be a required parent process/runtime controller.
3. **Player/game runtime:** a completed `GameName.exe` package must launch on its own without SharnouEngine.exe or Sharnou-IDE. The Engine can remain an optional development/debugging tool.

Current README/integration language still elevates the IDE to an exclusive authoring/runtime-controller role. Current Engine `wWinMain` code does not implement the required local project browser/workbench: it selects the first `.gltf` file in a hard-coded generated-assets directory if present, then initializes the runtime. It does not parse a local project path or the project/IDE integration contract in this entry point.

## 2. Exact source/document findings

### 2.1 Sharnou Engine

- `README.md` blob `3aef1aea4e70cdba6e0b513e32a2c3999911727f` states the permanent stack as `Sharnou-IDE -> SPP -> SharnouEngine -> Honour War` and says IDE is the sole project-authoring/runtime-control entry point.
- `SHARNOU_IDE_INTEGRATION.json` blob `ccf881f1e76621372a9bb6d2e904308fc2b68f6e` uses schema `sharnou-engine-project/2`, `canonical_ide.authority = "exclusive"` and `runtime.control = "Sharnou-IDE"`.
- `src/SharnouEngine.cpp` blob `41eed35c2f676d9e65d2b7184718728264ea1243`:
  - `wWinMain` begins at line 369 and uses `GetCommandLineW` substring checks for `--self-test`, `--runtime-test=` and `--generate`.
  - Normal startup searches `assets/3d/generated` for the first `.gltf` and passes that path to `Engine::init` (lines 401–413).
  - This exact entry point has no local project-folder selector, project manifest reader, `--project` path contract or creator-workbench startup branch.
  - The source-level existence of a D3D11 renderer does not prove product build/runtime capability because #76 remains blocked by the C++/Sharnou compiler CLI mismatch.
- `toolchain/build-sharnou-engine.ps1` blob `506b9595b817e90e5ba48b12d05fcd3d90451547` and `toolchain/sharnou-toolchain.contract.json` blob `2fff6bb8420991a87e7a0797580d362df9b3c2d7` must be reconciled to the actual pinned compiler contract in #83/#88/#89. This audit does not change that gate.

### 2.2 Sharnou IDE

- IDE README states “authoritative and exclusive development controller” and presents `Sharnou IDE -> SPP -> SharnouEngine -> Honour War runtime`.
- `project/honour-war.sharnou.integration.json` blob `be32397b004542a35e439ce20e68024c9033a16d` says IDE role `exclusive-authoring-and-runtime-controller`.
- `src/SharnouIDE.ps1` blob `a56104e0b8812b94babdcd9a0d6193a443c3cb9b` reads project/integration JSON and validates canonical project/IDE/Engine IDs, asset format policy and forbidden external dependencies. It does not inspect an authority-role string in `Validate-Contract`; therefore the contradictory role is presently documentary metadata rather than an observed enforcement check in this script.
- `src/EngineBridge.ps1` blob `f9c3df4e4b45bbf29e209f1941d9764d2e22f2cf` looks up Engine runtime candidates in the project manifest, requires an existing `SharnouEngine.exe`, sets IDE session environment values and invokes runtime diagnostics/run. This is valid as an IDE convenience bridge; it is not proof that the Engine itself requires or supports an IDE-independent authoring workflow.
- The IDE native-compiler bridge compiles `.sharnou` through a local PowerShell Stage0 bootstrap. The README explicitly distinguishes it from SPP compilation and says it does not compile the Engine C++ source. It is not a substitute for #83/#88/#89.

### 2.3 Honour War

- Honour War README says the project is developed/run “exclusively” through `Sharnou-IDE -> SharnouEngine` and calls the IDE the only authoring/controller IDE.
- `Tools/SharnouIDE/sharnou-ide-engine.integration.json` blob `ad8d5fb288676eb3d4bf352c69f08ab39bd42406` schema `sharnou-ide-engine-integration/3` repeats the exclusive-authoring/runtime-controller role.
- `Tools/SharnouIDE/honour-war.spp.json` blob `e6f34b36c552c08108f36343a177c6004f970e47` has `ide.mode = "authoritative-and-exclusive"` and Engine `mode = "exclusive-runtime"`.
- `Tools/SharnouIDE/Complete-Runtime.ps1` blob `1eaa37cb6c11e0125107183a40793d50859de036` calls SPP compilation, Python-based registry/cache/runtime-plan steps and then `Build-StandaloneRuntime.ps1`. This is an IDE/tooling orchestration path, not evidence of a shipped standalone `HonourWar.exe`.
- `Tools/SharnouIDE/Build-StandaloneRuntime.ps1` blob `5eb1265086a35a67b17fe3b2186c907008e90ae4` delegates to the Engine's current C++ build script and validates only PE/x64 identity before invoking self-test/runtime-test. The actual build remains subject to #83/#88/#89/#76.

### 2.4 Canonical asset formats

The current Engine, IDE and Honour War integration files agree on the intended 3D/2D roles:
- glTF/GLB: 3D scene/model container.
- KTX2: 3D textures with `KHR_texture_basisu`.
- AVIF: shipped 2D/raster visuals.
- FBX/OBJ: source/interchange only.

Do not rewrite the canonical mirrored `Docs/FileFormats.md` in only one repository. Any eventual change to that shared governance contract must update and byte-compare all four governed repositories. The Engine's current `RuntimeStack.hpp` material helper contains an AVIF-only 3D albedo restriction which appears inconsistent with the accepted Engine/IDE/Honour War KTX2 role; that code path needs a separately pinned implementation correction and tests, not a doc-only exception.

## 3. Status classification

| Capability/claim | Audit status | Reason |
|---|---|---|
| IDE can author/compile existing SPP project files | SOURCE PRESENT; runtime/build qualification separate | IDE PowerShell compiler and bridge paths exist |
| IDE native .sharnou compiler bridge | SOURCE PRESENT; compiler feature-limited | Separate from SPP and not an Engine C++ route |
| Engine direct startup | SOURCE PRESENT; product UX NOT IMPLEMENTED/NOT SHOWN | Current entry initializes game/runtime; no local project browser/workbench in pinned entry |
| Engine local folder intake/workspace | SPECIFIED ONLY / no implementation found in inspected entry | #101 |
| Engine-integrated creator workbench | SPECIFIED ONLY / no UI evidence found in inspected entry | #118 |
| Engine-owned REA UI | SPECIFIED ONLY | #97–#100 and #118 |
| Standalone GameName.exe independent of Engine/IDE | SPECIFIED ONLY / not qualified | #115 |
| Dedicated MMO server deployment | SOURCE PROTOTYPE ONLY | #120–#127; current `src/server` is not a networked production service |
| Production glTF/GLB parser | BOOTSTRAP SOURCE ONLY | #69 and #129 |
| KTX2/Basis transcode and GPU residency | NOT QUALIFIED | #72 |
| Product Engine build/import closure | BLOCKED | #83/#88/#89/#76 |

## 4. Contract resolution proposal

The source-of-truth wording should state:

- **SharnouEngine.exe owns the required direct-launch developer experience.** It starts its own project/workbench shell and can open an authorized local PC folder without GitHub or IDE credentials.
- **Sharnou-IDE is optional.** It remains a Sharnou-owned rich authoring/review client and may hand off SPP or launch the Engine; it is never required to remain installed or running for Engine use or game play.
- **Honour War development may use the IDE but cannot depend on it.** A local-folder Engine workflow remains a first-class route. SPP/IDE metadata is an input contract, not runtime authority.
- **GameName.exe is the player deliverable.** It owns or carries its qualified game runtime/package and launches independently of both authoring applications.
- **Engine input validation is authoritative for safety.** IDE validation status, metadata flags and generated content are untrusted until the Engine revalidates them.
- **Current status is not acceptance.** These are target contract statements; #83/#88/#89/#76/#96/#101/#102/#115/#118 still require their own outputs and evidence.

## 5. Next corrective work and required review

1. Run a source inventory across all readers of the integration JSON and SPP manifest before changing role metadata or schema versions. This report inspected the IDE validation/bridge path and Engine entry point, but not every consumer in the Honour War repository.
2. Update the three repositories' READMEs and compatibility metadata in coordinated PRs; retain old fields only as historical/migration metadata if a reader still requires them.
3. Add a versioned Engine-owned direct-launch argument/selection contract to #101/#118 and implement it only after the workspace/permission interfaces qualify.
4. Do not claim IDE-independent launch from an entry point that only finds a hard-coded generated-scene directory.
5. Preserve the canonical four-repository file-format mirror unchanged unless all mirrors can be updated together.
6. Independently compare all document/schema fields and run repository validators on exact PR heads.

## 6. Disposition

**Cross-repository audit:** STATIC SOURCE/DOCUMENT REVIEW CANDIDATE.  
**Product authority correction:** NOT IMPLEMENTED.  
**Engine direct local-folder workflow:** NOT IMPLEMENTED / NOT QUALIFIED.  
**Standalone GameName.exe:** NOT QUALIFIED.  
**#119:** remains OPEN.  
**#94:** remains OPEN / NOT ACCEPTED.

No Engine source, executable, DLL, compiler or shared format policy was changed by this report.
