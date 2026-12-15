# Sharnou Repository Policy Validator

**Implementation:** `tools/sharnou-policy.ps1`  
**Report schema:** `sharnou-policy-report/1`  
**Regression suite:** `tests/powershell/Test-SharnouPolicy.ps1`  
**Windows workflow:** `.github/workflows/ps-eng-regression.yml`

## Purpose

The policy validator checks a bounded set of repository rules without installing or invoking external development toolchains. It is a static repository guard. It is not a sandbox, compiler, complete program analyser, dependency resolver or product-build qualification.

The validator emits structured violation records with a code, repository-relative path, line, rule identifier and message. Invalid PowerShell source is rejected as a parse error. Repository reparse points are rejected and are not followed during enumeration.

## Repository file rules

The current forbidden build-file set is:

- `CMakeLists.txt`
- `CMakePresets.json`
- `vcpkg.json`
- `*.sln`
- `*.slnx`
- `*.vcxproj`
- `*.vcxproj.filters`

Paths containing a component named `legacy` and the Git metadata directory `.git` are excluded from content/file-name policy checks. Reparse points are still rejected before exclusions are applied.

## Prohibited active tool surface

The current tool-name deny set is:

- MSBuild
- Visual Studio `devenv`
- vcpkg
- CMake
- Unity
- UnrealBuildTool

The validator does not ban every textual mention of those products. PowerShell scripts, modules and data manifests (`.ps1`, `.psm1`, `.psd1`) are parsed with the built-in PowerShell AST parser. The current bounded AST rules identify direct command invocations, call-operator targets that are literal or simply bound to a literal, selected `Start-Process`/`Start-Job` targets, selected `Invoke-Expression` targets, and `ProcessStartInfo.FileName` assignments.

Batch, shell, workflow YAML and C/C++ source/header files use a conservative line-oriented command-position scanner. Comment lines and ordinary output/documentation strings are excluded by the currently supported patterns. This is not a complete parser for cmd.exe, shell, YAML, C/C++ preprocessing or macro expansion.

## Asset-directory policy

When present, files under these directories are checked:

| Repository directory | Permitted extensions |
| --- | --- |
| `assets/textures/` | `.avif`, `.ktx2` |
| `assets/models/` | `.gltf`, `.glb` |

This is an extension/role policy check only. It does not validate file contents, parse glTF/GLB, decode AVIF, transcode KTX2, verify asset-manifest hashes or prove GPU loadability. Those are separate asset milestones.

## Explicit analysis limitations

A PASS means that the implemented rules found no violation in the inspected tree. It does **not** establish that the repository is free of every indirect or obfuscated tool invocation.

Examples outside the current guarantee include:

- command names assembled from environment variables, registry values, network data or multiple runtime fragments;
- dynamic dispatch through reflection, arbitrary script blocks, encoded commands, dynamically imported modules or downloaded content;
- indirect process launches through helper executables, custom wrappers or native code paths not matched by the bounded patterns;
- build commands generated from YAML anchors/templates, shell expansion, C/C++ macros or code-generation steps;
- source or tools outside the declared active-extension set;
- a command hidden in a file or generated artifact that is not part of the enumerated source tree.

The AST scanner performs limited constant-flow tracking only for a single variable assigned text containing a prohibited tool name. It is not general data-flow analysis. Do not use its PASS result as a security certification or as a substitute for reviewing a new execution mechanism.

When a new execution surface is introduced, add explicit positive, negative and false-positive fixtures before expanding the acceptance claim. If reliable analysis is not available for a new format or execution path, classify that surface as unverified rather than assuming it is safe.

## Regression evidence

The Windows regression job exercises:

- direct and nested PowerShell command invocation;
- simple variable-bound call-operator and process-launch targets;
- `Invoke-Expression` and `ProcessStartInfo.FileName` cases;
- parser-error rejection;
- reparse-point directory rejection without traversal;
- documentary and declarative false-positive cases;
- forbidden build files, legacy exclusions, command scripts, workflow run entries and runtime asset extensions.

The job records the source SHA, Windows runner identity and PowerShell version, then uploads its machine-readable report. The job is evidence for this validator implementation and fixture population only. It does not accept or promote the Engine product.
