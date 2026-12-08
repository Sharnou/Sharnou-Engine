# REA.5 design-candidate package

This folder contains the pinned REA.4 baseline, the static design validator, and the independent package inspector.

The validation workflow runs on an AMD64 Windows Server 2022 runner. It downloads the accepted REA.4 runtime artifact from Actions run 47962046112, validates that predecessor against its 33-entry SHA-256/size manifest, parses the three golden DXBC container headers/chunk directories, and checks the design contract.

No compiler or DLL is built or invoked. The validation output must retain:
- implementation_started = false
- dll_built = false
- engine_source_or_binary_modified = false
- milestone_acceptance = false

A second job downloads the resulting design artifact and independently checks its inventory and every file digest. A green job is only a design-candidate validation result; REA.5 disposition remains pending independent inspection and evidence review.
