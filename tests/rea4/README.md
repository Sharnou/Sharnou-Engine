# C.1-REA.4 — Observable D3DCompile Runtime Characterization

This is the sole active next milestone after the accepted bounded REA.1, REA.2 and REA.3 predecessors.

The first Windows job reacquires the exact previously bound specimen and checks its absolute path, SHA-256, size, file version, PE machine, PE32+ identity, process architecture and OS/build/image metadata. A mismatch stops the workflow; the runtime job has a hard dependency on the successful first gate. The isolated runtime child repeats the check and locks the exact file against write/delete while rehashing immediately before load.

The frozen corpus runs three vertex and three pixel baseline invocations, one null-terminated non-null macro case whose source requires the specified macro, and one controlled missing-entrypoint negative case. Each call records all eleven arguments, HRESULT, returned output-pointer states, blob sizes/bytes/hashes, and reference-release results. Blob bytes are read only while the returned interface is retained.

The only target export invoked is D3DCompile. Blob vtable calls are limited to GetBufferSize, GetBufferPointer and Release on returned output interfaces. There is no COM activation, registry or DLL registration change, arbitrary DLL search, engine build, engine binary/source edit, or change to SharnouRbxAbi.dll.

All behavior outside the frozen tests remains UNKNOWN/DEFERRED/EXCLUDED. No cross-version or full dependency-closure claim is made. Runtime success is only a candidate result; REA.4 acceptance requires downloaded artifact inspection and evidence-only disposition. REA.5 remains gated.

## Frozen-input byte preservation

The HLSL files are hashed as canonical LF byte sequences. The adjacent `.gitattributes` file applies `*.hlsl -text` so Windows checkout must preserve those exact bytes instead of converting LF to CRLF. The runtime harness rechecks both lengths and SHA-256 values before the first D3DCompile call.

The exact consumer output arguments are two non-null output-slot addresses: the Engine passes `&v, &e` for the vertex compile and `&p, &e` for the pixel compile. The initial issue wording that called the diagnostic-output pointer NULL was reconciled against the accepted pinned source and corrected; `pSourceName`, `pDefines`, and `pInclude` remain NULL.

The exact-head Windows evidence package includes `runner.log` (captured parent/child invocation output) in addition to per-case JSON, binary output blobs, runtime/environment records, and the SHA-256 inventory.
