# C.1-REA.4 — Observable D3DCompile Runtime Characterization

This is the sole active next milestone after the accepted bounded REA.1, REA.2 and REA.3 predecessors.

The first Windows job reacquires the exact previously bound specimen and checks its absolute path, SHA-256, size, file version, PE machine, PE32+ identity, process architecture and OS/build/image metadata. A mismatch stops the workflow; the runtime job has a hard dependency on the successful first gate. The isolated runtime child repeats the check and locks the exact file against write/delete while rehashing immediately before load.

The frozen corpus runs three vertex and three pixel baseline invocations, one null-terminated non-null macro case whose source requires the specified macro, and one controlled missing-entrypoint negative case. Each call records all eleven arguments, HRESULT, returned output-pointer states, blob sizes/bytes/hashes, and reference-release results. Blob bytes are read only while the returned interface is retained.

The only target export invoked is D3DCompile. Blob vtable calls are limited to GetBufferSize, GetBufferPointer and Release on returned output interfaces. There is no COM activation, registry or DLL registration change, arbitrary DLL search, engine build, engine binary/source edit, or change to SharnouRbxAbi.dll.

All behavior outside the frozen tests remains UNKNOWN/DEFERRED/EXCLUDED. No cross-version or full dependency-closure claim is made. Runtime success is only a candidate result; REA.4 acceptance requires downloaded artifact inspection and evidence-only disposition. REA.5 remains gated.
