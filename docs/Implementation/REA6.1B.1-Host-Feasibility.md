# REA6.1B.1 - Sharnou-Native HLSL Front-End Host Feasibility

**State:** implementation candidate; Windows execution and independent review pending.  
**Engine base:** `4f9da4f6d8764bb51f3ec5fe31350a9afbc51805`.  
**Accepted Compiler pin:** `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

## Objective

Establish whether the accepted Sharnou language/compiler route can host a future bounded HLSL frontend in a native AMD64 DLL. This is a feasibility probe, not parser implementation.

## Probe contract

The disposable DLL accepts two counted String parameters: immutable input and caller-owned output. The native host calls exports through the four Win64 integer/pointer argument slots.

The probe reads exact byte positions 0, 14, 15 and 602 from the frozen 603-byte Engine shader, plus byte 356 from the frozen 357-byte macro fixture. It writes four little-endian source-offset/value records into the caller-owned response arena. It exercises a 32-cell bounded stack analogue and an actual attempted 33rd write, capacity-31 failure, capacity failure without sentinel mutation, null/negative/equal-to-length reads, checked integer overflow, and native load/resolve/call/unload.

The response records are offset/value data only. They are not HLSL tokens, an AST, or evidence that any corpus vector has been parsed. The stack is a bounded-control-flow analogue, not a preprocessor implementation.

## Pinned capabilities and gaps

The candidate package records exact Engine/Compiler heads and source blobs. It uses the accepted separate `sh_span_read_u8_at` primitive and unchanged `sh_span_write_u8`. The accepted compiler's legacy test sources are pinned and re-run.

The probe does not assume source-level arrays, a general heap allocator, recursive parser stack bounds or arbitrary-memory safety. The counted String output is the only bounded storage arena. The caller must supply readable memory for the full declared source-span length.

## Acceptance boundary

The primary Windows job reruns the 93 inherited Compiler checks, emits and inspects the actual AMD64 PE DLL, and captures live observations. The independent Windows job downloads the candidate ZIP, checks the closed SHA-256 manifest, independently reparses the downloaded PE bytes, and replays the downloaded DLL.

Acceptance would qualify only this bounded native-host feasibility. Lexer, preprocessor, parser, typed semantics, the 26 HLSL corpus behaviors, typed IR, DXBC, SM5, D3D11 creation, rendering and final Engine import-table qualification remain separate downstream gates.
