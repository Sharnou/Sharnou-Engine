# REA6.1B.2-E3.2 — ASCII Validation, Trivia, Identifiers and Comments

**Disposition:** READY FOR EXACT-HEAD WINDOWS EXECUTION.  
**Authorization:** SOLE NEXT AUTHORIZED SUBSTAGE after E3.1 ACCEPT.  
**Implementation scope:** ASCII validation, whitespace/trivia, identifier recognition, and line/block comment scanning only.  
**Accepted E3.1 head:** `f20592142fdd41b87259a206e4520851196650db`.  
**Accepted E3.1 specification blob:** `195b18ab3d6d3bfa93c4bcb9ea2d88dc4fa5781e`.  
**Accepted E3.1 cursor fixture blob:** `7c2baef8a70a3485771bf3037f41e63af8f6f10a`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.  
**Frozen inputs:** accepted B.2 lexer contract/corpus, E1 response-envelope v1, and the E3.1 source-position contract.

The exact E3.2 implementation starting Engine head must be pinned to the branch head after this specification, case file, and tracking issue are complete. Do not silently float the Engine head or Compiler pin.

## 1. Objective and strict boundary

Build on the accepted E3.1 cursor to recognize:
- ASCII validation and prohibited source bytes;
- maximal ASCII whitespace runs;
- maximal ASCII identifiers;
- line comments `//...`;
- non-nested block comments `/*...*/`.

Whitespace and comments are trivia and produce no production token records. E3.2 emits evidence-only classification events so the exact boundaries, spans and positions can be qualified independently.

E3.2 does **not** scan decimal integers/floats, punctuation, supported/unsupported operators, preprocessor directives or opaque directive bodies. It does not create production 24-byte B.2 token records, produce the E1 response envelope, execute the accepted 22-vector corpus, preprocess, parse or type-check. The first byte not owned by E3.2 is reported as an evidence-only `OutOfScopeStop`; it is not mapped to a new B.2 diagnostic. NUL is always `SHN_LEX_INVALID_CHARACTER`; every byte above `0x7F` is `SHN_LEX_NON_ASCII_SOURCE`; ASCII C0 controls other than the six accepted whitespace bytes, plus DEL `0x7F`, are invalid characters outside comment bodies.

## 2. Normative byte validation

All input is a counted raw byte span. Do not decode it through UTF-8, a locale, or a null-terminated string.

- Byte values `0x00` are forbidden and map to `SHN_LEX_INVALID_CHARACTER`, including inside whitespace/comment scanning.
- Any byte greater than `0x7F` maps to `SHN_LEX_NON_ASCII_SOURCE`. A UTF-8 BOM is therefore rejected at its first byte, offset 0, length 1, line 1, column 1.
- The first offending byte wins. The diagnostic span for these source-byte validation failures is exactly that byte (length 1).
- ASCII control bytes outside the accepted whitespace set are invalid characters. The whitespace set is exactly SP `0x20`, HT `0x09`, VT `0x0B`, FF `0x0C`, CR `0x0D`, and LF `0x0A`.
- The other source-position rules remain those accepted in E3.1: LF increments line and resets column to one; every other consumed byte increments byte column by one. CR does not independently increment line.

For the test harness, diagnostic identifiers map only to the already accepted B.2 codes. No new production diagnostic code or runtime error string is added.

## 3. Whitespace and identifiers

Whitespace is consumed as maximal contiguous runs from the exact six-byte set above. Each run advances the E3.1 cursor byte-by-byte; a run containing LF must produce the corresponding final line/column state. Whitespace produces no production tokens.

Identifiers use the exact accepted pattern:
- start: `[A-Za-z_]`;
- continuation: `[A-Za-z0-9_]`.

Recognition is maximal. Keywords such as `float`, `if`, `else`, `return` and `register` remain ordinary Identifier classifications. E3.2 does not assign keyword meaning or reserve words.

## 4. Comment handling

**Line comments**
- Opener is `//`.
- Consume the opener and all following bytes through but not including LF or EOF.
- EOF termination is valid.
- LF remains for the next whitespace scan step.
- Comment contents do not create events per byte or token records. However, NUL and non-ASCII validation still applies inside the comment.

**Block comments**
- Opener is `/*`, closer is `*/`.
- Non-nested; first closer wins.
- An apparent nested opener inside the comment is ordinary comment content.
- Newline bytes inside a block comment update E3.1 line/column state.
- NUL and non-ASCII validation still applies anywhere inside the comment.
- If no closer is found, return `SHN_LEX_UNTERMINATED_COMMENT`; diagnostic offset/line/column identify the opening slash, and diagnostic byte length spans from that opener through EOF.

A slash that is not the start of `//` or `/*` is outside E3.2 and must cause `OutOfScopeStop` without consuming the slash.

## 5. Evidence-only event record

E3.2 evidence uses fixed 24-byte records: six consecutive unsigned 32-bit little-endian fields:
1. `event_kind`;
2. `source_byte_offset`;
3. `source_byte_length`;
4. one-based `line`;
5. one-based byte `column`;
6. `diagnostic_id` (zero for no diagnostic).

Event kinds:
- 1 Identifier;
- 2 WhitespaceRun;
- 3 LineComment;
- 4 BlockComment;
- 5 EOF;
- 6 OutOfScopeStop;
- 7 Diagnostic.

Diagnostic IDs are only evidence mappings:
- 1 `SHN_LEX_INVALID_CHARACTER`;
- 2 `SHN_LEX_NON_ASCII_SOURCE`;
- 3 `SHN_LEX_UNTERMINATED_COMMENT`.

For ordinary classification events, offset/length identify the full raw byte span. The recorded line/column identify its opening byte. EOF has zero length at the exact source length and final E3.1 cursor position. The out-of-scope stop has zero length at the first unconsumed byte and must not advance the cursor.

This is not the production B.2 token ABI. No 24-byte production token record, flags field, or token SHA-256 is implemented by E3.2. The native evidence writer must preflight the complete 24-byte record before writing. Exact-capacity output succeeds; one-byte-short output returns a bounded failure and preserves the external sentinel.

## 6. Required cases and acceptance

The committed case file `tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json` supplies **24 deterministic raw-byte cases** (10 complete scans, 9 diagnostic cases, 5 out-of-scope stops) with expected event streams or diagnostic outcomes. Its Git blob is `cc3582e27c454570530cf370e472b001343bc017`:
- empty input and whitespace-only input;
- all six whitespace bytes, including CR/LF position accounting;
- identifier start/continuation and maximality;
- keyword-like words remaining identifiers;
- LF-terminated and EOF-terminated line comments;
- simple, multiline and first-closer block comments;
- unterminated block comment with the accepted diagnostic location/span;
- non-ASCII, BOM and embedded NUL rejection;
- NUL/non-ASCII inside comments;
- invalid C0 control and DEL bytes outside comments;
- explicit stop cases for number, punctuation, operator, directive and ordinary slash bytes.

E3.2 ACCEPT requires:
- exact-head Windows Server 2022 AMD64 execution with the accepted Compiler pin and frozen inputs;
- actual emitted AMD64 PE32+ DLL and exact one-export/two-counted-String ABI;
- independently decoded export-backed unwind metadata; complete normal/delay/CLR import-directory inspection;
- inherited Compiler regressions exactly 93/93;
- all 24 case outcomes and event records exactly match the committed expected case file;
- explicit evidence that all E3.1 position semantics are preserved during whitespace and comment consumption;
- exact, one-byte-short and guard-sentinel behavior on evidence output;
- a closed SHA-256/size manifest;
- a separate Windows reviewer that downloads the candidate, recomputes every manifest entry, independently parses the PE, and replays all cases against the downloaded DLL;
- zero unexplained primary/reviewer mismatches.

A host-side model, compile-only run, source-only test or primary-only artifact is insufficient. Missing, incomplete or inconclusive evidence is not ACCEPT.

## 7. Explicit exclusions and next gates

No numeric scanning (E3.3), punctuation/operators/directives (E3.4), production 24-byte token serialization or E1 response production (E3.5), integrated 22-vector lexer qualification (E4), preprocessor, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11 or renderer work.

No arrays/general heap/recursion/bitwise/shift operations, external compiler/assembler/linker, wrapper, SDK or third-party toolchain. Keep `SharnouRbxAbi.dll` byte-for-byte unchanged. No PR, merge, release or default-branch promotion.

E3.2 is the sole next substage. E3.3 is blocked until E3.2 ACCEPT; E3.4 until E3.3 ACCEPT; E3.5 until E3.4 ACCEPT. E3 aggregate ACCEPT requires all five sequential E3 substages. E4 remains blocked until E3 aggregate ACCEPT; B.3–B.6 and REA6.2 remain downstream-blocked.
