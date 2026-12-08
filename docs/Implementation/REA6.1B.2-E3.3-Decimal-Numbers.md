# REA6.1B.2-E3.3 — Decimal Integer/Float Recognition and Invalid-Number Diagnostics

**Disposition:** READY FOR EXACT-HEAD WINDOWS EXECUTION.  
**Authorization:** SOLE NEXT AUTHORIZED SUBSTAGE after E3.2 ACCEPT.  
**Implementation scope:** decimal integer/decimal float lexical recognition and invalid-number continuation diagnostics, while preserving accepted E3.1/E3.2 behavior.  
**Accepted E3.2 Engine head:** `1720142eb42ff966b57b4e73d7e47f4823a80849`.  
**Accepted E3.2 native DLL SHA-256:** `c4fee44d92c879e7cda3be07eb52749fc000d8b3646df8a37ba53de172959521`.  
**Accepted E3.2 specification blob:** `4e6315852ec342d4849aa8ec9ace9bc5622ca15e`.  
**Accepted E3.2 native fixture blob:** `1b81f207eb5495b215a4de19afee9f56163c7100`.  
**Accepted E3.2 24-case corpus blob:** `cc3582e27c454570530cf370e472b001343bc017`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.  
**E3.3 numeric case corpus blob:** `8d6351773aeee31c3b46d8fecc97785fce149d46`.  
**Exact E3.3 implementation starting Engine head:** pinned by tracking issue #25 after this specification, numeric case corpus and plan synchronization are committed. Do not float this pin.

## 1. Objective and strict boundary

Extend the accepted raw-byte classifier from E3.2 by recognizing only:
- decimal integer spellings;
- decimal floating-point spellings in the two exact accepted forms;
- malformed numeric spellings whose first post-number byte is an identifier-continuation byte.

The preceding E3.1/E3.2 behavior remains mandatory: counted raw-byte input, global NUL/non-ASCII validation, E3.1 offset/line/byte-column accounting, six whitespace bytes, maximal identifiers, line comments, non-nested block comments, and the same out-of-scope stop contract.

E3.3 is still a lexical-classification evidence stage. It does not convert numeric text into a machine integer or float, validate numeric ranges, evaluate expressions, classify punctuation/operators/directives, produce production B.2 token records, or integrate the E1 response envelope.

## 2. Normative numeric grammar

The accepted B.2 contract freezes these forms:

- DecimalInteger: `[0-9]+`
- DecimalFloat, leading dot: `\.[0-9]+`
- DecimalFloat, trailing or internal dot: `[0-9]+\.[0-9]*`

Consequences:
- A digit starts a decimal-integer candidate. Consume the maximal digit run.
- After a digit run, one immediately following dot is included in the same numeric spelling and changes its kind to DecimalFloat. Consume the maximal following digit run; zero following digits is valid, so `1.` is DecimalFloat.
- A dot starts DecimalFloat only when the immediately following byte is a decimal digit. Consume the dot and the maximal following digit run; `.5` is DecimalFloat.
- A bare dot, or a dot not followed by a decimal digit, is not a numeric token in E3.3. It must produce OutOfScopeStop at that dot without consuming it; E3.4 owns Dot punctuation.
- Leading zeroes are accepted. No numeric value conversion, canonicalization or leading-zero restriction is performed.
- Unary minus is not part of a number. E3.3 does not consume a leading `-`; E3.4 owns the Minus token.
- No exponent, hexadecimal prefix, digit separator or suffix syntax is supported.

## 3. Invalid numeric continuation

Immediately after the numeric spelling described above, inspect the next byte:
- If it is an identifier-continuation byte `[A-Za-z0-9_]`, consume the maximal contiguous identifier-continuation run and emit one terminal Diagnostic event.
- The diagnostic begins at the first byte of the numeric spelling. Its span includes the full numeric spelling and the complete immediately adjacent identifier-continuation run.
- Diagnostic mapping is `SHN_LEX_INVALID_NUMBER`; evidence diagnostic ID is 4.
- Do not emit a DecimalInteger/DecimalFloat event for the malformed spelling, and do not split the continuation into a separate Identifier.
- If the next byte is not an identifier-continuation byte, leave it untouched. The next E3.3 scan iteration may classify accepted E3.2 trivia/comments; otherwise it emits OutOfScopeStop for the first byte owned by E3.4 or a later stage.

Examples that must reject as one invalid-number diagnostic:
- `1f` — unsupported integer suffix;
- `1e3` — exponent letter and digits are an identifier-continuation run;
- `0x10` — hexadecimal prefix and digits are an identifier-continuation run;
- `17value` — decimal integer immediately followed by identifier text;
- `2_name` — unsupported digit separator;
- `1.5f` and `.25h` — unsupported float suffixes;
- `3.0E8` — unsupported exponent notation.

This rule is lexical only. It does not attempt to parse or validate an exponent, suffix, radix, separator or numeric value.

## 4. Carry-forward byte validation and position rules

All source remains a counted raw byte span. The E3.2 first-NUL/non-ASCII prevalidation behavior remains unchanged and takes precedence before classification:
- NUL maps to `SHN_LEX_INVALID_CHARACTER` (diagnostic ID 1);
- bytes above `0x7F`, including the first byte of a UTF-8 BOM, map to `SHN_LEX_NON_ASCII_SOURCE` (diagnostic ID 2);
- the first prohibited byte is reported with a one-byte diagnostic span and its E3.1 line/byte-column position.

E3.2 rules remain unchanged: C0 controls outside accepted whitespace/comments and DEL are invalid characters; whitespace is exactly SP/HT/VT/FF/CR/LF; identifiers are maximal `[A-Za-z_][A-Za-z0-9_]*`; line comments end before LF/EOF; block comments are non-nested and first-closer-wins; unterminated block comments use diagnostic ID 3 at the opening slash through EOF.

E3.1 position behavior remains byte-based: zero-based byte offset, one-based line and column; LF increments line and resets column to one; every other consumed byte increments column by one, including CR and TAB. Numeric events and numeric diagnostics record the opening numeric byte's line/column. EOF records the exact counted source length and final position. OutOfScopeStop has zero length at the first unconsumed byte.

## 5. Evidence-only event record

Continue the E3.2 fixed 24-byte, six-u32 little-endian evidence event format:
`event_kind, source_byte_offset, source_byte_length, line, column, diagnostic_id`.

Event kinds carried forward:
- 1 Identifier;
- 2 WhitespaceRun;
- 3 LineComment;
- 4 BlockComment;
- 5 EOF;
- 6 OutOfScopeStop;
- 7 Diagnostic.

E3.3 adds:
- 8 DecimalInteger;
- 9 DecimalFloat.

Diagnostic IDs carried forward and extended:
- 0 NONE;
- 1 `SHN_LEX_INVALID_CHARACTER`;
- 2 `SHN_LEX_NON_ASCII_SOURCE`;
- 3 `SHN_LEX_UNTERMINATED_COMMENT`;
- 4 `SHN_LEX_INVALID_NUMBER`.

This evidence format remains distinct from the production B.2 token ABI. It does not emit production token flags, produce token digests, or create a production response. Each output record must be fully preflighted before its first byte is written. Exact output capacity succeeds; one-byte-short output returns the bounded failure and preserves the external sentinel and incomplete final record tail.

## 6. Frozen test inputs and required cases

The new E3.3 case file is `tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json`, blob `8d6351773aeee31c3b46d8fecc97785fce149d46`. It contains 24 raw-byte cases:
- 12 complete scans covering zero, ordinary and leading-zero integers, leading-dot/trailing-dot/fractional floats, mixed numeric runs, whitespace, CRLF, and numbers after line/block comments;
- 8 invalid-number diagnostics covering suffix, lower/upper exponent letters, hexadecimal prefix, identifier continuation, digit separator, integer suffix and float suffix forms;
- 4 out-of-scope stops covering a bare dot, unary minus, left parenthesis and punctuation immediately after a valid number.

The accepted E3.2 corpus `tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json` (blob `cc3582e27c454570530cf370e472b001343bc017`) remains byte-for-byte immutable and all 24 of its raw-byte inputs must be rerun as a carry-forward regression set. One expected-event transition is required because E3.3 now owns decimal numbers that E3.2 deliberately stopped before classifying:

- The E3.2 case `out_of_scope_number` has source bytes for `identifier 17` (`6964656e746966696572203137`). E3.2 correctly stopped at byte offset 11 with `OutOfScopeStop`.
- Under E3.3, the same input must instead produce exactly four events: Identifier `(offset=0,length=10,line=1,column=1)`; WhitespaceRun `(10,1,1,11)`; DecimalInteger `(11,2,1,12)`; EOF `(13,0,1,14)`.
- The source bytes and E3.2 corpus file remain unchanged. The E3.3 primary runner and independent reviewer must apply this one explicitly named expected-event overlay only; the other 23 E3.2 expected streams remain byte-for-byte identical to their accepted E3.2 goldens. No other E3.2 OutOfScopeStop expectation may be changed.

This is a deliberate ownership transition from an E3.2 out-of-scope byte to an E3.3 DecimalInteger, not a retroactive defect in accepted E3.2 behavior. The native qualification therefore covers 48 raw-byte cases: 24 original E3.2 inputs (23 unchanged expected streams plus the one specified E3.3 transition) and 24 E3.3 numeric cases. Run exact-capacity and one-byte-short output modes for every case: 96 primary native calls and 96 independent downloaded-DLL replays.

The E3.3 corpus status is inputs/expected events only; it is not evidence of native implementation.

## 7. Acceptance requirements

E3.3 ACCEPT requires:
1. exact-head Windows Server 2022 AMD64 execution using the accepted Compiler pin and the issue-pinned Engine start head;
2. actual Sharnou Compiler-emitted AMD64 PE32+ DLL, exact one-export/two-counted-String ABI, executable-backed non-forwarded export and independently decoded unwind metadata;
3. complete normal-import, delay-import and CLR directory inspection;
4. inherited Compiler regressions exactly 93/93;
5. exact event bytes, spans, diagnostics, returns and positions for all 24 E3.2 raw-byte cases with exactly the one specified numeric-scope transition, all 23 remaining E3.2 golden streams unchanged, and all 24 E3.3 cases;
6. exact-capacity, one-byte-short, final-record preflight, source immutability and external guard-sentinel evidence;
7. all 96 primary native calls pass with fresh >4-GiB input/output pointers;
8. closed SHA-256/size candidate manifest;
9. separate Windows reviewer downloads the candidate, independently rehashes every manifest row, independently parses the downloaded PE and replays all 96 calls against the downloaded DLL;
10. zero unexplained primary/reviewer mismatches.

Source-only evidence, compiler-only output, host emulation, primary-only success, or an uninspected artifact is insufficient. Missing, incomplete, stale or inconclusive evidence is not ACCEPT.

## 8. Explicit exclusions and downstream gates

No punctuation or supported/unsupported operator classification, Dot punctuation, directive/hash/body tokens, production token serialization, E1 response-envelope emission, integrated 22-vector lexer qualification, preprocessing, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer or Engine executable changes.

No arrays/general heap/recursion/bitwise/shift operations, language extensions, external compiler/assembler/linker, wrapper, SDK or third-party toolchain. Keep `SharnouRbxAbi.dll` byte-for-byte unchanged. No PR, merge, release or default-branch promotion.

- E3.3 is the sole next authorized substage after E3.2 ACCEPT.
- E3.4 remains blocked until E3.3 ACCEPT.
- E3.5 remains blocked until E3.4 ACCEPT.
- E3 aggregate remains NOT ACCEPTED until all five sequential E3 substages qualify.
- E4 remains blocked until E3 aggregate ACCEPT.
- B.3–B.6 and REA6.2 remain downstream-blocked.
