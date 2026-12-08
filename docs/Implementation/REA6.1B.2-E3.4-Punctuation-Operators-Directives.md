# REA6.1B.2-E3.4 — Punctuation, Operators and Opaque Preprocessor Directives

**Disposition:** SPECIFICATION AND CASE CORPUS FROZEN; READY FOR EXACT-HEAD WINDOWS EXECUTION AFTER ISSUE BASELINE PIN.  
**Authorization:** SOLE NEXT AUTHORIZED SUBSTAGE after E3.3 ACCEPT.  
**Implementation scope:** the accepted B.2 punctuation set, supported and unsupported operator token recognition, preprocessor hash/directive/body event recognition, and invalid-character fallback for unknown bytes.  
**Accepted E3.3 Engine head:** `2fc2e9af7ce693a83a3dd3646972dcb4b2491cd6`.  
**Accepted E3.3 native DLL SHA-256:** `6bb270516232c7cab9349ca972917dd12d2b71c35e351d95882cd4f046d2063e`.  
**Accepted Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.  
**Accepted E3.3 specification blob:** `b3736064e13582309e2f45ab8514767ddade16b3`.  
**Accepted E3.3 numeric corpus blob:** `8d6351773aeee31c3b46d8fecc97785fce149d46`.  
**New E3.4 input corpus:** `tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json`, blob `859f15d7aa1a51db3616dd627e903e334f0439ee`.  
**Exact E3.4 implementation starting Engine head:** pinned in tracking issue #26 to the commit containing this document, E3.4 input corpus and the synchronized implementation plan. Do not float the Engine head or any accepted input blob.

## 1. Objective and strict boundary

Extend the accepted E3.1/E3.2/E3.3 byte classifier to recognize every remaining lexical token family in the accepted B.2 contract:
- the ten punctuation tokens;
- supported operators with longest-match behavior;
- unsupported operator spellings as a single `UnsupportedOperator` token;
- preprocessor hash, directive identifier and opaque directive-body events;
- unknown ASCII bytes as `SHN_LEX_INVALID_CHARACTER`.

E3.4 is still an evidence-only lexical classification stage. It must not produce the production B.2 token-record serialization, token digest, E1 response envelope, run the integrated 22-vector lexer corpus, or execute preprocessing, parser, AST, semantic analysis, or compiler behavior.

The E3.1, E3.2 and E3.3 semantics remain mandatory: counted raw-byte spans; source immutability; global NUL/non-ASCII prevalidation; E3.1 byte offset/line/column rules; all six whitespace bytes; maximal identifiers; line and non-nested block comments; decimal integer/float forms; and invalid-number diagnostics.

## 2. Punctuation contract

Recognize each punctuation byte as exactly one token event:
- `(` LeftParen;
- `)` RightParen;
- `{` LeftBrace;
- `}` RightBrace;
- `[` LeftBracket;
- `]` RightBracket;
- `,` Comma;
- `:` Colon;
- `;` Semicolon;
- `.` Dot.

The punctuation kind is emitted only when that byte was not consumed as part of a decimal float by E3.3. E3.3 numeric maximality therefore remains higher priority for `.`: `.5` and `1.` remain DecimalFloat; a bare dot or a dot not included in a numeric spelling is Dot punctuation.

Parentheses, braces, brackets, comma, colon and semicolon must retain their distinct token categories. Do not collapse delimiters into one generic punctuation kind.

## 3. Operator contract and maximal match

The accepted B.2 contract defines exactly five supported operator spellings:
- `=` Assign;
- `*=` MultiplyAssign;
- `*` Multiply;
- `>` Greater;
- `-` Minus.

The following spellings are recognized but unsupported by the later parser. Each entire spelling emits one `UnsupportedOperator` event, not a lexical diagnostic:
- two-byte: `==`, `!=`, `<=`, `>=`, `++`, `--`, `&&`, `||`, `+=`, `-=`, `/=`, `%=`, `<<`, `>>`;
- one-byte: `+`, `/`, `%`, `!`, `&`, `|`, `^`, `~`, `<`.

The scanner must test two-byte spellings before their one-byte prefixes. `*=` is the supported two-byte MultiplyAssign token and must be recognized before `*`. For unsupported pairs, the complete two-byte spelling is one UnsupportedOperator token. Any sequence not present in the exact list is tokenized by repeated longest valid matches; e.g. `**` is two Multiply tokens, and `>>=` is UnsupportedOperator `>>` followed by Assign `=`.

Slash comment openers take precedence over slash operators:
- `//` remains a LineComment through before LF or EOF;
- `/*` remains a non-nested BlockComment through the first `*/`;
- otherwise `/` or `/=` is UnsupportedOperator.

Do not evaluate operators or assign them parser semantics. Do not convert UnsupportedOperator into a lexical diagnostic.

## 4. Preprocessor lexical mode

The accepted contract freezes this restricted lexical mode:

**Entry**
- A `#` begins PreprocessorHash only when it is the first non-whitespace raw byte on its logical line.
- The whitespace set remains exactly SP, HT, VT, FF, CR and LF.
- For this E3.4 bounded rule, comments are non-whitespace raw bytes for directive-entry position. A comment opener before `#` on the same logical line therefore means `#` is not first non-whitespace and it maps to `SHN_LEX_INVALID_CHARACTER`.
- LF resets the first-non-whitespace state for the next logical line. CR does not independently begin a new logical line.

**Hash and directive**
- Emit PreprocessorHash spanning exactly `#`.
- After `#`, the optional horizontal prefix is exactly SP and HT. If present, it remains an evidence-only WhitespaceRun event and advances the E3.1 cursor. VT, FF and CR are not part of this bounded horizontal prefix.
- The next spelling must be an ASCII identifier using the accepted `[A-Za-z_][A-Za-z0-9_]*` rule. Emit it as one PreprocessorDirective event.
- The directive name is not validated or interpreted. Names such as `include`, `error`, `ifndef`, `if`, `else`, `endif`, `warning` and `version` are all classified identically as directive identifiers.

**Opaque body**
- PreprocessorBody starts immediately after the directive identifier and spans all remaining bytes through the byte before LF.
- Emit PreprocessorBody even when its length is zero.
- The body is opaque. Do not classify quotes, paths, punctuation, operators, comment-looking spellings, other directives or unknown ASCII glyphs inside the body.
- The global NUL and non-ASCII prevalidation still applies inside the body. Other ASCII control bytes are retained as opaque body bytes under this stage's contract.
- LF is not included in the body; it remains for the next whitespace scan operation. CR before LF is included in the body bytes because the body ends immediately before LF.
- Do not validate directive names, conditional expressions, nesting, `#else`, `#error` or directive semantics. B.3 owns preprocessing behavior.

**Malformed directive marker**
- If a `#` is at the directive-entry position but no ASCII identifier follows its optional SP/HT prefix, emit the PreprocessorHash and any optional WhitespaceRun already consumed, then emit `SHN_LEX_INVALID_CHARACTER` at the first non-horizontal byte. If EOF immediately follows the marker/prefix, the diagnostic identifies the `#` byte.
- A `#` not at directive-entry position emits `SHN_LEX_INVALID_CHARACTER` at that byte.

## 5. E3.4 evidence-only event schema

Continue the fixed 24-byte, six-u32 little-endian evidence record:
`event_kind, source_byte_offset, source_byte_length, line, column, diagnostic_id`.

Inherited event kinds:
- 1 Identifier;
- 2 WhitespaceRun;
- 3 LineComment;
- 4 BlockComment;
- 5 EOF;
- 6 OutOfScopeStop (reserved for later boundaries; no E3.4 positive case should stop on an E3.4-owned punctuation/operator/directive);
- 7 Diagnostic;
- 8 DecimalInteger;
- 9 DecimalFloat.

E3.4 adds:
- 10 LeftParen;
- 11 RightParen;
- 12 LeftBrace;
- 13 RightBrace;
- 14 LeftBracket;
- 15 RightBracket;
- 16 Comma;
- 17 Colon;
- 18 Semicolon;
- 19 Dot;
- 20 Assign;
- 21 MultiplyAssign;
- 22 Multiply;
- 23 Greater;
- 24 Minus;
- 25 UnsupportedOperator;
- 26 PreprocessorHash;
- 27 PreprocessorDirective;
- 28 PreprocessorBody.

Diagnostic IDs remain unchanged:
- 1 `SHN_LEX_INVALID_CHARACTER`;
- 2 `SHN_LEX_NON_ASCII_SOURCE`;
- 3 `SHN_LEX_UNTERMINATED_COMMENT`;
- 4 `SHN_LEX_INVALID_NUMBER`.

Every token event records the exact source span and the one-based line/byte-column at the span's first byte. EOF has zero length at the exact counted input length and final cursor position. PreprocessorBody's position is the byte position immediately after the directive identifier, including the zero-length body case.

This remains an evidence-only event ABI, not the production B.2 token ABI. It does not serialize the B.2 token kind/flags/source-offset/source-length/line/column record or compute its digest.

## 6. Frozen inputs and cross-stage expected-event transitions

E3.4 qualification covers:
- all 24 E3.2 raw-byte case rows, including the one E3.2-to-E3.3 numeric ownership transition already accepted by E3.3 and four additional E3.2-to-E3.4 transitions specified below;
- all 24 E3.3 numeric case rows, including exactly four E3.3-to-E3.4 transitions specified below;
- all 33 new E3.4 raw-byte case rows (23 complete scans and 10 diagnostics).

The E3.2 source corpus, E3.3 numeric corpus, and E3.4 new case corpus are immutable inputs for this qualification. Before applying any transition, both the primary runner and the independent reviewer must verify the exact case identifier, original raw bytes, original expected event bytes, and original status from the frozen source corpus. Do not mutate any source corpus file.

### 6.1 Already-accepted E3.2-to-E3.3 numeric transition

The E3.2 case `out_of_scope_number`, source hex `6964656e746966696572203137` (`identifier 17`), originally ended in OutOfScopeStop at offset 11. E3.3 already accepted the ownership transition to:
- Identifier `(offset=0,length=10,line=1,column=1)`;
- WhitespaceRun `(10,1,1,11)`;
- DecimalInteger `(11,2,1,12)`;
- EOF `(13,0,1,14)`.

E3.4 must reproduce this accepted E3.3 overlay exactly. It is not a new E3.4 migration and must not be counted twice.

### 6.2 New E3.2-to-E3.4 ownership transitions

The frozen E3.2 corpus contains four additional OutOfScopeStop inputs whose first unconsumed bytes are now owned by E3.4. Verify each original E3.2 stop golden before applying only the following expected-event overlay:

1. `out_of_scope_punctuation`, source hex `6964656e7469666965723b` (`identifier;`): original E3.2 events are Identifier `(0,10,1,1)`, OutOfScopeStop `(10,0,1,11)`. E3.4 expected events are Identifier `(0,10,1,1)`, Semicolon kind 18 `(10,1,1,11)`, EOF `(11,0,1,12)`.
2. `out_of_scope_operator`, source hex `6964656e7469666965722b6f74686572` (`identifier+other`): original E3.2 events are Identifier `(0,10,1,1)`, OutOfScopeStop `(10,0,1,11)`. E3.4 expected events are Identifier `(0,10,1,1)`, UnsupportedOperator kind 25 `(10,1,1,11)`, Identifier `(11,5,1,12)`, EOF `(16,0,1,17)`.
3. `out_of_scope_directive`, source hex `23696620464f4f` (`#if FOO`): original E3.2 event is OutOfScopeStop `(0,0,1,1)`. E3.4 expected events are PreprocessorHash kind 26 `(0,1,1,1)`, PreprocessorDirective kind 27 `(1,2,1,2)`, PreprocessorBody kind 28 `(3,4,1,4)`, EOF `(7,0,1,8)`.
4. `unclassified_slash`, source hex `612f62` (`a/b`): original E3.2 events are Identifier `(0,1,1,1)`, OutOfScopeStop `(1,0,1,2)`. E3.4 expected events are Identifier `(0,1,1,1)`, UnsupportedOperator kind 25 `(1,1,1,2)`, Identifier `(2,1,1,3)`, EOF `(3,0,1,4)`.

The accepted E3.2-to-E3.3 numeric transition plus these four new E3.2-to-E3.4 transitions account for five changed expected streams in the 24-row E3.2 corpus. The other 19 E3.2 expected streams remain byte-for-byte identical to their original accepted E3.2 goldens. The E3.2 source bytes remain unchanged.

### 6.3 New E3.3-to-E3.4 ownership transitions

The E3.3 corpus contains exactly four OutOfScopeStop inputs newly owned by E3.4. Verify each original E3.3 stop golden and exact raw input before applying only these overlays:

1. `out_of_scope_dot`, source `2e`: Dot `(offset=0,length=1,line=1,column=1)`, then EOF `(offset=1,length=0,line=1,column=2)`.
2. `out_of_scope_unary_minus`, source `2d37`: Minus `(0,1,1,1)`, DecimalInteger `(1,1,1,2)`, then EOF `(2,0,1,3)`.
3. `out_of_scope_left_paren`, source `28`: LeftParen `(0,1,1,1)`, then EOF `(1,0,1,2)`.
4. `out_of_scope_comma_after_integer`, source `312c`: DecimalInteger `(0,1,1,1)`, Comma `(1,1,1,2)`, then EOF `(2,0,1,3)`.

The other 20 E3.3 event streams remain byte-for-byte identical to the accepted E3.3 corpus. The E3.3 source bytes remain unchanged.

### 6.4 Combined corpus and execution counts

The qualification queue contains 81 corpus case rows: 24 E3.2 + 24 E3.3 + 33 E3.4. There are 80 unique raw-byte sequences because the E3.3 case `out_of_scope_dot` and the E3.4 case `bare_dot_punctuation` intentionally use the same one-byte input `2e`; both named rows remain and are independently executed. This duplicate is explicit and does not reduce the row count.

The expected-event overlay accounting is exact:
- E3.2 corpus: one previously accepted E3.2-to-E3.3 transition + four new E3.2-to-E3.4 transitions; 19 original E3.2 streams unchanged.
- E3.3 corpus: four E3.3-to-E3.4 transitions; 20 original E3.3 streams unchanged.
- E3.4 corpus: all 30 new expected-event streams used exactly as frozen.

Each of the 81 rows runs in exact-capacity and one-byte-short modes: **162 primary native calls and 162 independent downloaded-DLL replays**. Every call must use fresh input/output allocations and preserve the previously qualified high-address, source immutability, full-record preflight, and sentinel requirements.
## 7. New E3.4 case coverage

The 33 new cases cover:
- every punctuation kind, including bare Dot distinct from decimal floats;
- every supported operator and the special `*=` longest-match token;
- every one-byte unsupported operator;
- every two-byte unsupported operator and longest-match precedence against single-byte prefixes;
- slash-comment precedence over slash and slash-equals unsupported operator recognition;
- directive at column one and after leading SP/HT;
- SP/HT after `#` and the corresponding evidence-only whitespace event;
- multiple directive lines and LF/CRLF cursor behavior;
- empty preprocessor body;
- opaque include/error bodies containing quotes, paths, comment-looking bytes, operator spellings and an opaque ASCII control byte;
- hash outside directive-entry position;
- hash after a comment on the same line;
- a directive marker without an identifier, including marker-only EOF and EOF after an optional SP/HT gap;\n- non-horizontal VT immediately after `#`, which is not part of the optional SP/HT prefix;\n- `>>=` maximal match as UnsupportedOperator `>>` followed by Assign `=`;
- unknown ASCII character and invalid C0 control outside an opaque body;
- NUL and non-ASCII rejection inside a directive body through the inherited global prevalidation.

The frozen new corpus has 23 complete scans and 10 diagnostic cases. Corpus status is raw inputs plus expected events only; it is not implementation or native qualification evidence.

## 8. E3.4 acceptance requirements

E3.4 ACCEPT requires:
1. exact-head Windows Server 2022 AMD64 execution using the accepted Compiler pin and exact issue-pinned Engine starting head;
2. actual Sharnou Compiler-emitted AMD64 PE32+ DLL with exact one-export/two-counted-String ABI;
3. executable-backed non-forwarded export, complete normal/delay/CLR import-directory inspection and independently decoded AMD64 unwind metadata;
4. inherited Compiler regressions exactly 93/93;
5. exact event bytes, spans, line/column state and diagnostics for all 78 corpus rows, including the intentionally repeated `2e` byte sequence under its two case identifiers;
6. exact overlay accounting: the E3.2 numeric transition already accepted by E3.3; exactly four new E3.2-to-E3.4 transitions; exactly four E3.3-to-E3.4 transitions; 19 original E3.2 goldens and 20 original E3.3 goldens unchanged; and all 30 E3.4 corpus rows exact;
7. 156 primary native calls passing exact and one-byte-short output modes, complete record preflight, borrowed source immutability, and external guard-sentinel preservation with fresh >4-GiB input/output pointers;
8. closed SHA-256/size candidate manifest;
9. a separate Windows reviewer that downloads the candidate, independently rehashes every manifest row, independently parses the downloaded PE, independently constructs and verifies the accepted E3.2-to-E3.3 transition, all four E3.2-to-E3.4 transitions and all four E3.3-to-E3.4 transitions, and replays all 156 calls against the downloaded DLL;
10. zero unexplained primary/reviewer mismatches.

Source-only evidence, compiler-only output, host emulation, primary-only success or an uninspected artifact is insufficient. Any missing, stale, incomplete or inconclusive output is REVISE/DEFER, never ACCEPT.

## 9. Explicit exclusions and downstream gates

No production 24-byte token-record serialization, token digests, E1 response-envelope production or integrated 22-vector lexer acceptance (E3.5/E4). No preprocessing execution, conditional stack, include resolution, macro expansion, directive validation, parser, AST, semantic analysis, typed IR, DXBC, SM5, D3D11, renderer or Engine executable changes.

No arrays/general heap/recursion/bitwise/shift operations, Compiler language extension, external compiler/assembler/linker, wrapper, SDK or third-party toolchain. Keep `SharnouRbxAbi.dll` byte-for-byte unchanged. No PR, merge, release or default-branch promotion.

- E3.4 is the sole next authorized substage after E3.3 ACCEPT.
- E3.5 remains blocked until E3.4 ACCEPT.
- E3 aggregate remains NOT ACCEPTED until all five sequential E3 substages qualify.
- E4 remains blocked until E3 aggregate ACCEPT.
- B.3–B.6 and REA6.2 remain downstream-blocked.
