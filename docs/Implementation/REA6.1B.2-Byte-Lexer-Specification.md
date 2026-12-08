# REA6.1B.2 - Byte-Oriented HLSL Lexer and Source-Span Token Contract

**State:** specification/corpus candidate; no lexer implementation is included.  
**Accepted predecessor:** REA6.1B.1 ACCEPT at Engine head 474423f282c155122dbc05d1f783cd86ea9bf74f.  
**Accepted Compiler prerequisite:** 2ab1ff8b90d4329e3b784ea023d3b3f8179e4794.  
**Parent language contract:** immutable REA6.1 specification blob fee60c7f72d451c6480a6faa586cd744534c8882.

## 1. Purpose and strict boundary

B.2 defines a deterministic byte-oriented lexer for the closed REA6.1 HLSL language subset. It does not implement the lexer. It freezes token kinds, byte spans, position accounting, numeric scanning, comments/trivia, operator classification, directive-line preservation, resource limits and a lexical golden corpus.

The existing REA6.1 parser corpus remains immutable. B.2 lexical cases are additional independent test vectors; they are not the 26 end-to-end HLSL parser cases.

B.2 must not execute preprocessing, build a grammar, build an AST, type-check expressions, generate DXBC, call D3D11, modify the Engine executable or claim renderer behavior.

## 2. Pinned source bytes

The lexer accepts counted byte spans, not NUL-terminated strings. The only positive full-source fixtures are the accepted REA.4 inputs:
- tests/rea4/engine_shader.hlsl: 603 bytes, SHA-256 fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1.
- tests/rea4/macro_probe.hlsl: 357 bytes, SHA-256 4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f.

Their accepted Git blobs and the accepted REA6.1 specification/subset/corpus blobs are frozen in REA6.1B.2-Lexer-Contract.json. A mismatch is an input-binding failure, not a lexer result.

## 3. Position and token record ABI

All offsets and lengths are byte-based. Source offsets are zero-based; line and column are one-based. Each ASCII byte advances one column; TAB is one byte column, not expanded to a visual tab stop. LF increments the line and resets the column to one. SP, HT, VT, FF and CR are trivia; CR does not itself increment the line. No source byte is normalized or rewritten.

A token record is exactly 24 bytes: six consecutive unsigned 32-bit little-endian fields, in this order:

1. kind
2. flags (zero in this version; reserved)
3. source_byte_offset
4. source_byte_length
5. line
6. column

Token spans are non-overlapping and monotonically source ordered. Whitespace and comments do not produce records. Source offsets include all skipped trivia. The record SHA-256 is computed over the concatenated 24-byte records, including EOF, with no header, padding or terminator.

Exactly one EOF record is required on success. EOF has kind 0, source offset equal to the exact counted input length, byte length zero, and the one-based position immediately after the final consumed byte.

The maximum record count is 100,000 including EOF. At 24 bytes per record this is 2,400,000 bytes, below the inherited 4 MiB output-payload ceiling. Checked multiplication and capacity checks are mandatory before record writes. A resource/capacity failure must not be reported as lexical success and must not expose a partial token stream.

## 4. Token kinds

The normative numeric IDs are in the JSON contract. They are fixed in B.2:

| ID | Token kind | Meaning |
|---:|---|---|
| 0 | EOF | One zero-length final record |
| 1 | Identifier | ASCII identifier; keywords remain identifiers |
| 2 | DecimalInteger | [0-9]+ |
| 3 | DecimalFloat | [0-9]*.[0-9]+ or [0-9]+.[0-9]* |
| 4-13 | Punctuation | Parentheses, braces, brackets, comma, colon, semicolon and dot |
| 14-18 | Supported operators | =, *=, *, >, unary - |
| 19 | UnsupportedOperator | Recognized operator spelling excluded by REA6.1; preserved for later parser rejection |
| 20 | PreprocessorHash | The directive-leading # byte |
| 21 | PreprocessorDirective | The directive identifier following # |
| 22 | PreprocessorBody | Opaque bytes from after the directive identifier through the byte before LF |

IDs 4-13 and 14-18 have exact names in the machine-readable contract. Unknown punctuation/bytes that are not in the recognized operator inventory are lexical errors.

## 5. Lexical rules

### 5.1 Identifiers and numbers

Identifiers are ASCII [A-Za-z_][A-Za-z0-9_]* and case-sensitive. Keywords are not a distinct token category; later stages decide keyword meaning.

Decimal integers are [0-9]+. Decimal floats are [0-9]*.[0-9]+ or [0-9]+.[0-9]*, including .5 and 1.. Unary minus is a separate Minus token.

Hexadecimal, exponent notation, digit separators and numeric suffixes are excluded. If a numeric spelling is immediately followed by an identifier-continuation byte, return SHN_LEX_INVALID_NUMBER; the diagnostic span starts at the numeric token and covers the numeric spelling plus the contiguous identifier continuation. This prevents suffixes from silently becoming a second identifier.

### 5.2 Trivia and comments

ASCII whitespace and comments are skipped and do not create token records. // consumes through but not including LF; EOF terminates a line comment validly. /* ... */ is non-nested and closes at the first */. An unterminated block comment returns SHN_LEX_UNTERMINATED_COMMENT at its opening /*, spanning from the opener through EOF.

Line and column accounting continues through every skipped byte, including newlines inside block comments.

### 5.3 Operators and punctuation

Longest-match recognition is required. In particular, *= must be one MultiplyAssign token, not Multiply plus Assign. The accepted REA6.1 operators are tokenized with their dedicated IDs.

Recognized but unsupported operator spellings use one UnsupportedOperator token per maximal spelling from the explicit inventory, including +, /, ==, !=, <, <=, >=, ++, --, &&, ||, !, bitwise operators and the additional listed forms. They are not lexical errors: the parser stage later maps them to SHN_PARSE_UNSUPPORTED_OPERATOR. This distinction is necessary for deterministic phase ownership.

Square brackets are emitted as LeftBracket/RightBracket so the later parser can produce SHN_PARSE_UNSUPPORTED_ARRAY. A quote in HLSL body mode is an invalid character, not a string token. Unknown punctuation such as @ returns SHN_LEX_INVALID_CHARACTER.

### 5.4 Directive-line preservation for B.3

A # is a directive introducer only when it is the first non-whitespace byte on the logical line. B.2 emits:
- PreprocessorHash spanning #;
- PreprocessorDirective spanning the following ASCII identifier (after optional horizontal whitespace);
- PreprocessorBody spanning the exact remaining bytes through but not including LF, even if zero length.

The body is opaque. Quotes, comment delimiters, unsupported directive payload and #error text remain raw body bytes rather than HLSL tokens. Non-ASCII and NUL are still rejected anywhere in the source, including a directive body.

B.2 does not decide whether a directive is supported, evaluate macro expressions, pair conditionals, select active text or report #error. Those are B.3 responsibilities. A # anywhere else returns SHN_LEX_INVALID_CHARACTER.

## 6. Deterministic diagnostic contract

Only the existing REA6.1 lexical diagnostic categories are used:
- SHN_LEX_INVALID_CHARACTER
- SHN_LEX_INVALID_NUMBER
- SHN_LEX_UNTERMINATED_COMMENT
- SHN_LEX_NON_ASCII_SOURCE

Each lexical diagnostic contains code, phase, byte offset, byte length, 1-based line and 1-based byte column. First offending source byte wins. No host paths, locale-dependent text or runtime-specific wording is included.

Source-size, token-count and output-capacity exhaustion are bounded resource outcomes, not new lexical diagnostic codes. They return no successful token stream and no partial output.

## 7. Corpus and phase separation

REA6.1B.2-Lexer-Corpus.json contains 22 lexical vectors: ten token-success cases and twelve lexical rejection cases. Successful cases include exact expected token counts and SHA-256 digests of canonical 24-byte records. Rejection cases pin diagnostic code, byte offset, byte length, line and column.

The corpus deliberately verifies that unsupported operators are tokenized for later parser rejection; brackets are tokenized for later array rejection; directive bodies remain opaque; strings are not admitted in HLSL mode; numeric suffix/exponent/hex forms fail at the numeric token; comments and whitespace are skipped without losing source offsets; EOF is emitted once at the exact byte-span end.

The B.2 specification/corpus validator materializes and hashes fixtures only. It does not execute a lexer. B.2 implementation qualification requires a later native Sharnou lexer to match every golden record digest and diagnostic location on exact-head Windows and in an independent downloaded-artifact replay.

## 8. Explicit non-goals

No preprocessor execution, conditional stack, parser, AST, type checker, typed shader IR, DXBC, SM5, D3D11, rendering, array/heap assumption, source-pointer retention, external compiler or third-party toolchain is in this milestone. The accepted REA6.1 spec/corpus and original REA.4 HLSL byte sequences remain immutable.
