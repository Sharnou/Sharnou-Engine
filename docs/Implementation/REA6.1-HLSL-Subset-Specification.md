# REA6.1 — Bounded HLSL Front-End Language Contract

**State:** SPECIFICATION CANDIDATE; parser implementation is NOT started or qualified.  
**Parent:** REA.6, issue #17.  
**Accepted prerequisite:** REA6.0 ACCEPT, exact Engine head `677c292d0190577133df1aa86edbaf4079fe13fe`, Windows run #16.  
**Scope:** Freeze the exact supported HLSL surface, preprocessing semantics, type rules, deterministic diagnostics, and a reproducible positive/rejection corpus before parser implementation.

## 1. Immutable input binding

REA6.1 is limited to the three accepted REA.4 compilation inputs and the one controlled entry-point negative:

| Input | Repository path | Bytes | SHA-256 |
|---|---|---:|---|
| Engine VS/PS translation unit | `tests/rea4/engine_shader.hlsl` | 603 | `fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1` |
| Macro conditional translation unit | `tests/rea4/macro_probe.hlsl` | 357 | `4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f` |

Pinned Git blob identities at the accepted REA6.0 source head:
- Engine HLSL: `33bd48b65d01a6c2755c857b1afd29d98df137de`
- Macro HLSL: `778cbdb5e91ea18b4f92c50c772e7059941b3508`
- `.gitattributes`: `9cece8e905c0ce40f820a276edeee47879ad29d9`

The adjacent `.gitattributes` entry `*.hlsl -text` preserves canonical LF bytes. The compiler input is the exact file byte span: ASCII, no BOM, no embedded NUL, no appended C-string terminator. A source mismatch is an input-binding failure, not a parser failure.

## 2. Language boundary

This is a closed, fail-closed HLSL subset for the pinned Engine VS, Engine PS, and macro probe. It is not general HLSL compatibility and must not be advertised as such.

A translation unit may contain only the external declaration forms in §3.1. The Engine translation unit contains one constant buffer, one Texture2D, one SamplerState, two structures and two functions. The macro translation unit contains one structure and one function after preprocessing. Unknown syntax, declarations, identifiers, types, methods, operators, intrinsics, or semantics are rejected; there is no permissive fallback, implicit source rewriting, include search, or invocation of another compiler.

### 2.1 Lexical contract

Identifiers are ASCII `[A-Za-z_][A-Za-z0-9_]*`. Keywords and identifiers are case-sensitive. Horizontal/vertical ASCII whitespace is trivia. `//` line comments and non-nested `/* ... */` block comments are trivia; an unterminated block comment is a lexical error. Source bytes outside ASCII, a BOM, embedded NUL, or invalid token bytes are rejected.

Numeric tokens:
- decimal integer: `[0-9]+`;
- decimal float: `[0-9]*\.[0-9]+` or `[0-9]+\.[0-9]*`.

The grammar includes integer and decimal floating literals used in the frozen inputs, including leading-dot floats and unary negative numeric expressions. A numeric token immediately followed by an identifier-continuation character is an invalid numeric token (so suffixes cannot be accepted as a separate identifier). It excludes hexadecimal, exponent notation, digit separators, suffixes such as `f`, and non-decimal forms. There is no string-literal token in the HLSL body. Preprocessor `#error` consumes the rest of its directive line as diagnostic text.

Punctuation/operators admitted by the grammar: `(){}[],:;.`, `=`, `*=`, `*`, `>`, and unary `-`. Square brackets are lexed only so array syntax can produce a stable unsupported-array diagnostic; arrays are not in the grammar. All other operators, including `+`, `/`, `==` in HLSL expressions, increment/decrement, bitwise and logical operators, are rejected. The `==` and `!=` forms below belong only to preprocessor constant expressions.

### 2.2 Preprocessor contract

Directives are recognized only when `#` is the first non-whitespace character on a logical source line. V1 supports exactly:
- `#ifndef IDENT`
- `#if IDENT == DECIMAL_INTEGER`
- `#if IDENT != DECIMAL_INTEGER`
- `#else`
- `#endif`
- `#error message...`

The external macro table is the REA.5 counted macro input. In V1, the only admitted definition is one object-like macro `REA4_TINT_MODE` with a decimal integer value, used with the frozen macro probe. The successful case defines exactly `REA4_TINT_MODE=7`. Missing or wrong values execute the corresponding frozen `#error` and are rejected. Duplicate names, additional macro names, empty names/definitions, function-like macros, and unsupported encodings are rejected. No macro is implicitly invented.

Nested conditional depth is capped at 32, consistent with the REA.5 request-design ceiling. Conditional nesting must balance. A second `#else`, stray `#else`/`#endif`, malformed condition, or depth overflow is a deterministic preprocessing error. Inactive text is not lexed as HLSL, but conditional directives are still parsed sufficiently to maintain nesting. Unsupported directive kinds are rejected, including `#include`, textual `#define`, `#undef`, `#elif`, and `#pragma`. No filesystem, current-directory, environment, network, or include-callback lookup exists.

The macro source's active `#error` is a defined failure path. A correct macro value selects the first color expression; the inactive `#else` branch is discarded before HLSL parsing.

## 3. Normative grammar

The machine-readable copy is `tests/rea6-1/REA6.1-HLSL-Subset.json`. The following EBNF is normative; comments and whitespace are omitted from the token stream.

### 3.1 Translation-unit grammar

```ebnf
translation-unit       = external-declaration, { external-declaration } ;

external-declaration  = cbuffer-declaration
                      | texture-declaration
                      | sampler-declaration
                      | structure-declaration
                      | function-definition ;

cbuffer-declaration   = "cbuffer", identifier, ":", "register", "(",
                        "b0", ")", "{", cbuffer-member, { cbuffer-member },
                        "}", ";" ;
cbuffer-member        = [ "row_major" ], numeric-type, identifier, ";" ;

texture-declaration   = "Texture2D", identifier, ":", "register",
                        "(", "t0", ")", ";" ;
sampler-declaration   = "SamplerState", identifier, ":", "register",
                        "(", "s0", ")", ";" ;

structure-declaration = "struct", identifier, "{", structure-field,
                        { structure-field }, "}", ";" ;
structure-field       = value-type, identifier, ":", semantic, ";" ;

function-definition   = return-type, identifier, "(",
                        parameter, { ",", parameter }, ")",
                        [ ":", semantic ], compound-statement ;
parameter             = value-type, identifier ;

value-type            = numeric-type | identifier ;
numeric-type          = "float" | "float2" | "float3" | "float4"
                      | "float4x4" ;
return-type           = "float4" | identifier ;

compound-statement    = "{", { statement }, "}" ;
statement             = compound-statement
                      | local-declaration
                      | assignment, ";"
                      | if-statement
                      | return-statement ;
local-declaration     = value-type, identifier, [ "=", expression ], ";" ;
assignment            = lvalue, ( "=" | "*=" ), expression ;
lvalue                = identifier, [ ".", identifier ] ;
if-statement          = "if", "(", expression, ")", statement ;
return-statement      = "return", expression, ";" ;

expression            = comparison-expression ;
comparison-expression = multiplicative-expression,
                        [ ">", multiplicative-expression ] ;
multiplicative-expression
                      = unary-expression, { "*", unary-expression } ;
unary-expression      = [ "-" ], postfix-expression ;
postfix-expression    = primary-expression, { sample-invocation | member-selection } ;
member-selection      = ".", identifier ;
sample-invocation     = ".", "Sample", "(", expression, ",", expression, ")" ;

The specific `.Sample(...)` form is recognized before the generic member-selection form.
primary-expression    = numeric-literal
                      | identifier, [ "(", [ argument-list ], ")" ]
                      | "(", expression, ")" ;
argument-list         = expression, { ",", expression } ;

semantic              = "POSITION" | "NORMAL" | "TEXCOORD0"
                      | "SV_POSITION" | "SV_TARGET" ;
numeric-literal       = decimal-integer | decimal-float ;
identifier            = ASCII identifier token ;
```

This EBNF is supplemented by the closed symbol, operator, builtin, semantic and type tables below. An `identifier` in a type position must resolve to one of the structure types declared in the same translation unit. This is not an extension point for arbitrary HLSL types.

### 3.2 Closed declaration/symbol inventory

The exact accepted top-level symbol inventory is:

| Kind | Identifier | Type / binding |
|---|---|---|
| Constant buffer | `Frame` | `register(b0)` |
| Constant-buffer member | `WVP` | `row_major float4x4` |
| Constant-buffer member | `Tint` | `float4` |
| Constant-buffer member | `UseTexture` | `float4` |
| Texture resource | `Albedo` | `Texture2D : register(t0)` |
| Sampler resource | `Samp` | `SamplerState : register(s0)` |
| Structure | `VSIn` | fields below |
| Structure | `PSIn` | fields below |
| Macro-probe structure | `REA4_PSIn` | field below |
| Vertex entrypoint | `VS` | `PSIn VS(VSIn)` |
| Pixel entrypoint | `PS` | `float4 PS(PSIn) : SV_TARGET` or macro-probe `float4 PS(REA4_PSIn) : SV_TARGET` |

Structure field inventory:
- `VSIn`: `float3 p:POSITION`, `float3 n:NORMAL`, `float2 uv:TEXCOORD0`.
- Engine `PSIn`: `float4 p:SV_POSITION`, `float3 n:NORMAL`, `float2 uv:TEXCOORD0`.
- `REA4_PSIn`: `float4 Position:SV_POSITION`.

Parameter and local names are ordinary case-sensitive identifiers. User-defined structure types and fields may only be those explicitly declared in the translation unit. Duplicate declarations or duplicate members are errors.

### 3.3 Type model and semantic rules

The front-end scalar is 32-bit `float`. Supported numeric types are `float`, `float2`, `float3`, `float4`, and row-major `float4x4`. Decimal integer literals are signed 32-bit integer constants and may be converted to float only when consumed as a numeric constructor component, as in `float4(i.p, 1)`. No declared integer, unsigned, boolean, half, double, min-precision, vector-width-8/16, or other matrix type exists in V1.

Structures are typed aggregates used only as function parameters and return values. The only permitted semantics and exact types are:
- `POSITION`: `float3`
- `NORMAL`: `float3`
- `TEXCOORD0`: `float2`
- `SV_POSITION`: `float4`
- `SV_TARGET`: `float4`

Builtin signatures:
- `mul(float4, float4x4) -> float4`; vector is the left operand, matrix is the right operand.
- `normalize(float3) -> float3`.
- `dot(float3, float3) -> float`.
- `max(float, float) -> float`.
- `Texture2D.Sample(SamplerState, float2) -> float4`; only the declared `Albedo.Sample(Samp, uv)` resource/method pattern is admitted.

Constructor signatures used by V1:
- `float3(float, float, float) -> float3`.
- `float4(float3, float) -> float4`.
- `float4(float, float, float, float) -> float4`.

Permitted member selections are closed to the three selectors used by the Engine pixel shader: `float4.x -> float`, `float4.rgb -> float3`, and `float4.a -> float`. Other swizzles or out-of-range components are rejected. `*` is defined only for `float3 * float -> float3`, the vector-times-scalar expression present in the frozen Engine pixel shader; no other multiplication operand pairing is admitted. `>` accepts two scalar floats and yields the conditional boolean. `=` requires an assignable lvalue and exact compatible type. `*=` is admitted only for a `float4` lvalue and `float4` RHS. Unary `-` applies to numeric scalar literals/expressions used in the vector constructor.

No other intrinsic, constructor, conversion, overload, operator, swizzle, resource method, or implicit cast is accepted. In particular `cross`, `saturate`, `lerp`, `pow`, `sin`, `cos`, `SampleLevel`, and general texture/resource operations are unsupported.

The front end records the type, semantic and binding facts for later lowering. Exact cbuffer packing, RDEF byte layout, DXBC signature serialization and register-token encoding are **not** qualified by REA6.1; those are separate REA6.2 backend proof obligations.

### 3.4 Entry-point and profile rules

Only these compile requests are admissible:
- entrypoint `VS`, target `vs_5_0`, in the Engine translation unit;
- entrypoint `PS`, target `ps_5_0`, in the Engine translation unit;
- entrypoint `PS`, target `ps_5_0`, in the macro translation unit with exactly `REA4_TINT_MODE=7`.

The controlled negative requests `REA4_ENTRYPOINT_DOES_NOT_EXIST` with `ps_5_0` against the Engine translation unit. It must fail with stable code `SHN_COMPILE_ENTRYPOINT_NOT_FOUND`. A stage/profile mismatch and any profile outside the three admitted requests fail closed. No other shader model, stage, entrypoint, nonzero compile flags, include callback or macro configuration is implied.

## 4. Deterministic failure contract

A rejection must not emit a successful bytecode payload. The parser/preprocessor reports a stable machine code, phase, source byte offset, 1-based line and column, and deterministic diagnostic text. Exact Microsoft wording/HRESULT parity is not required. The stable failure categories are:
- preprocessing: `SHN_PP_UNSUPPORTED_DIRECTIVE`, `SHN_PP_CONDITIONAL_STRUCTURE`, `SHN_PP_MACRO_TABLE`, `SHN_PP_ERROR_DIRECTIVE`;
- lexical: `SHN_LEX_INVALID_CHARACTER`, `SHN_LEX_INVALID_NUMBER`, `SHN_LEX_UNTERMINATED_COMMENT`, `SHN_LEX_NON_ASCII_SOURCE`;
- syntax: `SHN_PARSE_UNSUPPORTED_ARRAY`, `SHN_PARSE_UNSUPPORTED_OPERATOR`, `SHN_PARSE_UNSUPPORTED_CONSTRUCT`, `SHN_PARSE_UNEXPECTED_TOKEN`;
- typing/semantic: `SHN_TYPE_UNKNOWN_TYPE`, `SHN_TYPE_UNSUPPORTED_BUILTIN`, `SHN_TYPE_INVALID_SWIZZLE`, `SHN_TYPE_ASSIGNMENT_MISMATCH`, `SHN_TYPE_SEMANTIC_MISMATCH`, `SHN_TYPE_CONSTRUCTOR_ARITY`, `SHN_TYPE_REGISTER_BINDING`, `SHN_TYPE_DUPLICATE_MEMBER`;
- request selection: `SHN_COMPILE_ENTRYPOINT_NOT_FOUND`, `SHN_COMPILE_STAGE_PROFILE_MISMATCH`, `SHN_COMPILE_UNSUPPORTED_PROFILE`.

The diagnostic code and phase are normative. Human-readable text may be refined only with an explicit corpus/version update; it must not be nondeterministic or include machine-specific paths.

## 5. Corpus contract and execution order

`tests/rea6-1/REA6.1-Corpus.json` defines four positive controls and twenty-two negative/rejection cases. Each case binds a source ID, entrypoint, target and external macro definitions. Mutations are deterministic byte-preserving text operations against a uniquely occurring anchor in the frozen source. A corpus mutation with a missing or non-unique anchor is itself a corpus-integrity failure and must not be interpreted as a parser result.

The positive cases cover Engine VS, Engine PS, macro PS=7 and comment trivia. The negative cases cover missing/wrong macros, duplicate macro records, unsupported/unbalanced directives, invalid bytes/tokens/numbers/comments, arrays, unsupported operators/types/builtins, invalid swizzles, assignment mismatch, semantic mismatch, constructor arity, register binding, missing entrypoint and profile mismatch.

REA6.1 freezes this grammar and corpus and validates that source bindings, grammar inventory, mutation anchors and case IDs are internally consistent. It does not run a HLSL parser or claim any parser behavior has passed. Parser implementation is a later gated activity after the specification package is independently reviewed and accepted.

## 6. Limits and exclusions

Carry forward the REA.5 request-design ceilings as design constraints, not measured implementation facts: 1,100,000 request bytes; 1 MiB source bytes; 32 macro entries; 256-byte macro names; 1,024-byte definitions; 4 MiB output payload; 4 MiB + 40 response bytes; conditional nesting depth 32; 100,000 tokens. REA6.1 adds no claim that those request/DLL limits have been implemented.

Explicit exclusions: general HLSL, includes, function-like macros, arbitrary macros, arrays, templates, namespaces, user-defined operators, structs nested in structs, overload resolution, multiple function parameters, multiple return values, loops, switch, discard, matrix arithmetic outside the pinned `mul`, arbitrary resource binding, arbitrary semantics, geometry/hull/domain/compute, SM 5.1+, DXIL, debug metadata and Microsoft diagnostic text parity.

## 7. Acceptance checklist

REA6.1 may be ACCEPTED only when independently inspectable evidence proves:
1. the exact two source byte sequences, lengths, SHA-256 and Git blob identities remain pinned;
2. the normative grammar, token inventory, preprocessor semantics, type/signature model, semantic map, binding inventory and excluded-language list are complete and internally consistent;
3. the positive/rejection corpus is closed, all case IDs are unique, every mutation anchor is unique and reproducible, and every rejection maps to a defined stable diagnostic code;
4. the validator passes on an exact-head Windows runner and emits a closed manifest;
5. a second job downloads and independently checks the ZIP, manifest, source identities, grammar/corpus inventories and report.

Acceptance is **SPECIFICATION/CORPUS ONLY**. It does not qualify parser implementation or DXBC/backend behavior. Outcomes remain ACCEPT / REVISE / DEFER / EXCLUDE.
