# REA6.1B.3 — B3-A2 Native Macro Admission and Source-Byte Validation

**Tracking issue:** #62  
**Current disposition:** IN PROGRESS — implementation source and qualification harness are prepared; no Windows native result has yet been qualified.  
**Required ancestor:** E4-C Engine source `2d96f2525d7d57cb4ba0a141af34af666472c701`  
**Compiler pin:** `Sharnou/Sharnou-Compiler@915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`

## 1. Scope

B3-A2 consumes only structurally canonical SHNP1 requests already admitted by B3-A1. It performs two ordered checks:

1. Validate the permitted macro-table semantics and decimal definition.
2. Validate every source byte, including bytes in directive bodies and inactive conditional regions.

B3-A2 does not parse directives, expand macro text, evaluate conditionals, construct a source projection, integrate the public Lexer ABI, or alter the accepted E4-C product DLL. The successful response used by the native harness is a private B3-A2 test marker, not a production SHP1 success response.

A1-invalid and A1-resource requests remain upstream dispositions. They are not passed to the A2 native function.

## 2. Macro admission contract

The only admitted macro is the object-like identifier `REA4_TINT_MODE`, encoded as exactly 14 ASCII bytes. At most one macro record is permitted.

- Zero records means the macro is absent.
- One admitted record with decimal value zero means it is defined with value zero. These states are observably distinct in the private test marker.
- Two or more records are rejected at the second 16-byte record.
- Empty name or definition is rejected against the complete 16-byte record.
- Any name other than the exact identifier is rejected over its name byte span.
- A function-like spelling such as `REA4_TINT_MODE()` is not an admitted identifier.
- The definition must be a non-empty sequence of ASCII decimal digits `[0-9]+`.
- Leading zeroes are valid. Signs, whitespace, radix prefixes and non-decimal bytes are invalid.
- The parsed value is limited to the non-negative signed-Int32 range, `0..2147483647`. Overflow is rejected over the complete definition span.

The parser uses checked decimal accumulation: before multiplying by ten and adding a digit, it proves the current value is at most 214748364; when equal, the next digit must be no greater than seven.

## 3. Source-byte policy and diagnostic precedence

The source is a counted byte span. It is not NUL-terminated, normalized, decoded through a host locale, or rewritten.

Every byte is inspected, irrespective of directive or conditional activity:

- NUL is rejected with result code 8193 (`0x2001`).
- Any byte greater than 127 is rejected with result code 8196 (`0x2004`). This rejects UTF-8 BOM bytes at offset zero as well as other non-ASCII encodings.
- The first offending source byte wins. Its diagnostic span is one byte and its offset is relative to the start of the source.
- Line and column are one-based byte positions. LF increments the line and resets the column to one; CR and TAB each advance one byte column.
- Macro-table semantic errors are reported before any source-byte error. Source validation runs only after macro admission succeeds.

Macro errors use result code 4099 (`0x1003`) and the fixed `invalid macro table` payload. Source NUL and non-ASCII errors use fixed payloads `invalid source byte` and `non-ASCII source byte`, respectively. Diagnostic responses are 36-byte SHP1 headers followed by their exact ASCII payloads. When capacity is below the complete diagnostic size but at least 36 bytes, only the resource header is emitted with the exact required size.

The source-byte policy follows the accepted B.2 byte contract: ASCII only, BOM rejected, embedded NUL rejected, byte-based offsets and columns, TAB as one column, and LF as the line transition. CR remains an ASCII whitespace byte and advances one column.

## 4. Native source and export boundaries

The private implementation is in:

- `tests/rea6-1b2/b3/a2/B3A2-MacroSource.sharnou`
- `tests/rea6-1b2/b3/a2/B3A2-MacroSourceProbe.sharnou`
- `tests/rea6-1b2/b3/a2/production/B3A2-Production-Candidate.sharnou`

The probe combines the accepted A1 private parser helpers, the A2 private helpers, and one test-only export, `B3A2Validate`. The separate E4-C-descendant candidate inserts the same private A2 helpers into the original Lexer source while retaining exactly the original public `Lexer` export. It does not contain the test wrapper.

The source implementation avoids introducing helpers with more than four parameters. This keeps every private A2 helper within the already qualified Win64 argument-slot boundary. The candidate is compiled and inspected, but is not loaded or called. The accepted E4-C product DLL is not modified, loaded, or called.

## 5. Qualification matrix

The Windows 2022 x64 qualification must:

- Verify the exact Engine commit, E4-C ancestry, source Git blobs, fixture SHA-256 values, and pinned Sharnou Compiler commit/Stage0 blob.
- Verify byte-exact composition of the A2 test probe and the E4-C-descendant candidate.
- Compile both the test probe and the separate Lexer candidate with the pinned Sharnou Compiler.
- Inspect both actual PE images, including AMD64 PE32+ identity, actual named exports, import/IAT/TLS/bound/delay/CLR directories, and the zero-filled `.idata` section.
- Reconcile candidate `.pdata` entries, exception-directory geometry, embedded `.xdata`, and the compiler unwind sidecar.
- Load only the isolated test DLL and compare exact native output bytes against a separately implemented host oracle.
- Preserve the original request, input/output guard bytes, and output tail bytes for every native test case.
- Account for all 97 frozen B3-0 requests: 71 structurally canonical requests are passed to A2; 21 invalid and 5 resource-limit requests remain explicitly marked as A1-upstream not applicable.
- Exercise absent-versus-defined-zero, decimal boundaries, overflow, non-decimal definitions, empty and maximum-length fields, duplicate/additional macro records, source BOM/NUL/non-ASCII bytes, inactive source regions, CR/LF/TAB positions, diagnostic precedence, output-capacity boundaries, and the one-past A1 resource limits.

The evidence package must include the runner, workflow, private sources, candidate source, baseline Lexer source, frozen fixtures, compile logs, actual DLLs, PE/unwind files, exact case ledger, check ledger, and a SHA-256 manifest.

## 6. Acceptance rule and downstream gates

B3-A2 is ACCEPT only after a successful Windows run on an exact Engine commit and independent inspection of the downloaded artifact establishes that:

1. Every eligible frozen and adversarial case has exact expected native bytes and no discrepancy.
2. The 97-case upstream accounting is complete and reconciles to the accepted A1 classification.
3. The native probe has only its test export and no undeclared dependency boundary.
4. The separately compiled candidate exports only `Lexer`, preserves the baseline, and passes PE/dependency/unwind inspection.
5. Evidence hashes, source pins, compiler pins and run provenance reconcile.

A source commit, successful compilation alone, report declaration, or partial test pass does not establish acceptance. Unknown or incomplete evidence remains IN PROGRESS/REVISE.

B3-A3 (#63) remains blocked until B3-A2 receives ACCEPT. B3-A4 (#64), B3-A5 (#65), B3-B (#46), and B3-C (#47) remain behind their existing gates. No next-stage implementation is included here.
