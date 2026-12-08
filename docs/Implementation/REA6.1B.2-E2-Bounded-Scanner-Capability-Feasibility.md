# REA6.1B.2-E2 — Bounded Scanner Capability Feasibility

**Final disposition:** ACCEPT — exact-head Windows primary execution and independent downloaded-package replay both passed.  
**Milestone status:** E2 ACCEPTED. E3.1 is now the sole next authorized substage.  
**Accepted starting Engine head:** `8835b9f61b41fbcb85bd062d4bc8e51d260a3f74`  
**Compiler pin:** `Sharnou/Sharnou-Compiler@2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`  
**Required runner:** Windows Server 2022, AMD64, build 20348.

This gate proves a deliberately bounded scalar-state language/runtime profile. It is not scanner implementation, and it does not execute the accepted 22-vector lexical corpus.

## 1. Native source fixture

The committed fixture is `tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou`.

It contains one exported function:

```text
export fn SharnouRea61B2E2CapabilityProbe(string input, string output)
```

The export therefore retains exactly two counted String parameters and the inherited four Win64 general-purpose argument slots. Three non-exported helpers exercise these call shapes:

- `String + Integer`
- `String + Integer + Integer`
- A nested helper which calls both forms.

The probe performs a String local initialization and reassignment, obtains the counted input length, reads bounded bytes with `sh_span_read_u8_at`, and writes the result with `sh_span_write_u8`.

### 48 simultaneously live scalar locals

The export initializes `slot_00` through `slot_47` independently to values 1 through 48. All 48 locals remain live together, are each incremented, and are each copied to a distinct output byte. The observable expected values are 2 through 49. This verifies initialization, mutation and readback rather than merely declaring unused locals.

### Control flow and arithmetic

The same function contains nested `if/else` blocks, nested lexical scopes, and a `while` loop with a mutated loop counter. It observes all six integer comparisons: `<`, `>`, `<=`, `>=`, `==`, and `!=`. Three runtime inputs cover less-than, greater-than and equality cases, so the comparison outcomes are not limited to one constant-only branch result.

Arithmetic derives from the input bytes and is bounded to the supplied cases. It exercises signed addition, subtraction, multiplication and division. The divisor is the second input byte. A zero-divisor case takes the guard's non-division branch; division is executed only for nonzero divisors. No overflow or undefined arithmetic is deliberately invoked.

## 2. Deterministic native replay matrix

The export receives a four-byte source span and a caller-owned output span. Each case is run twice: once with the exact 66-byte capacity and once with a 65-byte capacity. The physical output allocation includes one extra sentinel byte beyond the advertised capacity.

| Input bytes | Comparison tuple (<, >, <=, >=, ==, !=) | Branch score | Arithmetic (sum, difference, product, quotient) | Helper outputs (2-arg, 3-arg, nested) | Exact return |
|---|---|---:|---|---|---:|
| `07 0B 0D 11` | `1,0,1,0,0,1` | 7 | `18,7,14,1` | `15,33,48` | 12 |
| `05 03 09 0C` | `0,1,0,1,0,1` | 9 | `8,5,10,3` | `7,29,36` | 16 |
| `00 00 01 02` | `0,0,1,1,1,0` | 5 | `0,0,0,0` | `4,21,25` | 9 |

The 66 output bytes have fixed positions:

- 0–47: all mutated scalar locals, values 2–49.
- 48–53: the six comparison results in the order shown above.
- 54: loop total (3).
- 55: nested branch score (7, 9 or 5 by case).
- 56–59: addition, subtraction, multiplication and guarded division.
- 60–62: counted String length, source byte 0 and source byte 1.
- 63–65: two-argument helper, three-argument helper and nested helper result.

For the one-byte-short run, the first 65 output bytes must match the exact-run prefix. The write at offset 65 must return the failure value, and the sentinel at physical offset 65 must remain unchanged. For exact capacity, all 66 bytes must match and the sentinel at physical offset 66 must remain unchanged.

Every invocation uses a fresh input/output allocation above 4 GiB. The input bytes must remain unchanged. Independent replay uses newly allocated buffers and compares its actual return values, output hashes and sentinels with the primary records.

## 3. Actual DLL and ABI inspection

The primary runner compiles the checked-in Sharnou source using the pinned Sharnou Compiler into an actual AMD64 PE32+ DLL, verifies it with the pinned Sharnou PE verifier, and inspects the emitted image.

Required observations:

1. The exact one-name export set is present.
2. The export RVA is backed by executable section bytes and is not a forwarder.
3. The complete normal-import, delay-import and CLR directory entries are inspected. For this bounded probe, all three must be absent; a nonempty or malformed directory fails the gate.
4. AMD64 `.pdata` and `.xdata` records are bounded and decoded. The exported function must have valid unwind metadata and at least 192 bytes of decoded stack allocation, consistent with the 48 simultaneously live scalar slots.
5. The actual export is invoked through the two-counted-String/four-slot Win64 delegate. Both pointers must exceed 4 GiB.
6. The native process must return successfully for all exact and one-byte-short cases, preserve caller-owned source bytes, preserve sentinels, and produce the exact output and return values.

The evidence reports the actual DLL's SHA-256 and byte length. It does not substitute a synthetic DLL, host-side reimplementation, compiler source example or compile-only result for native execution.

## 4. Regression and independent downloaded-package review

The primary Windows runner executes the inherited Compiler suites and requires exactly:

| Suite | Required |
|---|---:|
| PE DLL exports | 26/26 |
| PE DLL host invocation | 33/33 |
| String pointer/length ABI | 11/11 |
| Stage 7A | 23/23 |
| **Total** | **93/93** |

The primary candidate ZIP contains the source, actual DLL, source identities, PE audit, suite results, native replay records, capability/exclusion profile, primary report and a closed SHA-256/size manifest.

A separate Windows job downloads that ZIP. It does not trust the primary PE or replay conclusions: it independently checks path safety, rejects duplicate members, recomputes every manifest hash and size, checks exact Engine/Compiler pins and suite totals, parses the downloaded DLL's PE export/import/unwind structures, loads the downloaded DLL, resolves the exact export and replays all six native cases. The reviewer compares its output hashes, return values and sentinels with the primary records.

A primary candidate without a successful downloaded-package review is not qualified.

## 5. Capability exclusions

The report must keep these constructs explicitly **NOT USED / NOT QUALIFIED**:

- arrays and general heap allocation;
- recursion;
- modulo/remainder;
- bitwise operations and shifts;
- compound assignment;
- `break` and `continue`;
- nested-function return.

No language extension is authorized by E2. If a required positive case cannot be expressed in the pinned Compiler, stop with REVISE/DEFER and isolate the smallest prerequisite as a separate gate. Do not broaden the language to make the probe pass.

## 6. Acceptance rule

E2 may be ACCEPT only after all of the following evidence exists for one exact Engine head:

- exact starting-head ancestry and exact Compiler pin;
- exact source fixture and frozen B.2/E1 input identities;
- successful real DLL emission and 93/93 inherited regressions;
- successful execution of all six native boundary cases;
- actual PE export, executable-section, forwarder, import-directory and unwind inspection;
- independently downloaded candidate package with complete manifest closure;
- independent reinspection of the downloaded DLL and successful native replay;
- zero unexplained mismatches between primary and independent replay.

Missing, incomplete, stale, inconclusive, failed or primary-only evidence is not ACCEPT. Outcomes remain ACCEPT / REVISE / DEFER.


## 7. Final qualification evidence — ACCEPT

Windows Server 2022 AMD64 workflow [run 48055254016](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48055254016) completed successfully on exact Engine head `db6a1449385e15cbc30aa09fb0932890dbc47e04`, rooted at accepted E2 starting head `8835b9f61b41fbcb85bd062d4bc8e51d260a3f74`, with Compiler pin `2ab1ff8b90d4329e3b784ea023d3b3f8179e4794`.

- Primary exact-head Windows job: **23/23 checks, 0 failures**.
- Independent downloaded-package Windows job: **30/30 checks, 0 failures**.
- Inherited Compiler regressions: **93/93** (PE exports 26/26, PE host invocation 33/33, String pointer/length ABI 11/11, Stage7A 23/23).
- Actual emitted DLL: AMD64 PE32+, 23,040 bytes, SHA-256 `4947f22bf68aab3ab73141517c2bf6d761cbeecde3f564456f429bc2ef029c73`.
- Export boundary: exactly one named executable-backed export, no forwarder; normal-import, delay-import and CLR directories are all absent.
- Unwind: four runtime-function entries independently decoded; exported-frame allocation is 14,840 bytes and exceeds the 192-byte live-local lower bound.
- Native replay: all six primary cases and all six independent downloaded-DLL replays passed. Input and output pointers exceeded 4 GiB; exact 66-byte output and one-byte-short 65-byte output behaved as specified; all sentinels remained `0xA5`; primary and independent return values/output hashes matched.
- Candidate outer artifact SHA-256: `c9d8f98e9efcc8ee810d8e1e213961939964bae9e0b7a225eb48922ec511ff68`.
- Candidate inner ZIP SHA-256: `9443ed5289eabd199a94f4daff38b00d492f709254c4efb76fc3473b554269dd`.
- Independent review artifact SHA-256: `f85409121a2ea56b16cde814c7f62d7290a9535b65972a600479166df84ad9eb`.
- Downloaded candidate manifest: **17/17 non-manifest payload members** independently rehashed and size-verified; exact closure, no duplicate or unsafe paths.
- Accepted E2 fixture Git blob: `5e50bf924993736ffb0988b87c3db43412f7369c`.

Earlier failed attempts identified and corrected E2 harness/test defects before the accepted run: explicit native interop argument typing, a nested-helper test offset inconsistent with its own expected vector, PowerShell helper-name recursion shadowing external `git`, and malformed `[BitConverter]` invocation syntax. These changes did not change the accepted Compiler pin or add language features.

**Boundary:** E2 proves bounded capability feasibility only. It did not implement the scanner and did not execute any lexical corpus vector. Primary and independent reports record `lexer_implemented=false`, `lexical_vectors_executed_by_lexer=0`, and `b2_aggregate_accepted=false`.


## 8. Explicit boundary after E2

Even an E2 ACCEPT proves only bounded capability feasibility. It does not accept B.2 as a whole, implement the lexer, execute any of the 22 lexical vectors, or authorize B.3–B.6.

- E3.1 byte cursor and source-position state is the sole next authorized substage.
- E3.2–E3.5 remain blocked until their immediate predecessor substage is ACCEPTED.
- E4 integrated 22-vector lexical qualification remains blocked until E3 ACCEPT.
- B.3 preprocessor, B.4 parser, B.5 semantic analysis, B.6 integration and REA6.2 remain downstream-blocked.
- No DXBC/SM5/renderer or final Engine executable/import-table claim is made.
- No D3DCompiler_47.dll delegation, external compiler/assembler/linker/toolchain, wrapper or SDK is permitted.
- `SharnouRbxAbi.dll` remains unchanged.
- No PR, merge, release or default-branch promotion is authorized.

## 9. E2 internal evidence gates

These are sequential sub-gates within E2, not separate authorizations to begin scanner implementation:

- **E2.1 — Probe source and ABI shape:** exact one-export, two-String source; 48 live scalar locals; required helper signatures and explicit exclusions.
- **E2.2 — Pinned compiler and regression:** exact compiler/source identities, native DLL emission and 93/93 inherited suite.
- **E2.3 — PE and native runtime:** export/import/unwind inspection; >4-GiB pointers; six exact/one-short native executions.
- **E2.4 — Independent package replay:** downloaded ZIP manifest closure, independent PE analysis and six native replays.

The E2 aggregate is ACCEPTED: all four evidence gates passed on the same exact Engine head. E2 is ACCEPTED; E3.1 is the sole next authorized substage. E3.2–E3.5, E4 and all later work remain blocked by their stated gates.
