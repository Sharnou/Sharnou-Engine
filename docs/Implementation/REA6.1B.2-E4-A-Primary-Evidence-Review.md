# REA6.1B.2-E4-A — Primary Evidence Review

**Disposition: ACCEPT — E4-A primary lane only.**  
**The B.2 aggregate remains NOT ACCEPTED; E4-B and E4-C remain required.**

## Exact source and run identity

- Engine source SHA: `2d96f2525d7d57cb4ba0a141af34af666472c701`
- Accepted E3 Aggregate base: `8913099892c2e88aeb18813b726f5a2a7f5990b6`
- Workflow run: [48562144600](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48562144600)
- Windows job: `149207079063` — completed SUCCESS.
- Pinned Compiler: `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`
- Compiler regression population: **93/93**, zero failures.
- E4 native primary population: **48/48**, zero failures.
- Primary workflow checks: **8/8**, zero failed checks, zero discrepancies.

## Native implementation identity

The product candidate is `Sharnou.dll` (73,216 bytes), SHA-256:

`00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f`

It contains exactly one named, non-forwarded executable-backed export: `Lexer`. The implementation seed is the accepted E3.5 scanner source. The E4 source SHA-256 is `9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed`; canonicalizing the one public export name back to the accepted E3.5 name yields the frozen E3.5 source digest `7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc`.

## Primary native-call results

| Population | Calls | Result |
|---|---:|---|
| Frozen B.2 corpus | 22 | PASS |
| Positive corpus one-byte-short capacity | 10 | PASS |
| Extension cases | 8 | PASS |
| Transport and pointer precedence | 5 | PASS |
| High-address pointers | 2 | PASS |
| Maximum-token one-byte-short | 1 | PASS |
| **Total** | **48** | **48/48 PASS** |

The primary ledger reports all source-immutability checks, input/output guards, unused output tails, disjoint spans and unique allocations passing. The response distribution was 18 success headers, 12 lexical diagnostic headers and 14 resource/capacity headers. Transport returns were 44 zero, three `-1` null-pointer returns, and one `-2` undersized-header return.

## Product runtime and PE evidence

The actual downloaded candidate was inspected:

- AMD64 PE32+ DLL; seven sections.
- One export: `Lexer`; export-module identity: `Sharnou.dll`.
- Normal imports: **0**; delay imports: **0**; bound imports: **0**.
- Import, TLS, Bound Import, IAT, Delay Import and CLR data-directory entries: all zero.
- `.idata` present and all-zero.
- TLS callbacks absent.
- DLL entrypoint matches the inert loader-safe stub.
- 13 runtime-function records in `.pdata`; all 13 function ranges are ordered and in `.text`; all 13 unwind records resolve into `.xdata` and their hashes match both unwind sidecars and the unwind link map.

The pinned Sharnou PE verifier reported:  
`PASS — AMD64 PE32+ DLL, 7 sections, 1 named exports, 13 runtime functions, no OS imports.`

The PE export table alone does not encode argument types. The source declaration, code-generation path and actual typed four-slot Win64 delegate invocation provide the ABI evidence.

## Downloaded-package inspection

Primary Actions artifact:

- Artifact ID: `16411349477`
- Name: `REA6.1B.2-E4-A-primary-48562144600`
- Outer artifact size: 119,464 bytes
- Outer SHA-256: `1533def7e10f798c3d075c1746355ea0f99f450240ecf67d6cb2ebd8d138d7d5`
- [GitHub Actions artifact](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48562144600/artifacts/16411349477)

The inner candidate package is 503,047 bytes with SHA-256 `ec79724f1c8d64e3ffe1e6f3ae38d9087f4ee286b5dff0829cf4a3b7032667d2`. Its ZIP CRCs passed; all 109 manifest rows matched file sizes and SHA-256 values; all 110 entries were accounted for with no unlisted or missing files.

A post-run inspection independently reopened the downloaded artifact, parsed the PE and unwind records, checked the 48 raw response files against the call ledger, recomputed response hashes and token-record digests, and reconciled the DLL identity. This post-run inspection is supplementary to E4-A and is **not** a substitute for E4-B's separate Windows process and 48 downloaded-DLL replays.

Artifact register: [16413880253](https://github.com/Sharnou/Sharnou-Engine/actions/runs/48562144600/artifacts/16413880253), SHA-256 `c5ba31daafbb3d483fea88729823e321857b20e80080e75da54d51ed3ea1e636`.

## Final disposition and limits

**E4-A: ACCEPT.** Its primary implementation, 48-call native population, pinned Compiler 93/93 regression, product PE/import/unwind boundary, runtime independence evidence and closed primary artifact package all passed on exact Engine source SHA `2d96f2525d7d57cb4ba0a141af34af666472c701`.

This does not accept B.2 aggregate. E4-B remains the next sequential gate and must independently download the exact primary artifact and replay all 48 cases in a separate Windows process. E4-C must then reconcile A and B on the same exact source SHA. B.3 remains blocked until E4-C ACCEPT and still requires its own separate explicit B.3 authorization.

No PR, merge, release, default-branch update or branch promotion was performed.
