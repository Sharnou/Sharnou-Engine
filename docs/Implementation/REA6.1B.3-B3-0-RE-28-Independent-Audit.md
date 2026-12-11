# B3-0 — Fresh B3RE Delta Consistency Audit

> **SUPERSEDED / HISTORICAL REFERENCE ONLY — NOT CURRENT C1 OR C2 EVIDENCE.** This document audited a prior candidate JSON identified by SHA-256 `30108575ba29de17d4ffba9136d3ee321df2523bc5fcfb0761e183c04c2e76e3`. That candidate file and its old audit hashes are not the canonical B3RE corpus and are not used by current C1. The current candidate corpus is `tests/rea6-1b2/b3/REA6.1B.3-B3RE-Canonical-Exact-Byte-Corpus.json` (SHA-256 `fbf71d81fe55d10f821de0dc7970c5693fffad98b549c1d2564a7d3dfb184e9a`). This prior audit explicitly records that external independent review was not performed; it must not be treated as C2 or independent acceptance. See [C1 closure](REA6.1B.3-B3-0-RE-C1-Corpus-Closure.md) and [C2 issue #67](https://github.com/Sharnou/Sharnou-Engine/issues/67).

**Disposition: 28/28 reference reconstructions PASS; candidate remains PROPOSED / NOT FROZEN. B3-0 remains DEFER.**

## Exact inputs

- Candidate JSON SHA-256: `30108575ba29de17d4ffba9136d3ee321df2523bc5fcfb0761e183c04c2e76e3`.
- Candidate population: 28 cases, IDs B3RE-001..B3RE-028.
- Existing core population inspected for ID collision: 69 cases.

## Audit performed

A separately authored analysis verifier reconstructed each candidate request from its exact hex or deterministic large-request recipe, checked input length and SHA-256, parsed the candidate SHNP1 fields, reapplied the contract-derived validation and preprocessing rules, rebuilt every SHP1 response, then compared the complete response bytes, field values, lengths and SHA-256 with the candidate record. It did not import or invoke the candidate generator.

## Results

| Check | Result |
|---|---:|
| Candidate cases | 28 |
| Exact request reconstructions | 28/28 |
| Exact expected response reconstructions | 28/28 |
| Unique candidate IDs | 28 |
| Overlap with 69-case core IDs | 0 |
| Fixture/hash/header mismatches | 0 |
| Exceptions / inconclusive cases | 0 |
| Native E4-C SHNP1 execution | Not performed / not supported by E4-C |
| External independent review | Not performed |

The builder was rerun. Its candidate JSON and human-readable report hashes were unchanged, demonstrating deterministic regeneration.

## Limits of this result

This result verifies deterministic candidate serialization and internally consistent reference expectations. It does **not** show that the accepted E4-C DLL implements SHNP1; fresh reverse engineering confirms it does not. It is not a third-party review and is not native runtime qualification. The 28 cases remain candidate test-design material, not recovered original historical tests and not frozen B3 acceptance cases.

## Gate disposition

- B3-0: **DEFER** — separate independent adjudication and normative freeze remain.
- B3-A: **AUTHORIZED / BLOCKED** — B3-0 ACCEPT remains the start condition.
- B3-B: **BLOCKED** — B3-A ACCEPT required.
- B3-C: **BLOCKED** — B3-A and B3-B ACCEPT required on the same exact Engine SHA.