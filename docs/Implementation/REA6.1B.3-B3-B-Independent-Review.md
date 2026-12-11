# REA6.1B.3 B3-B — Immutable Downloaded-Package Independent Review

## Gate boundary

B3-B reviews immutable B3-A5 artifact `16519522584` from primary workflow run `48777526209`. The reviewed Engine source identity is fixed at `4b570a462543dcee3f16287219236727e4b2c5ff`; Compiler pin `915ca1cfd9b6bd2644744a6964cdb5319ebf4e67`; accepted B3-0 corpus SHA-256 `78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad`.

The reviewer workflow commit, workflow blob and reviewer script blob are recorded separately from the Engine source SHA. It runs in a separate Windows Server 2022 AMD64 job. It does not rebuild or import the primary generator, primary test driver or primary in-memory DLL. It loads only the two exact DLLs extracted from the immutable package, each in its own isolated directory.

## Immutable package qualification

The primary artifact must match 983,377 bytes and SHA-256 `21d9a994b0dd3b97de0d698ddd77437248a9628fed5c3c7dc875b549e3a8251a`. Its inner package must match 1,802,788 bytes and SHA-256 `5f02ea0bf4d7ca248d77882be547574910cba7aca2b9e7f16c940dde82766cc9`. The reviewer validates ZIP decompression/CRC, safe relative paths, duplicate/case-colliding paths, package manifest hash, all 359 manifest file hashes and sizes, closed package membership, plus both nested build/native archive hashes and their embedded SHA256SUMS manifests.

## Native PE/COFF review

Both downloaded DLLs are parsed independently as AMD64 PE32+ DLLs. The candidate must expose exactly `Lexer`, have zero import/IAT/TLS/bound-import/delay-import/CLR directories, have a zero-filled 512-byte `.idata`, and a valid entrypoint/export mapping into executable `.text`. Its exception directory must map to `.pdata` with 35 ordered runtime-function records; all associated unwind records must be bounded, version 1, flags zero, and their `.xdata` virtual payload must match the downloaded unwind sidecar byte-for-byte. The E4-C control is checked against its accepted image hash and 13-function unwind boundary.

## Independent replay population

The exact accepted B3-0 corpus is checked by complete file SHA-256, schema, ACCEPT disposition, unique case identities and the 69-core + 28-B3RE population split. All 97 canonical SHNP1 requests are reconstructed from frozen request bytes and called against the downloaded integrated candidate through the existing `Lexer` ABI. The reviewer checks request/response hashes, transport return, every SHP1 header field, exact payload/diagnostic tuple, source immutability, output sentinel tail and memory canaries.

The 48 inherited B.2 calls are reconstructed from the package's frozen prepared matrix and input bytes. Each call is independently executed against both the downloaded candidate and downloaded E4-C control. The reviewer checks expected transport returns, full output-buffer byte parity, SHNP1 header fields, token count and token-byte SHA-256, input immutability, output tail and guards. Null-pointer cases are preserved; high-address lanes must actually use pointers above 4 GiB.

## Evidence and decision semantics

The reviewer writes a 97-case replay ledger, 48-call B.2 parity ledger, separate PE audits, check list, discrepancy ledger, provenance report and SHA-256 manifest. A no-discrepancy PASS qualifies B3-B only. It does not set `b3_aggregate_accepted`, promote product code, authorize B.4 or replace B3-C. B3-C must download and reconcile the immutable primary and independent artifacts on the same exact Engine source SHA.

Any failed assertion is a hard failure. The reviewer must not modify expected product outputs, alter the frozen corpus, rebuild or substitute the candidate DLL.
