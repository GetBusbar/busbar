# Core size plan

The core is held to two down-only ratchets, enforced by `tools/ci-checks`:

- `ci/size/core-lines.tsv`: counted source lines per core crate and their total (`core_lines.rs`).
- `ci/size/core-bytes.tsv`: release binary size per target and profile (`core_bytes.rs`).

A row only goes down. Lower it when the check says so. Raising a row, or adding a new core crate, needs a
justification recorded here: the change, the exact before and after counts, and who accepted it. The comment
block at the top of `core-lines.tsv` carries the per-change detail for each raise; this file is the ledger
those comments and the check's failure messages point at.

## Standing ruling

Owner ruling, 28 Nov 2026: for 2a the core is accepted fat and slow; size work is 2b. Growth in 2a is
recorded, not reclaimed. The PM ACKs each raise under this ruling and the raise is recorded below.

## Admissions

| Date | Change | core-lines total | Delta | Accepted |
|---|---|---|---|---|
| 30 Nov 2026 | Merge skew of engine !3411 (migrate patch writer, merge 26fe96b770) and !3376 (typed secret SDK, merge 7d311a5d7f): each branch was measured green alone; the merged pair counts 7 more lines than the recorded baseline. Rows re-taken at the merged tip by !3421 (5a93b4f8f5, merge 407f461335). | 432197 -> 432204 | +7 | PM ACK under the 28 Nov ruling |
| 1 Dec 2026 | Kickoff row A5: core config binder custody (Q24): `bind_mode` wipes the tree it reads the operator's bag into and every node it replaces, encodes the bound bag into custody, and an instance's kept reference, trust and dest text is wiped with it (a password inside a settings URL was left in freed memory). | 432204 -> 432249 | +45 | PM ACK under the 28 Nov ruling (kickoff row A5) |

Earlier raises (PT1 scopes, the SDK branch and busbar-ffi row, host streaming digest, the !3376 typed SDK
layer 427400 -> 432197) are recorded in the comment block of `ci/size/core-lines.tsv`, each with its ACK.
