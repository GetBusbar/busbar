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
| 1 Dec 2026 | Dev skew after !3421: !oauth-as-2a (1dc3ed2ac7, busbar-core-oauth2 +9), the aikido conformance/ffi fixes (3e6c4837a0, busbar-ffi +9) and xdialect check 4 (823347b276, busbar-core-admin +1) merged while no engine test shard ran, so core_lines_tests stayed red unseen (dev test job 260200: 432222 at ac7bda09); busbar -2 and busbar-migrate -2 since. Rows re-taken at dev f8207e309e. | 432204 -> 432219 | +15 | PM ACK pending under the 28 Nov ruling |
| 1 Dec 2026 | Kickoff row A5: sdk typed auth `OutboundIn::records` and `OutboundRecord` (an auth plugin walks an outbound request as sent and refuses a framing fault or a non-UTF-8 scope, as `LoginIn::records` lets it for a login). | 432219 -> 432252 | +33 | PM ACK under the 28 Nov ruling (kickoff row A5) |
| 1 Dec 2026 | Kickoff row A5: core config binder custody (Q24): `bind_mode` wipes the tree it reads the operator's bag into and every node it replaces, encodes the bound bag into custody, and an instance's kept reference, trust and dest text is wiped with it (a password inside a settings URL was left in freed memory). | 432252 -> 432297 | +45 | PM ACK under the 28 Nov ruling (kickoff row A5) |
| 1 Dec 2026 | Kickoff row A8 (!3464): `busbar --validate` names the crypto features the linked backend refuses (`root::cli::refused_crypto_line`), closing the gap busbar-engine-fips FIPS-EVIDENCE §4 states (D8). | 432297 -> 432323 | +26 | PM ACK 2 Dec (28 Nov ruling) |
| 2 Dec 2026 | Kickoff F2 (W-MCP-F2-DESIGN, !3497): a detached session registers every DETACH key it names (a listen stream watching several members or resources heard only the last), a held channel with nothing attached closes after its idle time (it stayed open until the member closed it), and a signal reaching many sessions is copied once. Rows re-taken at dev 64b59aaf60 (busbar -5, busbar-core-admin -1). | 432323 -> 432386 | +63 | PM ACK 2 Dec (28 Nov ruling) |
| 2 Dec 2026 | Kickoff F2 C.2 (W-MCP-F2-DESIGN): the per-member prober also sights (IF 12.14): `PlaneTrust::due` had no caller and a channel's DX_RESIGHT was only logged; the prober now runs TGT_SIGHT when the trust book holds a member due and at once on a resight, and records its SIGHT in the trust book. | 432386 -> 432656 | +270 | PM ACK 2 Dec (28 Nov ruling) |
| 2 Dec 2026 | Kickoff F2 C.1 (W-F2-HOLD, !3502): the HTTP hold model (MCP F2 §C.1, C.4): a listen session holds a 2026 HTTP member's stream open (`CH_WATCH` holds on a held-request channel, plane revision 4), so the member's own notifications reach the relay; the hold's POST body, separate instance and per-member hold budgets, a hold's CH_ATTACH on the first inbound message, non-blocking hold attaches, and a transparent reopen of a cleanly ended stream. | 432656 -> 433636 | +980 | PM ACK 2 Dec (28 Nov ruling; PM message to W-F2-HOLD taking over !3502) |
| 2 Dec 2026 | Kickoff F2 C.1, PT2B review #10 (W-F2-HOLD, !3502): a held stream that ends within 10 s of its open counts as an end under the respawn window, so a member that answers and closes at once is reopened 100 ms doubling and held off after the fifth end (it was re-requested ten times a second, for ever). | 433636 -> 433654 | +18 | PM ACK owed (28 Nov ruling) |
| 2 Dec 2026 | Kickoff F2 §12 (W-F2-HOLD, !3505): per-caller holds present a verified subject's own connection grant only (never the anonymous one or a forged scope), end at `limits.caller_watch_reauth_s` (default 60 s, the cross-replica revocation bound), end at once on a same-node revoke, and count against a per-subject cap of 16 lines. | 433654 -> 433886 | +232 | PM ACK owed (28 Nov ruling) |

### core-bytes (the minimal-core download budget)

`ci/size/core-bytes.tsv` is the minimal-core size budget of the two-download strategy: the core-only binary
plus separately downloaded, signed plugin files whose signature and ABI fingerprint the loader verifies on
admission (`crates/plugin-loader/src/admit.rs`). The bundle (core + in-scope plugins linked in) is assembled
and budgeted in the qa release candidate only (D11), never here.

| Date | Change | Row | Before -> after | Accepted |
|---|---|---|---|---|
| 1 Dec 2026 | Re-measured at dev ff068df95d (pipeline 64103, `build: [busbar]` job 269040): the seed of 3aeb64f3e4 predates the 2a merges since 24 Nov | aarch64-unknown-linux-gnu thin-cgu16 | 86822536 -> 90184920 (+3362384, +3.9 %) | recorded under the 28 Nov ruling; PM ACK on this MR |
| 1 Dec 2026 | New rows, first measurement (jobs 269044, 269024) | x86_64-unknown-linux-gnu, aarch64-apple-darwin thin-cgu16 | 104505696; 119942408 | new rows |

Earlier raises (PT1 scopes, the SDK branch and busbar-ffi row, host streaming digest, the !3376 typed SDK
layer 427400 -> 432197) are recorded in the comment block of `ci/size/core-lines.tsv`, each with its ACK.
