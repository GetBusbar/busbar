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
| 2 Dec 2026 | c7 (!3562): an accepted connection whose first bytes are the HTTP/2 client preface (RFC 9113 3.4, cleartext prior knowledge) multiplexes, so a peer's RST_STREAM of its only request no longer closes the session (h2spec generic 3.4, busbar-transport-http job 314494). | 432323 -> 432351 | +28 | PM ACK 1 Dec PST (28 Nov ruling) |
| 2 Dec 2026 | K-P-http-tls (!3520): opt-in optional client certificate mode, `tls.client_auth` / `admin_tls.client_auth: optional` (the TLS listener asks for a client certificate without requiring one; the QA TLS suite needs it). | 432323 -> 432361 | +38 | PM ACK 2 Dec (28 Nov ruling) |
| 2 Dec 2026 | K-P-http-tls (!3521): `Strict-Transport-Security` over TLS and `X-Content-Type-Options: nosniff` on every answer by default (`telemetry.response_headers`), values built once at boot (`security_headers.rs`). | 432323 -> 432443 | +120 | PM ACK pending (28 Nov ruling) |
| 2 Dec 2026 | PT2a H-engine-loader-wipe, refusal-text leak (W-ADV-WIPE H1): the #430 settle check builds its pointer in custody (`SecureString`, which gains a wiping `truncate`) and a refusal prints a pointer only through `shown` (a token holding a resolved value is `***`), so a member name that holds the value is never echoed. busbar-contract +11, plugin-loader +30. | 432323 -> 432364 | +41 | PM ACK pending (28 Nov ruling) |
| 2 Dec 2026 | PT2a H-engine-loader-wipe (Design B r2 after W-ADV-WIPE, PM rulings 1-7): one custody JSON tree, `busbar_contract::secure::SecureJson` (all text in one wiping `SecureVec`, read through the facade's borrowed native reader, written only into custody), replaces the kernel binder's `Wiped` serde tree, document_patch's serde tree and `WipedYaml` (moved to contract as `SecureYaml`), the root boot and settle trees, `Declared`'s trees and every plugin-loader settings tree; `ConfigBinder` hands `SecureVec`. busbar-contract +962, busbar-kernel +266, busbar +79, plugin-loader +71, busbar-core-admin +15, busbar-plugin-sdk +1. | 432323 -> 433717 | +1394 | PM ACK pending (28 Nov ruling) |
| 1 Dec 2026 | PT2a H-engine-hooks-writeback: a stamped boot's plane write-back kept only the top-level core keys, so each registration's own `hooks:` list (lifted off at the plane's declared registration pointers before the plane reads its bag) was dropped from config.yaml. `settle.rs` `keep_registration_hooks` puts the operator's list back at each member and refuses a settled bag stating one; `Settled.registrations` carries the pointers (`min3_settled::answer`). | 432323 -> 432378 | +55 | PM ACK 2 Dec (28 Nov ruling) |
| 2 Dec 2026 | rc1 security fix H-engine-secret-atomic (mr/secret-file-atomic-write): busbar-migrate `write_secrets` writes each lifted `.secret` file atomically (O_EXCL 0600 temporary beside it, fsync, rename over the file, directory fsync; the temporary removed on failure), so a crash mid-write never leaves a partial or exposed secret file (as corev2). busbar-migrate 11258 -> 11264. | 432323 -> 432329 | +6 | PM ACK pending |
| 1 Dec 2026 | rc1 security (H-engine-template-slots): a stamped-boot write-back no longer writes a `${VAR}` slot's resolved environment value into config.yaml. `templates::keep_slots` gives a settled value equal to a slot's resolved reading its slot back, settle never lifts a slot to a secret file, and proof two refuses a slot changed to another scalar. busbar-migrate +53; the exact count at dev 64b59aaf60 was 432318. | 432323 -> 432371 | +48 | PM ACK pending under the 28 Nov ruling |
| 2 Dec 2026 | PT2b settled-guard duplicate keys (mr/settled-guard-duplicate-keys): the settle check refuses a settled answer that states a member twice (BUSBAR-6020), before any check reads the bag keeping the last occurrence, so no reader of the written-back bytes can take a value the guard never judged (`operator_hosts::settled_repeated_member` +54, `chains::repeated_member_refused` and its call +21). | 432323 -> 432398 | +75 | PM ACK pending under the 28 Nov ruling |
| 2 Dec 2026 | rc1 engine integration train !3540 (mr/engine-rc1-train): the 14 members (!3517, !3519-!3524, !3528, !3532-!3536, !3539) each rewrote the total from base 432323; the train sets the rows to the count of the combined tree at 01d9239144 (core_lines.rs count_tree). Dev was 432318 (5 under its row) and !3521 measured +125 against its ACKed +120 (job 297061); the integration owns both skews. | 432323 -> 434089 | +1766 | PM ACK 2 Dec (incl. !3521 +125) |
| 2 Dec 2026 | rc1 train lint fix (!3540): busbar-contract json_tree.rs names write_node's number speller `type SpellNumber<'n>` (clippy::type_complexity, pipeline 73905 lint 1/2 job 308624; the PM brief requires the alias, not an `#[allow]`). busbar-contract 20433 -> 20434. | 434089 -> 434090 | +1 | PM ACK pending (brief W-ENGINE-TRAIN-3 orders the alias) |
| 2 Dec 2026 | rc1 train !3524 credential typecheck (9 expose-copy sites, W-SECJSON): registration names borrowed, member/key text kept in SecureString/SecureYaml custody, the auth binding read in place from its SecureJson bag. busbar 55512 -> 55517, busbar-kernel 197990 -> 197985. | 434090 -> 434090 | 0 | PM ACK pending (net zero) |
| 2 Dec 2026 | rc1 train !3524 loader_bag_wipe L-1 (W-SECJSON): `ImagesBuilder::admit` leaked one 40-byte `Box<ErrorBook>` per admission of an image declaring no D_ERRORS (a real leak, found by the H3b live-bytes assertion); the dataless book is now the constant. plugin-loader 21365 -> 21366. | 434090 -> 434091 | +1 | PM ACK pending |
| 2 Dec 2026 | rc1 train (!3540, !3550 fix): the TLS read path sends what the session queued straight to the carrier (`send_queued`: `write_tls` until none is left, then the carrier flush); tokio-rustls's flush refuses once the session failed, so the rest of a fatal alert never left (red-proof p76317 job 318184). | 434137 -> 434181 | +44 | PM ACK (main, 2 Dec) |
| 2 Dec 2026 | rc1 train (!3540, !3550): the TLS read path sends what rustls queued while reading (a TLS 1.2 no_renegotiation warning, a fatal alert), answer_read; never admitted on its member (W-ENGINE-TLS13 flagged it), measured p76380 macos-verdict 318884. | 434181 -> 434200 | +19 | PM ACK (main, 2 Dec) |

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
