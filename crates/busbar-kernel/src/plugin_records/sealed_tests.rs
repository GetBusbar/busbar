// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! H-MCP-AUTHZ N1: REC_SEALED records. Core seals the value at rest (AES-256-CTR, then HMAC-SHA256 under keys
//! HKDF-derived from its at-rest key, label `busbar.records.sealed.v1`), the MAC bound to (plugin, instance,
//! scope, key); a sealed read of a plain row and a plain read of a sealed row are INVALID.

use busbar_contract::Secret;

use super::super::store::{scoped_key, RECORDS};
use super::{backing, caller, clock, get, set_now, subject, START};
use crate::plugin_records::{CommitOp, PluginRecords, RecordsDenied, Scope, StoreRecords};

const AT_REST: [u8; 32] = [0x5A; 32];
const SECRET: &[u8] = b"client-secret-0123456789-abcdefghijklmnop";

async fn sealed_records() -> StoreRecords {
    StoreRecords::with_clock(crate::real_store::core().await, clock)
        .with_at_rest_key(Some(&AT_REST))
}

async fn get_sealed(
    r: &impl PluginRecords,
    who: &busbar_plugin_sdk::host_side::caller::Caller<'_>,
    scope: Scope,
    key: &[u8],
) -> Result<Option<Vec<u8>>, RecordsDenied> {
    let mut out = None;
    let found = r
        .get_sealed(who, scope, key, &mut |value: &[u8]| {
            out = Some(value.to_vec())
        })
        .await?;
    assert_eq!(found, out.is_some(), "found iff the sink was called");
    Ok(out)
}

/// The backend's bytes of `key` in `scope` of `who`'s namespace, as a store operator reads them.
async fn stored(
    r: &StoreRecords,
    who: &busbar_plugin_sdk::host_side::caller::Caller<'_>,
    scope: Scope,
    key: &[u8],
) -> Option<Vec<u8>> {
    let raw = backing(r, who)
        .get(RECORDS, &scoped_key(scope, key))
        .await
        .expect("read")?;
    let seal = crate::seal::lend();
    Some(raw.expose(&seal).clone())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn a_sealed_value_is_not_the_plaintext_at_rest_and_reads_back() {
    set_now(START);
    let r = sealed_records().await;
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();
    r.put_sealed(&who, s, b"reg/c1", SECRET, 0)
        .await
        .expect("put sealed");
    let raw = stored(&r, &who, s, b"reg/c1").await.expect("stored");
    assert_ne!(raw, SECRET);
    assert!(!contains(&raw, SECRET), "the plaintext is not in the row");
    assert!(
        !contains(&raw, &SECRET[..16]),
        "no 16-byte run of the plaintext is in the row"
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Ok(Some(SECRET.to_vec())),
        "round trip"
    );

    // Two seals of one value differ (a fresh IV each time).
    r.put_sealed(&who, s, b"reg/c1", SECRET, 0)
        .await
        .expect("put sealed again");
    assert_ne!(stored(&r, &who, s, b"reg/c1").await.expect("stored"), raw);

    // CLAIM seals too, wins once, and reads back.
    assert_eq!(
        r.claim_sealed(&who, s, b"regfloor/h", SECRET, 600).await,
        Ok(true)
    );
    assert_eq!(
        r.claim_sealed(&who, s, b"regfloor/h", b"other", 600).await,
        Ok(false),
        "a live sealed row is taken"
    );
    let raw = stored(&r, &who, s, b"regfloor/h").await.expect("stored");
    assert!(!contains(&raw, SECRET));
    assert_eq!(
        get_sealed(&r, &who, s, b"regfloor/h").await,
        Ok(Some(SECRET.to_vec()))
    );
    assert_eq!(get_sealed(&r, &who, s, b"missing").await, Ok(None));

    // An expired sealed row reads absent, a CLAIM takes it again, and a sweep returns its space.
    set_now(START + 601);
    assert_eq!(get_sealed(&r, &who, s, b"regfloor/h").await, Ok(None));
    assert_eq!(r.sweep_expired(&who).await, Ok(1));
    assert_eq!(
        r.claim_sealed(&who, s, b"regfloor/h", SECRET, 600).await,
        Ok(true)
    );
    set_now(START);
}

#[tokio::test]
async fn a_sealed_row_copied_under_another_key_scope_or_instance_does_not_open() {
    set_now(START);
    let r = sealed_records().await;
    let who = caller("auth-oauth", "mcp");
    let other = caller("auth-oauth", "mcp-2");
    let s = Scope::default();
    r.put_sealed(&who, s, b"reg/c1", SECRET, 0)
        .await
        .expect("put sealed");
    let raw = stored(&r, &who, s, b"reg/c1").await.expect("stored");
    let rows = backing(&r, &who);
    // Another key of the same namespace.
    rows.put(RECORDS, &scoped_key(s, b"reg/c2"), Secret::new(raw.clone()))
        .await
        .expect("copy");
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c2").await,
        Err(RecordsDenied::Unavailable),
        "another key: the MAC fails"
    );
    // The same key in a subject scope.
    rows.put(
        RECORDS,
        &scoped_key(subject(3), b"reg/c1"),
        Secret::new(raw.clone()),
    )
    .await
    .expect("copy");
    assert_eq!(
        get_sealed(&r, &who, subject(3), b"reg/c1").await,
        Err(RecordsDenied::Unavailable),
        "another scope: the MAC fails"
    );
    // The same key of another instance.
    backing(&r, &other)
        .put(RECORDS, &scoped_key(s, b"reg/c1"), Secret::new(raw.clone()))
        .await
        .expect("copy");
    assert_eq!(
        get_sealed(&r, &other, s, b"reg/c1").await,
        Err(RecordsDenied::Unavailable),
        "another instance: the MAC fails"
    );
    // A flipped ciphertext bit.
    let mut tampered = raw.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    rows.put(RECORDS, &scoped_key(s, b"reg/c1"), Secret::new(tampered))
        .await
        .expect("tamper");
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Err(RecordsDenied::Unavailable),
        "a tampered row: the MAC fails"
    );
    // Another at-rest key does not open the original.
    rows.put(RECORDS, &scoped_key(s, b"reg/c1"), Secret::new(raw))
        .await
        .expect("restore");
    let rekeyed = StoreRecords::with_clock(std::sync::Arc::clone(r.store_for_tests()), clock)
        .with_at_rest_key(Some(&[0x11; 32]));
    assert_eq!(
        get_sealed(&rekeyed, &who, s, b"reg/c1").await,
        Err(RecordsDenied::Unavailable),
        "another at-rest key: the MAC fails"
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Ok(Some(SECRET.to_vec()))
    );
}

#[tokio::test]
async fn sealed_and_plain_reads_never_cross() {
    set_now(START);
    let r = sealed_records().await;
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();
    r.put(&who, s, b"plain", b"value", 0).await.expect("put");
    r.put_sealed(&who, s, b"sealed", SECRET, 0)
        .await
        .expect("put sealed");

    assert_eq!(
        get_sealed(&r, &who, s, b"plain").await,
        Err(RecordsDenied::Invalid),
        "a sealed read of a plain row"
    );
    let mut sink = |_: &[u8]| {};
    assert_eq!(
        r.get(&who, s, b"sealed", &mut sink).await,
        Err(RecordsDenied::Invalid),
        "a plain read of a sealed row"
    );
    assert_eq!(
        r.list(&who, s, b"sealed", 10, &mut |_: &[u8], _: &[u8]| {})
            .await,
        Err(RecordsDenied::Invalid),
        "a LIST that reaches a sealed row"
    );
    assert_eq!(
        r.commit(
            &who,
            s,
            &[CommitOp::Equals {
                key: b"sealed",
                value: SECRET,
                caller: false,
            }],
        )
        .await,
        Err(RecordsDenied::Invalid),
        "an EQUALS predicate never reads a sealed row"
    );
    // Presence is not a read of the value: ABSENT/PRESENT and DEL work on a sealed row.
    assert_eq!(
        r.commit(
            &who,
            s,
            &[CommitOp::Present {
                key: b"sealed",
                caller: false,
            }],
        )
        .await,
        Ok(crate::plugin_records::CommitOutcome::Applied)
    );
    assert_eq!(
        r.claim(&who, s, b"sealed", b"x", 0).await,
        Ok(false),
        "a live sealed row is taken for a plain CLAIM"
    );
    assert_eq!(
        r.claim_sealed(&who, s, b"plain", b"x", 0).await,
        Ok(false),
        "a live plain row is taken for a sealed CLAIM"
    );
    // A plain read of the plain row and a sealed read of the sealed row still answer.
    assert_eq!(
        get(&r, &who, s, b"plain").await.as_deref(),
        Some(&b"value"[..])
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"sealed").await,
        Ok(Some(SECRET.to_vec()))
    );
    r.del(&who, s, b"sealed").await.expect("del");
    assert_eq!(get_sealed(&r, &who, s, b"sealed").await, Ok(None));
}

/// No at-rest key is a permanent refusal (`Refused`, the plugin's DENIED), never `Unavailable` (an outage).
#[tokio::test]
async fn without_an_at_rest_key_a_sealed_need_is_refused_and_nothing_is_written() {
    set_now(START);
    let r = StoreRecords::with_clock(crate::real_store::core().await, clock);
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();
    assert_eq!(
        r.put_sealed(&who, s, b"reg/c1", SECRET, 0).await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(
        r.claim_sealed(&who, s, b"reg/c1", SECRET, 0).await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(stored(&r, &who, s, b"reg/c1").await, None, "nothing stored");
    // A key shorter than 32 bytes seals nothing either.
    let short = StoreRecords::with_clock(crate::real_store::core().await, clock)
        .with_at_rest_key(Some(&[1; 16]));
    assert_eq!(
        short.put_sealed(&who, s, b"reg/c1", SECRET, 0).await,
        Err(RecordsDenied::Refused)
    );
}

/// A config that names no `store:` (UD-09: core runs on its process table) refuses every sealed Need
/// (`Refused`, the plugin's DENIED) even with an at-rest key, and writes nothing; its plain records keep
/// working for the life of the process, as before.
#[tokio::test]
async fn a_storeless_deployment_refuses_sealed_needs_and_keeps_plain_ones() {
    set_now(START);
    let r = sealed_records().await.with_storeless(true);
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();
    assert_eq!(
        r.put_sealed(&who, s, b"reg/c1", SECRET, 0).await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(
        r.claim_sealed(&who, s, b"regfloor/h", b"1", 600).await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Err(RecordsDenied::Refused)
    );
    assert_eq!(stored(&r, &who, s, b"reg/c1").await, None, "nothing stored");
    r.put(&who, s, b"plain", b"value", 0)
        .await
        .expect("plain put");
    assert_eq!(
        get(&r, &who, s, b"plain").await.as_deref(),
        Some(&b"value"[..])
    );
    // A named store (`with_storeless(false)`) with a key seals as usual.
    let named = sealed_records().await.with_storeless(false);
    assert_eq!(
        named.put_sealed(&who, s, b"reg/c1", SECRET, 0).await,
        Ok(())
    );
}

/// The backend row of `key` with its envelope's `expires_at` (bytes 1..9, u64 BE) replaced by `expires_at`, as a
/// store writer would rewrite it; everything else (version, IV, ciphertext, tag) is the row's own.
async fn rewrite_expiry(
    r: &StoreRecords,
    who: &busbar_plugin_sdk::host_side::caller::Caller<'_>,
    scope: Scope,
    key: &[u8],
    expires_at: u64,
) {
    let mut raw = stored(r, who, scope, key).await.expect("stored");
    assert_eq!(raw[0], 2, "a sealed envelope");
    raw[1..9].copy_from_slice(&expires_at.to_be_bytes());
    backing(r, who)
        .put(RECORDS, &scoped_key(scope, key), Secret::new(raw))
        .await
        .expect("rewrite");
}

/// F9 (PT2B W2B-ADV-REV4B, PM GO 1 Dec): a sealed row's MAC binds its expiry, so a store writer cannot extend
/// its life, make it never expire, or make a never-expiring row expire. Rolling a row back to an older sealed
/// value under the same key (with that value's own expiry) is outside the MAC by design: the store is trusted
/// against rollback (H-MCP-AUTHZ, Known limits).
#[tokio::test]
async fn a_sealed_rows_expiry_is_bound_by_its_mac() {
    set_now(START);
    let r = sealed_records().await;
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();

    // (a) PUT with a TTL: a later expiry does not open.
    r.put_sealed(&who, s, b"reg/ttl", SECRET, 600)
        .await
        .expect("put sealed");
    rewrite_expiry(&r, &who, s, b"reg/ttl", START + 86_400).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/ttl").await,
        Err(RecordsDenied::Unavailable),
        "an extended expiry: the MAC fails"
    );
    // (b) ... nor does 0 (never expires).
    r.put_sealed(&who, s, b"reg/ttl", SECRET, 600)
        .await
        .expect("put sealed");
    rewrite_expiry(&r, &who, s, b"reg/ttl", 0).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/ttl").await,
        Err(RecordsDenied::Unavailable),
        "an expiry rewritten to never: the MAC fails"
    );
    // (b) A never-expiring row (TTL 0) given an expiry does not open either.
    r.put_sealed(&who, s, b"reg/never", SECRET, 0)
        .await
        .expect("put sealed");
    rewrite_expiry(&r, &who, s, b"reg/never", START + 600).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/never").await,
        Err(RecordsDenied::Unavailable),
        "an expiry rewritten from never: the MAC fails"
    );

    // (c) CLAIM seals with the expiry it stores (sealed after the store clock is read): its row opens, and its
    // row with a rewritten expiry does not.
    assert_eq!(
        r.claim_sealed(&who, s, b"regfloor/h", SECRET, 600).await,
        Ok(true)
    );
    assert_eq!(
        get_sealed(&r, &who, s, b"regfloor/h").await,
        Ok(Some(SECRET.to_vec())),
        "a claimed row opens under its own expiry"
    );
    let own = u64::from_be_bytes(
        stored(&r, &who, s, b"regfloor/h").await.expect("stored")[1..9]
            .try_into()
            .expect("8 bytes"),
    );
    assert_ne!(own, 0, "a CLAIM with a TTL stores an expiry");
    rewrite_expiry(&r, &who, s, b"regfloor/h", 0).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"regfloor/h").await,
        Err(RecordsDenied::Unavailable),
        "a claimed row's expiry rewritten: the MAC fails"
    );
    // Its own expiry, restored byte for byte, opens again: only the binding moved.
    rewrite_expiry(&r, &who, s, b"regfloor/h", own).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"regfloor/h").await,
        Ok(Some(SECRET.to_vec()))
    );
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// A known-answer row, computed outside the kernel (OpenSSL: HKDF-SHA256 salt `busbar.records.sealed.v1`, IKM
/// [`AT_REST`], info `enc` / `mac`; AES-256-CTR; HMAC-SHA256), so the binding's framing and order are pinned, not
/// checked against themselves (PT2B W2B-ADV-REV4B F7/F9; corev2 mirrors these bytes):
/// - MAC input: framed(`record`, `auth-oauth`, `mcp`, `[0x00]` (the instance scope), `reg/c1`) ‖ `00000008` ‖
///   expires_at u64 BE (START + 600) ‖ iv ‖ ct;
/// - iv `000102..0f`, plaintext `client-secret`.
#[tokio::test]
async fn a_row_sealed_by_the_kernel_formula_opens_and_its_expiry_is_bound() {
    set_now(START);
    let r = sealed_records().await;
    let who = caller("auth-oauth", "mcp");
    let s = Scope::default();
    assert_eq!(START + 600, 0x6b49_d458);
    let row = unhex(concat!(
        "02",
        "000000006b49d458",
        "000102030405060708090a0b0c0d0e0f",
        "5fb73503a06349bfa5bd7eb340",
        "f7abeaf042d79fb132d79fc80edf941b326d4fb3ec45c807174857ada95aee23",
    ));
    backing(&r, &who)
        .put(RECORDS, &scoped_key(s, b"reg/c1"), Secret::new(row))
        .await
        .expect("write the known row");
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Ok(Some(b"client-secret".to_vec())),
        "the kernel opens a row sealed by the formula"
    );
    rewrite_expiry(&r, &who, s, b"reg/c1", START + 601).await;
    assert_eq!(
        get_sealed(&r, &who, s, b"reg/c1").await,
        Err(RecordsDenied::Unavailable),
        "one second more: the MAC fails"
    );
}
