// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the issuer's store keeps per client and what its sweep reclaims.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_engine::atrest::Sealer;
use oauth_as::client::ClientId;
use oauth_as::consent::ConsentRecord;
use oauth_as::scope::ScopeSet;
use oauth_as::store::{RevocationWindow, Storage as _};
use oauth_as::token::{IssuedToken, RefreshTokenRecord, RefreshTokenState};

use super::shared::{atomic, digest, tombstone, Kept};
use super::shared_tests::{fixture, runtime};

const CLIENT: &str = "client-1";
type Address = ([u8; 16], Vec<u8>);

fn sealer() -> Sealer {
    Sealer::of_material(&[0x21; 32]).expect("sealer")
}

fn kept(id: &str) -> (Kept, fixture::Held) {
    let (store, held) = fixture::store(id);
    (Kept::sealed(store, sealer()).expect("kept"), held)
}

fn mem(held: &fixture::Held) -> std::sync::MutexGuard<'_, fixture::Mem> {
    held.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The rows whose schema name contains `schema`.
fn rows(held: &fixture::Held, schema: &str) -> Vec<(Address, Vec<u8>)> {
    let named = |key: &[u8]| key.windows(schema.len()).any(|w| w == schema.as_bytes());
    let mem = mem(held);
    let rows = mem.rows.iter().filter(|((_, key), _)| named(key));
    rows.map(|(at, value)| (at.clone(), value.clone()))
        .collect()
}

/// The one client's bucket row and its JSON.
fn bucket(held: &fixture::Held) -> (Address, String) {
    let mut found = rows(held, "bucket.atomic.v1");
    assert_eq!(found.len(), 1);
    let (at, sealed) = found.remove(0);
    let text = String::from_utf8(sealed).expect("an envelope");
    let (schema, id) = (atomic("bucket"), digest(CLIENT));
    let plain = sealer().open_credential(["oauth-as", &schema, &id, "cell"], &text);
    let plain = plain.expect("the bucket opens").as_slice().to_vec();
    (at, String::from_utf8(plain).expect("JSON"))
}

fn at(offset: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(fixture::OBSERVED_AT + offset)
}

fn scope() -> ScopeSet {
    ScopeSet::from_tokens(["read".to_owned()]).expect("scope")
}

fn token(access: &str, ttl: u64) -> IssuedToken {
    let subject = Some("sub-1".to_owned());
    let client = ClientId::new(CLIENT);
    IssuedToken::new(access, client, subject, scope(), at(0), at(ttl))
}

fn refresh(value: &str, family: &str, state: RefreshTokenState) -> RefreshTokenRecord {
    let subject = Some("sub-1".to_owned());
    let mut record =
        RefreshTokenRecord::new(value, ClientId::new(CLIENT), subject, scope(), family);
    record.expires_at = Some(at(3600));
    record.state = state;
    record
}

fn window() -> RevocationWindow {
    RevocationWindow {
        recorded_at: at(0),
        until: at(7200),
    }
}

async fn state_of(kept: &Kept, value: &str) -> Option<RefreshTokenState> {
    let read = kept.get_refresh_token(value).await.expect("read");
    read.map(|record| record.state)
}

#[test]
fn spent_refresh_tokens_leave_the_bucket_and_still_prove_reuse() {
    let (kept, held) = kept("store-spent");
    let spent = Some(RefreshTokenState::Spent);
    runtime().block_on(async {
        for n in 0..5 {
            let record = refresh(&format!("rt-{n}"), "fam", RefreshTokenState::Spent);
            let written = kept.put_refresh_token(record).await.expect("put");
            assert!(written.is_applied());
        }
        let live = refresh("rt-live", "fam", RefreshTokenState::Active);
        let written = kept.put_refresh_token(live).await.expect("put");
        assert!(written.is_applied());
        let (_, json) = bucket(&held);
        assert_eq!(json.matches("\"Spent\"").count(), 0, "{json}");
        assert_eq!(json.matches("\"Active\"").count(), 1, "{json}");

        // The library takes a presented token, and puts it back when it could not act on it.
        assert_eq!(state_of(&kept, "rt-3").await, spent);
        let taken = kept.take_refresh_token("rt-3").await.expect("take");
        let taken = taken.expect("the spent record");
        assert_eq!(
            (taken.state, taken.family_id.as_str()),
            (RefreshTokenState::Spent, "fam")
        );
        let again = kept.take_refresh_token("rt-3").await.expect("take");
        assert!(again.is_none(), "taken once");
        let restored = kept.put_refresh_token(taken).await.expect("put back");
        assert!(restored.is_applied());
        assert_eq!(state_of(&kept, "rt-3").await, spent);

        // Its family revoked, a spent token is as unknown as the live one.
        kept.revoke_token_family("fam", window())
            .await
            .expect("revoked");
        for value in ["rt-0", "rt-3", "rt-live"] {
            assert_eq!(state_of(&kept, value).await, None, "{value}");
        }
        // A revoked family takes no spent record either.
        let late = refresh("rt-late", "fam", RefreshTokenState::Spent);
        let refused = kept.put_refresh_token(late).await.expect("put");
        assert!(refused.is_refused());

        // The records go once their chain has expired.
        kept.sweep_expired(at(3601)).await.expect("swept");
        assert!(rows(&held, "rt-spent").is_empty());
    });
}

#[test]
fn a_spent_token_an_earlier_build_kept_in_the_bucket_is_read_and_moved_out() {
    let (kept, held) = kept("store-spent-legacy");
    let spent = Some(RefreshTokenState::Spent);
    runtime().block_on(async {
        let record = refresh("rt-old", "fam", RefreshTokenState::Active);
        let written = kept.put_refresh_token(record).await.expect("put");
        assert!(written.is_applied());
        let (address, json) = bucket(&held);
        let json = json.replace("\"Active\"", "\"Spent\"");
        let (schema, id) = (atomic("bucket"), digest(CLIENT));
        let sealed = sealer().seal_credential(["oauth-as", &schema, &id, "cell"], json.as_bytes());
        let sealed = sealed.expect("sealed").into_bytes();
        mem(&held).rows.insert(address, sealed);

        assert_eq!(state_of(&kept, "rt-old").await, spent);
        kept.sweep_expired(at(0)).await.expect("swept");
        let (_, json) = bucket(&held);
        assert!(!json.contains("\"Spent\""), "{json}");
        assert_eq!(state_of(&kept, "rt-old").await, spent);
        // The client gone, so are the tokens it had spent.
        let client = ClientId::new(CLIENT);
        kept.delete_client(&client, window())
            .await
            .expect("deleted");
        assert_eq!(state_of(&kept, "rt-old").await, None);
    });
}

#[test]
fn the_sweep_deletes_the_index_rows_of_records_that_are_gone() {
    let (kept, held) = kept("store-index-rows");
    runtime().block_on(async {
        let mut issued = token("tok-1", 600);
        issued.family_id = Some("fam".to_owned());
        let written = kept.put_token(issued).await.expect("put");
        assert!(written.is_applied());
        assert_eq!(rows(&held, "ix.").len(), 2, "the token's and its family's");
        kept.sweep_expired(at(601)).await.expect("swept");
        assert!(rows(&held, "ix.").is_empty());

        // A row an earlier build retired in place goes too.
        let written = kept.put_token(token("tok-2", 600)).await.expect("put");
        assert!(written.is_applied());
        let (address, _) = rows(&held, "ix.tok").remove(0);
        let retired = tombstone().expect("a retired row");
        mem(&held).rows.insert(address, retired);
        kept.sweep_expired(at(1)).await.expect("swept");
        assert!(rows(&held, "ix.").is_empty());
    });
}

#[test]
fn the_sweep_reads_a_bucket_once_for_all_its_index_rows() {
    let (kept, held) = kept("store-sweep-reads");
    runtime().block_on(async {
        for n in 0..40 {
            let issued = token(&format!("tok-{n}"), 86_400);
            let written = kept.put_token(issued).await.expect("put");
            assert!(written.is_applied());
        }
        mem(&held).read_calls = 0;
        kept.sweep_expired(at(3600)).await.expect("swept");
        let reads = mem(&held).read_calls;
        assert!(reads <= 5, "{reads} reads for one client's 40 tokens");
        assert_eq!(
            rows(&held, "ix.tok").len(),
            40,
            "a live token keeps its row"
        );
    });
}

#[test]
fn a_token_write_leaves_the_row_its_subjects_clients_share_alone() {
    let (kept, held) = kept("store-subject-row");
    runtime().block_on(async {
        let consent = ConsentRecord {
            consent_id: "consent-1".into(),
            client_id: ClientId::new(CLIENT),
            subject: "sub-1".into(),
            scope: scope(),
            resource: Vec::new(),
            granted_at: at(0),
            authentication: None,
        };
        kept.put_consent(consent).await.expect("consent");
        let shared = rows(&held, "ix.subj");
        assert_eq!(shared.len(), 1);
        let written = kept.put_token(token("tok-1", 600)).await.expect("put");
        assert!(written.is_applied());
        assert_eq!(rows(&held, "ix.subj"), shared);
    });
}
