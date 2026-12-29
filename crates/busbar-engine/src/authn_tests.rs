// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authentication clock-expiry regression tests.

use super::*;
use busbar_plugin_sdk::records::{Reply, Writer as _};

#[test]
fn pinned_cached_clock_still_refuses_expired_key() {
    let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    // Pin the worker monotonic cache before expiry so `cached_wall_ms()` stays frozen behind `exp`.
    busbar_plugin_sdk::host_side::refresh_mono_ns();
    let frozen_s = crate::trust::cached_wall_ms() / 1000;
    let exp = frozen_s.saturating_add(1);
    let (_, token) = keys
        .mint(Mint {
            exp: Some(exp),
            ..Mint::default()
        })
        .expect("mints");
    while now_s() < exp {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let still_frozen_s = crate::trust::cached_wall_ms() / 1000;
    let mut head = Reply::new();
    head.put_pair(
        g::PAIR,
        "authorization",
        format!("Bearer {token}").as_bytes(),
    )
    .expect("fits");
    let chain = Chain(vec![Link::Keys]);
    let outcome = chain.try_authenticate_sync(Records::new(head.as_bytes()), &keys);
    busbar_plugin_sdk::host_side::clear_mono_cache();
    assert!(
        still_frozen_s < exp,
        "cached clock should remain pinned before expiry"
    );
    assert_eq!(
        outcome,
        Some(Outcome::Unverified { presented: true }),
        "expired key must be refused even when cached monotonic clock is pinned"
    );
}

#[test]
fn p0_12_delete_moves_tombstone_out_of_key_table_while_get_still_reads_it() {
    let (store, _held) = crate::journal::fixture::store("p0-12-tombstone");
    let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    keys.attach_store(Arc::clone(&store)).expect("attach");
    let (k1, _) = keys
        .mint(Mint {
            name: "keep".into(),
            ..Mint::default()
        })
        .expect("mint k1");
    let (k2, _) = keys
        .mint(Mint {
            name: "drop".into(),
            ..Mint::default()
        })
        .expect("mint k2");
    keys.delete_with(&k2.id, None)
        .expect("delete k2")
        .expect("deleted row");
    let got = keys
        .get(&k2.id)
        .expect("GET /keys/{id} must still return the tombstoned metadata row");
    assert!(got.deleted_at.is_some() && !got.enabled);

    let raw = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")
        .expect("read table")
        .expect("table bytes");
    let (table_keys, _, _) = decode_state(&raw, &[], false).expect("decode table");
    assert!(
        table_keys.iter().any(|k| k.id == k1.id),
        "live key stays in keys.v1 table"
    );
    assert!(
        table_keys.iter().all(|k| k.id != k2.id),
        "deleted tombstone must be moved out of keys.v1 table into its own row"
    );
}

#[test]
fn p0_3_refresh_syncs_revoked_and_minted_keys_across_peers() {
    let (store, _held) = crate::journal::fixture::store("p0-3-peer-refresh");
    let node_a = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    let node_b = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
    node_a.attach_store(Arc::clone(&store)).expect("attach a");
    node_b.attach_store(Arc::clone(&store)).expect("attach b");

    let (key, token) = node_a
        .mint(Mint {
            name: "shared".into(),
            ..Mint::default()
        })
        .expect("mint on a");
    assert!(
        node_b.verified(&token).is_none(),
        "peer b does not know key before refresh"
    );
    node_b.refresh().expect("refresh b after mint");
    assert!(
        node_b.verified(&token).is_some(),
        "peer b verifies key after refresh"
    );

    node_a.revoke(&key.id).expect("revoke on a");
    node_b.refresh().expect("refresh b after revoke");
    assert!(
        node_b.verified(&token).is_none(),
        "peer b rejects revoked key after refresh"
    );
}

fn signed() -> Keys {
    Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok())
}

/// A signing key table kept in the fresh store `id`, and that store's rows.
fn stored(id: &str) -> (Keys, crate::journal::fixture::Held) {
    let (store, held) = crate::journal::fixture::store(id);
    let keys = signed();
    keys.attach_store(store).expect("attach");
    (keys, held)
}

/// Two nodes that sign alike over the one store `id`.
fn peers(id: &str) -> (Keys, Keys) {
    let (store, _held) = crate::journal::fixture::store(id);
    let (node_a, node_b) = (signed(), signed());
    node_a.attach_store(Arc::clone(&store)).expect("attach a");
    node_b.attach_store(store).expect("attach b");
    (node_a, node_b)
}

/// A request head that presents `token` as its bearer.
fn presenting(token: &str) -> Reply {
    let mut head = Reply::new();
    head.put_pair(
        g::PAIR,
        "authorization",
        format!("Bearer {token}").as_bytes(),
    )
    .expect("fits");
    head
}

/// `chain`'s data path answer to `head`, walked on the calling thread.
fn walked(chain: &Chain, keys: &Keys, head: &Reply) -> Outcome {
    let records = Records::new(head.as_bytes());
    crate::journal::fixture::run(chain.authenticate_async(records, &[], "", &[], keys))
}

fn verified(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Verified(_))
}

/// A verifier whose keys are always stale and whose refresh fails at once.
mod down {
    use busbar_plugin_sdk::auth::{self, AuthReq};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Reply};
    use busbar_plugin_sdk::Auth;

    pub(super) struct DownAuth;

    impl Open for DownAuth {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_VERIFY | auth::M_REFRESH);
            d.schema(r#"{"type":"object"}"#);
        }
    }

    impl Auth for DownAuth {
        fn verify(&self, _h: &Host, _req: &AuthReq<'_>, _out: &mut Out<'_>) -> Result<(), Fail> {
            Err(Fail::refused(auth::KEYS_STALE))
        }

        async fn refresh(&self, _h: &'static Host) -> Result<Reply, Fail> {
            Err(Fail::refused(auth::KEYS_STALE))
        }
    }

    busbar_plugin_sdk::plugin!(Auth, DownAuth, name: "engine-fixture-keys-down");
}

#[test]
fn a_failed_key_refresh_is_unavailable_to_every_caller_within_its_interval() {
    let (chain, keys, head) = (down_chain(), Keys::default(), presenting("opaque"));
    let first = walked(&chain, &keys, &head);
    assert_eq!(first, Outcome::Unavailable, "it awaited the refresh");
    let next = walked(&chain, &keys, &head);
    assert_eq!(next, Outcome::Unavailable, "it came just after it");
}

/// The chain of one [`down::DownAuth`].
fn down_chain() -> Chain {
    let linked = busbar_host::Linked {
        alias: "engine-fixture-keys-down",
        plugin: &down::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the fixture is admitted");
    let member = Member::Provider {
        name: "idp".to_owned(),
        module: "engine-fixture-keys-down".to_owned(),
        settings: Some("{}".to_owned().into()),
    };
    let opened = Chain::open(&[image], &[member], None, None, &|_| 0);
    opened.expect("open chain").0
}

#[test]
fn a_failed_key_refresh_is_unavailable_at_the_admin_door_too() {
    let (chain, keys, head) = (down_chain(), Keys::default(), presenting("opaque"));
    let asked = || {
        let records = || Records::new(head.as_bytes());
        [
            chain.authenticate(records(), &keys),
            chain.authenticate_for_recheck(records(), &[], "", &[], &keys, None),
        ]
    };
    let failed = [Outcome::Unavailable, Outcome::Unavailable];
    // The first caller starts the refresh, which runs detached.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut told = asked();
    while told != failed && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(5));
        told = asked();
    }
    assert_eq!(told, failed);
}

#[test]
fn a_member_with_no_settings_is_named_with_what_its_chain_does() {
    let member = Member::Provider {
        name: "idp".to_owned(),
        module: "oidc".to_owned(),
        settings: None,
    };
    let (_, said) = Chain::open(&[], &[member], None, None, &|_| 0).expect("open chain");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("identity-providers.idp has no"),
        "{said:?}"
    );
}

#[test]
fn a_replay_shard_is_walked_once_a_second() {
    let (mut shard, mut expired) = (ReplayShard::default(), Vec::new());
    let lapse = |shard: &mut ReplayShard, n: u8| {
        shard.entries.insert([n; 32], (Arc::from("okta"), 5));
    };
    lapse(&mut shard, 1);
    assert_eq!(shard.sweep(9, &mut expired), 1);
    lapse(&mut shard, 2);
    assert_eq!(shard.sweep(9, &mut expired), 0, "asked twice in one second");
    assert_eq!(shard.sweep(10, &mut expired), 1);
    assert_eq!(expired, [([1; 32], 5), ([2; 32], 5)]);
}

#[test]
fn a_followed_table_answers_the_resync_it_was_read_for() {
    let (node_a, node_b) = peers("follow-answers-resync");
    let (key, _) = node_a.mint(Mint::default()).expect("mints");
    node_b.mark_dirty();
    crate::journal::fixture::run(node_b.follow_store()).expect("follows");
    assert!(node_b.entry(&key.id).is_some());
    assert!(!node_b.is_dirty(), "an older read could still replace it");
}

#[test]
fn a_poll_installs_the_table_it_read() {
    let (store, held) = crate::journal::fixture::store("poll-installs-its-read");
    let (node_a, node_b) = (signed(), signed());
    node_a.attach_store(Arc::clone(&store)).expect("attach a");
    node_b.attach_store(store).expect("attach b");
    let (key, _) = node_a.mint(Mint::default()).expect("mints");
    let reads = locked(&held).count_reads();
    node_b.refresh().expect("refreshes");
    assert!(node_b.entry(&key.id).is_some());
    assert!(!node_b.is_dirty());
    let read = reads.load(Ordering::SeqCst);
    assert_eq!(read, 2, "the table and its marker, each once");
}

#[test]
fn callers_who_waited_for_a_reread_that_failed_share_its_failure() {
    let (keys, held) = stored("dirty-table-one-reread");
    keys.mark_dirty();
    locked(&held).reads.extend([true; 16]);
    let reads = locked(&held).count_reads();
    crate::journal::fixture::run(async {
        let reading = keys.async_resync.lock().await;
        let let_go = async {
            tokio::task::yield_now().await;
            drop(reading);
        };
        let ask = || keys.resync_if_dirty_async();
        let (a, b, c, ()) = tokio::join!(ask(), ask(), ask(), let_go);
        assert!(a.is_err() && b.is_err() && c.is_err());
    });
    let read = reads.load(Ordering::SeqCst);
    assert_eq!(read, 1, "each waited for a failure of its own");

    locked(&held).reads.clear();
    crate::journal::fixture::run(keys.resync_if_dirty_async()).expect("the store is back");
    assert!(!keys.is_dirty());
}

#[test]
fn the_data_path_reads_a_dirty_key_table_on_no_other_thread() {
    let (keys, held) = stored("dirty-table-data-path");
    let (_, token) = keys.mint(Mint::default()).expect("mints");
    let (chain, head) = (Chain(vec![Link::Keys]), presenting(&token));
    let (here, elsewhere) = (std::thread::current().id(), Arc::new(AtomicUsize::new(0)));
    let seen = Arc::clone(&elsewhere);
    locked(&held).on_read = Some(Box::new(move || {
        if std::thread::current().id() != here {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let blocked = || elsewhere.load(Ordering::SeqCst);

    keys.mark_dirty();
    assert!(verified(&walked(&chain, &keys, &head)));
    assert_eq!(blocked(), 0, "its worker waited for a read made elsewhere");

    keys.mark_dirty();
    locked(&held).reads.extend([true; 16]);
    assert_eq!(walked(&chain, &keys, &head), Outcome::Unavailable);
    assert_eq!(blocked(), 0, "a failed read was repeated elsewhere");
    assert!(keys.is_dirty());
}

/// Only a caller the key table is asked about waits for it: the rest of a chain answers while the store is away.
#[test]
fn a_dirty_key_table_holds_up_no_caller_it_is_not_asked_about() {
    let (keys, held) = stored("dirty-table-not-asked");
    let (_, token) = keys.mint(Mint::default()).expect("mints");
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    locked(&held).on_read = Some(Box::new(move || {
        seen.fetch_add(1, Ordering::SeqCst);
    }));
    locked(&held).reads.extend([true; 32]);
    keys.mark_dirty();
    let told = |link: Link, bearer: &str| walked(&Chain(vec![link]), &keys, &presenting(bearer));
    let anyone = told(Link::Anonymous, "a-token-of-another");
    assert_eq!(anyone, Outcome::Verified(Principal::Anonymous));
    let foreign = told(Link::Keys, "a-token-of-another");
    assert_eq!(foreign, Outcome::Unverified { presented: true });
    assert_eq!(asked.load(Ordering::SeqCst), 0, "neither asks for a read");
    assert_eq!(told(Link::Keys, &token), Outcome::Unavailable);
}

#[test]
fn a_key_the_store_cannot_be_asked_about_is_unavailable_and_not_refused() {
    let (keys, held) = stored("dirty-table-unreadable");
    let (_, token) = keys.mint(Mint::default()).expect("mints");
    let (chain, head) = (Chain(vec![Link::Keys]), presenting(&token));
    let judged = || chain.authenticate(Records::new(head.as_bytes()), &keys);
    keys.mark_dirty();
    locked(&held).reads.extend([true; 16]);
    assert_eq!(judged(), Outcome::Unavailable);
    locked(&held).reads.clear();
    assert!(verified(&judged()));
}

#[test]
fn delegate_revocations_leave_the_operator_room_to_revoke_a_key() {
    let (store, _held) = crate::journal::fixture::bounded_store("revocations-leave-room", true);
    let store = store.expect("the fixture opens");
    let limit = store.store().commit_out();
    let keys = signed();
    keys.attach_store(store).expect("attach");
    let (key, _) = keys.mint(Mint::default()).expect("mints");

    let (now, far) = (now_s(), now_s() + 86_400);
    let mut known: Vec<(String, u64)> = Vec::new();
    let encoded = |rows: &[(String, u64)]| encode_state(&[], rows, &[], None).expect("encodes");
    while encoded(&known).len() * 2 + 32 * 1024 <= limit {
        known.push((format!("dt_{:0>1000}", known.len()), far));
    }
    let keep = known.len();
    keys.mutate_guarded(None, None, |_, revoked, _| {
        revoked.extend(known.iter().cloned());
        Ok(((), true))
    })
    .expect("the table is kept");

    let refused = keys
        .revoke_commit("dt_next", far, now)
        .expect_err("the table is near the commit limit");
    assert!(refused.starts_with("key_table_full"), "{refused}");
    assert_eq!(locked(&keys.revoked).len(), keep);
    assert!(keys.revoke(&key.id).expect("revokes").is_some());
}

#[test]
fn a_repeat_sign_in_never_outlives_its_key() {
    let (keys, now) = (signed(), now_s());
    let (who, exp) = (("okta", "alice"), now + 7_200);
    let issue = || {
        keys.issue_self(who, Vec::new(), "user:alice".into(), exp)
            .expect("issues")
    };
    let (key, _) = issue();
    keys.change(&key.id, |key| key.expires_at = Some(now + 600))
        .expect("changes");
    let (_, token) = issue();
    let held = keys.verified(&token).map(|(_, _, held)| held.exp);
    assert_eq!(held, Some(now + 600));
}

#[test]
fn a_repeat_sign_in_that_changes_nothing_writes_nothing() {
    let (keys, held) = stored("repeat-sign-in-writes-nothing");
    let (who, exp) = (("okta", "alice"), now_s() + 600);
    let issue = |pool: &str| {
        let grants = vec![("allowed_pools".to_owned(), format!("[\"{pool}\"]"))];
        let issued = keys.issue_self(who, grants, "user:alice".into(), exp);
        issued.expect("issues").1
    };
    let written = || locked(&held).generation;
    let first = issue("a");
    let before = written();
    let second = issue("a");
    assert_eq!(written(), before, "the key was written as it stood");
    assert!(keys.verified(&first).is_some() && keys.verified(&second).is_some());
    issue("b");
    assert!(written() > before, "its grants changed");
}

#[test]
fn a_sign_in_after_a_peers_rotation_is_given_a_token_that_stands() {
    let (node_a, node_b) = peers("sign-in-after-a-peers-rotation");
    let exp = now_s() + 600;
    let issue = |node: &Keys| {
        let issued = node.issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), exp);
        issued.expect("issues")
    };
    let (key, _) = issue(&node_a);
    issue(&node_b);
    node_a.rotate(&key.id).expect("rotates").expect("known");
    let (again, token) = issue(&node_b);
    assert_eq!(again.id, key.id);
    assert!(node_a.verified(&token).is_some(), "the rotation cut it");
}

#[test]
fn a_key_that_names_no_provider_is_said_to_be_bound_once() {
    let (keys, who, exp) = (signed(), ("google", "alice"), now_s() + 600);
    let issue = || {
        let issued = keys.issue_self_guarded(who, Vec::new(), "user:alice".into(), exp, None);
        let (key, _, adopted) = issued.expect("issues");
        (key, adopted)
    };
    let (key, adopted) = issue();
    assert!(!adopted, "it was minted for its provider");
    keys.change(&key.id, |key| {
        key.idp = Some((String::new(), "alice".into()))
    })
    .expect("changes");
    let (bound, adopted) = issue();
    assert!(adopted && bound.id == key.id);
    assert_eq!(bound.idp, Some(("google".into(), "alice".into())));
    assert!(!issue().1, "it was bound before");
}

#[test]
fn a_self_serve_key_on_hold_is_named_with_its_reason() {
    let keys = signed();
    let issue = |provider: &str| {
        let who = (provider, "alice");
        keys.issue_self(who, Vec::new(), "user:alice".into(), now_s() + 600)
    };
    let (key, _) = issue("okta").expect("issues");
    let on = |provider: &str| match issue(provider) {
        Err(SelfMint::Held(_, on)) => on,
        other => panic!("not held: {other:?}"),
    };
    assert_eq!(on("entra"), format!("key:{}#other_provider", key.id));
    keys.change(&key.id, |key| key.enabled = false)
        .expect("disables");
    assert_eq!(on("okta"), format!("key:{}#disabled", key.id));
    keys.revoke(&key.id).expect("revokes");
    assert_eq!(on("okta"), format!("key:{}#revoked", key.id));
}

#[test]
fn an_expired_self_serve_key_is_not_called_disabled() {
    let (keys, who) = (signed(), ("okta", "alice"));
    let issue = || keys.issue_self(who, Vec::new(), "user:alice".into(), now_s() + 600);
    let (key, _) = issue().expect("issues");
    keys.change(&key.id, |key| key.expires_at = Some(1))
        .expect("changes");
    match issue() {
        Err(SelfMint::Held(_, on)) => assert_eq!(on, format!("key:{}#expired", key.id)),
        other => panic!("not held: {other:?}"),
    }
}

#[test]
fn a_rotation_on_a_peer_cuts_the_tickets_its_key_was_issued() {
    let (node_a, node_b) = peers("peer-rotation-cuts-tickets");
    let (key, _) = node_a.mint(Mint::default()).expect("mints");
    node_b.refresh().expect("refresh b after mint");
    let spec = TicketSpec {
        subject: key.id.clone(),
        provider: None,
        grants: crate::grants::Grants::default(),
        group: None,
        key: Some(key.id.clone()),
        plane: "pools".into(),
        resource: "pools:a".into(),
        record: Vec::new(),
        once: false,
        ttl_s: 60,
    };
    let (ticket, _) = node_b.issue_ticket(spec).expect("issued");
    assert!(node_b.take_ticket_for(&ticket, |_| true).is_some());
    node_a.rotate(&key.id).expect("rotates").expect("known");
    node_b.refresh().expect("refresh b after rotation");
    assert!(node_b.take_ticket_for(&ticket, |_| true).is_none());
}

#[test]
fn a_signing_key_that_cannot_open_an_issued_credential_is_refused() {
    use crate::tokens::Signer;

    let (keys, _held) = stored("signing-key-in-use");
    let (old, new) = ([7; 32], [8; 32]);
    let alone = Signer::of_secret(&new).expect("a signing key");
    keys.mint(Mint::default()).expect("mints");
    assert_eq!(keys.opened_by(Some(&alone)), Ok(()), "nothing is sealed");
    assert_eq!(keys.opened_by(None), Ok(()), "nothing is sealed");
    let shape = busbar_plugin_sdk::host_side::codec::auth::IssuedShape {
        id_prefix: "AKIA".into(),
        id_len: 20,
        id_alphabet: "ABCDEFGH".into(),
        secret_len: 40,
        secret_alphabet: "ABCDEFGH".into(),
    };
    keys.mint_issuing(Mint::default(), "sigv4", &shape)
        .expect("mints");
    for signer in [Some(&alone), None] {
        let why = keys.opened_by(signer).expect_err("the credential is lost");
        assert!(why.starts_with("BUSBAR-8040 "), "{why}");
    }
    let swapped = Signer::of_secrets(&new, &[old]).expect("a signing key");
    assert_eq!(keys.opened_by(Some(&swapped)), Ok(()));
    // The next change to a key seals the credential under the new key, and the old one can go.
    keys.resign(Some(swapped));
    keys.mint(Mint::default()).expect("mints");
    assert_eq!(keys.opened_by(Some(&alone)), Ok(()));
}

#[test]
fn a_revoked_key_is_rotated_and_stays_revoked() {
    let keys = signed();
    let (key, _) = keys.mint(Mint::default()).expect("mints");
    keys.revoke(&key.id).expect("revokes");
    let rotated = keys.rotate(&key.id).expect("rotates");
    let (after, token) = rotated.expect("a revoked key is still known");
    assert!(after.revoked && !after.enabled);
    assert_eq!(after.rotation_count, 1);
    assert!(keys.verified(&token).is_none());
}

#[test]
fn a_keys_name_is_read_from_the_table_and_never_from_the_store() {
    let (keys, held) = stored("key-name-from-the-table");
    let mint = |name: &str| {
        let minted = keys.mint(Mint {
            name: name.into(),
            ..Mint::default()
        });
        minted.expect("mints").0
    };
    let (live, gone) = (mint("live"), mint("gone"));
    keys.delete_with(&gone.id, None).expect("deletes");
    let reads = locked(&held).count_reads();
    assert_eq!(keys.name_of(&live.id).as_deref(), Some("live"));
    assert_eq!(keys.name_of(&gone.id), None);
    assert_eq!(keys.name_of("okta:alice"), None);
    assert_eq!(reads.load(Ordering::SeqCst), 0, "the store was asked");
}

#[test]
fn the_replay_claims_tenants_may_hold_leave_the_admin_door_room() {
    let keys = Keys::default();
    let flood = |scope: &str| {
        let mut claimed = 0u32;
        while keys.claim_replay(scope, &claimed.to_be_bytes(), 60) == Some(true) {
            claimed += 1;
        }
        claimed
    };
    assert_eq!(flood("tenant-a"), 32_768, "its own cap ended it");
    assert!(flood("tenant-c") < 32_768, "the node's cap ended it");
    assert_eq!(keys.claim_replay("tenant-d", b"req-1", 60), None);
    let admin = keys.claim_replay("admin:op", b"req-1", 60);
    assert_eq!(admin, Some(true), "tenants took what is kept for it");
}

#[test]
fn one_subjects_replay_claims_leave_its_provider_room_on_the_data_path() {
    let once = |subject: &str, n: u32| Principal::Identity {
        provider: "okta".to_owned(),
        subject: subject.to_owned(),
        operator: false,
        roles: Vec::new(),
        replay: Some((n.to_be_bytes().to_vec(), 60)),
        facts: Facts::default(),
    };
    let keys = Keys::default();
    crate::journal::fixture::run(async {
        for n in 0..32_768 {
            assert_eq!(keys.claim_identity(&once("alice", n)).await, Some(true));
        }
        let over = keys.claim_identity(&once("alice", 32_768)).await;
        assert_eq!(over, None, "one subject's quota is spent");
        assert_eq!(keys.claim_identity(&once("bob", 0)).await, Some(true));
        assert_eq!(keys.claim_identity(&once("bob", 0)).await, Some(false));
    });
}
