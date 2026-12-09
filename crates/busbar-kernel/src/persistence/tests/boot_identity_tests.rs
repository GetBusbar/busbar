// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::persistence::host_records::tests::{attach, Backend};
use std::sync::atomic::Ordering;

#[tokio::test]
async fn journal_inventory_row_is_refused() {
    let key = [JOURNAL_INVENTORY_PREFIX, &7u64.to_be_bytes()].concat();
    let backend = Arc::new(Backend::default());
    let owner = BootIdentity::new(Arc::new(attach(backend).await)).unwrap();
    assert!(owner
        .records
        .decide(
            vec![predicate(NODE_SCHEMA, key.clone(), None)],
            vec![put(NODE_SCHEMA, key, b"arbitrary".to_vec())]
        )
        .await
        .unwrap());
    assert!(owner.registered().await.is_err());
}

#[tokio::test]
async fn new_holder_never_reuses_a_live_or_released_historical_node() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let first = owner.take_node("host").await.unwrap();
    assert_eq!(owner.take_node("host").await.unwrap().id, first.id);
    let concurrent = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let second = concurrent.take_node("host").await.unwrap();
    assert_ne!(first.id, second.id);
    assert!(second.lease.is_some());
    first.lease.as_ref().unwrap().release().await.unwrap();
    let reopened = Arc::new(BootIdentity::new(core).unwrap());
    let third = reopened.take_node("host").await.unwrap();
    assert_ne!(first.id, third.id);
    assert_ne!(second.id, third.id);
    assert!(third.lease.is_some());
    assert!(!first.lease.unwrap().refresh().await.unwrap());
    let nodes = reopened.registered().await.unwrap();
    for id in [first.id, second.id, third.id] {
        assert!(nodes.iter().any(|(_, found)| *found == id));
    }
}

#[tokio::test]
async fn renewal_changes_exact_lease_bytes_and_rejects_stale_mutation() {
    let backend = Arc::new(Backend::default());
    let owner = Arc::new(BootIdentity::new(Arc::new(attach(backend.clone()).await)).unwrap());
    let taken = owner.take_node("renewal").await.unwrap();
    let lease = taken.lease.unwrap();
    let key = lease_key("renewal");
    let before = owner.records.records.get(NODE_SCHEMA, &key).await.unwrap();
    backend.now.fetch_add(1, Ordering::SeqCst);
    assert!(lease.refresh().await.unwrap());
    let after = owner.records.records.get(NODE_SCHEMA, &key).await.unwrap();
    assert_ne!(before, after);
    assert!(!owner
        .records
        .decide(
            vec![predicate(NODE_SCHEMA, key, before)],
            vec![put(
                NODE_SCHEMA,
                b"stale-renewal-must-not-write".to_vec(),
                vec![1]
            )],
        )
        .await
        .unwrap());
    assert!(owner
        .records
        .records
        .get(NODE_SCHEMA, b"stale-renewal-must-not-write")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn secondary_heartbeat_keeps_shared_writer_lease_after_primary_release() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let primary_owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let primary = primary_owner
        .take_node("shared")
        .await
        .unwrap()
        .lease
        .unwrap();
    let secondary_owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let secondary = secondary_owner
        .take_node("shared")
        .await
        .unwrap()
        .lease
        .unwrap();
    let authority = core.authority().unwrap();
    let key = writer_lease_key(authority.writer_epoch, authority.writer);
    let before = secondary_owner
        .records
        .records
        .get(NODE_SCHEMA, &key)
        .await
        .unwrap()
        .unwrap();
    primary.release().await.unwrap();
    assert!(!primary.refresh().await.unwrap());
    backend.now.fetch_add(1, Ordering::SeqCst);
    assert!(secondary.refresh().await.unwrap());
    let after = secondary_owner
        .records
        .records
        .get(NODE_SCHEMA, &key)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(before, after);
    let row = LeaseRow::parse(after.expose(&crate::seal::lend())).unwrap();
    assert_eq!(row.expires_ms, 20_000);
    secondary.release().await.unwrap();
    assert_eq!(
        secondary_owner
            .records
            .records
            .get(NODE_SCHEMA, &key)
            .await
            .unwrap()
            .unwrap(),
        after
    );
}

#[tokio::test]
async fn stale_lease_cannot_renew_or_release_replacement_missing_or_reassigned_owner() {
    for change in 0..4 {
        let backend = Arc::new(Backend::default());
        let owner = Arc::new(BootIdentity::new(Arc::new(attach(backend).await)).unwrap());
        let taken = owner.take_node("replaced").await.unwrap();
        let lease = taken.lease.unwrap();
        let key = lease_key("replaced");
        match change {
            0 => lease.release().await.unwrap(),
            1 => {
                assert!(owner
                    .records
                    .decide(
                        vec![],
                        vec![put(
                            NODE_SCHEMA,
                            key.clone(),
                            LeaseRow {
                                holder: [owner.holder[0].wrapping_add(1); 16],
                                expires_ms: u64::MAX
                            }
                            .bytes()
                        )]
                    )
                    .await
                    .unwrap());
            }
            2 => {
                assert!(owner
                    .records
                    .decide(
                        vec![],
                        vec![Mutation::Delete {
                            schema: NODE_SCHEMA.into(),
                            key: key.clone(),
                        }]
                    )
                    .await
                    .unwrap());
            }
            _ => {
                let authority = owner.core.authority().unwrap();
                assert!(owner
                    .records
                    .decide(
                        vec![],
                        vec![put(
                            NODE_SCHEMA,
                            host_key("replaced"),
                            Assignment {
                                id: taken.id.wrapping_add(1),
                                epoch: authority.writer_epoch,
                                writer: authority.writer
                            }
                            .bytes()
                        )]
                    )
                    .await
                    .unwrap());
            }
        }
        let before = owner.records.records.get(NODE_SCHEMA, &key).await.unwrap();
        assert!(!lease.refresh().await.unwrap(), "change {change}");
        lease.release().await.unwrap();
        assert_eq!(
            owner.records.records.get(NODE_SCHEMA, &key).await.unwrap(),
            before,
            "stale release must preserve current lease for change {change}"
        );
    }
}

#[tokio::test]
async fn cancelled_keyset_write_keeps_original_body_before_a_new_call_can_plan() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let owner = BootIdentity::new(core).unwrap();
    backend.hang.store(true, Ordering::SeqCst);
    {
        let write = owner.keep_keyset("original");
        tokio::pin!(write);
        assert!(futures::poll!(&mut write).is_pending());
        assert!(owner.records.pending.lock().unwrap().is_some());
    }
    backend.hang.store(false, Ordering::SeqCst);
    assert_eq!(owner.keep_keyset("replacement").await.unwrap(), "original");
    assert!(owner.records.pending.lock().unwrap().is_none());
}

#[tokio::test]
async fn lost_keyset_acknowledgement_replays_before_publishing() {
    let backend = Arc::new(Backend::default());
    let owner = BootIdentity::new(Arc::new(attach(backend.clone()).await)).unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(owner.keep_keyset("seed").await.unwrap(), "seed");
    assert!(!backend.lose_reply.load(Ordering::SeqCst));
    assert!(owner.records.pending.lock().unwrap().is_none());
}

fn is_deployment_id(id: &str) -> bool {
    id.strip_prefix("dep_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[tokio::test]
async fn deployment_id_stable_across_restart() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let first = BootIdentity::new(core.clone()).unwrap();
    let id = first.keep_deployment_id().await.unwrap();
    assert!(is_deployment_id(&id), "{id}");
    assert_eq!(first.keep_deployment_id().await.unwrap(), id);
    // A restarted process, and a second node, are new owners over the same Store.
    let restarted = BootIdentity::new(core).unwrap();
    assert_eq!(restarted.keep_deployment_id().await.unwrap(), id);
}

#[tokio::test]
async fn deployment_id_is_not_keyset() {
    let backend = Arc::new(Backend::default());
    let owner = BootIdentity::new(Arc::new(attach(backend).await)).unwrap();
    let seed = "ab".repeat(32);
    owner.keep_keyset(&seed).await.unwrap();
    let id = owner.keep_deployment_id().await.unwrap();
    assert!(!id.contains(&seed[..16]));
    assert_eq!(
        owner.stored_keyset().await.unwrap().as_deref(),
        Some(seed.as_str()),
        "keeping the deployment id leaves the secret keyset row alone"
    );
    let keyset_row = owner
        .records
        .records
        .get(KEYSET_SCHEMA, KEYSET_KEY)
        .await
        .unwrap();
    assert!(owner
        .records
        .records
        .get(DEPLOYMENT_SCHEMA, KEYSET_KEY)
        .await
        .unwrap()
        .is_none());
    assert!(keyset_row.is_some());
}

#[tokio::test]
async fn node_id_changes_on_new_writer() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let first = Arc::new(BootIdentity::new(core.clone()).unwrap())
        .take_node("host")
        .await
        .unwrap();
    first.lease.as_ref().unwrap().release().await.unwrap();
    let second = Arc::new(BootIdentity::new(core).unwrap())
        .take_node("host")
        .await
        .unwrap();
    assert_ne!(
        first.id, second.id,
        "a new owner never inherits the node id"
    );
}

#[tokio::test]
async fn nodes_lists_every_lease() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let first = owner.take_node("host").await.unwrap();
    let concurrent = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let second = concurrent.take_node("host").await.unwrap();
    first.lease.as_ref().unwrap().release().await.unwrap();
    let reopened = Arc::new(BootIdentity::new(core).unwrap());
    let third = reopened.take_node("host").await.unwrap();

    let nodes = reopened.nodes().await.unwrap();
    let id = |n: u64| format!("node_{n:016x}");
    assert_eq!(nodes.len(), 3, "{nodes:?}");
    let row = |n: u64| nodes.iter().find(|r| r.node_id == id(n)).unwrap();
    assert_eq!(row(first.id).state, "stopped");
    assert_eq!(row(second.id).state, "live");
    assert_eq!(row(third.id).state, "live");
    assert_eq!(row(third.id).role, "writer");
    assert_eq!(row(first.id).role, "replica");
    assert!(nodes
        .iter()
        .all(|r| r.started_at > 0 && r.last_seen_at >= r.started_at));
    let ids: Vec<_> = nodes.iter().map(|r| r.node_id.clone()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids.len(), sorted.len());

    // Past the lease TTL with no refresh, the nodes that did not stop are lost, not stopped.
    backend
        .now
        .fetch_add(LEASE_TTL_MS / 1_000 + 1, Ordering::SeqCst);
    let later = reopened.nodes().await.unwrap();
    let row = |n: u64| later.iter().find(|r| r.node_id == id(n)).unwrap();
    assert_eq!(row(first.id).state, "stopped");
    assert_eq!(row(second.id).state, "lost");
    assert_eq!(row(third.id).state, "lost");
}

#[tokio::test]
async fn etag_survives_restart_without_collision() {
    // ADMIN-API-1.6 6.1: a restarted process never repeats a generation the last one served,
    // so `"<deployment_id>.<config_generation>"` cannot collide across a restart.
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let first = BootIdentity::new(core.clone()).unwrap();
    assert_eq!(first.advance_generation(0).await.unwrap(), 1);
    assert_eq!(first.advance_generation(1).await.unwrap(), 2);
    let restarted = BootIdentity::new(core).unwrap();
    // A fresh process starts its counter at zero; the stored row still wins.
    assert_eq!(restarted.advance_generation(0).await.unwrap(), 3);
}

#[tokio::test]
async fn generation_monotonic_all_sources() {
    // `max(stored, prior) + 1`: a prior ahead of the row (a node that published while the row was
    // behind) moves the row forward, and the row ahead of the prior moves the prior forward.
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let owner = BootIdentity::new(core.clone()).unwrap();
    assert_eq!(owner.advance_generation(10).await.unwrap(), 11);
    assert_eq!(owner.advance_generation(0).await.unwrap(), 12);
    let second_node = BootIdentity::new(core).unwrap();
    assert_eq!(second_node.advance_generation(5).await.unwrap(), 13);
    assert_eq!(owner.advance_generation(13).await.unwrap(), 14);
}

#[tokio::test]
async fn generation_lost_acknowledgement_is_not_double_counted() {
    let backend = Arc::new(Backend::default());
    let owner = BootIdentity::new(Arc::new(attach(backend.clone()).await)).unwrap();
    assert_eq!(owner.advance_generation(0).await.unwrap(), 1);
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(owner.advance_generation(1).await.unwrap(), 2);
    assert_eq!(owner.advance_generation(2).await.unwrap(), 3);
}

#[tokio::test]
async fn generation_row_is_not_the_keyset_or_deployment_row() {
    let backend = Arc::new(Backend::default());
    let owner = BootIdentity::new(Arc::new(attach(backend).await)).unwrap();
    let id = owner.keep_deployment_id().await.unwrap();
    owner.advance_generation(0).await.unwrap();
    assert_eq!(owner.keep_deployment_id().await.unwrap(), id);
    let row = owner
        .records
        .records
        .get(GENERATION_SCHEMA, GENERATION_KEY)
        .await
        .unwrap()
        .expect("the generation row is kept");
    assert_eq!(
        row.expose(&crate::seal::lend()).as_slice(),
        1u64.to_be_bytes().as_slice()
    );
}

/// Issue #331: a Store restored off-node to an older backup. The node that ran before the restore
/// kept a node-local high-water mark (`BUSBAR_RESTORE_WITNESS`); the next boot finds the Store
/// behind it. After that boot the config generation may not repeat a number a client saw before the
/// restore (its ETag `"<deployment_id>.<generation>"` would name a different configuration), and a
/// replay claim consumed after the backup point may not be won a second time.
#[tokio::test]
async fn a_store_restored_to_an_older_backup_neither_repeats_a_generation_nor_replays_a_claim() {
    use crate::real_store::memory_backend::MemoryBackend;
    use busbar_contract::persistence::conformance::Subject as _;
    let witness = std::env::temp_dir().join(format!(
        "busbar-restore-witness-{}",
        hex::encode(random::<8>().unwrap())
    ));
    std::env::set_var("BUSBAR_RESTORE_WITNESS", &witness);
    let memory = Arc::new(MemoryBackend::default());
    let backend: Arc<dyn busbar_contract::persistence::PersistenceBackend> = memory.clone();
    let replay = busbar_contract::auth_calls::Replay {
        key: "consumed-after-the-backup".into(),
        ttl_secs: 300,
    };
    let now = crate::store::now();

    // The run before the restore.
    let core = started(backend.clone()).await;
    let gov = crate::governance::GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let lease = owner
        .take_node("restored-host")
        .await
        .unwrap()
        .lease
        .unwrap();
    let before = owner.advance_generation(0).await.unwrap();
    let backup = memory.backup();
    // After the backup point: the node renews, a client reads a config ETag, a request spends its
    // replay key, and the node stops cleanly.
    assert!(lease.refresh().await.unwrap());
    let seen = owner.advance_generation(before).await.unwrap();
    assert!(crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await);
    assert!(
        !crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await,
        "the replay key is spent before the restore"
    );
    lease.release().await.unwrap();

    // The operator restores the backup with the backend's own tooling and starts the node again.
    memory.restore(&backup);
    let core = started(backend.clone()).await;
    let gov = crate::governance::GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let _taken = owner.take_node("restored-host").await.unwrap();
    let generation = owner.advance_generation(0).await.unwrap();
    assert!(
        generation > seen,
        "generation {generation} after the restore repeats or precedes {seen}, a number a client \
         saw before it: a pre-restore ETag would match a different configuration"
    );
    assert!(
        generation >= 1 << 40,
        "the first restore epoch bands the generation at 1 << 40, not {generation}"
    );
    assert!(
        !crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await,
        "a replay key spent after the backup point is won again after the restore"
    );
    // The refusal is bounded: a request judged once the replay window from the restore has
    // passed is admitted again.
    assert!(memory.jump_clock(replay.ttl_secs + 30));
    let later = now + replay.ttl_secs + 30;
    let fresh = busbar_contract::auth_calls::Replay {
        key: "signed-after-the-restore".into(),
        ttl_secs: replay.ttl_secs,
    };
    assert!(crate::auth::replay_claimed(Some(&gov), "provider", &fresh, later).await);
    let _ = std::fs::remove_file(&witness);
}

/// The witness reports nothing across an ordinary restart, and the restore it does report names
/// the epoch it bumped and where the Store stood.
#[tokio::test]
async fn the_restore_witness_reports_a_restore_and_nothing_across_a_plain_restart() {
    use crate::real_store::memory_backend::MemoryBackend;
    let witness = std::env::temp_dir().join(format!(
        "busbar-restore-witness-{}",
        hex::encode(random::<8>().unwrap())
    ));
    std::env::set_var("BUSBAR_RESTORE_WITNESS", &witness);
    let memory = Arc::new(MemoryBackend::default());
    let backend: Arc<dyn busbar_contract::persistence::PersistenceBackend> = memory.clone();
    let boot = || async {
        let core = started(backend.clone()).await;
        let owner = Arc::new(BootIdentity::new(core).unwrap());
        let taken = owner.take_node("witness-host").await.unwrap();
        (owner, taken)
    };

    let (_, first) = boot().await;
    assert_eq!(
        first.restore,
        RestoreCheck::default(),
        "a first start is a baseline"
    );
    let lease = first.lease.unwrap();
    assert!(lease.refresh().await.unwrap());
    lease.release().await.unwrap();

    let (owner, plain) = boot().await;
    assert_eq!(
        plain.restore,
        RestoreCheck::default(),
        "a plain restart is no restore"
    );
    assert!(owner.advance_generation(0).await.unwrap() < 1 << 40);
    let backup = memory.backup();
    let lease = plain.lease.unwrap();
    assert!(lease.refresh().await.unwrap());
    lease.release().await.unwrap();

    memory.restore(&backup);
    let (owner, restored) = boot().await;
    let rewind = restored.restore.rewind.expect("the restore is detected");
    assert_eq!(restored.restore.band.epoch, 1);
    assert!(rewind.recorded_here);
    assert!(rewind.stored_seq < rewind.witnessed_seq, "{rewind:?}");
    assert_eq!(owner.restore_check(), Some(restored.restore));
    let lease = restored.lease.unwrap();
    assert!(lease.refresh().await.unwrap());
    lease.release().await.unwrap();

    // The restore is recorded once: the next start finds the Store level with its witness again.
    let (_, after) = boot().await;
    assert_eq!(after.restore.rewind, None);
    assert_eq!(after.restore.band, restored.restore.band);
    let _ = std::fs::remove_file(&witness);
}

/// A core store as a node's boot leaves it: admitted, with its first start published.
async fn started(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<CoreStore> {
    let core = crate::real_store::core_over(backend).await;
    if let Some(proof) = core.first_start() {
        proof.freeze(Vec::new()).await.unwrap();
        proof.publish().await.unwrap();
    }
    core
}

/// Issue #331, the claim half on its own: a replay key spent after the backup point is not won
/// again on the restored Store.
#[tokio::test]
async fn a_replay_key_spent_after_the_backup_is_not_won_again_after_the_restore() {
    use crate::real_store::memory_backend::MemoryBackend;
    let witness = std::env::temp_dir().join(format!(
        "busbar-restore-witness-{}",
        hex::encode(random::<8>().unwrap())
    ));
    std::env::set_var("BUSBAR_RESTORE_WITNESS", &witness);
    let memory = Arc::new(MemoryBackend::default());
    let backend: Arc<dyn busbar_contract::persistence::PersistenceBackend> = memory.clone();
    let replay = busbar_contract::auth_calls::Replay {
        key: "spent-after-the-backup".into(),
        ttl_secs: 300,
    };
    let now = crate::store::now();
    let core = started(backend.clone()).await;
    let gov = crate::governance::GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let lease = owner.take_node("claim-host").await.unwrap().lease.unwrap();
    let backup = memory.backup();
    assert!(lease.refresh().await.unwrap());
    assert!(crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await);
    lease.release().await.unwrap();

    memory.restore(&backup);
    let core = started(backend.clone()).await;
    let gov = crate::governance::GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    let owner = Arc::new(BootIdentity::new(core.clone()).unwrap());
    let _taken = owner.take_node("claim-host").await.unwrap();
    assert!(
        !crate::auth::replay_claimed(Some(&gov), "provider", &replay, now).await,
        "a replay key spent after the backup point is won again after the restore"
    );
    let _ = std::fs::remove_file(&witness);
}

fn keyset_keys(secret: u8) -> Option<Arc<crate::governance::at_rest::AtRestKeys>> {
    Some(Arc::new(
        crate::governance::at_rest::AtRestKeys::from_signing_secret(&[secret; 32]),
    ))
}

async fn raw_keyset_row(owner: &BootIdentity) -> Vec<u8> {
    owner
        .records
        .records
        .get(KEYSET_SCHEMA, KEYSET_KEY)
        .await
        .unwrap()
        .expect("the keyset row is kept")
        .expose(&crate::seal::lend())
        .clone()
}

fn holds(row: &[u8], needle: &[u8]) -> bool {
    row.windows(needle.len()).any(|w| w == needle)
}

/// SECRETS-AUDIT SA-1: with an at-rest key the deployment seed is kept SEALED. The stored row
/// holds neither the seed's hex nor its raw bytes, and it opens only under the at-rest key
/// derived from the same `auth.signing_key`: a node with none, or with another, reads nothing.
#[tokio::test]
async fn the_deployment_keyset_row_holds_no_plain_seed_and_needs_the_signing_key() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let owner = BootIdentity::new(core.clone())
        .unwrap()
        .sealing_keyset_under(keyset_keys(7));
    let seed = "c3".repeat(32);
    assert_eq!(owner.keep_keyset(&seed).await.unwrap(), seed);
    let row = raw_keyset_row(&owner).await;
    assert!(
        !holds(&row, seed.as_bytes()),
        "the row holds the seed's hex"
    );
    assert!(
        !holds(&row, &hex::decode(&seed).unwrap()),
        "the row holds the seed's bytes"
    );
    assert!(
        crate::governance::at_rest::sealed_kid(std::str::from_utf8(&row).unwrap()).is_some(),
        "the row is an at-rest sealed envelope"
    );
    assert!(
        BootIdentity::new(core.clone())
            .unwrap()
            .stored_keyset()
            .await
            .is_err(),
        "a node with no signing key cannot read the sealed seed"
    );
    assert!(
        BootIdentity::new(core.clone())
            .unwrap()
            .sealing_keyset_under(keyset_keys(8))
            .stored_keyset()
            .await
            .is_err(),
        "a node with another signing key cannot read the sealed seed"
    );
    let restarted = BootIdentity::new(core)
        .unwrap()
        .sealing_keyset_under(keyset_keys(7));
    assert_eq!(
        restarted.stored_keyset().await.unwrap().as_deref(),
        Some(seed.as_str()),
        "the same signing key opens the seed on every node and restart"
    );
}

/// SECRETS-AUDIT SA-1 migration: a plain-hex row an earlier build kept is read once by the first
/// boot with an at-rest key, re-written sealed, and never readable in plain again.
#[tokio::test]
async fn a_plain_keyset_row_is_sealed_on_the_first_keyed_boot() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let seed = "5e".repeat(32);
    let earlier = BootIdentity::new(core.clone()).unwrap();
    assert_eq!(earlier.keep_keyset(&seed).await.unwrap(), seed);
    assert_eq!(raw_keyset_row(&earlier).await, seed.as_bytes());
    let keyed = BootIdentity::new(core.clone())
        .unwrap()
        .sealing_keyset_under(keyset_keys(7));
    assert_eq!(
        keyed.stored_keyset().await.unwrap().as_deref(),
        Some(seed.as_str()),
        "the migrated seed is the one kept"
    );
    let row = raw_keyset_row(&keyed).await;
    assert!(
        !holds(&row, seed.as_bytes()),
        "the plain row was not re-sealed"
    );
    assert!(
        BootIdentity::new(core.clone())
            .unwrap()
            .stored_keyset()
            .await
            .is_err(),
        "the seed is never read in plain again"
    );
    assert_eq!(
        BootIdentity::new(core)
            .unwrap()
            .sealing_keyset_under(keyset_keys(7))
            .stored_keyset()
            .await
            .unwrap()
            .as_deref(),
        Some(seed.as_str())
    );
    assert_eq!(
        raw_keyset_row(&keyed).await,
        row,
        "a sealed row is not re-written"
    );
}

/// F3 SECAUDIT U1: once the at-rest boot pass decided to refuse plain, a plain keyset row is one a
/// store writer planted (a seed he chose, so audit keys he knows). It is refused by the read and by
/// the re-seal pass (BUSBAR-8039), and stays as it is: never sealed, never adopted.
#[tokio::test]
async fn a_plain_keyset_row_is_refused_once_plain_is_refused() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend).await);
    let seed = "6f".repeat(32);
    let planted = BootIdentity::new(core.clone()).unwrap();
    assert_eq!(planted.keep_keyset(&seed).await.unwrap(), seed);
    let keys = keyset_keys(7);
    keys.as_deref().unwrap().refuse_plain();
    let keyed = BootIdentity::new(core).unwrap().sealing_keyset_under(keys);
    assert!(
        keyed.stored_keyset().await.is_err(),
        "a planted plain seed was adopted"
    );
    assert!(
        keyed.rewrap_keyset().await.is_err(),
        "the re-seal pass sealed a planted plain seed"
    );
    assert_eq!(
        raw_keyset_row(&keyed).await,
        seed.as_bytes(),
        "the planted row was sealed"
    );
}

/// SECRETS-AUDIT SA-1 rotation: `auth.signing_key` rotates to a new key with the old one as the
/// at-rest `previous`. A boot with new + previous opens the seed sealed under the previous key; the
/// one at-rest rewrap pass that re-seals credentials re-seals the keyset row under the new kid
/// (the boot read is not a second rewrap); after it, a boot with only the new key opens the same seed.
#[tokio::test]
async fn a_signing_key_rotation_reseals_the_deployment_keyset_in_the_at_rest_rewrap_pass() {
    use crate::governance::at_rest::{sealed_kid, AtRestKeys};
    let rotated_keys = || Some(Arc::new(AtRestKeys::new(&[2; 32], Some(&[1; 32]))));
    let core = crate::real_store::core().await;
    let seed = "7a".repeat(32);
    let before = BootIdentity::new(core.clone())
        .unwrap()
        .sealing_keyset_under(keyset_keys(1));
    assert_eq!(before.keep_keyset(&seed).await.unwrap(), seed);
    let old_kid = AtRestKeys::new(&[1; 32], None).kid().to_owned();
    let new_kid = AtRestKeys::new(&[2; 32], None).kid().to_owned();
    let kid_of = |row: &[u8]| sealed_kid(std::str::from_utf8(row).unwrap()).map(str::to_owned);
    assert_eq!(
        kid_of(&raw_keyset_row(&before).await),
        Some(old_kid.clone())
    );

    let rebooted = BootIdentity::new(core.clone())
        .unwrap()
        .sealing_keyset_under(rotated_keys());
    assert_eq!(
        rebooted.stored_keyset().await.unwrap().as_deref(),
        Some(seed.as_str()),
        "a boot with the new key and the previous opens the row sealed under the previous"
    );
    assert_eq!(
        kid_of(&raw_keyset_row(&rebooted).await),
        Some(old_kid),
        "the boot read is not a second rewrap"
    );

    let gov = crate::governance::GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    gov.set_at_rest_keys(Some(AtRestKeys::new(&[2; 32], Some(&[1; 32]))));
    let pass = gov
        .rewrap_credentials_async(crate::store::now())
        .await
        .unwrap();
    assert_eq!((pass.resealed, pass.pending), (1, 0), "{pass:?}");
    let row = raw_keyset_row(&rebooted).await;
    assert_eq!(
        kid_of(&row),
        Some(new_kid),
        "the pass re-seals under the new kid"
    );
    assert!(!holds(&row, seed.as_bytes()));

    let again = gov
        .rewrap_credentials_async(crate::store::now())
        .await
        .unwrap();
    assert_eq!((again.resealed, again.pending), (0, 0), "{again:?}");

    let new_only = BootIdentity::new(core)
        .unwrap()
        .sealing_keyset_under(Some(Arc::new(AtRestKeys::new(&[2; 32], None))));
    assert_eq!(
        new_only.stored_keyset().await.unwrap().as_deref(),
        Some(seed.as_str()),
        "after the rewrap the new key alone opens the same deployment seed"
    );
}

/// ID_ATTEMPTS: the deployment keyset's re-seal re-reads and decides again after a conflict, up to 16
/// attempts. The 16th decision lands (15 conflicts, then applied); 16 conflicts leave the row "kept
/// changing" and the call refused.
#[tokio::test]
async fn id_attempts_admits_n_and_refuses_n_plus_one() {
    use crate::persistence::contending_backend::{attach as attach_contending, Contending};
    assert_eq!(ID_ATTEMPTS, 16);
    for (conflicts, lands) in [(15usize, true), (16, false)] {
        let backend = Contending::new(Arc::new(Backend::default()));
        let core = Arc::new(attach_contending(&backend).await);
        let seed = "7a".repeat(32);
        // A plain keyset row (kept before SA-1): a boot with an at-rest key re-seals it.
        BootIdentity::new(core.clone())
            .unwrap()
            .keep_keyset(&seed)
            .await
            .unwrap();
        let sealing = BootIdentity::new(core)
            .unwrap()
            .sealing_keyset_under(keyset_keys(7));
        backend.arm(conflicts, 0);
        let outcome = sealing.stored_keyset().await;
        if lands {
            assert_eq!(outcome.unwrap().as_deref(), Some(seed.as_str()));
        } else {
            assert_eq!(
                outcome.unwrap_err(),
                "the deployment keyset row kept changing under its re-seal"
            );
        }
    }
}
