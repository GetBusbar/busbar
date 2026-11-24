// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::root::durability::{keyset_of, DurabilityConfig, Scratch};
use busbar_kernel::persistence::{
    facade::CoreStore,
    journal::runtime::{BufferBudget, RuntimeJournal},
};
use busbar_kernel_audit::{AuditChain, AuditRecord};
use std::{path::Path, sync::Arc};
const NOW: u64 = 1_700_000_000;

#[tokio::test]
async fn split_binding_retains_the_verified_immutable_deployment_public_history() {
    let core = crate::root::real_store::core().await;
    let identity = BootIdentity::new(core.clone()).unwrap();
    let mut first = node(core.clone(), None).await;
    let (_, bound) = bind_split(&mut first, &identity, &token(), StepName::Meter, NOW)
        .await
        .unwrap();
    assert_eq!(bound.verification_keys.keys().len(), 1);
    let original = bound.verification_keys.keys()[0].clone();
    assert_eq!(first.record.signing_key_id(), Some(original.key_id()));
    assert!(bound.verification_keys.get("unknown").is_none());
    drained(&first).await;
    drop(bound);
    drop(first);
    let mut restarted = node(core, None).await;
    let (_, bound) = bind_split(
        &mut restarted,
        &identity,
        &token(),
        StepName::Meter,
        NOW + 1,
    )
    .await
    .unwrap();
    assert_eq!(bound.verification_keys.keys(), &[original]);
}

/// Production seals live pages under a fresh per-boot key, never the deployment key: the
/// Bootstrap grant holds the verified deployment key, the notary grant another key each boot.
#[tokio::test]
async fn production_binding_seals_live_pages_under_a_per_boot_delegated_key() {
    use busbar_kernel_audit::{BootstrapSigner, Notary};
    let core = crate::root::real_store::core().await;
    let identity = BootIdentity::new(core.clone()).unwrap();
    let mut first = node(core.clone(), None).await;
    let (_, bound) = bind_split(&mut first, &identity, &token(), StepName::Meter, NOW)
        .await
        .unwrap();
    let deployment = bound.verification_keys.keys()[0].clone();
    let bootstrap = BootstrapSigner::new(bound.bootstrap);
    let live = Notary::new(bound.notary);
    assert_eq!(bootstrap.key_id(), deployment.key_id());
    assert_ne!(
        live.key_id(),
        deployment.key_id(),
        "live pages must not be signed by the deployment key"
    );
    assert!(bound.verification_keys.get(live.key_id()).is_none());
    let first_live = live.key_id().to_owned();
    drained(&first).await;
    drop(first);
    let mut restarted = node(core, None).await;
    let (_, bound) = bind_split(
        &mut restarted,
        &identity,
        &token(),
        StepName::Meter,
        NOW + 1,
    )
    .await
    .unwrap();
    assert_eq!(
        BootstrapSigner::new(bound.bootstrap).key_id(),
        deployment.key_id()
    );
    let second_live = Notary::new(bound.notary);
    assert_ne!(second_live.key_id(), deployment.key_id());
    assert_ne!(
        second_live.key_id(),
        first_live,
        "each boot certifies a fresh live key"
    );
}

fn token() -> Grant<DurableWrite> {
    crate::root::kernel::new_kernel().durability_token()
}
fn budget() -> BufferBudget {
    BufferBudget {
        records: 4096,
        bytes: 8 * 1024 * 1024,
    }
}
async fn node(core: Arc<CoreStore>, data_dir: Option<&Path>) -> Durability {
    let journal = RuntimeJournal::open(core, 7, budget())
        .await
        .expect("native node journal opens");
    crate::root::durability::build_on_store(
        &DurabilityConfig {
            data_dir: data_dir.map(Path::to_path_buf),
        },
        7,
        journal,
        None,
        budget(),
    )
    .await
    .expect("the native book opens")
}
async fn boot(
    core: &Arc<CoreStore>,
    dir: &Path,
) -> (Durability, Result<KeysetSource, KeysetError>) {
    let mut durability = node(core.clone(), Some(dir)).await;
    let identity = BootIdentity::new(core.clone()).unwrap();
    let bound = bind(&mut durability, &identity, &token(), StepName::Meter, NOW).await;
    (durability, bound)
}
async fn put_seed(core: &Arc<CoreStore>, value: &[u8]) {
    use busbar_kernel::persistence::{
        boot_identity::{INSTANCE, KEYSET_SCHEMA},
        scoped::{Outcome, ScopedStore},
    };
    let records = ScopedStore::host_private(core.clone(), INSTANCE, [KEYSET_SCHEMA]).unwrap();
    assert!(matches!(
        records
            .put(
                KEYSET_SCHEMA,
                b"deployment",
                busbar_contract::Secret::new(value.to_vec())
            )
            .await
            .unwrap(),
        Outcome::Applied
    ));
}
async fn drained(book: &Durability) {
    book.journal.flush().await.expect("original runs confirm");
}

async fn seal(durability: &mut Durability) -> AuditRecord {
    use busbar_contract::caps::{OriginKind, Outcome, UnitKey};
    use busbar_kernel_audit::{
        AuditInputs, Controls, FinishClass, OpClassId, OutcomeFacts, Subject, Usage, What,
    };
    let inputs = AuditInputs {
        subject: Subject::principal("pseudonym-1"),
        what: What {
            unit_key: UnitKey::new(1),
            incarnation: 0,
            op_class: OpClassId::new("chat.completion"),
            destination: None,
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: NOW + 1,
        mono: 1,
        origin: crate::root::kernel::new_kernel().origin(OriginKind::Client),
        outcome: OutcomeFacts {
            unit_end: Outcome::Completed,
            step: None,
            finish: FinishClass::Complete,
            hook_failed: false,
            emission_delta: 0,
            stale_policy: false,
        },
        usage: Usage {
            lines: Vec::new(),
            tier_bp: 10_000,
            fee_count: 0,
            rate_card_version: Some([1; 20]),
            bucket_chain_ref: String::new(),
        },
        controls: Controls::default(),
        correlation_label: None,
        unit: busbar_kernel_audit::UnitFacts::default(),
    };
    let (record, original) = durability
        .stage_unit(
            inputs,
            busbar_kernel::teller::verb_audit_pass(&crate::root::kernel::new_kernel()),
            &token(),
        )
        .expect("the original audit record is staged");
    durability
        .journal
        .confirm(&original)
        .await
        .expect("the node confirms its original record");
    record
}

fn verifies(record: &AuditRecord, keys: &busbar_kernel_audit::AuditKeySet) -> bool {
    record
        .key_id
        .as_deref()
        .and_then(|id| keys.get(id))
        .is_some_and(|key| AuditChain::verify_signature(record, key).is_ok())
}

#[tokio::test]
async fn an_ephemeral_node_verifies_its_own_boots_signatures() {
    let mut first = node(crate::root::real_store::core().await, None).await;
    assert!(
        first.record.signing_key_id().is_none(),
        "a book is built keyless"
    );
    assert_eq!(
        bind_ephemeral(&mut first).expect("an ephemeral keyset mints"),
        KeysetSource::Ephemeral
    );
    let key_id = first
        .record
        .signing_key_id()
        .expect("the chain now signs")
        .to_string();
    let record = seal(&mut first).await;
    assert!(record.signature.is_some(), "the record is signed");
    assert!(
        verifies(&record, &keyset_of(&first.record)),
        "the node's own keyset verifies its own boot's record"
    );

    let mut second = node(crate::root::real_store::core().await, None).await;
    bind_ephemeral(&mut second).expect("an ephemeral keyset mints");
    assert_ne!(
        second.record.signing_key_id(),
        Some(key_id.as_str()),
        "every ephemeral boot mints its own key"
    );
    assert!(
        !verifies(&record, &keyset_of(&second.record)),
        "another boot's keyset cannot vouch for this record"
    );
}

#[tokio::test]
async fn the_first_boot_with_a_data_dir_keeps_its_keyset_in_the_store_and_seals_a_bootstrap() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-mint");
    let (durability, bound) = boot(&slots, &dir.0).await;
    assert_eq!(bound, Ok(KeysetSource::Stored));
    let records = durability.chain().await.unwrap().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].class, RecordClass::Bootstrap);
    let seed = BootIdentity::new(slots.clone())
        .unwrap()
        .stored_keyset()
        .await
        .unwrap()
        .unwrap();
    let stored = AuditSigningKey::from_hex_seed(&seed).unwrap();
    assert_eq!(
        bootstrap_fingerprint(&records[0].body),
        Some(fingerprint_of_signer(&stored))
    );
    assert_eq!(durability.record.signing_key_id(), Some(stored.key_id()));
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

/// C-DEPLOYMENT-ID (ABI-MIN3-INTERFACE §14 round 28): the deployment id `Host::deployment` publishes is its own
/// kept random row (`busbar.deployment.v1`/`id`), never material of the deployment keyset: over one store the
/// boot keeps a keyset seed and an id, and the id equals no run of 16 bytes of the seed, at any offset. A
/// second keep answers the same id (keep-once), so the published id is the stored one.
#[tokio::test]
async fn the_id_never_equals_a_run_of_the_keyset_seed() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-deployment-id");
    let (_durability, bound) = boot(&slots, &dir.0).await;
    assert_eq!(bound, Ok(KeysetSource::Stored));
    let identity = BootIdentity::new(slots.clone()).unwrap();
    let kept = identity.keep_deployment_id().await.unwrap();
    assert_eq!(
        identity.keep_deployment_id().await.unwrap(),
        kept,
        "the id is kept once and read back"
    );
    let id = crate::root::boot::walk::deployment_bytes(&kept).expect("the kept id decodes");
    assert_ne!(id, [0; 16], "an all-zero id is not a deployment id");
    let seed = identity.stored_keyset().await.unwrap().unwrap();
    let seed = hex::decode(seed.as_bytes()).expect("the stored keyset seed is hex");
    assert!(seed.len() >= 16, "the keyset seed is at least 16 bytes");
    for (at, run) in seed.windows(16).enumerate() {
        assert_ne!(run, id.as_slice(), "the id equals the seed's run at {at}");
    }
}

#[tokio::test]
async fn a_restart_with_the_data_dir_signs_with_the_same_store_key() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-restart");
    let (mut first, bound) = boot(&slots, &dir.0).await;
    bound.unwrap();
    let record = seal(&mut first).await;
    let key_id = first.record.signing_key_id().map(str::to_string);
    drained(&first).await;
    drop(first);
    let (mut second, bound) = boot(&slots, &dir.0).await;
    assert_eq!(bound, Ok(KeysetSource::Stored));
    assert_eq!(second.record.signing_key_id().map(str::to_string), key_id);
    assert!(verifies(&record, &keyset_of(&second.record)));
    assert_eq!(
        second
            .chain()
            .await
            .unwrap()
            .unwrap()
            .iter()
            .filter(|r| r.class == RecordClass::Bootstrap)
            .count(),
        1
    );
    let next = seal(&mut second).await;
    assert_eq!(next.prev_hash, record.hash);
    assert_eq!(next.seq, record.seq + 1);
    assert_eq!(next.what.incarnation, record.what.incarnation + 1);
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[tokio::test]
async fn keyset_missing_refuses_in_its_exact_words_when_the_store_key_is_gone() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-missing");
    let (first, bound) = boot(&slots, &dir.0).await;
    bound.unwrap();
    let fingerprint = sealed_fingerprint(&first).await.unwrap().unwrap();
    drained(&first).await;
    let records = first.chain().await.unwrap().unwrap();
    drop(first);

    let restored = crate::root::real_store::core().await;
    let restored_journal = RuntimeJournal::open(restored.clone(), 7, budget())
        .await
        .unwrap();
    for record in &records {
        let entry = Entry::new(record.class, record.body.clone())
            .at(record.wall, record.mono)
            .under(record.lease_epoch, record.policy_epoch);
        let original = restored_journal.stage_run(&[entry]).unwrap();
        assert_eq!(
            original.records()[0].body,
            record.encode(),
            "restore preserves the actual Bootstrap frame"
        );
        restored_journal.confirm(&original).await.unwrap();
    }
    let (second, bound) = boot(&restored, &dir.0).await;
    assert_eq!(bound, Err(KeysetError::StoreMissing { fingerprint }));
    assert_eq!(
        bound.unwrap_err().to_string(),
        format!(
            "KeysetMissing: the journal the configured store keeps holds a Bootstrap sealing keyset fingerprint {}, and the store does not yield that fingerprint. Restore the store's deployment keyset, or boot against a store that holds it",
            hex::encode(fingerprint),
        )
    );
    assert!(second.record.signing_key_id().is_none());
    assert!(BootIdentity::new(restored.clone())
        .unwrap()
        .stored_keyset()
        .await
        .unwrap()
        .is_none());
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[tokio::test]
async fn keyset_missing_refuses_a_store_holding_another_key() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-other");
    let (first, bound) = boot(&slots, &dir.0).await;
    bound.unwrap();
    drained(&first).await;
    drop(first);
    put_seed(&slots, "11".repeat(32).as_bytes()).await;
    let (_, bound) = boot(&slots, &dir.0).await;
    assert!(
        matches!(bound, Err(KeysetError::StoreMissing { .. })),
        "{bound:?}"
    );
}

#[tokio::test]
async fn helpers_never_cache_a_keyset_with_or_without_a_data_dir() {
    let dir = Scratch::new("keyset-helper");
    for path in [None, Some(dir.0.as_path())] {
        let core = crate::root::real_store::core().await;
        let mut durability = node(core.clone(), path).await;
        assert_eq!(bind_ephemeral(&mut durability), Ok(KeysetSource::Ephemeral));
        assert!(BootIdentity::new(core)
            .unwrap()
            .stored_keyset()
            .await
            .unwrap()
            .is_none());
        assert_eq!(durability.journal.next_seq(), 1);
    }
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[tokio::test]
async fn a_stored_keyset_with_no_bootstrap_is_adopted_and_a_legacy_cache_is_untouched() {
    let slots = crate::root::real_store::core().await;
    let dir = Scratch::new("keyset-adopt");
    let seed = "22".repeat(32);
    let legacy = "33".repeat(32);
    let file = dir.0.join("deployment-keyset");
    std::fs::write(&file, legacy.as_bytes()).unwrap();
    put_seed(&slots, seed.as_bytes()).await;
    let expected = AuditSigningKey::from_hex_seed(&seed).unwrap();
    let (durability, bound) = boot(&slots, &dir.0).await;
    assert_eq!(bound, Ok(KeysetSource::Stored));
    assert_eq!(durability.record.signing_key_id(), Some(expected.key_id()));
    assert_eq!(
        sealed_fingerprint(&durability).await,
        Ok(Some(fingerprint_of_signer(&expected)))
    );
    assert_eq!(std::fs::read(&file).unwrap(), legacy.as_bytes());
}

async fn kept_seed_row(core: &Arc<CoreStore>) -> Vec<u8> {
    use busbar_kernel::persistence::{
        boot_identity::{INSTANCE, KEYSET_SCHEMA},
        scoped::ScopedStore,
    };
    ScopedStore::host_private(core.clone(), INSTANCE, [KEYSET_SCHEMA])
        .unwrap()
        .get(KEYSET_SCHEMA, b"deployment".as_slice())
        .await
        .unwrap()
        .expect("the deployment keyset row is kept")
        .expose(&busbar_kernel::seal::lend())
        .clone()
}

/// SECRETS-AUDIT SA-1, on boot: a store whose deployment keyset an earlier build kept as plain hex
/// boots with an `auth.signing_key` (its at-rest key) under the same deployment key, and the row is
/// re-written sealed: it no longer holds the seed, and a node with no signing key cannot adopt it.
#[tokio::test]
async fn a_plain_deployment_keyset_is_sealed_by_the_first_keyed_boot() {
    use busbar_kernel::governance::at_rest::AtRestKeys;
    let core = crate::root::real_store::core().await;
    let seed = "9d".repeat(32);
    put_seed(&core, seed.as_bytes()).await;
    let expected = AuditSigningKey::from_hex_seed(&seed).unwrap();
    let identity = BootIdentity::new(core.clone())
        .unwrap()
        .sealing_keyset_under(Some(Arc::new(AtRestKeys::from_signing_secret(&[4; 32]))));
    let mut first = node(core.clone(), None).await;
    let (source, bound) = bind_split(&mut first, &identity, &token(), StepName::Meter, NOW)
        .await
        .expect("the keyed boot adopts the kept deployment key");
    assert_eq!(source, KeysetSource::Stored);
    assert_eq!(
        busbar_kernel_audit::BootstrapSigner::new(bound.bootstrap).key_id(),
        expected.key_id(),
        "the deployment key is the one the plain row held"
    );
    let row = kept_seed_row(&core).await;
    assert!(
        !row.windows(seed.len()).any(|w| w == seed.as_bytes()),
        "the plain seed is still in the store"
    );
    assert!(
        BootIdentity::new(core.clone())
            .unwrap()
            .stored_keyset()
            .await
            .is_err(),
        "an unkeyed node must not read the seed in plain"
    );
}
