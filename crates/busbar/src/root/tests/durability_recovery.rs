// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
use busbar_contract::caps::AdminVerb;
use busbar_kernel::host_records_async::{
    AsyncHistory, HistoryCollection, HistoryMode, HistoryOutcome,
};
use busbar_kernel::persistence::facade::CoreStore;
use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
use busbar_kernel::persistence::recovery_api::Store as VerbStore;

const STORE: &str = "configured";
const NODE: u64 = 31;
const BUDGET: BufferBudget = BufferBudget {
    records: 128,
    bytes: 1024 * 1024,
};

#[tokio::test]
async fn native_key_credential_and_denylist_operations_preserve_identity_state() {
    use busbar_contract::records::VirtualKey;
    let core = crate::root::real_store::core().await;
    let identity = core.identity();
    let key = |id: &str| VirtualKey {
        id: id.into(),
        generation_hash: format!("binding:{id}:1"),
        enabled: true,
        ..Default::default()
    };
    identity
        .put_key(&key("k1"))
        .await
        .expect("first key commits");
    identity
        .put_key(&key("k2"))
        .await
        .expect("second key commits");
    assert_eq!(
        identity.get_key("k2").await.unwrap().map(|key| key.id),
        Some("k2".into())
    );
    let mut keys: Vec<_> = identity
        .list_keys()
        .await
        .unwrap()
        .into_iter()
        .map(|key| key.id)
        .collect();
    keys.sort();
    assert_eq!(keys, ["k1", "k2"]);
    assert!(identity.list_credentials("k1").await.unwrap().is_empty());
    assert!(identity.list_credentials_since(0).await.unwrap().is_empty());
    identity.add_denylist("sub-1", "revoked").await.unwrap();
    assert_eq!(identity.list_denylist().await.unwrap(), ["sub-1"]);
    identity.delete_key("k1").await.unwrap();
    assert!(identity
        .get_key("k1")
        .await
        .unwrap()
        .unwrap()
        .deleted_at
        .is_some());
    assert!(core.ledger().list_metering(0).await.unwrap().is_empty());
}

fn admin() -> Grant<AdminVerb> {
    crate::root::kernel::new_kernel().admin_verb_token()
}

async fn boot(core: Arc<CoreStore>) -> (Arc<Mutex<Durability>>, Arc<dyn VerbStore + Send + Sync>) {
    let journal = RuntimeJournal::open(core, NODE, BUDGET)
        .await
        .expect("native journal opens");
    let book = crate::root::durability::node_book(journal, BUDGET)
        .await
        .unwrap()
        .durability;
    let verbs = node_verb_store(
        book.clone(),
        crate::root::kernel::new_kernel().durability_token(),
        STORE,
    )
    .expect("configured native recovery binds");
    (book, verbs)
}
async fn stop(book: &Arc<Mutex<Durability>>) {
    let journal = book.lock().unwrap().runtime_journal();
    journal
        .flush()
        .await
        .expect("the Store confirms all original journal frames");
}
async fn verified_chain(book: &Arc<Mutex<Durability>>) -> Vec<JournalRecord> {
    let selected = book.lock().unwrap().chain_at();
    selected
        .read()
        .await
        .expect("native chain reads")
        .expect("native chain verifies")
}
fn breaks(records: &[JournalRecord]) -> usize {
    records
        .iter()
        .filter(|record| record.class == busbar_kernel_wal::RecordClass::ChainBreak)
        .count()
}

#[tokio::test]
async fn a_chain_break_is_on_the_chain_after_a_restart_over_the_same_store() {
    let core = crate::root::real_store::core().await;
    {
        let (book, verbs) = boot(core.clone()).await;
        verbs
            .chain_break(&admin())
            .await
            .expect("operator break commits natively");
        stop(&book).await;
    }
    let (book, _) = boot(core).await;
    assert_eq!(
        breaks(&verified_chain(&book).await),
        1,
        "restart recovers exactly one deliberate operator break without corruption"
    );
}

#[tokio::test]
async fn a_late_confirmation_leaves_the_next_break_in_custody() {
    let (book, _) = boot(crate::root::real_store::core().await).await;
    let journal = book.lock().unwrap().runtime_journal();
    let recovery = NodeRecovery {
        book,
        pending: Mutex::new(None),
        store: STORE.into(),
    };
    let entry = || {
        let mut body = BodyWriter::new();
        body.text(OPERATOR_BREAK_TAG).num(1);
        Entry::new(RecordClass::ChainBreak, body.finish()).at(1, 0)
    };
    let first = journal.stage_run(&[entry()]).unwrap();
    *recovery.pending.lock().unwrap() = Some(first.clone());
    journal.confirm(&first).await.unwrap();
    recovery.confirmed(&first);
    let second = journal.stage_run(&[entry()]).unwrap();
    *recovery.pending.lock().unwrap() = Some(second.clone());
    recovery.confirmed(&first);
    recovery.chain_break(&admin()).await.unwrap();
    assert!(journal.is_confirmed(&second).unwrap());
    assert_eq!(breaks(&verified_chain(&recovery.book).await), 2);
}

#[tokio::test]
async fn native_plane_parent_inventory_and_terminal_purge_preserve_rows() {
    use busbar_contract::records::{PlaneDisposition, PlaneRecord, Retention};
    const KIND: &str = "c6-probe";
    let core = crate::root::real_store::core().await;
    let history = AsyncHistory::authorized(
        core,
        "durability-recovery",
        [HistoryCollection {
            kind: KIND,
            mode: HistoryMode::Upsert,
            retention: Retention::TerminalOnly,
            parent: None,
        }],
    )
    .unwrap();
    let row = |id: &str, parent: &str, seq, ts| PlaneRecord {
        kind: KIND.into(),
        id: id.into(),
        parent: Some(parent.into()),
        seq,
        ts,
        disposition: PlaneDisposition::Terminal,
        body: b"{}".to_vec(),
    };
    for row in [
        row("a", "p1", 0, 10),
        row("b", "p2", 0, 20),
        row("c", "p2", 1, 30),
    ] {
        assert!(matches!(
            history.upsert(row.view()).await.unwrap(),
            HistoryOutcome::Applied
        ));
    }
    let mut parents = history.parents(KIND).await.unwrap();
    parents.sort();
    assert_eq!(parents, ["p1", "p2"]);
    let (outcome, count) = history.purge(KIND, 25).await.unwrap();
    assert_eq!(outcome, HistoryOutcome::Applied);
    assert_eq!(count, 2, "two terminal rows older than 25 go");
    let (_, count) = history.purge(KIND, 25).await.unwrap();
    assert_eq!(count, 0, "no old row remains");
    assert_eq!(history.parents(KIND).await.unwrap(), ["p2"]);
}
