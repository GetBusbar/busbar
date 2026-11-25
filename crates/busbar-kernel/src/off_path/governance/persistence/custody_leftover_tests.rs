// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B4 (refusal half): a store that still holds pre-release per-unit custody refuses boot,
//! naming the record family; settled history, the ledger's receipts and every other record pass.
//! Rows are written at the exact addresses the pre-release writers use: the unit checkpoint key
//! prefix comes from the writer's own helper, the recovery head address from the recovery
//! owner's own `legacy_head_address`, and the receipt address from the ledger's own read.

use super::*;
use crate::persistence::{
    boot_identity::BootIdentity,
    partition,
    test_backend::{attach, Backend},
};
use busbar_contract::{
    persistence::{Address, NamespaceId},
    records::OpId,
    Secret,
};

const UNIT_FAMILY: NamespaceId = NamespaceId(*b"busbar.unitcp.v1");

async fn store() -> (Arc<Backend>, Arc<CoreStore>) {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    (backend, core)
}

/// A row as a committed candidate leaves it: the value, and its namespace generation moved.
fn seed(backend: &Backend, at: Address, value: &[u8]) {
    let mut state = backend.state.lock().unwrap();
    *state.generations.entry(at.namespace).or_default() += 1;
    state.rows.insert(at, Secret::new(value.to_vec()));
}

/// A row deleted by a committed candidate (a settled unit's removal).
fn remove(backend: &Backend, at: &Address) {
    let mut state = backend.state.lock().unwrap();
    *state.generations.entry(at.namespace).or_default() += 1;
    state.rows.remove(at);
}

/// A node registered the way boot registers one.
async fn node(core: &Arc<CoreStore>, host: &str) -> u64 {
    let registry = Arc::new(BootIdentity::new(core.clone()).expect("registry opens"));
    registry.take_node(host).await.expect("node taken").id
}

/// A pending unit checkpoint head of `node`, at the pre-release writer's address.
fn checkpoint_at(node: u64, id: [u8; 16]) -> Address {
    // The pre-release writer's key: the family, the node, the checkpoint id (as the scan reads it).
    let mut key = [&UNIT_FAMILY.0[..], &node.to_be_bytes()[..]].concat();
    key.extend_from_slice(&id);
    Address {
        namespace: partition::namespace(UNIT_FAMILY, &[&node.to_be_bytes()]).0,
        key,
    }
}

/// A recovery head as the pre-release recovery owner writes it, and its address.
fn head(operation: [u8; 16]) -> (Address, Vec<u8>) {
    let value = format!(
        r#"{{"version":1,"node":7,"sequence":3,"revision":0,"event_digest":{:?}}}"#,
        [5u8; 32]
    )
    .into_bytes();
    let Ok(at) =
        crate::governance::persistence::custody_leftover::legacy_head_address(&operation, &value)
    else {
        panic!("a valid pre-release recovery head");
    };
    (at, value)
}

/// The ledger receipt address of `operation`, read through the ledger itself (absent first).
async fn receipt_at(core: &CoreStore, operation: [u8; 16]) -> Address {
    match core
        .ledger()
        .recovery_receipt(OpId(operation), [0; 32])
        .await
    {
        Ok((None, guard)) => guard.address,
        Ok((Some(_), _)) => panic!("the receipt is seeded after its address is read"),
        Err(error) => panic!("receipt read: {}", error.0),
    }
}

#[tokio::test]
async fn an_empty_store_passes() {
    let (_, core) = store().await;
    assert_eq!(leftover_custody(&core).await, Ok(None));
}

#[tokio::test]
async fn a_released_store_with_no_custody_namespace_passes() {
    // 1.5.5 wrote none of these families; after its upgrade a store holds nodes, cells, meters,
    // journal originals and fleet-cap grants, and nothing in the two custody families.
    let (backend, core) = store().await;
    let widget = node(&core, "widget-host").await;
    for (namespace, key) in [
        (*b"busbar.usage.v1\0", b"widgets/1".as_slice()),
        (*b"busbar.meter.v1\0", b"gadgets/1".as_slice()),
        (*b"busbar.fleetcaps", b"widgets".as_slice()),
        (*b"busbar.recimp1\0\0", b"adopted".as_slice()),
        (*b"busbar.recctx1\0\0", b"adopted".as_slice()),
    ] {
        seed(
            &backend,
            Address {
                namespace,
                key: key.to_vec(),
            },
            b"kept",
        );
    }
    seed(
        &backend,
        Address {
            namespace: partition::namespace(
                NamespaceId(*b"busbar.journal4\0"),
                &[&widget.to_be_bytes()],
            )
            .0,
            key: b"R1".to_vec(),
        },
        b"original",
    );
    assert_eq!(leftover_custody(&core).await, Ok(None));
}

#[tokio::test]
async fn one_pending_unit_checkpoint_refuses_naming_its_namespace() {
    let (backend, core) = store().await;
    let widget = node(&core, "widget-host").await;
    let at = checkpoint_at(widget, [9; 16]);
    seed(&backend, at.clone(), b"{\"version\":1}");
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!(
        found,
        CustodyLeftover {
            namespace: "busbar.unitcp.v1",
            count: 1,
            more: false,
            first_key: at.key,
        }
    );
    let refusal = found.refusal();
    assert_eq!(refusal.code(), 9029);
    let text = refusal.to_string();
    for part in [
        "BUSBAR-9029: ",
        "written by a pre-release 1.6.0 build",
        "holds 1 unsettled records in busbar.unitcp.v1",
        "pre-release stores are not supported",
        "start from a fresh store",
        "the build that wrote it",
    ] {
        assert!(text.contains(part), "{part:?} missing from {text}");
    }
}

#[tokio::test]
async fn a_checkpoint_of_any_registered_node_refuses() {
    // The custody family is partitioned per node: every registered node's partition is read.
    let (backend, core) = store().await;
    node(&core, "widget-host").await;
    let gadget = node(&core, "gadget-host").await;
    seed(&backend, checkpoint_at(gadget, [1; 16]), b"{}");
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!((found.namespace, found.count), ("busbar.unitcp.v1", 1));
}

#[tokio::test]
async fn one_undecided_recovery_head_refuses_naming_its_namespace() {
    let (backend, core) = store().await;
    let (at, value) = head([3; 16]);
    seed(&backend, at.clone(), &value);
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!(
        found,
        CustodyLeftover {
            namespace: "busbar.recover1",
            count: 1,
            more: false,
            first_key: at.key,
        }
    );
    assert!(found
        .refusal()
        .to_string()
        .contains("holds 1 unsettled records in busbar.recover1"));
}

#[tokio::test]
async fn one_correction_custody_row_refuses_beside_settled_history() {
    // An admin correction's custody is a recovery head (busbar.recover1) whose ledger receipt
    // never landed. A settled operation's head stays beside it with its receipt: not counted.
    let (backend, core) = store().await;
    let correction = [0xC0; 16];
    let settled = [0x51; 16];
    let receipt = receipt_at(&core, settled).await;
    let (correction_at, correction_head) = head(correction);
    let (settled_at, settled_head) = head(settled);
    seed(&backend, correction_at.clone(), &correction_head);
    seed(&backend, settled_at, &settled_head);
    seed(&backend, receipt, b"receipt");
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!(
        (found.namespace, found.count, found.more, found.first_key),
        ("busbar.recover1", 1, false, correction_at.key)
    );
}

#[tokio::test]
async fn a_store_holding_only_ledger_receipts_passes() {
    let (backend, core) = store().await;
    for operation in [[1; 16], [0x80; 16], [0xFF; 16]] {
        let at = receipt_at(&core, operation).await;
        seed(&backend, at, b"receipt");
    }
    assert_eq!(leftover_custody(&core).await, Ok(None));
}

#[tokio::test]
async fn a_settled_recovery_head_with_its_receipt_passes() {
    // Settled heads are never deleted by the pre-release pipeline (only a terminal unit's removal
    // retires its own); their ledger effect is decided, so they are history, not custody.
    let (backend, core) = store().await;
    let operation = [0x2A; 16];
    let receipt = receipt_at(&core, operation).await;
    let (at, value) = head(operation);
    seed(&backend, at, &value);
    seed(&backend, receipt, b"receipt");
    assert_eq!(leftover_custody(&core).await, Ok(None));
}

#[tokio::test]
async fn a_settled_and_removed_history_passes() {
    // Ruling: only pending custody refuses. A unit that settled was removed, its retired head and
    // receipt with it; nothing pending is left.
    let (backend, core) = store().await;
    let widget = node(&core, "widget-host").await;
    let checkpoint = checkpoint_at(widget, [4; 16]);
    let (retired, value) = head([4; 16]);
    seed(&backend, checkpoint.clone(), b"{}");
    seed(&backend, retired.clone(), &value);
    remove(&backend, &checkpoint);
    remove(&backend, &retired);
    assert_eq!(leftover_custody(&core).await, Ok(None));
}

#[tokio::test]
async fn a_partition_beyond_one_page_reports_a_lower_bound() {
    // One page per partition decides "any"; the test store's page is two rows.
    let (backend, core) = store().await;
    let widget = node(&core, "widget-host").await;
    for id in [[1; 16], [2; 16], [3; 16]] {
        seed(&backend, checkpoint_at(widget, id), b"{}");
    }
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!((found.count, found.more), (2, true));
    assert!(found
        .refusal()
        .to_string()
        .contains("holds at least 2 unsettled records in busbar.unitcp.v1"));
}

#[tokio::test]
async fn a_failed_scan_is_an_error_never_a_pass() {
    let (backend, core) = store().await;
    backend
        .fail_next_scan
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(leftover_custody(&core).await.is_err());
}

/// B5 part A at the join (ledger-M10-B5a.md): a fleet cap record a pre-release build wrote (in
/// `busbar.fleetcap1`, where those builds kept them) cannot be attributed or settled by this
/// build, and a lifetime window never rolls. Boot refuses such a store with BUSBAR-9029, naming
/// that namespace; a current (version 1, FORMATS) fleet cap record passes.
#[tokio::test]
async fn a_pre_release_fleet_cap_record_refuses_naming_its_namespace() {
    let (backend, core) = store().await;
    let window = crate::governance::budget_window("total", 1);
    seed(
        &backend,
        crate::persistence::fleet_caps::record_address("group:bf-current@total", window),
        br#"{"version":1,"requests":0,"spend":0,"units":[{"unit":"widgets","granted":1}]}"#,
    );
    assert_eq!(leftover_custody(&core).await, Ok(None));
    seed(
        &backend,
        Address {
            namespace: *b"busbar.fleetcap1",
            ..crate::persistence::fleet_caps::record_address("group:bf-old@total", window)
        },
        br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#,
    );
    let found = leftover_custody(&core).await.unwrap().expect("refused");
    assert_eq!(found.namespace, "busbar.fleetcap1");
    assert_eq!(found.count, 1);
    assert!(!found.more);
    let refusal = found.refusal();
    assert_eq!(refusal.code(), 9029);
    let text = refusal.to_string();
    for part in [
        "BUSBAR-9029: ",
        "busbar.fleetcap1",
        "start from a fresh store",
    ] {
        assert!(text.contains(part), "{part:?} missing from {text}");
    }
}
