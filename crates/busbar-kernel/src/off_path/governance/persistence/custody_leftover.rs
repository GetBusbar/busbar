// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! REFUSE TO BOOT ON LEFTOVER PRE-RELEASE CUSTODY (M10 step B4, MONEY-COLD-PATH-BUILD §5 (b'),
//! designer ruling 6). The cold path commits spend in the journal's group commit and keeps no
//! per-unit custody, so it can neither read nor settle what the pre-release 1.6.0 pipeline left
//! unsettled. 1.5.5 wrote none of these records and pre-release stores are not supported, so a
//! store that still holds any is refused with BUSBAR-9029 instead of silently dropping billed
//! counts. Only PENDING custody refuses: settled history passes.
//!
//! The per-unit custody families, with the pre-release writers' exact addressing:
//! - `busbar.unitcp.v1` (`unit_checkpoint_store.rs`): one head per unit in custody, running or
//!   terminal (the terminal book's durable form), in one partition per registered node
//!   (`partition(FAMILY, node)`, key `FAMILY ‖ node ‖ id`). A settled unit's head is deleted, so
//!   ANY row is pending.
//! - `busbar.recover1` (`persistence/recovery.rs`): one head per recovery operation (a unit's
//!   usage or metering Intent, a metering flush, an admin correction), in 256 partitions by the
//!   operation's first byte (key `RECOVERY ‖ operation`). Heads are NOT deleted when they settle
//!   (only a terminal unit's removal retires its own clean chain), so a head is pending only while
//!   its operation has no ledger receipt in `busbar.logical1`: the receipt is written in the same
//!   candidate as the ledger change (applied or refused), so a head beside its receipt is decided
//!   and inert. A malformed head key counts as pending (fail closed).
//! - `busbar.fleetcap1` (`persistence/fleet_caps.rs`): one record per capped bucket and window. A
//!   record a pre-release build wrote (version 2, or the single-figure format) keeps a count no unit
//!   name is attached to, so it refuses its bucket until its window rolls, and a lifetime window
//!   never rolls: ANY such record refuses. Current (version 3) records pass.
//!
//! Kept, never read here: `busbar.logical1` (ledger receipts, which corrections dedupe on), the
//! ledger cells (`busbar.usage.v1`, `busbar.meter.v1`), the journal originals (`busbar.journal4`,
//! signed evidence), the adoption descriptors (`busbar.recimp1`, `busbar.recctx1`: an adopted
//! operation's custody is its head), current fleet-cap grants and caller intents.
//!
//! Bounded: one page per unit-checkpoint partition and, per recovery partition, pages only until
//! the first page holding a pending head; the fleet cap namespace is read whole (one record per
//! capped bucket and window). Boot calls [`leftover_custody`] before the journal opens and the
//! cold path writes (`crates/busbar/src/root/boot.rs`, `boot_app::refuse_leftover_custody`) and
//! refuses with [`CustodyLeftover::refusal`]. The cold path writes none of them.

use std::sync::Arc;

use busbar_contract::{
    diagnostic::Coded,
    kinds::StoreError,
    persistence::{
        Address, Failure, NamespaceId, Page, PersistenceBackend, Read, ReadResult, Scan,
    },
};
use futures::{stream, StreamExt};

use super::ledger::LOGICAL_RECEIPTS;
use crate::persistence::{
    boot_identity::BootIdentity,
    facade::{CoreStore, Limits},
    keys, partition,
};

/// `unit_checkpoint_store.rs` `FAMILY`.
const UNIT_CHECKPOINTS: NamespaceId = NamespaceId(*b"busbar.unitcp.v1");
/// `persistence/recovery.rs` `RECOVERY`.
const RECOVERY_HEADS: NamespaceId = NamespaceId(*b"busbar.recover1\0");
const UNIT_CHECKPOINTS_NAME: &str = "busbar.unitcp.v1";
const RECOVERY_HEADS_NAME: &str = "busbar.recover1";
/// `persistence/fleet_caps.rs` `NS`.
const FLEET_CAPS_NAME: &str = "busbar.fleetcap1";
/// Recovery partitions read at once, as the recovery owner's own head scan does.
const PARALLEL_PARTITIONS: usize = 4;

/// The record family that still holds pre-release custody, as the boot refusal names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyLeftover {
    /// `busbar.unitcp.v1` or `busbar.recover1`.
    pub namespace: &'static str,
    /// Unsettled records found in the first page of each partition of `namespace`.
    pub count: u64,
    /// A partition held more than one page, so `count` is a lower bound.
    pub more: bool,
    /// The raw key of the first unsettled record found.
    pub first_key: Vec<u8>,
}

impl CustodyLeftover {
    /// The coded boot refusal (BUSBAR-9029), naming the family and how many records it holds.
    #[must_use]
    pub fn refusal(&self) -> Coded {
        let count = if self.more {
            format!("at least {}", self.count)
        } else {
            self.count.to_string()
        };
        crate::diagnostics::coded::store_prerelease_custody(count, self.namespace)
    }

    fn note(found: &mut Option<Self>, namespace: &'static str, keys: &[Vec<u8>], more: bool) {
        let Some(first) = keys.first() else {
            return;
        };
        let entry = found.get_or_insert_with(|| Self {
            namespace,
            count: 0,
            more: false,
            first_key: first.clone(),
        });
        entry.count = entry.count.saturating_add(keys.len() as u64);
        entry.more |= more;
    }
}

/// The first custody family holding unsettled pre-release records, unit checkpoints first; `None`
/// when the store holds none. Any store failure is an error, never a pass.
pub async fn leftover_custody(
    store: &Arc<CoreStore>,
) -> Result<Option<CustodyLeftover>, StoreError> {
    if let Some(found) = unit_checkpoints(store).await? {
        return Ok(Some(found));
    }
    if let Some(found) = fleet_cap_records(store).await? {
        return Ok(Some(found));
    }
    recovery_heads(store).await
}

/// [`leftover_custody`] over a store NOT YET ADMITTED (THE SWITCH, SW-BRICK): the record-format
/// admission runs it on a store still at an older format BEFORE the step that would advance it, so
/// a refusal leaves the store exactly as it was and the build that wrote it can still open it and
/// settle (BUSBAR-9029's remedy). The scan runs over a read-only attachment
/// (`CoreStore::read_only`): it holds no writer authority and cannot write. `limits` are the
/// admission's read budgets.
///
/// FORMATS2 (designer 1A-switch (c), (d)): 1.6.0 has no record-format step and its one caller
/// (`boot::refuse_older_format_custody`) is deleted; this seam stays for PT1 and PT2 row
/// FORMATS-DEAD-ARMS deletes it with the fleet-cap pre-release arm (`persistence/fleet_caps.rs`).
///
/// # Errors
/// As [`leftover_custody`]; also an attachment the backend's identity refuses.
pub async fn leftover_custody_before_admission(
    backend: Arc<dyn PersistenceBackend>,
    limits: Limits,
) -> Result<Option<CustodyLeftover>, StoreError> {
    let store = CoreStore::read_only(backend, limits)
        .map_err(|error| StoreError::Rejected(format!("custody scan attachment: {error:?}")))?;
    leftover_custody(&Arc::new(store)).await
}

/// The fleet cap records a pre-release build wrote (`busbar.fleetcap1`): their count figure has no
/// unit name attached, so each refuses its bucket until its window rolls, and a lifetime window
/// never rolls. A scan the namespace keeps changing under is an error after its bounded retries,
/// never "none found".
async fn fleet_cap_records(store: &CoreStore) -> Result<Option<CustodyLeftover>, StoreError> {
    use crate::persistence::fleet_caps::{pre_release_fleet_records, Error};
    let fleet = pre_release_fleet_records(store)
        .await
        .map_err(|error| match error {
            Error::Backend(f) => failure(f),
            other => StoreError::Rejected(format!("fleet cap scan: {other}")),
        })?;
    Ok((fleet > 0).then(|| CustodyLeftover {
        namespace: FLEET_CAPS_NAME,
        count: u64::try_from(fleet).unwrap_or(u64::MAX),
        more: false,
        first_key: Vec::new(),
    }))
}

/// Every registered node's unit checkpoint partition, one page each.
async fn unit_checkpoints(store: &Arc<CoreStore>) -> Result<Option<CustodyLeftover>, StoreError> {
    let registry = BootIdentity::new(store.clone()).map_err(StoreError::Rejected)?;
    let mut nodes: Vec<u64> = registry
        .registered()
        .await
        .map_err(StoreError::Rejected)?
        .into_iter()
        .map(|(_, node)| node)
        .collect();
    nodes.sort_unstable();
    nodes.dedup();
    let mut found = None;
    for node in nodes {
        let namespace = partition::namespace(UNIT_CHECKPOINTS, &[&node.to_be_bytes()]);
        let prefix = [&UNIT_CHECKPOINTS.0[..], &node.to_be_bytes()[..]].concat();
        let page = page(store, namespace, &prefix, None, None).await?;
        let keys: Vec<Vec<u8>> = page.rows.into_iter().map(|(at, _)| at.key).collect();
        CustodyLeftover::note(
            &mut found,
            UNIT_CHECKPOINTS_NAME,
            &keys,
            page.next.is_some(),
        );
    }
    Ok(found)
}

/// Every recovery partition: its pending heads, from the first page that holds one.
async fn recovery_heads(store: &CoreStore) -> Result<Option<CustodyLeftover>, StoreError> {
    let mut partitions = stream::iter(0..=u8::MAX)
        .map(|bucket| pending_heads(store, bucket))
        .buffered(PARALLEL_PARTITIONS);
    let mut found = None;
    while let Some(partition) = partitions.next().await {
        let (keys, more) = partition?;
        CustodyLeftover::note(&mut found, RECOVERY_HEADS_NAME, &keys, more);
    }
    Ok(found)
}

/// One recovery partition's pending head keys from its first page that holds any, and whether
/// that page had a successor. A page of decided heads only moves to the next page.
async fn pending_heads(store: &CoreStore, bucket: u8) -> Result<(Vec<Vec<u8>>, bool), StoreError> {
    let namespace = partition::namespace(RECOVERY_HEADS, &[&[bucket]]);
    let mut after: Option<Vec<u8>> = None;
    let mut generation = None;
    loop {
        let page = page(
            store,
            namespace,
            &RECOVERY_HEADS.0,
            after.clone(),
            generation,
        )
        .await?;
        if generation.is_some_and(|seen| seen != page.generation) {
            return Err(StoreError::Rejected(
                "recovery head scan generation changed".into(),
            ));
        }
        generation = Some(page.generation);
        let heads: Vec<&[u8]> = page.rows.iter().map(|(at, _)| at.key.as_slice()).collect();
        let pending = undecided(store, &heads).await?;
        if !pending.is_empty() {
            return Ok((pending, page.next.is_some()));
        }
        match page.next {
            Some(next) if after.as_ref().is_none_or(|old| old < &next) => after = Some(next),
            Some(_) => {
                return Err(StoreError::Rejected(
                    "nonprogressing recovery head scan".into(),
                ))
            }
            None => return Ok((Vec::new(), false)),
        }
    }
}

/// The recovery head keys in `heads` whose operation has no ledger receipt: one read for the page.
/// Only keys come in: the heads' sealed values are never read here.
async fn undecided(store: &CoreStore, heads: &[&[u8]]) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut pending = Vec::new();
    let mut operations = Vec::new();
    let mut addresses = Vec::new();
    for &key in heads {
        match operation(key) {
            Some(operation) => {
                addresses.push(receipt_address(operation)?);
                operations.push(key.to_vec());
            }
            None => pending.push(key.to_vec()),
        }
    }
    if addresses.is_empty() {
        return Ok(pending);
    }
    let count = addresses.len();
    let result = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses,
            time: None,
        }))
        .await
        .map_err(failure)?;
    let ReadResult::Values {
        observed_at,
        values,
    } = result
    else {
        return Err(StoreError::Rejected(
            "unexpected temporal receipt read".into(),
        ));
    };
    if values.len() != count || observed_at.authority != store.info().clock_authority {
        return Err(StoreError::Rejected(
            "invalid ledger receipt observation".into(),
        ));
    }
    for (key, receipt) in operations.into_iter().zip(values) {
        if receipt.is_none() {
            pending.push(key);
        }
    }
    pending.sort();
    Ok(pending)
}

/// The operation a well-formed recovery head key names (`RECOVERY ‖ operation`).
fn operation(key: &[u8]) -> Option<&[u8; 16]> {
    let (tag, operation) = key.split_at_checked(RECOVERY_HEADS.0.len())?;
    if tag != RECOVERY_HEADS.0 {
        return None;
    }
    operation.try_into().ok()
}

/// `persistence/ledger.rs` `receipt_address`: the logical receipt of `operation`.
fn receipt_address(operation: &[u8; 16]) -> Result<Address, StoreError> {
    Ok(Address {
        namespace: partition::namespace(LOGICAL_RECEIPTS, &[&operation[..8]]).0,
        key: keys::framed(b'R', &[&LOGICAL_RECEIPTS.0, operation])
            .map_err(|error| StoreError::Rejected(format!("receipt key: {error:?}")))?,
    })
}

async fn page(
    store: &CoreStore,
    namespace: NamespaceId,
    prefix: &[u8],
    after: Option<Vec<u8>>,
    generation: Option<u64>,
) -> Result<Page, StoreError> {
    let limits = store.limits();
    store
        .backend()
        .scan(Arc::new(Scan {
            dataset: store.info().dataset,
            namespace,
            prefix: prefix.to_vec(),
            after,
            generation,
            allow_change: false,
            max_items: limits.scan_items,
            max_bytes: limits.scan_bytes,
        }))
        .await
        .map_err(failure)
}

/// A pre-release recovery head's frozen shape (`persistence/recovery.rs` `Head`, deleted by D4):
/// read only to validate a historical record before its address is named. `revision` and
/// `event_digest` are checked for their presence and type only (the frozen shape), never read.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyHead {
    version: u8,
    node: u64,
    sequence: u64,
    #[serde(rename = "revision")]
    _revision: u64,
    #[serde(rename = "event_digest")]
    _event_digest: [u8; 32],
}

/// The address of a historical recovery head (`busbar.usage-recovery-head.v1`, whose record key
/// was the original full operation id): `RECOVERY ‖ operation` in the operation's first-byte
/// partition, after its exact frozen shape is checked. The record import names it so the head
/// lands where this scan finds it (and refuses the boot); moved here from the deleted recovery
/// owner (D4), unchanged.
pub(crate) fn legacy_head_address(operation: &[u8], value: &[u8]) -> Result<Address, String> {
    let operation: &[u8; 16] = operation
        .try_into()
        .map_err(|_| String::from("invalid historical recovery operation identity"))?;
    let head: LegacyHead = busbar_contract::json::parse(value)
        .map_err(|_| String::from("invalid historical recovery head"))?;
    if head.version != 1 || head.node == 0 || head.sequence == 0 {
        return Err("invalid historical recovery head".into());
    }
    // One allocation at the final size: the namespace tag, then the operation id.
    let mut key = vec![0u8; RECOVERY_HEADS.0.len() + operation.len()];
    let (tag, id) = key.split_at_mut(RECOVERY_HEADS.0.len());
    tag.copy_from_slice(&RECOVERY_HEADS.0);
    id.copy_from_slice(operation);
    Ok(Address {
        namespace: partition::namespace(RECOVERY_HEADS, &[&operation[..1]]).0,
        key,
    })
}

fn failure(failure: Failure) -> StoreError {
    match failure {
        Failure::Unavailable | Failure::Overloaded | Failure::Unknown => StoreError::Unavailable,
        other => StoreError::Rejected(format!("custody scan: {other:?}")),
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "custody_leftover_tests.rs"]
mod tests;
