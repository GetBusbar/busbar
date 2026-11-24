// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::{Arc, Mutex};

use busbar_contract::caps::{AdminVerb, DurableWrite, Grant};
use busbar_kernel::persistence::recovery_api::StoreError as VerbStoreError;
use busbar_kernel_wal::{BodyReader, BodyWriter, Entry, JournalRecord, RecordClass};

use super::Durability;

pub(crate) const OPERATOR_BREAK_TAG: &str = "operator-chain-break";

/// One deliberate operator break the chain carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OperatorBreak {
    /// Where on this node's chain the break was sealed.
    pub node_seq: u64,
    /// When, in seconds since the Unix epoch.
    pub at: u64,
}

fn operator_break_of(record: &JournalRecord) -> Option<OperatorBreak> {
    if record.class != RecordClass::ChainBreak {
        return None;
    }
    let mut body = BodyReader::new(&record.body);
    if body.text()? != OPERATOR_BREAK_TAG {
        return None;
    }
    Some(OperatorBreak {
        node_seq: record.node_seq,
        at: body.num()?,
    })
}

impl Durability {
    pub(crate) async fn operator_breaks(
        &self,
    ) -> std::io::Result<Result<Vec<OperatorBreak>, busbar_kernel_wal::JournalBreak>> {
        Ok(self
            .chain()
            .await?
            .map(|records| records.iter().filter_map(operator_break_of).collect()))
    }
}

pub(crate) async fn report_operator_breaks(book: &Durability) {
    match book.operator_breaks().await {
        Ok(Ok(breaks)) => {
            if let Some(latest) = breaks.last() {
                tracing::warn!(
                    breaks = breaks.len(),
                    latest_node_seq = latest.node_seq,
                    latest_at = latest.at,
                    "this node's chain carries deliberate operator breaks (chain_break); the chain \
                     verifies across them"
                );
            }
        }
        Ok(Err(why)) => {
            tracing::warn!(reason = %why, "the chain did not verify for its operator breaks")
        }
        Err(why) => {
            tracing::warn!(reason = %why, "the chain could not be read for its operator breaks")
        }
    }
}

pub(crate) const STORE_RESTORE_TAG: &str = "store-restore";

/// The restore a boot detected (#331), sealed once on this node's chain by the node that bumped the
/// restore epoch: the epoch, the store second it was detected at, the witness's sequence and epoch
/// and what the restored Store held for them. The records the restore removed are not on any chain
/// the Store keeps; this record is where the chain says so.
pub(crate) async fn record_store_restore(
    book: &Durability,
    check: busbar_kernel::persistence::restore::RestoreCheck,
    rewind: busbar_kernel::persistence::restore::Rewind,
) -> Result<u64, String> {
    let wall = now_secs();
    let mut body = BodyWriter::new();
    body.text(STORE_RESTORE_TAG)
        .num(check.band.epoch)
        .num(check.band.at)
        .num(rewind.witnessed_seq)
        .num(rewind.witnessed_epoch)
        .num(rewind.stored_seq)
        .num(rewind.stored_epoch);
    let entry = Entry::new(RecordClass::StoreRestore, body.finish()).at(wall, 0);
    let run = book
        .journal
        .stage_run(&[entry])
        .map_err(|error| format!("the StoreRestore record was not sealed: {error:?}"))?;
    book.journal
        .confirm(&run)
        .await
        .map_err(|error| format!("the StoreRestore record was not confirmed: {error:?}"))?;
    run.records()
        .last()
        .map(|record| record.node_seq)
        .ok_or_else(|| "the StoreRestore record was sealed with no original".to_string())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct NodeRecovery {
    book: Arc<Mutex<Durability>>,

    pending: Mutex<Option<Arc<busbar_kernel::persistence::journal::runtime::StagedRun>>>,

    store: String,
}

fn refused(verb: &'static str, why: &str) -> VerbStoreError {
    tracing::error!(verb, reason = why, "a disaster-recovery verb was refused");
    VerbStoreError::Failed
}

impl NodeRecovery {
    fn confirmed(&self, run: &Arc<busbar_kernel::persistence::journal::runtime::StagedRun>) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if pending.as_ref().is_some_and(|held| Arc::ptr_eq(held, run)) {
            pending.take();
        }
    }
}

impl busbar_kernel::persistence::recovery_api::Store for NodeRecovery {
    fn chain_break<'a>(
        &'a self,
        _admin: &'a Grant<AdminVerb>,
    ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
        Box::pin(async move {
            let wall = now_secs();
            let mut body = BodyWriter::new();
            body.text(OPERATOR_BREAK_TAG).num(wall);
            let entry = Entry::new(RecordClass::ChainBreak, body.finish()).at(wall, 0);
            let journal = self
                .book
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .journal
                .clone();
            let run = {
                let mut pending = self
                    .pending
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                match pending.as_ref() {
                    Some(run) => run.clone(),
                    None => {
                        let run = journal
                            .stage_run(&[entry])
                            .map_err(|error| refused("chain_break", &format!("{error:?}")))?;
                        *pending = Some(run.clone());
                        run
                    }
                }
            };
            journal
                .confirm(&run)
                .await
                .map_err(|error| refused("chain_break", &format!("{error:?}")))?;
            self.confirmed(&run);
            let node_seq = run
                .records()
                .last()
                .ok_or_else(|| refused("chain_break", "journal sealed no original"))?
                .node_seq;
            tracing::warn!(node_seq, "journal carries an explicit operator chain break");
            Ok(())
        })
    }
    fn store_restore<'a>(
        &'a self,
        _admin: &'a Grant<AdminVerb>,
        _backup_ref: &'a str,
    ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
        Box::pin(async move {
            Err(refused(
                "store_restore",
                &format!(
                    "the configured store `{}` has no restore operation; restore through its own off-node tooling",
                    self.store
                ),
            ))
        })
    }
}

#[must_use]
pub(crate) fn node_verb_store(
    book: Arc<Mutex<Durability>>,
    _token: Grant<DurableWrite>,
    store: &str,
) -> crate::root::kernel::VerbStoreHandle {
    Some(Arc::new(NodeRecovery {
        book,
        pending: Mutex::new(None),
        store: store.to_string(),
    }))
}

#[cfg(test)]
#[path = "../tests/durability_recovery.rs"]
mod tests;
