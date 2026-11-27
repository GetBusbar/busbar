// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Writer takeover over one real Store (M10 kernel tests). Its own module, not part of
//! `real_store.rs`: the kernel integration tests include that file and cannot reach the
//! crate-private store internals this uses.

use std::sync::Arc;

/// WRITER TAKEOVER, in process (test support for the M10 kernel tests): `successor`, a live
/// writer registered on the same Store, closes `predecessor`'s writer row for good, in one commit
/// it stamps itself. The rows are production's: the transition is `persistence::fences::writer`
/// to the permanently closed row (`retired_through = admitted_through = u64::MAX`), so
/// `control::writer_put` deletes the predecessor's live epoch rows and its slot records, exactly
/// as `PredecessorFence` closes an expired writer. What this skips is only that fence's
/// preconditions (a lapsed lease row and the time guard) and its fenced-mark row: the takeover is
/// forced, not earned by expiry. From the commit on, every candidate the predecessor stamps fails
/// its epoch-row fence: the Store answers `Fenced`, which the facade reports as
/// `NoEffect(Refused)` with cause `NoEffectCause::Fenced` (`CoreStore::submit_traced`).
#[cfg(test)]
pub(crate) async fn take_over(
    successor: &crate::persistence::facade::CoreStore,
    predecessor: crate::persistence::facade::WriterAuthority,
) -> Result<(), String> {
    use busbar_contract::persistence::{control, Decision, Read, ReadResult};
    let observed = successor
        .backend()
        .read(Arc::new(Read {
            dataset: successor.info().dataset,
            addresses: vec![crate::persistence::startup::writer_address(
                predecessor.writer,
            )],
            time: None,
        }))
        .await
        .map_err(|failure| format!("read the predecessor's writer row: {failure:?}"))?;
    let ReadResult::Values { mut values, .. } = observed else {
        return Err("the writer-row read answered no values".into());
    };
    let row = values
        .pop()
        .flatten()
        .ok_or("the predecessor has no writer row")?;
    let old = control::Writer::decode(row.expose(&crate::seal::lend()))
        .ok_or("the predecessor's writer row does not decode")?;
    let closed = control::Writer {
        retired_through: u64::MAX,
        admitted_through: u64::MAX,
    };
    let id = successor
        .next_id()
        .map_err(|error| format!("the successor cannot stamp: {error:?}"))?;
    let fence = crate::persistence::fences::writer(id, predecessor.writer, Some(old), closed)
        .map_err(|error| format!("the takeover candidate: {error:?}"))?;
    let submission = successor
        .submit(fence)
        .await
        .map_err(|error| format!("the takeover was not admitted: {error:?}"))?;
    match submission.result {
        crate::persistence::commit::SubmitResult::Decided(decision)
            if matches!(*decision, Decision::Applied(_)) =>
        {
            Ok(())
        }
        other => Err(format!("the takeover did not apply: {other:?}")),
    }
}

/// A writer over `backend` as a node's boot leaves it: admitted, with its first start published,
/// so a second writer registers over the same backend at once instead of waiting out the first
/// start's stall window (the `boot_identity_tests` `started` shape).
#[cfg(test)]
pub(crate) async fn started_over(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<crate::persistence::facade::CoreStore> {
    let core = crate::real_store::core_over(backend).await;
    if let Some(proof) = core.first_start() {
        proof
            .freeze(Vec::new())
            .await
            .expect("freeze an empty plan");
        proof.publish().await.expect("publish the first start");
    }
    core
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "writer_takeover_tests.rs"]
mod writer_takeover_tests;
