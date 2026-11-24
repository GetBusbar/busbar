// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

#[path = "memory_backend.rs"]
pub(crate) mod memory_backend;

/// A fresh primitive store for one test: the in-tree in-memory backend (`memory_backend.rs`), the
/// contract busbar-store-memory serves, with no plugin loaded (core is built and tested solo).
pub(crate) async fn native_backend() -> Arc<dyn busbar_contract::persistence::PersistenceBackend> {
    Arc::new(memory_backend::MemoryBackend::default())
}

pub(crate) async fn core() -> Arc<crate::persistence::facade::CoreStore> {
    core_over(native_backend().await).await
}

pub(crate) async fn core_over(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<crate::persistence::facade::CoreStore> {
    let mut startup = crate::persistence::startup::Startup::new(
        backend,
        crate::persistence::facade::Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: 128,
            scan_bytes: 1024 * 1024,
        },
        true,
    )
    .expect("valid native test storage authority");
    loop {
        use crate::persistence::startup::Progress;
        match startup.advance().await.expect("native storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    startup.store().expect("admitted core store")
}

/// A writer over `backend` as a node's boot leaves it: admitted, with its first start published,
/// so a second writer registers over the same backend at once instead of waiting out the first
/// start's stall window (the `boot_identity_tests` `started` shape).
#[cfg(test)]
pub(crate) async fn started_over(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<crate::persistence::facade::CoreStore> {
    let core = core_over(backend).await;
    if let Some(proof) = core.first_start() {
        proof
            .freeze(Vec::new())
            .await
            .expect("freeze an empty plan");
        proof.publish().await.expect("publish the first start");
    }
    core
}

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

#[cfg(test)]
#[path = "writer_takeover_tests.rs"]
mod writer_takeover_tests;
