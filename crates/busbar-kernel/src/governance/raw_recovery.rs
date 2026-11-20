// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Raw usage and metering recovery: the per-request reader of recovery custody
//! (`resolve_fee_transfers`, driven by the native pulse). The custody itself, its recovery and
//! its flusher capture run off the request path in `crate::off_path::governance::raw_recovery`.

use super::recovery::{RecoveryEvent, RecoveryState};
use super::*;
use crate::off_path::governance::raw_recovery::{decode, Links};

#[cfg(test)]
#[path = "tests/raw_recovery_tests.rs"]
mod legacy_value_tests;

impl GovState {
    pub(crate) async fn recovery_children_settled(
        &self,
        parent: &RecoveryEvent,
    ) -> RecordStoreResult<bool> {
        self.recovery_children_settled_inner(parent, false).await
    }

    pub(crate) async fn recovery_children_settled_inner(
        &self,
        parent: &RecoveryEvent,
        verify_current: bool,
    ) -> RecordStoreResult<bool> {
        let mut queue = crate::off_path::governance::runtime::raw_recovery_queue(parent.clone());
        let mut seen = std::collections::BTreeSet::new();
        while let Some(event) = queue.pop_front() {
            if !seen.insert(event.operation_id) {
                continue;
            }
            if verify_current {
                if event.state != RecoveryState::Settled {
                    return Ok(false);
                }
                self.verify_current_recovery_checkpoint(&event).await?;
            }
            let links: Links = decode(&event.payload)?;
            for descriptor in links.handoffs {
                let child = if let Some(child) = self.recovery_event(descriptor.operation_id) {
                    self.validate_recovery_origin(&child).await?;
                    child
                } else if let Some(receipt) =
                    self.observed_child_receipt(&event, &descriptor).await?
                {
                    receipt
                } else {
                    return Ok(false);
                };
                if verify_current {
                    self.verify_settled_descriptor(&event, &descriptor, &child)
                        .await?;
                }
                if child.state != RecoveryState::Settled {
                    return Ok(false);
                }
                queue.push_back(child);
            }
        }
        Ok(true)
    }
}

impl GovState {
    /// FEE-DEBT r1: resolve an observer's transferred obligations against their exact pinned
    /// owners. Applied requires the owner's own selected event Settled at or above the
    /// transferred revision with the same body, AND its whole existing handoff graph settled.
    /// Driven by the existing native pulse; no timer, queue or replacement operation.
    pub(crate) async fn resolve_fee_transfers(&self, observer: &super::fee_debt::FeeDebtObserver) {
        let mut index = 0;
        while let Some(capture) = observer.transferred(index) {
            let Some((operation_id, revision, body)) = capture.transfer_owner() else {
                index += 1;
                continue;
            };
            let settled = match self.recovery_event(operation_id) {
                Some(owner)
                    if owner.state == RecoveryState::Settled
                        && owner.revision >= revision
                        && owner.body_fingerprint == body =>
                {
                    self.recovery_children_settled(&owner)
                        .await
                        .unwrap_or(false)
                }
                _ => false,
            };
            match settled.then(|| capture.settle_transfer()).flatten() {
                Some(pinned) => self.fee_release(pinned),
                None => index += 1,
            }
        }
    }
}
