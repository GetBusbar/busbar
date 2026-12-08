// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `admin(ADMIN_PUSH_OUTCOME)` (PUSH-CORE): the plane is told how a push it stated under `PUSH_REF` ended. Core has
//! already audited the outcome ([`crate::push::outcome::audit`]); this only hands it back, once.

use std::time::Duration;

use busbar_plugin_sdk::plane::ADMIN_PUSH_OUTCOME;
use busbar_ports::CallCx;

use super::port::PortDriver;
use crate::push::outcome::{outcome_arg, Finished};

/// How long the plane has to take one outcome: the bound core gives a plane for dropping a carrier's state
/// (`port::CARRIER_END_GRACE`), the other bookkeeping-only admin call.
const OUTCOME_GRACE: Duration = Duration::from_secs(5);

impl PortDriver {
    /// Hand `finished` back to the plane: `admin(ADMIN_PUSH_OUTCOME, U32Rec(outcome), TEXT(reference))`. A push that
    /// stated no reference tells the plane nothing. The plane answers nothing; a plane that does not take the call
    /// (UNSUPPORTED) or fails it is logged and left: the outcome stays audited.
    pub async fn push_outcome(&self, finished: &Finished) {
        let Some(reference) = finished.reference.as_deref() else {
            return;
        };
        let arg = outcome_arg(reference, finished.outcome);
        // The node's monotonic clock, read once for this call: the deadline is set from it and the plane is
        // handed it.
        let mono_ns = crate::store::monotonic_ns();
        let cx = CallCx {
            deadline: busbar_contract::mono_instant::instant_at(mono_ns) + OUTCOME_GRACE,
            request_id: 0,
            stack: Default::default(),
            mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        if let Err(error) = self
            .port
            .admin(cx, ADMIN_PUSH_OUTCOME, arg.as_bytes())
            .await
        {
            tracing::debug!(
                ?error,
                outcome = finished.outcome,
                "a plane did not take a push outcome"
            );
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    #[test]
    fn outcome_grace_is_exactly_its_published_value() {
        assert_eq!(OUTCOME_GRACE, Duration::from_secs(5));
    }
}
