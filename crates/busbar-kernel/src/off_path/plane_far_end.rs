// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::far_end`'s off-path code: a health probe of one member by its destination alone,
//! run on the prober's schedule, never per request. It finds the member by a sweep of the egress's
//! member sets, which the request path never does.

use std::time::Duration;

use busbar_contract::kept::Text;
use busbar_kernel_egress::ports::DestinationId;

use crate::plane_driver::{AuthBinding, Egress, EgressFarEnd};

impl Egress {
    /// A probe of the member at `destination`, in whichever member set holds it. A caller-mode member
    /// has no credential of its own to probe with: never probed.
    #[must_use]
    pub fn probe(&self, destination: DestinationId, timeout: Duration) -> Option<EgressFarEnd<'_>> {
        let route = self.routes.get(&destination)?;
        if matches!(
            &route.auth,
            Some(AuthBinding::Native(_) | AuthBinding::Caller(_))
        ) || route
            .auth
            .as_ref()
            .is_some_and(AuthBinding::forwards_caller_credential)
        {
            return None;
        }
        let member = self
            .member_sets
            .values()
            .flat_map(|p| p.members())
            .find(|m| m.destination == destination)?
            .clone();
        Some(self.probe_member(Text::EMPTY, member, timeout))
    }
}
