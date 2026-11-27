// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the member set does AFTER the walk finds nowhere to send.

use busbar_contract::caps::{Pass, Route};

use crate::ports::{Breaker, Permit};
use crate::walk::WalkPorts;
use crate::Member;

/// The wait a shed advertises when nothing else justifies a longer one, in whole seconds.
pub const AT_CAPACITY_RETRY_AFTER_SECS: u64 = 2;

/// The wait a shed advertises, reflecting the actual reason the member set had nowhere to send.
pub fn retry_after_secs(
    breaker: &dyn Breaker,
    members: &[Member],
    set: &str,
    now: u64,
    token: &Pass<Route>,
) -> u64 {
    members
        .iter()
        .filter(|m| m.weight != 0 && breaker.admissible(m.destination))
        .map(|m| breaker.cooldown_remaining(set, m.destination, now, token))
        .filter(|remaining| *remaining > 0)
        .min()
        .unwrap_or(AT_CAPACITY_RETRY_AFTER_SECS)
        .max(1)
}

/// THE LAST RESORT: the member with the soonest cooldown and a free slot, even when its breaker would suppress a normal dispatch.
pub fn least_bad(
    ports: &WalkPorts<'_>,
    set: &str,
    members: &[Member],
    now: u64,
    token: &Pass<Route>,
) -> Option<(Member, Permit)> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "the least_bad exhaustion terminal, reached at most once per walk and only after the member set refused every member: the ordered member list is materialised once (bounded by the set's members) so each breaker and capacity port is queried exactly once per member, in cooldown order"
        )
    )]
    let mut ranked: Vec<_> = members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.weight != 0 && ports.breaker.admissible(member.destination))
        .map(|(index, member)| {
            (
                ports
                    .breaker
                    .cooldown_remaining(set, member.destination, now, token),
                index,
            )
        })
        .collect();
    ranked.sort_unstable();
    ranked.into_iter().find_map(|(_, index)| {
        let member = &members[index];
        if !ports.breaker.admissible(member.destination) {
            return None;
        }
        ports
            .capacity
            .try_acquire(member.destination)
            .map(|permit| (member.clone(), permit))
    })
}
