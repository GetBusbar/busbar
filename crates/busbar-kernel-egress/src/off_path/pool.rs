// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Building a pool and its members: once, when the pool configuration is loaded.

use crate::pool::{Failover, Member, OnExhausted, Pool};
use crate::ports::DestinationId;
use crate::select::WeightedFloor;

/// A configured name as shared text: made here once, as the pool is built.
fn shared(name: String) -> busbar_contract::kept::Text {
    busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(name))
}

impl Member {
    /// A member with only the two things every member has.
    #[must_use]
    pub fn new(destination: DestinationId, name: impl Into<String>, weight: u32) -> Self {
        Self {
            destination,
            name: shared(name.into()),
            weight,
            tier: 0,
            attempt_timeout_ms: None,
            context_max: None,
            capacity: std::sync::Arc::default(),
            lane: None,
            passthrough: false,
        }
    }

    /// The member with the capacities its operator `tags` state: `capacity.<name>=<decimal u64>` each, the
    /// name in a plane's want-key grammar (`[a-z][a-z0-9_.]{0,63}`). Every other tag is not core's to read.
    /// A capacity tag of any other shape, or one name stated twice, is refused: a member is never walked on
    /// a capacity its operator did not state plainly.
    pub fn with_capacity_tags<'t>(
        mut self,
        tags: impl IntoIterator<Item = &'t str>,
    ) -> Result<Self, String> {
        let mut capacity = std::collections::BTreeMap::new();
        for tag in tags {
            let Some(stated) = tag.strip_prefix(CAPACITY_TAG) else {
                continue;
            };
            let refused = || {
                format!(
                    "member `{}`: tag `{tag}` is not `capacity.<name>=<decimal>`",
                    self.name.as_str()
                )
            };
            let (name, amount) = stated.split_once('=').ok_or_else(refused)?;
            if !want_key(name) || amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) {
                return Err(refused());
            }
            let amount = amount.parse::<u64>().map_err(|_| refused())?;
            if capacity.contains_key(name) {
                return Err(format!(
                    "member `{}`: capacity `{name}` is stated twice",
                    self.name.as_str()
                ));
            }
            capacity.insert(Box::<str>::from(name), amount);
        }
        self.capacity = std::sync::Arc::new(capacity);
        Ok(self)
    }
}

/// The tag prefix of a member's capacity.
const CAPACITY_TAG: &str = "capacity.";

/// `[a-z][a-z0-9_.]{0,63}`: a capacity name (a plane's D_WANT_KEY grammar).
fn want_key(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

impl Pool {
    /// A pool of these members with every default.
    #[must_use]
    pub fn new(name: impl Into<String>, members: Vec<Member>) -> Self {
        Self {
            name: shared(name.into()),
            members,
            failover: Failover::default(),
            on_exhausted: OnExhausted::default(),
            floor: WeightedFloor::default(),
            admissible: None,
            queued: crate::pool::QueueDepth::default(),
        }
    }

    /// Set what bounds the walk and apply its blocklist, once. A blocklist that names no member of
    /// this pool leaves `admissible` empty, so nothing is held twice. Call it after the members are
    /// final.
    pub fn set_failover(&mut self, failover: Failover) {
        let names_a_member = self
            .members
            .iter()
            .any(|member| failover.exclusions.iter().any(|name| member.name == *name));
        self.admissible = names_a_member.then(|| {
            self.members
                .iter()
                .filter(|member| !failover.exclusions.iter().any(|name| member.name == *name))
                .cloned()
                .collect()
        });
        self.failover = failover;
    }
}
