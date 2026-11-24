// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What `/stats` reads of the served path's breakers (D5008).
//!
//! The breakers a walk records into are the root's, one per plane instance, retained across applies;
//! the kernel holds none of them. The root registers this read handle on [`crate::state::App`] when
//! it builds the plane seats, and `/stats` asks it per lane: a lookup by the lane's member, no walk
//! over seats or members.

use crate::store::BreakerState;

/// One lane as the served path's breaker reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneReading {
    /// Served successes over the lane's lifetime.
    pub ok: u64,
    /// Recorded errors over the lane's lifetime.
    pub err: u64,
    /// The lane's breaker state: open while any of its cells holds it off,
    /// half-open while one probes, closed otherwise.
    pub state: BreakerState,
}

/// The served path's breakers, read by lane.
pub trait BreakerReadout: Send + Sync {
    /// The lane whose member is `member`, as its breakers hold it now:
    /// `None` = no walk serves that member, so no breaker counts it. Reads only; admits nothing.
    fn lane(&self, member: &str) -> Option<LaneReading>;
}
