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
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LaneReading {
    /// Served successes over the lane's lifetime.
    pub ok: u64,
    /// Recorded errors over the lane's lifetime.
    pub err: u64,
    /// The lane's breaker state: open while any of its cells holds it off,
    /// half-open while one probes, closed otherwise.
    pub state: BreakerState,
    /// Closed-to-open trips of the lane's breaker cells, a hard-down included, since serving
    /// first recorded the lane.
    pub trips: u64,
    /// Unix second of the lane's latest trip: `None` = it never tripped.
    pub last_trip_at: Option<u64>,
    /// Free slots on the lane's capped members right now: `None` = no member of the lane is capped,
    /// so serving holds no slot count for it.
    pub free_slots: Option<usize>,
    /// The average time to an answer head over the lane's routes that hold one, in milliseconds:
    /// `None` = none of them has answered yet.
    pub latency_ms: Option<f64>,
}

/// The served path's breakers, read by lane.
pub trait BreakerReadout: Send + Sync {
    /// The lane whose member is `member`, as its breakers hold it now:
    /// `None` = no walk serves that member, so no breaker counts it. Reads only; admits nothing.
    fn lane(&self, member: &str) -> Option<LaneReading>;
}

/// PLUGIN-FAULT-POLICY v3 N8: one plugin instance's breaker as `/metrics` reads it at a scrape and `/stats` shows it. The cells are
/// the plugin host's, one per instance; the kernel holds none of them and reads them through the root's
/// installed source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBreakerReading {
    /// The kind's manifest word.
    pub kind: &'static str,
    /// The configured instance name.
    pub instance: String,
    /// 0 closed, 1 probing, 2 open, 3 stopped.
    pub state: u8,
    /// Times the instance opened from closed since its lease began.
    pub trips: u64,
    /// Unix second of the last transition (0 = none).
    pub since: u64,
    /// Unix second the cooldown ends (0 = none armed).
    pub cooldown_until: u64,
    /// Recoveries the cell counted (a healthy call records nothing).
    pub ok: u64,
    /// Faults the cell counted.
    pub err: u64,
    /// Why the instance last opened or stopped (`""` = never), a closed core word.
    pub last_reason: &'static str,
}

impl PluginBreakerReading {
    /// The state as `/stats` names it (the gauge's order).
    #[must_use]
    pub fn state_word(&self) -> &'static str {
        match self.state {
            0 => "closed",
            1 => "probing",
            3 => "stopped",
            _ => "open",
        }
    }
}

/// Where the plugin instances' breakers are read (installed by the root once; a second installation is
/// ignored). Read at scrape time and when `/stats` is served, never on a request path.
static PLUGIN_BREAKERS: std::sync::OnceLock<fn() -> Vec<PluginBreakerReading>> =
    std::sync::OnceLock::new();

/// Install where the plugin instances' breakers are read.
pub fn set_plugin_breakers(read: fn() -> Vec<PluginBreakerReading>) {
    let _ = PLUGIN_BREAKERS.set(read);
}

/// Every plugin instance breaker the installed source reports (none before installation).
pub(crate) fn plugin_breakers() -> Vec<PluginBreakerReading> {
    PLUGIN_BREAKERS.get().map_or_else(Vec::new, |read| read())
}
