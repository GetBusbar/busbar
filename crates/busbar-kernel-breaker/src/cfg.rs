// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolved runtime breaker configuration the state machine evaluates.

/// Which signal decides when a cell trips from closed to open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripMode {
    /// Trip when the fraction of errors in the sliding window reaches `threshold`.
    ErrorRate,
    /// Trip after `consecutive_n` failures in a row, ignoring the sliding window.
    Consecutive,
}

/// The upstream defaults (designer 2A-sec-B K6: one home; the kernel's config defaults and the plugin cell's
/// defaults read these).
/// Width of the `ErrorRate` sliding window, in seconds.
pub const DEFAULT_WINDOW_SECS: u64 = 30;
/// Error fraction that trips an `ErrorRate` cell.
pub const DEFAULT_THRESHOLD: f64 = 0.5;
/// Outcomes an `ErrorRate` cell needs before it may trip.
pub const DEFAULT_MIN_REQUESTS: usize = 5;
/// Failures in a row that trip a `Consecutive` cell.
pub const DEFAULT_CONSECUTIVE_N: u32 = 3;
/// The cooldown a fresh trip arms, before jitter.
pub const DEFAULT_BASE_COOLDOWN_SECS: u64 = 15;
/// The ceiling every escalated cooldown is clamped to.
pub const DEFAULT_MAX_COOLDOWN_SECS: u64 = 120;

/// Trip thresholds for one breaker cell.
#[derive(Debug, Clone, PartialEq)]
pub struct TripConfig {
    /// Which of the two trip signals below is evaluated.
    pub mode: TripMode,
    /// Width, in seconds, of the sliding outcome window `ErrorRate` mode reads.
    pub window_s: u64,
    /// Fraction of errors in the window (0.0..=1.0) that trips the cell in `ErrorRate` mode.
    pub threshold: f64,
    /// Minimum outcomes required in the window before `ErrorRate` mode will even consider tripping.
    pub min_requests: usize,
    /// Number of consecutive failures that trips the cell in `Consecutive` mode.
    pub consecutive_n: u32,
}

impl Default for TripConfig {
    fn default() -> Self {
        Self {
            mode: TripMode::ErrorRate,
            window_s: DEFAULT_WINDOW_SECS,
            threshold: DEFAULT_THRESHOLD,
            min_requests: DEFAULT_MIN_REQUESTS,
            consecutive_n: DEFAULT_CONSECUTIVE_N,
        }
    }
}

/// Breaker configuration for one member set (or the lane's default cell).
#[derive(Debug, Clone, PartialEq)]
pub struct BreakerCfg {
    /// The cooldown applied on a fresh trip (streak == 0), before jitter.
    pub base_cooldown_secs: u64,
    /// The ceiling every escalated cooldown is clamped to. A separate, caller-supplied
    /// `max_honored_retry_after_secs` (see
    /// [`BreakerCell::compute_cooldown_with_retry_after`](crate::cell::BreakerCell::compute_cooldown_with_retry_after))
    /// is the absolute ceiling on an honored upstream requested wait, which may legitimately exceed
    /// this cap.
    pub max_cooldown_secs: u64,
    /// Whether an upstream's requested wait is honored as a floor under the computed cooldown.
    pub honor_retry_after: bool,
    /// The trip thresholds this cell evaluates.
    pub trip: TripConfig,
    /// Whether a transient failure that did NOT breach the trip threshold still benches the cell for
    /// a cooldown. `true` on a member set with failover siblings (a sub-threshold blip can be shed to a
    /// sibling); `false` on a degenerate single-member cell, where benching the only member after one
    /// blip would refuse every subsequent caller for no gain.
    pub bench_below_trip_threshold: bool,
}

impl Default for BreakerCfg {
    fn default() -> Self {
        Self {
            base_cooldown_secs: DEFAULT_BASE_COOLDOWN_SECS,
            max_cooldown_secs: DEFAULT_MAX_COOLDOWN_SECS,
            honor_retry_after: true,
            trip: TripConfig::default(),
            bench_below_trip_threshold: true,
        }
    }
}

/// Faults in a row that open a plugin instance's cell: the upstream default. A plugin's healthy
/// call records nothing (its hot path reads one atomic state word), so a plugin cell trips on a
/// streak, never on an error rate.
pub const PLUGIN_CONSECUTIVE_N: u32 = DEFAULT_CONSECUTIVE_N;

/// The base cooldown of an auth or store instance: while one is open nothing is admitted or
/// billed, so it retries sooner.
pub const PLUGIN_FAST_BASE_COOLDOWN_SECS: u64 = 2;

/// The base cooldown of every other kind: the upstream default.
pub const PLUGIN_BASE_COOLDOWN_SECS: u64 = DEFAULT_BASE_COOLDOWN_SECS;

/// The cooldown ceiling of every kind: the upstream default.
pub const PLUGIN_MAX_COOLDOWN_SECS: u64 = DEFAULT_MAX_COOLDOWN_SECS;

/// The most an operator may raise a plugin cell's cooldown ceiling to (`plugins.breakers.<instance>.max_cooldown_secs`):
/// one hour. A plugin breaker closes by itself; a ceiling of days would be a quarantine by configuration.
pub const PLUGIN_COOLDOWN_CEILING_SECS: u64 = 3_600;

/// The most faults in a row an operator may set to open a plugin cell (`plugins.breakers.<instance>.trip.consecutive_n`,
/// designer 2A-sec-B K7): bounded like the cooldown, since a count no plugin ever reaches is a breaker that never
/// opens, by configuration.
pub const PLUGIN_CONSECUTIVE_CEILING: u32 = 100;

/// The base cooldown a plugin instance of `kind` takes when its configuration states none.
#[must_use]
pub const fn plugin_base_cooldown_secs(kind: busbar_contract::plugin::Kind) -> u64 {
    use busbar_contract::plugin::Kind;
    match kind {
        Kind::Auth | Kind::Store => PLUGIN_FAST_BASE_COOLDOWN_SECS,
        Kind::Secret | Kind::Hook | Kind::Export | Kind::Plane | Kind::Transport => {
            PLUGIN_BASE_COOLDOWN_SECS
        }
    }
}

/// The cell configuration of a plugin instance of `kind` with no `plugins.breakers` entry of its own:
/// one [`BreakerCell`](crate::cell::BreakerCell) per instance, standing alone (no unit around it).
/// Its trip is [`TripMode::Consecutive`] after [`PLUGIN_CONSECUTIVE_N`] faults; its cooldown
/// starts at the kind's base and doubles to [`PLUGIN_MAX_COOLDOWN_SECS`]; a stated wait is
/// honoured as an upstream's is. A fault below the trip count benches nothing: an instance has
/// no sibling a caller could be shed to.
#[must_use]
pub fn plugin_cell_cfg(kind: busbar_contract::plugin::Kind) -> BreakerCfg {
    BreakerCfg {
        base_cooldown_secs: plugin_base_cooldown_secs(kind),
        max_cooldown_secs: PLUGIN_MAX_COOLDOWN_SECS,
        honor_retry_after: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: PLUGIN_CONSECUTIVE_N,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: false,
    }
}
