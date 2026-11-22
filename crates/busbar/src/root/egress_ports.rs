// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeSet;

use foldhash::HashMap;

use busbar_kernel_egress::ports::{DestinationId, StatedLabels, Telemetry};

/// How the node's one host clock sleeps: the runtime's timer, until an absolute `Instant` (GROUP-time 3.2).
/// The root builds the clock with it once: `HostClock::system(tokio_sleep)`.
pub fn tokio_sleep(at: std::time::Instant) -> busbar_contract::clock::Sleep {
    Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
}

/// THE WALK'S COUNTERS, on the node's metric families: every attempt, classified failure and fresh
/// trip under its pool and its member's configured name (the lane label), every failover under its
/// pool, and each pool's live wait-terminal depth.
#[derive(Debug, Default)]
pub struct WalkTelemetry {
    pub(crate) names: HashMap<DestinationId, String>,
    pub(crate) bound: LabelBound,
}

/// THE WORDS A PLANE MAY STATE AS ITS ATTEMPTS' COUNTER LABELS (`OnPieceOut::metric_pool` /
/// `metric_lane`), bounded so no plane can mint a series per distinct string: per walk pool, the
/// `pool` words (the configured pool labels and the entry names the walk over it can reach) and
/// the `lane` words (those entry names), and the plane's declared lane vocabulary beside them
/// (`PlaneTail::metric_lanes`). Empty: nothing stated is taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelBound {
    pub(crate) reach: HashMap<String, (BTreeSet<String>, BTreeSet<String>)>,
    pub(crate) vocabulary: BTreeSet<String>,
}

impl LabelBound {
    #[must_use]
    pub fn labels<'a>(
        &self,
        walked: &str,
        own: (&'a str, &'a str),
        stated: Option<&'a StatedLabels>,
    ) -> (&'a str, &'a str, bool) {
        let Some(stated) = stated else {
            return (own.0, own.1, false);
        };
        let reach = self.reach.get(walked);
        let mut refused = false;
        let mut take =
            |word: &'a Option<String>, ok: &dyn Fn(&str) -> bool, own: &'a str| match word {
                Some(w) if ok(w) => w.as_str(),
                Some(_) => {
                    refused = true;
                    own
                }
                None => own,
            };
        let pool = take(
            &stated.pool,
            &|w| reach.is_some_and(|(pools, _)| pools.contains(w)),
            own.0,
        );
        let lane = take(
            &stated.lane,
            &|w| {
                reach.is_some_and(|(_, entries)| entries.contains(w)) || self.vocabulary.contains(w)
            },
            own.1,
        );
        (pool, lane, refused)
    }
}

impl WalkTelemetry {
    #[must_use]
    pub fn labels<'a>(
        &'a self,
        pool: &'a str,
        destination: DestinationId,
        stated: Option<&'a StatedLabels>,
    ) -> (&'a str, &'a str) {
        let (pool, lane, refused) = self
            .bound
            .labels(pool, (pool, self.lane(destination)), stated);
        if refused {
            busbar_kernel::telemetry::plugin_label_refused();
        }
        (pool, lane)
    }

    #[must_use]
    pub fn lane(&self, destination: DestinationId) -> &str {
        self.names.get(&destination).map_or("", String::as_str)
    }
}

impl Telemetry for WalkTelemetry {
    fn upstream_attempt(&self, pool: &str, destination: DestinationId) {
        busbar_kernel::telemetry::upstream_attempt_on(pool, self.lane(destination));
    }

    fn upstream_failure(&self, pool: &str, destination: DestinationId, disposition: &'static str) {
        busbar_kernel::telemetry::upstream_failure_on(pool, self.lane(destination), disposition);
    }

    fn upstream_attempt_stated(
        &self,
        pool: &str,
        destination: DestinationId,
        stated: Option<&StatedLabels>,
    ) {
        let (pool, lane) = self.labels(pool, destination, stated);
        busbar_kernel::telemetry::upstream_attempt_on(pool, lane);
    }

    fn upstream_failure_stated(
        &self,
        pool: &str,
        destination: DestinationId,
        disposition: &'static str,
        stated: Option<&StatedLabels>,
    ) {
        let (pool, lane) = self.labels(pool, destination, stated);
        busbar_kernel::telemetry::upstream_failure_on(pool, lane, disposition);
    }

    fn failover(&self, pool: &str, reason: &'static str) {
        busbar_kernel::telemetry::failover_on(pool, reason);
    }

    /// A fresh Closed→Open trip: counted, and named once (BUSBAR-5038) so the operator learns
    /// which target of which pool is down.
    fn breaker_trip(&self, pool: &str, destination: DestinationId) {
        let target = self.lane(destination);
        busbar_kernel::telemetry::breaker_trip_on(pool, target);
        busbar_kernel::diag_warn!(
            busbar_kernel::diagnostics::PLANE_BREAKER_TRIPPED,
            pool,
            target,
            "a pool member's breaker tripped open; dispatches to it fast-fail until its half-open probe recovers it"
        );
    }

    /// A fresh hard-down on a definitive auth/billing answer: counted as a trip, and named once
    /// (BUSBAR-5039).
    fn breaker_hard_down(&self, pool: &str, destination: DestinationId) {
        let target = self.lane(destination);
        busbar_kernel::telemetry::breaker_trip_on(pool, target);
        busbar_kernel::diag_warn!(
            busbar_kernel::diagnostics::PLANE_BREAKER_HARD_DOWN,
            pool,
            target,
            "a pool member answered a definitive auth/billing failure; its breaker is hard-down for the sticky cooldown"
        );
    }

    /// `depth` is this generation's own pool copy's depth; the node's depth (what `/stats`, the
    /// scrape and the gauge read) counts every generation's waiters, so the change is fed by `delta`.
    fn queued(&self, pool: &str, delta: i64, _depth: i64) {
        let node = busbar_kernel::plane_driver::route_tables::change_pool_queued_depth(pool, delta);
        busbar_kernel::telemetry::member_set_queued_on(
            pool,
            i64::try_from(node).unwrap_or(i64::MAX),
        );
    }
}

#[cfg(test)]
#[path = "tests/egress_ports.rs"]
mod tests;
