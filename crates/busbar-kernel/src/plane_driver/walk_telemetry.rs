// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WALK'S COUNTERS, on the node's metric families: every attempt, classified failure and fresh
//! trip under its member set and its member's configured name (the lane label), every failover under its
//! set, and each set's live wait-terminal depth. The far end reports into them; the walk itself
//! counts nothing.

use std::collections::BTreeSet;

use foldhash::HashMap;

use busbar_kernel_egress::ports::{DestinationId, StatedLabels};

/// The counters of one configured walk: its members' lane names and the words a plane may state.
#[derive(Debug, Default)]
pub struct WalkTelemetry {
    pub(crate) names: HashMap<DestinationId, String>,
    pub(crate) bound: LabelBound,
    /// The plane instance this walk serves: its words name every series label key. Empty: the
    /// fallback plane.
    pub(crate) plane: Box<str>,
    /// The members whose last dial was refused as not trusted, each with the words `/stats` names it
    /// by (`untrusted_reason`); a member leaves it once a far end of it answers again.
    untrusted: std::sync::Mutex<HashMap<DestinationId, String>>,
    /// Some member is in `untrusted`: an answer reads this flag alone while none is.
    noted: std::sync::atomic::AtomicBool,
}

/// THE WORDS A PLANE MAY STATE AS ITS ATTEMPTS' COUNTER LABELS (the plane ABI's stated set
/// and lane label spans), bounded so no plane can mint a series per distinct string: per walk
/// member set, the set words (the configured set labels and the entry names the walk over it
/// can reach) and the `lane` words (those entry names), and the plane's declared lane
/// vocabulary beside them (`PlaneTail::metric_lanes`). Empty: nothing stated is taken.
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
        let set_word = take(
            &stated.member_set,
            &|w| reach.is_some_and(|(sets, _)| sets.contains(w)),
            own.0,
        );
        let lane = take(
            &stated.lane,
            &|w| {
                reach.is_some_and(|(_, entries)| entries.contains(w)) || self.vocabulary.contains(w)
            },
            own.1,
        );
        (set_word, lane, refused)
    }
}

impl WalkTelemetry {
    /// The members' lane names, gathered once per configured walk.
    #[must_use]
    pub fn new(names: impl IntoIterator<Item = (DestinationId, String)>) -> Self {
        let mut held = HashMap::default();
        held.extend(names);
        WalkTelemetry {
            names: held,
            bound: LabelBound::default(),
            plane: Box::default(),
            untrusted: std::sync::Mutex::default(),
            noted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// This walk serves plane `instance`: its series carry that plane's label words.
    #[must_use]
    pub fn on_plane(mut self, instance: &str) -> Self {
        self.plane = Box::from(instance);
        self
    }

    /// The plane instance whose words label this walk's series (the fallback plane unless
    /// [`Self::on_plane`] named one).
    fn plane_key(&self) -> &str {
        if self.plane.is_empty() {
            crate::plane_driver::dispatch::fallback_key()
        } else {
            &self.plane
        }
    }

    #[must_use]
    pub fn labels<'a>(
        &'a self,
        set: &'a str,
        destination: DestinationId,
        stated: Option<&'a StatedLabels>,
    ) -> (&'a str, &'a str) {
        let (set, lane, refused) = self
            .bound
            .labels(set, (set, self.lane(destination)), stated);
        if refused {
            crate::telemetry::plugin_label_refused();
        }
        (set, lane)
    }

    #[must_use]
    pub fn lane(&self, destination: DestinationId) -> &str {
        self.names.get(&destination).map_or("", String::as_str)
    }

    /// One upstream attempt was started against this member, under the labels its plane stated
    /// where they are within the bound.
    pub fn upstream_attempt_stated(
        &self,
        set: &str,
        destination: DestinationId,
        stated: Option<&StatedLabels>,
    ) {
        let (set, lane) = self.labels(set, destination, stated);
        crate::telemetry::upstream_attempt_on(self.plane_key(), set, lane);
    }

    /// One attempt failed, with the disposition label the previous release used, under the labels
    /// its plane stated where they are within the bound.
    pub fn upstream_failure_stated(
        &self,
        set: &str,
        destination: DestinationId,
        disposition: &'static str,
        stated: Option<&StatedLabels>,
    ) {
        let (set, lane) = self.labels(set, destination, stated);
        crate::telemetry::upstream_failure_on(self.plane_key(), set, lane, disposition);
    }

    /// One attempt failed over to the next candidate, with the reason label.
    pub fn failover(&self, set: &str, reason: &'static str) {
        crate::telemetry::failover_on(self.plane_key(), set, reason);
    }

    /// A member's dial was refused as not trusted (OWNER RULING 6): its far end's key moved from its
    /// pin, its certificate does not name the host, or it chains to no root the destination trusts (`why`; `text` the handshake's own words).
    /// Counted on `busbar_upstream_untrusted_total` under the member set (the plane's kind-level
    /// member-set label, as `busbar_failovers_total` carries it), the lane and the trigger, and held
    /// for `/stats` until a far end of the member answers again
    /// ([`Self::answered`]).
    pub fn untrusted(
        &self,
        set: &str,
        destination: DestinationId,
        why: busbar_contract::conn::Untrusted,
        text: &str,
    ) {
        crate::telemetry::upstream_untrusted_on(
            self.plane_key(),
            set,
            self.lane(destination),
            why.word(),
        );
        let reason = crate::cold::far_end::untrusted_reason(why, text);
        self.untrusted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(destination, reason);
        self.noted.store(true, std::sync::atomic::Ordering::Release);
    }

    /// A far end of the member answered: it passed its handshake, so the member is no longer named
    /// not trusted. One atomic read while no member is.
    pub fn answered(&self, destination: DestinationId) {
        if !self.noted.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut held = self
            .untrusted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.remove(&destination);
        if held.is_empty() {
            self.noted
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }

    /// Why the member's last dial was refused as not trusted, while it is ([`Self::untrusted`]).
    #[must_use]
    pub fn untrusted_reason(&self, destination: DestinationId) -> Option<String> {
        if !self.noted.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        crate::cold::far_end::untrusted_held(
            &self
                .untrusted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            destination,
        )
    }

    /// A fresh Closed→Open trip: counted, and named once (BUSBAR-5038) so the operator learns
    /// which target of which member set is down.
    pub fn breaker_trip(&self, member_set: &str, destination: DestinationId) {
        let target = self.lane(destination);
        crate::telemetry::breaker_trip_on(self.plane_key(), member_set, target);
        crate::diagnostics::diag_warn!(
            crate::diagnostics::PLANE_BREAKER_TRIPPED,
            member_set,
            target,
            "a set member's breaker tripped open; dispatches to it fast-fail until its half-open probe recovers it"
        );
    }

    /// A fresh hard-down on a definitive auth/billing answer: counted as a trip, and named once
    /// (BUSBAR-5039).
    pub fn breaker_hard_down(&self, member_set: &str, destination: DestinationId) {
        let target = self.lane(destination);
        crate::telemetry::breaker_trip_on(self.plane_key(), member_set, target);
        crate::diagnostics::diag_warn!(
            crate::diagnostics::PLANE_BREAKER_HARD_DOWN,
            member_set,
            target,
            "a set member answered a definitive auth/billing failure; its breaker is hard-down for the sticky cooldown"
        );
    }

    /// A request parked in the wait terminal (`1`) or left it (`-1`). The node's depth (what
    /// `/stats`, the scrape and the gauge read) counts every egress generation's waiters, so the
    /// change is fed into it, and the gauge is set to the node's depth after it.
    pub fn queued(&self, set: &str, delta: i64) {
        crate::plane_driver::route_tables::publish_queued_depth(set, delta, |depth| {
            crate::telemetry::member_set_queued_on(
                self.plane_key(),
                set,
                i64::try_from(depth).unwrap_or(i64::MAX),
            );
        });
    }

    /// One waiter's place in the depth, for as long as the wait it is held across: counted in
    /// here, counted back out on drop, so every exit of the wait (a won slot, the deadline, a
    /// dropped wait) leaves the depth as it found it.
    pub fn parked<'a>(&'a self, set: &'a str) -> Parked<'a> {
        self.queued(set, 1);
        Parked {
            telemetry: self,
            set,
        }
    }
}

/// One parked waiter's place in the node's depth, given back on drop ([`WalkTelemetry::parked`]).
#[must_use]
pub struct Parked<'a> {
    telemetry: &'a WalkTelemetry,
    set: &'a str,
}

impl Drop for Parked<'_> {
    fn drop(&mut self) {
        self.telemetry.queued(self.set, -1);
    }
}

#[cfg(test)]
#[path = "tests/walk_telemetry_tests.rs"]
pub(crate) mod tests;
