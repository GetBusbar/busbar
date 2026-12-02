// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The probe service's target over `PlanePort::probe` (IF §8.6 FB_PROBES; PLANE-DRIVER.md slice 5 leftover).
//! [`PortProbes`] is the target the probe schedule ([`crate::probe`]) drives: for one member it asks the plane for a minimal
//! request in that member's wire format ([`probe_member`]), sends it through the far end, feeds the reply back and
//! reports what the plane found. A member the plane declines to probe reports nothing; a probe that could not be
//! run (the plane faulted, or no far end can reach the member) reports unhealthy only when the plane was asked.
//! [`ProbeFar`] is the seam the egress walk's breaker and the carrier implement.

use std::sync::Arc;
use std::time::Duration;

use busbar_ports::plane::PlanePort;

use super::port_charge::charge;
use super::port_serve::AuditOnly;
use super::port_session::{Calls, Effects};
use super::port_upstream::{probe_member, sight_member, Candidate, ProbeOutcome, UpSend};
use busbar_plugin_sdk::host_side::caller::BoxFut;

use super::CoreAudit;
use crate::plugin_records::RecordsDenied;

/// What a probe needs of the member walk and the far end.
pub trait ProbeFar: Send + Sync + 'static {
    /// Whether the breaker holds this member off (§12.3). Dead mode probes only such members.
    fn suppressing(&self, member: usize) -> bool;
    /// The member as the plane's `Target` states it; `None` = no such member.
    fn candidate(&self, member: usize) -> Option<Candidate>;
    /// The carrier a probe exchange uses.
    type Sender: UpSend;
    /// The carrier for one probe exchange to this member; `None` = it cannot be reached at all.
    fn sender(&self, member: usize, timeout: Duration) -> Option<Self::Sender>;
    /// What the probe found: a breaker input.
    fn reported(&self, member: usize, outcome: ProbeOutcome);
    /// Report using the carrier that was bound to this probe at dispatch.
    fn reported_from(&self, member: usize, outcome: ProbeOutcome, _sender: &Self::Sender) {
        self.reported(member, outcome);
    }
    /// The carrier for one SIGHTING exchange to this member (TGT_SIGHT): as [`Self::sender`], except that a member
    /// whose selected row takes no credential is still reached (a sighting reads the listing; it judges no
    /// credential). The default is [`Self::sender`].
    fn sight_sender(&self, member: usize, timeout: Duration) -> Option<Self::Sender> {
        self.sender(member, timeout)
    }
}

/// The trust book as the probe service sights members for it (IF §12.14 `due`, SIGHT), keyed by the configured
/// upstream name under this plane instance.
pub struct Sightings {
    book: Arc<crate::trust::plane_book::CoreTrustBook>,
    who: super::port_intents::Namespace,
}

impl Sightings {
    /// The instance's concrete trust book and verified namespace.
    pub fn new(
        book: Arc<crate::trust::plane_book::CoreTrustBook>,
        who: super::port_intents::Namespace,
    ) -> Self {
        Self { book, who }
    }

    fn due(&self, party: &str) -> bool {
        self.book.due_member(&self.who.caller(), party)
    }

    pub(super) fn sight<'a>(
        &'a self,
        party: &'a str,
        catalog: Option<[u8; 32]>,
        items: &'a [(&'a str, [u8; 32])],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let who = self.who.caller();
            self.book.sight(&who, party, catalog, items).await
        })
    }
}

/// The probe target of one plane instance.
pub struct PortProbes<K: Calls + ?Sized + Send + Sync + 'static, F: ProbeFar> {
    calls: Arc<K>,
    far: Arc<F>,
    wire_format: String,
    wire_name: String,
    effects: Arc<dyn Effects + Send + Sync>,
    /// The port a once rule the plane broke in a probe is charged to (PLANE-BILLING: a probe is a session like
    /// any other); `None` = nothing is charged.
    charge: Option<Arc<dyn PlanePort>>,
    /// Where a sighting's SIGHT is recorded and whether a member is due one (the trust book); `None` = this
    /// instance sights nothing.
    sightings: Option<Arc<Sightings>>,
}

impl<K: Calls + ?Sized + Send + Sync + 'static, F: ProbeFar> PortProbes<K, F> {
    /// `wire_format` and `wire_name` are what the plane's `probe` is asked in.
    #[must_use]
    pub fn new(
        calls: Arc<K>,
        far: Arc<F>,
        wire_format: String,
        wire_name: String,
        effects: Arc<dyn Effects + Send + Sync>,
    ) -> Self {
        Self {
            calls,
            far,
            wire_format,
            wire_name,
            effects,
            charge: None,
            sightings: None,
        }
    }

    /// Sightings of this instance's members are recorded in `sightings` (the trust book).
    #[must_use]
    pub fn sighting(mut self, sightings: Arc<Sightings>) -> Self {
        self.sightings = Some(sightings);
        self
    }

    /// Whether this instance sights its members at all (a trust book is attached).
    #[must_use]
    pub fn sights(&self) -> bool {
        self.sightings.is_some()
    }

    /// Whether `member` is due a sighting now (the trust book's `due`).
    #[must_use]
    pub fn sight_due(&self, member: usize) -> bool {
        let Some(sightings) = &self.sightings else {
            return false;
        };
        self.far
            .candidate(member)
            .is_some_and(|candidate| sightings.due(&candidate.upstream))
    }

    /// Sight `member` once (TGT_SIGHT: the plane's listing call), applying `timeout` to the exchange: the SIGHT its
    /// `end` states for this member is recorded in the trust book. A sighting is no health finding: nothing
    /// reaches the breaker. Answers whether a sighting was recorded.
    pub async fn sight(&self, member: usize, timeout: Duration) -> bool {
        let Some(sightings) = &self.sightings else {
            return false;
        };
        let Some(mut candidate) = self.far.candidate(member) else {
            return false;
        };
        candidate.flags |= busbar_plugin_sdk::plane::TGT_SIGHT;
        let Some(mut send) = self.far.sight_sender(member, timeout) else {
            return false;
        };
        // As a probe: no unit and no session books; its AUDIT rows go on the kernel's own chain, under no
        // principal.
        let books = AuditOnly {
            sink: &CoreAudit,
            principal: None,
        };
        let ran = sight_member(
            &*self.calls,
            &candidate,
            (&self.wire_format, &self.wire_name),
            &mut send,
            &books,
            &*self.effects,
            sightings,
        )
        .await;
        match ran {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(?error, member, "a plane sighting could not run");
                if let Some(port) = &self.charge {
                    charge(&**port, &error);
                }
                false
            }
        }
    }

    /// A probe whose plane broke a once rule charges `port`'s image (`port_charge::charge`), as a served session
    /// does.
    #[must_use]
    pub fn charging(mut self, port: Arc<dyn PlanePort>) -> Self {
        self.charge = Some(port);
        self
    }

    /// The breaker holds `member` off: the schedule's `dead` mode probes only such a member.
    pub fn suppressing(&self, member: usize) -> bool {
        self.far.suppressing(member)
    }

    /// Probe `member` once, applying `timeout` to the exchange, and report what the plane found.
    pub async fn probe(&self, member: usize, timeout: Duration) {
        let Some(candidate) = self.far.candidate(member) else {
            return;
        };
        let Some(mut send) = self.far.sender(member, timeout) else {
            return;
        };
        // A probe is no unit and has no session books: the AUDIT rows its answers state go on the kernel's own
        // audit chain (`CoreAudit`), under no principal.
        let books = AuditOnly {
            sink: &CoreAudit,
            principal: None,
        };
        // The plane's calls are direct entries on this task; the far end is awaited between them.
        let ran = probe_member(
            &*self.calls,
            &candidate,
            &self.wire_format,
            &self.wire_name,
            &mut send,
            &books,
            &*self.effects,
        )
        .await;
        match ran {
            Ok(ProbeOutcome::Declined) => {}
            Ok(outcome) => self.far.reported_from(member, outcome, &send),
            Err(error) => {
                tracing::warn!(?error, member, "a plane probe could not run");
                if let Some(port) = &self.charge {
                    charge(&**port, &error);
                }
                self.far
                    .reported_from(member, ProbeOutcome::Unhealthy, &send);
            }
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "fixtures")]
#[path = "tests/port_probes_tests.rs"]
pub(crate) mod tests;
