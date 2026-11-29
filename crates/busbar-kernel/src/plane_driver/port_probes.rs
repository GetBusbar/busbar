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
use super::port_upstream::{probe_member, Candidate, ProbeOutcome, UpSend};
use super::CoreAudit;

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
