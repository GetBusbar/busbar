// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6 FB_PROBES (PLANE-DRIVER slice 5 leftover): the probe service's target over the plane port. The plane
//! is scripted; the far end and the breaker are fakes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_plugin_sdk::plane::{ATT_DECLINE, F_PROBE_OK, P_END, P_HEAD};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::{FactRef, PortError};

use super::{PortProbes, ProbeFar};
use crate::plane_driver::port_session::{Calls, Effects, UpExchange};
use crate::plane_driver::port_upstream::{
    Candidate, ProbeOutcome, SendFailed, UpOpen, UpReply, UpSend, Whole,
};

pub(crate) struct Live;

/// A plane whose probe answer is an exchange, or a decline, and whose `end` says whether the member is well.
pub(crate) struct Plane {
    decline: bool,
    well: bool,
    seen: Mutex<Vec<(u32, String, String, String)>>,
    /// The Target flags each `probe` was asked with.
    pub(crate) flags: Mutex<Vec<u32>>,
    /// The party its `end` states a SIGHT for (one item), if any.
    sight_party: Option<&'static str>,
}

fn nope() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = Live;

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        Err(nope())
    }

    fn piece(
        &self,
        _: &mut Live,
        from: u32,
        _: u32,
        flags: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        assert_eq!(from, busbar_plugin_sdk::plane::FROM_UPSTREAM);
        assert!(flags == P_HEAD || flags == P_END);
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: Live, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        sink(PlaneOut::Fact(F_PROBE_OK, FactRef::U(u64::from(self.well))));
        if let Some(party) = self.sight_party {
            use busbar_plugin_sdk::records::Writer as _;
            let mut nested = busbar_plugin_sdk::records::Reply::new();
            nested
                .put_pair(busbar_plugin_sdk::plane::tag::TR_ITEM, "tool", &[7u8; 32])
                .unwrap();
            sink(PlaneOut::Sight {
                party,
                catalog: Some([1u8; 32]),
                items: busbar_plugin_sdk::records::Records::new(nested.as_bytes()),
            });
        }
        Ok(())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }

    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        self.flags.lock().unwrap().push(t.flags);
        self.seen.lock().unwrap().push((
            t.attempt,
            t.upstream.into(),
            t.member.into(),
            t.protocol.into(),
        ));
        if self.decline {
            sink(PlaneOut::Attempt {
                verdict: ATT_DECLINE,
                class: 0,
                retry_after_s: 0,
                reason: "",
            });
        } else {
            sink(PlaneOut::UpMethod("GET"));
            sink(PlaneOut::UpPath("/health"));
            sink(PlaneOut::UpEnd);
        }
        Ok(Live)
    }
}

pub(crate) struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

pub(crate) struct Far;

impl UpSend for Far {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        Ok(UpReply {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        }
        .opened())
    }
}

#[derive(Default)]
struct Members {
    suppressed: Vec<usize>,
    reported: Mutex<Vec<(usize, ProbeOutcome)>>,
    no_sender: bool,
}

impl ProbeFar for Members {
    fn suppressing(&self, member: usize) -> bool {
        self.suppressed.contains(&member)
    }

    fn candidate(&self, member: usize) -> Option<Candidate> {
        (member < 2).then(|| Candidate {
            member_set: "pool".into(),
            qualified_member: "fixture-member".into(),
            identity: crate::plane_driver::port_upstream::TargetIdentity::RegistrationProtocol(
                "ag-ui".into(),
            ),
            resource: None,
            upstream: format!("m{member}").into(),
            provider: "{}".into(),
            base_path: "/v1".into(),
            flags: 0,
            params: Vec::new(),
        })
    }

    type Sender = Far;

    fn sender(&self, _: usize, _: Duration) -> Option<Far> {
        (!self.no_sender).then_some(Far)
    }

    fn reported(&self, member: usize, outcome: ProbeOutcome) {
        self.reported.lock().unwrap().push((member, outcome));
    }
}

fn target(plane: Plane, far: Members) -> (PortProbes<Plane, Members>, Arc<Plane>, Arc<Members>) {
    let plane = Arc::new(plane);
    let far = Arc::new(far);
    (
        PortProbes::new(
            Arc::clone(&plane),
            Arc::clone(&far),
            "alpha".into(),
            "probe-model".into(),
            Arc::new(Quiet),
        ),
        plane,
        far,
    )
}

pub(crate) fn plane(decline: bool, well: bool) -> Plane {
    Plane {
        decline,
        well,
        seen: Mutex::default(),
        flags: Mutex::default(),
        sight_party: None,
    }
}

/// A plane whose `end` states a SIGHT of `party` (one item, `tool`).
pub(crate) fn sighting_plane(party: &'static str) -> Plane {
    Plane {
        sight_party: Some(party),
        ..plane(false, true)
    }
}

/// Real trust state with a fixed clock; the scheduler tests change the last-sighting time.
pub(crate) struct Book {
    pub(crate) sightings: Arc<super::Sightings>,
    pub(crate) judge: Arc<crate::trust::book::TrustBook>,
}
impl Default for Book {
    fn default() -> Self {
        use crate::trust::plane_book::{approval_entry, digest_text, CoreTrustBook, TrustAudit};
        let judge = Arc::new(crate::trust::book::TrustBook::default());
        let entries = ["m0", "m1"].into_iter().map(|name| {
            let approval = busbar_contract::json::json!({"fingerprint": digest_text(&[1;32]), "items": {"tool": digest_text(&[7;32])}});
            (name.to_owned(), approval_entry("trust.probe", &approval).unwrap())
        });
        judge.admit(&Arc::from("probe"), entries, []);
        for name in ["m0", "m1"] {
            judge
                .sight("probe", name, &digest_text(&[1; 32]), 1000)
                .unwrap();
        }
        let core = Arc::new(CoreTrustBook::new(
            Arc::clone(&judge),
            Arc::new(crate::trust::demotion::DemotionRecord::new()),
            Arc::new(TrustAudit::tracing()),
            || 1000,
        ));
        let who = crate::plane_driver::port_intents::Namespace {
            plugin: Arc::from("plane"),
            name: Arc::from("probe"),
            instance: 1,
            slot: 0,
        };
        Self {
            sightings: Arc::new(super::Sightings::new(core, who)),
            judge,
        }
    }
}
impl Book {
    pub(crate) fn make_due(&self) {
        self.judge
            .sight(
                "probe",
                "m0",
                &crate::trust::plane_book::digest_text(&[1; 32]),
                2000,
            )
            .unwrap();
    }
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn a_probe_asks_the_plane_about_that_member_and_reports_what_it_found() {
    let (probes, plane, far) = target(plane(false, true), Members::default());
    probes.probe(1, Duration::from_secs(1)).await;
    assert_eq!(
        *plane.seen.lock().unwrap(),
        vec![(
            1,
            "m1".to_owned(),
            "probe-model".to_owned(),
            "ag-ui".to_owned()
        )]
    );
    assert_eq!(
        *far.reported.lock().unwrap(),
        vec![(1, ProbeOutcome::Healthy)]
    );

    let (probes, _, far) = target(plane_unwell(), Members::default());
    probes.probe(0, Duration::from_secs(1)).await;
    assert_eq!(
        *far.reported.lock().unwrap(),
        vec![(0, ProbeOutcome::Unhealthy)]
    );
}

fn plane_unwell() -> Plane {
    plane(false, false)
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn a_member_the_plane_declines_to_probe_reports_nothing() {
    let (probes, _, far) = target(plane(true, false), Members::default());
    probes.probe(0, Duration::from_secs(1)).await;
    assert!(far.reported.lock().unwrap().is_empty());
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn an_unknown_member_or_one_with_no_way_to_reach_it_is_not_probed() {
    let (probes, plane, far) = target(plane(false, true), Members::default());
    probes.probe(9, Duration::from_secs(1)).await;
    assert!(plane.seen.lock().unwrap().is_empty());
    assert!(far.reported.lock().unwrap().is_empty());

    let (probes, plane, _) = target(
        plane_ok(),
        Members {
            no_sender: true,
            ..Members::default()
        },
    );
    probes.probe(0, Duration::from_secs(1)).await;
    assert!(
        plane.seen.lock().unwrap().is_empty(),
        "no plane call without a far end"
    );
}

fn plane_ok() -> Plane {
    plane(false, true)
}

/// What a probe's session tells its effects that a unit's money reads: a usage it counted (the feed reports the
/// session's usage after every answer; an empty one is nothing to bill, as port_serve's books read it) and that its
/// far end was dialled (the unit ran). A probe has no unit, so neither may be said.
#[derive(Default)]
struct Ledgered(Mutex<Vec<&'static str>>);

impl Effects for Ledgered {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn observed_usage(&self, usage: &crate::plane_driver::usage::SessionUsage) {
        if !usage.is_empty() {
            self.0.lock().unwrap().push("observed_usage");
        }
    }
    fn dialled(&self) {
        self.0.lock().unwrap().push("dialled");
    }
}

/// v1.5.5 `a_probe_writes_no_dispatch_record` (PROOF-093-D row 75, flipped to owed by P094): a probe round over
/// the production far end ([`EgressProbes`](crate::plane_driver::port_egress::EgressProbes), the egress walk the
/// seat's sessions use, its journal counting) writes no dispatch, abandon or ledger record and opens no money,
/// whether the member answers or refuses the dial: the journal is unchanged, the member's budget is neither spent
/// nor refunded, no organic outcome is recorded, and the plane's money effects are never told anything. Only the
/// probe's own finding reaches the breaker.
#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn a_probe_writes_no_dispatch_record() {
    use busbar_kernel_egress::ports::{DestinationId, Outcome};

    use crate::plane_driver::far_end::tests::ProbeEgress;
    use crate::plane_driver::port_egress::{MemberTarget, PortEgress, ProbeTarget as Selected};

    for (served, found) in [
        (true, Outcome::Success),
        (false, Outcome::Transient { retry_after: None }),
    ] {
        let rig = ProbeEgress::new(served);
        let targets: crate::plane_driver::port_egress::Targets = Arc::new(|_: &str, _: &str| {
            Some(MemberTarget {
                identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
                definition: None,
                resource: None,
                registered_upstream: None,
                provider: "{}".into(),
                base_path: "/v1".into(),
                flags: 0,
                params: Vec::new(),
            })
        });
        let walk = PortEgress::new(
            Arc::clone(&rig.egress),
            Arc::new(crate::teller::Kernel::new()),
            "p".into(),
            busbar_plugin_sdk::host_side::caller::Accept::default(),
            targets,
            crate::plane_driver::verify_step::SeatVerify::new(None, "p"),
        );
        let far = walk.probes(vec![Selected {
            destination: DestinationId::new(1),
            member_set: "p".into(),
            qualified_member: "m0".into(),
        }]);
        let plane = Arc::new(plane_ok());
        let effects = Arc::new(Ledgered::default());
        let probes = PortProbes::new(
            Arc::clone(&plane),
            Arc::new(far),
            "alpha".into(),
            "probe-model".into(),
            Arc::clone(&effects) as Arc<dyn Effects + Send + Sync>,
        );

        probes.probe(0, Duration::from_secs(1)).await;

        assert_eq!(
            plane.seen.lock().unwrap().len(),
            1,
            "{served}: the plane was asked"
        );
        assert_eq!(rig.opened(), 1, "{served}: the probe was sent");
        assert_eq!(
            rig.journal(),
            (0, 0),
            "{served}: a probe writes no dispatch and no abandon record"
        );
        assert_eq!(
            rig.budget(),
            (0, 0),
            "{served}: a probe spends no member budget, so there is none to refund"
        );
        let (observed, probed) = rig.outcomes();
        assert!(
            observed.is_empty(),
            "{served}: nothing organic: {observed:?}"
        );
        // How many findings one round reports (the far end's own reading as well as the plane's) is the probe
        // verdict rows' (P095-37, NEEDS row of P095-24); here: the breaker hears of this member only, as a probe,
        // and the plane's finding is the last word.
        assert!(
            probed
                .iter()
                .all(|(member, _)| *member == DestinationId::new(1)),
            "{served}: {probed:?}"
        );
        assert_eq!(
            probed.last(),
            Some(&(DestinationId::new(1), found)),
            "{served}: the plane's finding reaches the breaker as a probe's"
        );
        assert!(
            effects.0.lock().unwrap().is_empty(),
            "{served}: a probe opens no money: {:?}",
            effects.0.lock().unwrap()
        );
    }
}

#[cfg(busbar_unit_tests = "a")]
#[test]
fn suppression_is_the_breakers_word() {
    let (probes, _, _) = target(
        plane(false, true),
        Members {
            suppressed: vec![1],
            ..Members::default()
        },
    );
    assert!(probes.suppressing(1));
    assert!(!probes.suppressing(0));
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn a_sighting_asks_the_plane_with_tgt_sight_and_records_its_sight_never_a_health_finding() {
    let (probes, plane, far) = target(sighting_plane("m1"), Members::default());
    let book = Arc::new(Book::default());
    let probes = probes.sighting(Arc::clone(&book.sightings));
    assert!(probes.sights());
    assert!(probes.sight(1, Duration::from_secs(1)).await, "recorded");
    assert_eq!(
        *plane.flags.lock().unwrap(),
        vec![busbar_plugin_sdk::plane::TGT_SIGHT],
        "the plane is asked for its listing call"
    );
    let rows = book.judge.rows();
    assert!(rows.iter().any(|row| row.counterparty == "m1"
        && row.item.as_deref() == Some("tool")
        && row.seen.as_deref() == Some(crate::trust::plane_book::digest_text(&[7; 32]).as_str())));
    assert!(
        far.reported.lock().unwrap().is_empty(),
        "a sighting is no breaker input"
    );
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn a_sight_naming_another_party_is_not_recorded_and_no_book_sights_nothing() {
    let (probes, _, _) = target(sighting_plane("someone-else"), Members::default());
    let book = Arc::new(Book::default());
    let probes = probes.sighting(Arc::clone(&book.sightings));
    assert!(!probes.sight(0, Duration::from_secs(1)).await);
    assert!(book
        .judge
        .rows()
        .iter()
        .filter(|row| row.item.is_some())
        .all(|row| row.seen.is_none()));

    let (probes, plane, _) = target(sighting_plane("m0"), Members::default());
    assert!(!probes.sights());
    assert!(!probes.sight_due(0));
    assert!(!probes.sight(0, Duration::from_secs(1)).await);
    assert!(
        plane.flags.lock().unwrap().is_empty(),
        "no plane call without a book"
    );
}

#[cfg(busbar_unit_tests = "a")]
#[tokio::test]
async fn sight_due_is_the_books_word() {
    let (probes, _, _) = target(plane_ok(), Members::default());
    let book = Arc::new(Book::default());
    let probes = probes.sighting(Arc::clone(&book.sightings));
    assert!(!probes.sight_due(0));
    book.make_due();
    assert!(probes.sight_due(0));
    assert!(!probes.sight_due(9), "no such member");
}
