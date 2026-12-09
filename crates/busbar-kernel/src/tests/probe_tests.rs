// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::plane_driver::port_probes::tests::{plane, sighting_plane, Book, Far, Plane, Quiet};
use crate::plane_driver::port_probes::{PortProbes, ProbeFar};
use crate::plane_driver::port_upstream::{Candidate, ProbeOutcome};
use crate::plane_driver::route_input::HealthModeInput as HealthMode;
use crate::probe::{
    advance_owned_deadline, due, spawn_probers, ProbeCfg, ProbeMember, ProbeSchedule,
};

/// The member walk behind the schedule's target: whether the breaker holds the member off, and how
/// many probes the schedule started (a probe starts by asking for its member; none is offered, so
/// nothing past that runs).
#[derive(Default)]
struct Members {
    suppressing: AtomicBool,
    probed: AtomicUsize,
}

impl ProbeFar for Members {
    fn suppressing(&self, _member: usize) -> bool {
        self.suppressing.load(Ordering::Relaxed)
    }
    fn candidate(&self, _member: usize) -> Option<Candidate> {
        self.probed.fetch_add(1, Ordering::Relaxed);
        None
    }
    type Sender = Far;
    fn sender(&self, _member: usize, _timeout: Duration) -> Option<Far> {
        None
    }
    fn reported(&self, _member: usize, _outcome: ProbeOutcome) {}
}

/// The production probe target over [`Members`], and the members it reads.
fn target() -> (Arc<PortProbes<Plane, Members>>, Arc<Members>) {
    let members = Arc::new(Members::default());
    let target = PortProbes::new(
        Arc::new(plane(false, true)),
        Arc::clone(&members),
        "example".into(),
        "probe-model".into(),
        Arc::new(Quiet),
    );
    (Arc::new(target), members)
}

fn member(mode: HealthMode, interval_secs: u64) -> Vec<ProbeMember> {
    vec![ProbeMember {
        index: 0,
        name: "m".into(),
        cfg: ProbeCfg::resolve(mode, Some(interval_secs), None, 30, 5),
    }]
}

async fn run_for(secs: u64) {
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(secs)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn candidate_probe_future_does_not_start_a_schedule_before_publication() {
    let (target, members) = target();
    let schedule = Arc::new(ProbeSchedule::new(1));
    let prepared = crate::probe::run_probers(
        Arc::clone(&target),
        Arc::clone(&schedule),
        member(HealthMode::Active, 1),
    );
    run_for(10).await;
    assert_eq!(schedule.generation(), 0);
    assert_eq!(members.probed.load(Ordering::Relaxed), 0);
    drop(prepared);
    run_for(10).await;
    assert_eq!(schedule.generation(), 0);
    assert_eq!(members.probed.load(Ordering::Relaxed), 0);
}

#[test]
fn settings_resolve_to_the_member_then_the_default_floored_at_one_second() {
    let c = ProbeCfg::resolve(HealthMode::Active, None, None, 30, 5);
    assert_eq!(
        (c.interval, c.timeout),
        (Duration::from_secs(30), Duration::from_secs(5))
    );
    let c = ProbeCfg::resolve(HealthMode::Dead, Some(7), Some(2), 30, 5);
    assert_eq!(
        (c.interval, c.timeout),
        (Duration::from_secs(7), Duration::from_secs(2))
    );
    let c = ProbeCfg::resolve(HealthMode::Active, Some(0), Some(0), 0, 0);
    assert_eq!(
        (c.interval, c.timeout),
        (Duration::from_secs(1), Duration::from_secs(1))
    );
    assert!(!ProbeCfg::resolve(HealthMode::None, None, None, 30, 5).probes());
}

#[test]
fn the_modes_decide_what_a_tick_probes() {
    assert!(due(HealthMode::Active, false));
    assert!(due(HealthMode::Active, true));
    assert!(!due(HealthMode::Dead, false));
    assert!(due(HealthMode::Dead, true));
    assert!(!due(HealthMode::None, true));
}

#[tokio::test(start_paused = true)]
async fn the_first_probe_is_one_interval_after_the_start() {
    let (t, m) = target();
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::Active, 10));
    run_for(9).await;
    assert_eq!(
        m.probed.load(Ordering::Relaxed),
        0,
        "not before one interval"
    );
    run_for(2).await;
    assert_eq!(m.probed.load(Ordering::Relaxed), 1, "one interval in");
    run_for(10).await;
    assert_eq!(m.probed.load(Ordering::Relaxed), 2, "then every interval");
}

#[tokio::test(start_paused = true)]
async fn dead_mode_probes_only_a_suppressed_member() {
    let (t, m) = target();
    let s = Arc::new(ProbeSchedule::new(2));
    let mut ms = member(HealthMode::Dead, 10);
    ms.push(ProbeMember {
        index: 1,
        name: "off".into(),
        cfg: ProbeCfg::resolve(HealthMode::None, Some(10), None, 30, 5),
    });
    spawn_probers(&t, &s, &ms);
    run_for(35).await;
    assert_eq!(
        m.probed.load(Ordering::Relaxed),
        0,
        "healthy: nothing to recover"
    );
    assert_eq!(s.deadline(1), None, "a `none` member is never scheduled");
    m.suppressing.store(true, Ordering::Relaxed);
    run_for(10).await;
    assert_eq!(
        m.probed.load(Ordering::Relaxed),
        1,
        "suppressed: probed at the next tick"
    );
}

#[tokio::test(start_paused = true)]
async fn a_snapshot_swap_never_pushes_the_probe_deadline_out() {
    let (t, m) = target();
    let s = Arc::new(ProbeSchedule::new(1));
    let ms = member(HealthMode::Active, 10);
    spawn_probers(&t, &s, &ms);
    let first = s.deadline(0).expect("scheduled");
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(1)).await;
        spawn_probers(&t, &s, &ms);
        assert_eq!(
            s.deadline(0),
            Some(first),
            "a re-spawn inherits the deadline"
        );
    }
    assert_eq!(s.generation(), 6);
    run_for(6).await;
    assert_eq!(
        m.probed.load(Ordering::Relaxed),
        1,
        "probed once at the inherited deadline, by the live generation only"
    );
}

#[tokio::test(start_paused = true)]
async fn a_shortened_interval_takes_effect_on_the_inherited_deadlines() {
    let (t, m) = target();
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::Active, 3600));
    assert!(s.deadline(0).unwrap() >= 3_600_000);
    spawn_probers(&t, &s, &member(HealthMode::Active, 10));
    assert!(
        s.deadline(0).unwrap() <= 10_000,
        "clamped to the new interval"
    );
    run_for(11).await;
    assert_eq!(m.probed.load(Ordering::Relaxed), 1);
}

#[test]
fn a_late_tick_never_reverts_a_newer_generations_clamp() {
    let slot = std::sync::atomic::AtomicU64::new(3_600_000);
    slot.fetch_min(10_000, Ordering::Relaxed);
    let got = advance_owned_deadline(&slot, 3_600_000, 3_610_000);
    assert_eq!(slot.load(Ordering::Relaxed), 10_000);
    assert_eq!(got, 10_000, "the late prober adopts the newer value");
}

#[tokio::test(start_paused = true)]
async fn a_dropped_target_ends_its_probers_and_is_never_pinned() {
    let (t, _members) = target();
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::Active, 10));
    assert_eq!(
        Arc::strong_count(&t),
        1,
        "the service holds no strong reference"
    );
    let weak = Arc::downgrade(&t);
    drop(t);
    run_for(30).await;
    assert!(weak.upgrade().is_none());
}

/// A member the schedule can always reach, for its sightings.
struct Sightable;

impl ProbeFar for Sightable {
    fn suppressing(&self, _member: usize) -> bool {
        false
    }
    fn candidate(&self, member: usize) -> Option<Candidate> {
        (member == 0).then(|| Candidate {
            member_set: "pool".into(),
            qualified_member: "m0".into(),
            identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
            resource: None,
            upstream: "m0".into(),
            provider: "{}".into(),
            base_path: "/".into(),
            flags: 0,
            params: Vec::new(),
        })
    }
    type Sender = Far;
    fn sender(&self, _member: usize, _timeout: Duration) -> Option<Far> {
        Some(Far)
    }
    fn reported(&self, _member: usize, _outcome: ProbeOutcome) {}
}

/// A target that sights member `m0` into `book`.
fn sighting_target(book: &Book) -> (Arc<PortProbes<Plane, Sightable>>, Arc<Plane>) {
    let plane = Arc::new(sighting_plane("m0"));
    let target = Arc::new(
        PortProbes::new(
            Arc::clone(&plane),
            Arc::new(Sightable),
            "example".into(),
            "probe-model".into(),
            Arc::new(Quiet),
        )
        .sighting(Arc::clone(&book.sightings)),
    );
    (target, plane)
}

fn sightings(plane: &Plane) -> usize {
    plane.flags.lock().unwrap().len()
}

#[tokio::test(start_paused = true)]
async fn a_resight_ask_sights_the_member_at_once_even_with_health_probing_off() {
    let book = Arc::new(Book::default());
    let (t, plane) = sighting_target(&book);
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::None, 30));
    run_for(0).await;
    assert_eq!(sightings(&plane), 0, "nothing asked, nothing due");
    s.ask_sight(0);
    run_for(0).await;
    assert_eq!(sightings(&plane), 1, "a resight is run at once");
}

#[tokio::test(start_paused = true)]
async fn resight_asks_inside_the_gap_are_one_sighting() {
    let book = Arc::new(Book::default());
    let (t, plane) = sighting_target(&book);
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::None, 30));
    run_for(0).await;
    s.ask_sight(0);
    run_for(0).await;
    assert_eq!(sightings(&plane), 1);
    s.ask_sight(0);
    s.ask_sight(0);
    s.ask_sight(0);
    run_for(0).await;
    assert_eq!(sightings(&plane), 1, "not before the gap");
    run_for(2).await;
    assert_eq!(sightings(&plane), 2, "the three asks are one sighting");
    run_for(5).await;
    assert_eq!(sightings(&plane), 2, "nothing more was asked");
}

#[tokio::test(start_paused = true)]
async fn a_member_the_book_holds_due_is_sighted_on_its_tick() {
    let book = Arc::new(Book::default());
    let (t, plane) = sighting_target(&book);
    let s = Arc::new(ProbeSchedule::new(1));
    spawn_probers(&t, &s, &member(HealthMode::None, 10));
    run_for(11).await;
    assert_eq!(sightings(&plane), 0, "not due: not sighted");
    book.make_due();
    run_for(10).await;
    assert_eq!(sightings(&plane), 1, "due: sighted on the next tick");
}

/// A member no probe is scheduled for holds `u64::MAX`; that value alone reads as no deadline, and the
/// largest value below it is a real deadline.
#[test]
fn an_unscheduled_probe_deadline_is_u64_max_and_the_value_below_it_is_a_real_deadline() {
    assert_eq!(crate::probe::UNSCHEDULED, u64::MAX);
    let s = ProbeSchedule::new(2);
    assert_eq!(s.deadline(0), None, "a new schedule holds none");
    s.deadlines[0].store(u64::MAX - 1, Ordering::Relaxed);
    assert_eq!(s.deadline(0), Some(u64::MAX - 1));
    s.deadlines[0].store(u64::MAX, Ordering::Relaxed);
    assert_eq!(s.deadline(0), None);
    assert_eq!(s.deadline(2), None, "no such member");
}
