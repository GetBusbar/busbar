// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ADMISSION, ONE TAIL (designer 1A-SWITCH, SW-NET BLOCKER and CHANGE 2): an admission's charge
//! and every give-back of it (the fee refund, the released request) leave in ONE tail, always,
//! also outside a unit end. Pieces handed as separate tails could be split by a money commit,
//! and a crash between them would keep a charge whose give-back never committed: an over-bill.
//! Declared in `native_admission.rs` beside `PendingAdmission`, the rollback owner it drops.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_contract::caps::{CallId, OriginKind, ReasonCode};
use busbar_contract::measurement::{UnitCount, UNITS_REPORTED};
use busbar_contract::plane::codes::CANCEL_OK_PARTIAL;
use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;

use super::PendingAdmission;
use crate::cost::CostBasis;
use crate::governance::batch::seam::{self, Built, TailEvent};
use crate::governance::batch::Segment;
use crate::governance::GovState;
use crate::plane_driver::{CancelBill, EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitMoney};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

const NOW: u64 = 1_700_000_000;
const INPUT: u32 = 0;

#[derive(Default)]
struct Posted(AtomicU64);

impl EndPost for Posted {
    fn checkpoint_facts(&self, _key: UnitKey, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(b"{}");
        true
    }
    fn post(&self, _: &UnitCtx, _: Ended) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Rig {
    gov: Arc<GovState>,
    money: PlaneMoney,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
    unit: UnitMoney,
}

/// A flat fee of 5 on a key with a rate card for lane "m"; nothing opened yet.
async fn rig() -> Rig {
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
    let rate = || {
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ])
    };
    let card = BTreeMap::from([("m".to_string(), rate())]);
    let cost = Arc::new(CostBasis::resolve_parts(Some(&card), 5, &BTreeMap::new()));
    let key = Arc::new(VirtualKey {
        id: "k-one-tail".into(),
        generation_hash: "h:k-one-tail".into(),
        name: "k-one-tail".into(),
        enabled: true,
        revision: 1,
        ..Default::default()
    });
    let unit = UnitMoney {
        key: key.clone(),
        cost: cost.clone(),
        member_set: Default::default(),
        lane: "m".into(),
        classes: Arc::from(vec![
            "input".to_string(),
            "output".to_string(),
            busbar_contract::plane::PER_REQUEST.to_string(),
        ]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    };
    Rig {
        gov,
        money,
        cost,
        key,
        unit,
    }
}

fn ctx(key: u64) -> UnitCtx {
    UnitCtx {
        call: CallId::UNBOUND,
        key: UnitKey::new(key),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn reported(amount: u64) -> [UnitCount; 1] {
    [UnitCount {
        class: INPUT,
        source: UNITS_REPORTED,
        amount,
    }]
}

fn bill(amount: u64) -> CancelBill {
    CancelBill {
        cause: ReasonCode::ClientGone,
        disposition: CANCEL_OK_PARTIAL,
        far_end_answered: true,
        streamed: true,
        billed: vec![(INPUT, amount.into())],
        unread: None,
    }
}

/// Unit 1 opened on a real admission of the rig's key (the open owns the only grant reference).
fn admit(r: &Rig) {
    let grant = r
        .gov
        .try_admit(&r.cost, &r.key, "", NOW)
        .expect("admitted, the fee charged in memory");
    r.money
        .open_admitted(UnitKey::new(1), r.unit.clone(), Arc::new(grant));
}

/// The sum over `built` of the key's request (`fee` false) or flat fee (`fee` true) cells.
fn sum(built: &[Built], id: &str, fee: bool) -> i128 {
    built
        .iter()
        .filter_map(|built| built.tail.as_ref().ok())
        .flat_map(|tail| tail.cells())
        .filter(|(cell, _)| cell.bucket == id)
        .filter(|(cell, _)| match &cell.segment {
            Segment::Requests => !fee,
            Segment::Fee { .. } => fee,
            Segment::Unit { .. } => false,
        })
        .map(|(_, delta)| *delta)
        .sum()
}

/// How many of `built` carry a request cell of the key: the tails the admission's charge rode.
fn carrying_the_charge(built: &[Built], id: &str) -> usize {
    built
        .iter()
        .filter(|built| {
            built.tail.as_ref().is_ok_and(|tail| {
                tail.cells()
                    .any(|(cell, _)| cell.bucket == id && cell.segment == Segment::Requests)
            })
        })
        .count()
}

/// BLOCKER (`PendingAdmission::drop`): an admission rolled back before its unit opened gives back
/// its fee and its request in the same step that ends it. Charge, refund and release are ONE
/// tail, which nets to nothing: NOTHING is handed (three tails could commit apart, and a crash
/// after the charge's alone would bill +1 request and +1 fee for a unit that never was).
#[tokio::test]
async fn a_rolled_back_admission_hands_no_tail() {
    let r = rig().await;
    let capture = seam::capture();
    let grant = r.gov.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let pending = PendingAdmission::new(r.gov.clone(), r.unit.clone(), grant);
    assert!(
        capture.take().is_empty(),
        "an admission builds nothing before its end"
    );
    drop(pending);
    let built = capture.take();
    assert!(
        built.is_empty(),
        "the rollback's charge and give-backs net in ONE tail: nothing handed: {built:?}"
    );
    drop(capture);
}

/// BLOCKER (`ReservationMoney` as the last holder): the owner ended refundable while a reservation
/// still participated; the reservation is then dropped with no unit end open, holding the
/// admission's last grant reference. Its charge and the fee refund it settles leave in ONE tail
/// (request +1 kept, fee netted to 0), never a charge tail and a refund tail.
#[tokio::test]
async fn a_reservation_dropped_as_the_last_holder_hands_one_tail() {
    let r = rig().await;
    let capture = seam::capture();
    admit(&r);
    let reservation = r
        .money
        .reserve_admission(UnitKey::new(1), &r.key)
        .expect("a reservation of the live admission");
    r.money.settle_end(UnitKey::new(1), 503);
    let owner = capture.take();
    assert_eq!(
        carrying_the_charge(&owner, &r.key.id),
        0,
        "the reservation still participates: the charge waits for the last participant: {owner:?}"
    );
    drop(reservation);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the admission: {built:?}");
    assert_eq!(built[0].event, TailEvent::Alone, "{built:?}");
    assert_eq!(
        sum(&built, &r.key.id, false),
        1,
        "the request charged once: {built:?}"
    );
    assert_eq!(
        sum(&built, &r.key.id, true),
        0,
        "the fee charged and refunded in the same tail: {built:?}"
    );
    drop(capture);
}

/// BLOCKER (a child as the last participant outside a unit end): the owner ended refundable, its
/// child is still open when the money table goes (no unit end open). The child's end settles the
/// admission: its charge, and any give-back, leave in ONE tail. An activated child that never
/// reached an end incurred its parent's fee (`install_child_with` marks it so once activation
/// succeeds; no refund is invented for it, as
/// `abandoned_child_closes_fee_participation_once_without_inventing_a_refund` pins): the request
/// and the fee stand, in that one tail.
#[tokio::test]
async fn a_child_ending_last_outside_a_unit_end_hands_one_tail() {
    let r = rig().await;
    let capture = seam::capture();
    admit(&r);
    let parent = r
        .money
        .parent_money(UnitKey::new(1), &r.key)
        .expect("live admitted parent");
    r.money
        .open_child(
            &parent,
            UnitKey::new(2),
            "m".into(),
            r.unit.classes.clone(),
            FeeRefund::CallerStatus,
        )
        .expect("the child shares the admission");
    drop(parent);
    r.money.settle_end(UnitKey::new(1), 503);
    let owner = capture.take();
    assert_eq!(carrying_the_charge(&owner, &r.key.id), 0, "{owner:?}");
    let id = r.key.id.clone();
    // The money table goes with the child still open: its participation ends outside any unit end.
    drop(r);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the admission: {built:?}");
    assert_eq!(built[0].event, TailEvent::Alone, "{built:?}");
    assert_eq!(
        sum(&built, &id, false),
        1,
        "the request charged once: {built:?}"
    );
    assert_eq!(
        sum(&built, &id, true),
        1,
        "the activated child incurred the fee: charged once, never refunded: {built:?}"
    );
    drop(capture);
}

/// CHANGE 2: the plane driver's future dropped mid-flight (the teller's `Abandoned` guard calls
/// `abandoned`; the cancel bill arrives before or after it, and either may repeat) bills the
/// admission ONCE: request +1 and fee +1 over every tail, in exactly one tail, a unit end's, and
/// nothing more when every other holder goes.
#[tokio::test]
async fn the_plane_driver_s_future_dropped_mid_flight_bills_once() {
    for abandon_first in [true, false] {
        let r = rig().await;
        let capture = seam::capture();
        admit(&r);
        assert!(capture.take().is_empty(), "nothing at admission");
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(30)),
            crate::plane_driver::Checkpoint::Continue
        );
        if abandon_first {
            r.money.abandoned(&ctx(1), Ended::AlreadySettled);
            r.money.cancelled(&ctx(1), &bill(25));
        } else {
            r.money.cancelled(&ctx(1), &bill(25));
            r.money.abandoned(&ctx(1), Ended::AlreadySettled);
        }
        // Repeated ends move nothing more.
        r.money.abandoned(&ctx(1), Ended::AlreadySettled);
        r.money.cancelled(&ctx(1), &bill(25));
        assert_eq!(r.money.open_units(), 0, "abandon_first {abandon_first}");
        let id = r.key.id.clone();
        drop(r);
        let built = capture.take();
        drop(capture);
        assert!(
            built
                .iter()
                .all(|built| built.event == TailEvent::UnitEnd { unit: 1 }),
            "abandon_first {abandon_first}: every tail is the unit's end, none alone: {built:?}"
        );
        assert_eq!(
            carrying_the_charge(&built, &id),
            1,
            "abandon_first {abandon_first}: the charge rides one tail: {built:?}"
        );
        assert_eq!(
            sum(&built, &id, false),
            1,
            "abandon_first {abandon_first}: the request billed once: {built:?}"
        );
        assert_eq!(
            sum(&built, &id, true),
            1,
            "abandon_first {abandon_first}: the fee billed once: {built:?}"
        );
    }
}

/// FREEZE ITEM N1 (designer review burst 19:40): the admission's LAST fee participant carries its
/// grant itself, so it never outlives every grant holder. Here the reservation's own grant
/// reference (its sibling field, the only other holder once the owner ended) is dropped first,
/// while the reservation's participation still lives: nothing may leave then (the grant's drop
/// would hand the charge alone), and the participation's end hands the charge and the refund it
/// settles in ONE tail (request +1 kept, fee netted to 0), never the SW-NET shape of a charge tail
/// followed by a refund tail.
#[tokio::test]
async fn the_last_participant_carries_the_charge_past_every_other_grant_holder() {
    let r = rig().await;
    let capture = seam::capture();
    admit(&r);
    let reservation = r
        .money
        .reserve_admission(UnitKey::new(1), &r.key)
        .expect("a reservation of the live admission");
    r.money.settle_end(UnitKey::new(1), 503);
    let owner = capture.take();
    assert_eq!(
        carrying_the_charge(&owner, &r.key.id),
        0,
        "the reservation still participates: the charge waits for the last participant: {owner:?}"
    );
    let crate::plane_driver::money::ReservationMoney { fee, grant, .. } = reservation;
    // Every grant holder outside the participation goes first.
    drop(grant);
    let early = capture.take();
    assert!(
        early.is_empty(),
        "a participant still lives: nothing leaves before it ends: {early:?}"
    );
    drop(fee);
    let built = capture.take();
    assert_eq!(built.len(), 1, "ONE tail for the admission: {built:?}");
    assert_eq!(built[0].event, TailEvent::Alone, "{built:?}");
    assert_eq!(
        sum(&built, &r.key.id, false),
        1,
        "the request charged once: {built:?}"
    );
    assert_eq!(
        sum(&built, &r.key.id, true),
        0,
        "the fee charged and refunded in the same tail: {built:?}"
    );
    drop(capture);
}
