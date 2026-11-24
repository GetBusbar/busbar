// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 SW-A1: THE COLD-PATH NATIVE ORDINARY TERMINAL (`PlaneMoney::drive_ordinary_terminal_cold`,
//! dark until the flip, which calls it in place of `drive_ordinary_terminal`). For every terminal
//! disposition the same scripted unit is driven twice over its own fresh GovState: once through
//! today's custody transfer (`finish_ordinary_checkpoint`), once through the cold terminal, with
//! the dark seam's capture on. The cold terminal emits EXACTLY ONE tail, the unit end's, and it
//! moves exactly what today's checkpoint commits: the same budget cells today's transfer applies
//! (its counts, the released request, the refunded fee) and the same metering rows today's signed
//! terminal checkpoint carries into custody. The cold transfer puts nothing into custody, and its
//! receipt is the batch's commit (M10-SW-Q1 option 1), never the transfer itself.

use super::*;
use crate::governance::batch::seam::{self, Built, TailEvent};
use crate::governance::batch::{CellKey, MeterDelta, MoneyTail};
use crate::governance::recovery::RecoveryKind;
use crate::governance::MeterIdentity;
use crate::plane_driver::MoneySeam;
use busbar_contract::caps::ReasonCode;
use busbar_contract::count::Count;
use busbar_contract::measurement::{UnitCount, UNITS_REPORTED_MICROS};
use std::collections::BTreeMap;

/// Which terminal drives the unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drive {
    /// Today's custody transfer (`drive_ordinary_terminal`).
    Today,
    /// The cold-path terminal (`drive_ordinary_terminal_cold`).
    Cold,
}

/// One terminal disposition of a native ordinary unit.
#[derive(Clone, Copy, Debug)]
struct Disposition {
    name: &'static str,
    end: crate::plane_driver::UnitEnd,
    /// Its far end was dialled before the end.
    dialled: bool,
    /// It reported usage (1.5 widgets and one micro-gadget) before the end.
    report: bool,
    /// Its usage could not be read (fee + zero, marked).
    unread: bool,
}

fn disposition(
    name: &'static str,
    caller_status: u32,
    cut: bool,
    refused_unspent: bool,
) -> Disposition {
    Disposition {
        name,
        end: crate::plane_driver::UnitEnd {
            caller_status,
            cut,
            refused_unspent,
        },
        dialled: false,
        report: false,
        unread: false,
    }
}

fn dispositions() -> Vec<Disposition> {
    vec![
        Disposition {
            report: true,
            dialled: true,
            ..disposition("answered 2xx with usage", 200, false, false)
        },
        Disposition {
            dialled: true,
            ..disposition("answered 2xx with nothing reported", 200, false, false)
        },
        Disposition {
            dialled: true,
            ..disposition("dialled and answered 502: fee refunded", 502, false, false)
        },
        Disposition {
            report: true,
            dialled: true,
            ..disposition("usage reported, then answered 502", 502, false, false)
        },
        disposition(
            "refused unspent before dialling: request released",
            502,
            false,
            true,
        ),
        Disposition {
            dialled: true,
            ..disposition(
                "refused unspent after dialling: request kept",
                502,
                false,
                true,
            )
        },
        Disposition {
            report: true,
            dialled: true,
            ..disposition("cut mid-answer after usage", 200, true, false)
        },
        Disposition {
            unread: true,
            dialled: true,
            ..disposition("usage unreadable: fee and zero, marked", 502, false, false)
        },
    ]
}

fn micros(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED_MICROS,
        amount,
    }
}

/// [`ordinary_rig`] whose admission names two usage classes, so a report bills.
async fn classed_rig(unit: u64) -> OrdinaryRig {
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn checkpoint_facts(
            &self,
            _key: busbar_contract::caps::UnitKey,
            out: &mut Vec<u8>,
        ) -> bool {
            out.extend_from_slice(b"{}");
            true
        }
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &Default::default()));
    let key = Arc::new(VirtualKey {
        id: "ordinary-cold".into(),
        enabled: true,
        allowed_scopes: Some(vec![server_every()]),
        ..Default::default()
    });
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(table(&[definition("command", true)]))
        .unwrap();
    let (ctx, owner) = context_with_key(unit, key);
    let receipt = RequestAllocation::new(ctx.clone(), cost, 100)
        .unwrap()
        .registration(&routes, None, "command")
        .unwrap();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    gov.attach_recovery_sink(Arc::new(KeptRecovery::default()))
        .await
        .unwrap();
    let fixture = crate::governance::unit_checkpoint_store::fixture::fixture().await;
    gov.attach_unit_checkpoint_sink(fixture.sink).await.unwrap();
    let sink = fixture.audit;
    assert!(gov.unit_checkpoints_enabled());
    let money = Arc::new(PlaneMoney::new(gov.clone(), Arc::new(Posted)));
    let process = crate::limits::process_admission::ProcessAdmission::new(0);
    let lease = process
        .try_enter(crate::limits::process_admission::AdmissionClass::Data)
        .unwrap();
    let slot = crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot::reserve(
        &ctx,
        &lease.storage(),
    )
    .unwrap();
    let admitted = money
        .admit_existing_ordinary(
            receipt.begin().unwrap(),
            &slot,
            Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    OrdinaryRig {
        money,
        gov,
        sink,
        admitted,
        slot,
        _invocation: (ctx, owner),
        _lease: lease,
    }
}

/// Drive `d` on a fresh rig through `drive`; the tails the seam built during the transfer.
async fn driven(unit: u64, d: Disposition, drive: Drive) -> (OrdinaryRig, Vec<Built>) {
    let rig = classed_rig(unit).await;
    let ctx = unit_ctx(&rig);
    if d.report {
        let _ = rig
            .money
            .checkpoint(&ctx, &[micros(0, 1_500_000), micros(1, 1)]);
    }
    if d.dialled {
        rig.money.dialled(&ctx);
    }
    if d.unread {
        assert!(rig.money.unread(&ctx, ReasonCode::Unpriced), "{}", d.name);
    }
    rig.slot.request_terminal(&rig.admitted, d.end).unwrap();
    let capture = seam::capture();
    let moved = match drive {
        Drive::Today => rig.money.drive_ordinary_terminal(&rig.slot),
        Drive::Cold => rig.money.drive_ordinary_terminal_cold(&rig.slot),
    };
    assert!(
        matches!(moved, Ok(true)),
        "{}: {drive:?} transferred: {moved:?}",
        d.name
    );
    let built = capture.take();
    drop(capture);
    (rig, built)
}

fn cells(tail: &MoneyTail) -> BTreeMap<CellKey, i128> {
    tail.cells().map(|(key, n)| (key.clone(), *n)).collect()
}

fn meters(tail: &MoneyTail) -> BTreeMap<MeterIdentity, MeterDelta> {
    tail.meters()
        .map(|(identity, delta)| (identity.clone(), delta.clone()))
        .collect()
}

/// The cells of every tail `built` holds, summed (each must have been built).
fn summed_cells(built: &[Built], name: &str) -> BTreeMap<CellKey, i128> {
    let mut out: BTreeMap<CellKey, i128> = BTreeMap::new();
    for one in built {
        let tail = one
            .tail
            .as_ref()
            .unwrap_or_else(|error| panic!("{name}: today's tail refused: {error}"));
        for (key, n) in tail.cells() {
            *out.entry(key.clone()).or_default() += *n;
        }
    }
    out.retain(|_, n| *n != 0);
    out
}

/// The metering rows today's signed terminal checkpoint carries into custody, as tail rows.
async fn committed_meters(rig: &OrdinaryRig, name: &str) -> BTreeMap<MeterIdentity, MeterDelta> {
    rig.gov.flush_unit_checkpoints().await.unwrap();
    let snapshot = rig
        .sink
        .attempted
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|snapshot| snapshot.ended)
        .cloned()
        .unwrap_or_else(|| panic!("{name}: today's terminal checkpoint was never signed"));
    let mut out: BTreeMap<MeterIdentity, MeterDelta> = BTreeMap::new();
    for event in rig.gov.unit_terminal_events(&snapshot).unwrap() {
        if event.kind != RecoveryKind::Metering {
            continue;
        }
        for row in GovState::legacy_metering_values(&event).unwrap() {
            let identity = MeterIdentity {
                common: (
                    row.key_id.clone(),
                    row.bucket,
                    row.lane.clone(),
                    row.provider.clone(),
                    row.priced_from_ms,
                    row.key_group_at_use.clone(),
                    row.pricing_version.clone(),
                ),
                role: row.pricing.as_ref().map(|pricing| pricing.identity()),
            };
            let held = out.entry(identity).or_default();
            held.requests += row.requests;
            for (class, stored) in &row.usage_units {
                let n = Count::from_stored(*stored, row.scale).unwrap();
                let sum = held.usage_units.entry(class.clone()).or_insert(Count::ZERO);
                *sum = sum.checked_add(n).unwrap();
            }
        }
    }
    for held in out.values_mut() {
        held.usage_units.retain(|_, n| !n.is_zero());
    }
    out.retain(|_, held| !held.is_zero());
    out
}

#[tokio::test]
async fn the_cold_ordinary_terminal_emits_one_tail_equal_to_what_today_s_checkpoint_commits() {
    for (at, d) in dispositions().into_iter().enumerate() {
        let unit = 300 + u64::try_from(at).unwrap();
        let (today, today_built) = driven(unit, d, Drive::Today).await;
        let (cold, cold_built) = driven(unit, d, Drive::Cold).await;

        // Exactly one tail: the unit end's.
        assert_eq!(cold_built.len(), 1, "{}: one tail: {cold_built:?}", d.name);
        let Built { event, tail } = cold_built.into_iter().next().unwrap();
        assert_eq!(event, TailEvent::UnitEnd { unit }, "{}", d.name);
        let tail = tail.unwrap_or_else(|error| panic!("{}: cold tail refused: {error}", d.name));

        // The cells: what today's transfer applied (counts, released request, refunded fee).
        assert_eq!(
            cells(&tail),
            summed_cells(&today_built, d.name),
            "{}: the cold tail's cells are today's",
            d.name
        );
        // THE SWITCH (designer SWA condition 1): the usage-unread mark rides the tail exactly as
        // today's checkpoint carries it (`UnitCheckpoint.unread`, set by `money.unread` above).
        assert_eq!(
            tail.unread(),
            d.unread.then_some(ReasonCode::Unpriced.as_str()),
            "{}: the cold tail carries today's usage-unread mark",
            d.name
        );
        // The metering rows: what today's signed terminal checkpoint commits.
        assert_eq!(
            meters(&tail),
            committed_meters(&today, d.name).await,
            "{}: the cold tail's meters are today's checkpoint's",
            d.name
        );

        // The Open left with the one transfer; a second drive transfers nothing more.
        assert_eq!(cold.money.open_units(), 0, "{}", d.name);
        let again = seam::capture();
        assert!(matches!(
            cold.money.drive_ordinary_terminal_cold(&cold.slot),
            Ok(true)
        ));
        assert!(
            again.take().is_empty(),
            "{}: a second cold drive built a tail",
            d.name
        );
        drop(again);

        // Nothing went into custody: no terminal checkpoint was signed for the cold unit.
        cold.gov.flush_unit_checkpoints().await.unwrap();
        assert!(
            !cold
                .sink
                .attempted
                .lock()
                .unwrap()
                .iter()
                .any(|snapshot| snapshot.ended),
            "{}: the cold transfer staged a terminal checkpoint",
            d.name
        );
    }
}

/// M10-SW-Q1 option 1: the cold receipt is the COMMIT of the batch holding the unit's tail. The
/// transfer alone confirms nothing; only the commit does, once; today's custody receipt is never
/// a cold commit.
#[tokio::test]
async fn the_cold_ordinary_receipt_is_the_batch_commit_not_the_transfer() {
    let d = disposition("answered 2xx", 200, false, false);
    let (cold, _) = driven(320, d, Drive::Cold).await;
    assert!(!cold.slot.tail_committed(), "the transfer is not a commit");
    assert!(
        !cold.slot.checkpoint_confirmed(&cold.money).unwrap(),
        "the cold transfer confirmed before its batch committed"
    );
    assert!(cold.slot.mark_tail_committed(), "a cold receipt to commit");
    assert!(cold.slot.tail_committed());
    assert!(cold.slot.checkpoint_confirmed(&cold.money).unwrap());

    let (today, _) = driven(321, d, Drive::Today).await;
    assert!(
        !today.slot.mark_tail_committed(),
        "a custody transfer has no cold receipt to commit"
    );
    assert!(!today.slot.tail_committed());
    assert!(
        !today.slot.checkpoint_confirmed(&today.money).unwrap(),
        "a cold commit stood in for today's custody acknowledgement"
    );

    // Before any transfer there is no receipt at all.
    let fresh = classed_rig(322).await;
    assert!(!fresh.slot.mark_tail_committed());
    assert!(!fresh.slot.tail_committed());
}

/// M10 net at end (designer rule; B2E `AdmitGrant::end_charge_in_tail`): the admission's fee is
/// reported by its last unit's end, inside that end, so on the cold path it nets into the unit's
/// ONE end tail: +1 on a 2xx, 0 once refunded. Nothing is built at admission, and nothing more when
/// every other holder of the grant (the slot's request, the money owner) goes: no Alone tail.
#[tokio::test]
async fn the_cold_terminal_nets_the_admission_fee_into_its_one_end_tail() {
    use crate::governance::batch::{fee_count, Segment};
    for (unit, status, fee) in [(330u64, 200u32, 1i128), (331, 502, 0)] {
        let capture = seam::capture();
        let rig = classed_rig(unit).await;
        assert!(
            capture.take().is_empty(),
            "{status}: an admission builds nothing before its end"
        );
        rig.money.dialled(&unit_ctx(&rig));
        rig.slot
            .request_terminal(&rig.admitted, ended(status))
            .unwrap();
        assert!(matches!(
            rig.money.drive_ordinary_terminal_cold(&rig.slot),
            Ok(true)
        ));
        // Every other holder of the admission's grant goes now.
        drop(rig);
        let built = capture.take();
        drop(capture);
        assert_eq!(built.len(), 1, "{status}: ONE tail, no Alone: {built:?}");
        let Built { event, tail } = built.into_iter().next().unwrap();
        assert_eq!(event, TailEvent::UnitEnd { unit }, "{status}");
        let tail = tail.unwrap_or_else(|error| panic!("{status}: tail refused: {error}"));
        let charged: Vec<(String, u64)> = tail
            .cells()
            .filter(|(key, _)| key.segment == Segment::Requests)
            .map(|(key, _)| (key.bucket.clone(), key.window))
            .collect();
        assert!(
            !charged.is_empty(),
            "{status}: the admission's request rides the end tail: {tail:?}"
        );
        for (bucket, window) in &charged {
            assert_eq!(
                fee_count(&tail, bucket, *window),
                fee,
                "{status}: the fee on {bucket}@{window}, netted at the end"
            );
        }
    }
}

/// THE SWITCH (designer SWA condition 2): after the request ends, the slot keeps its
/// AdmittedRequest / AdmitGrant and terminal reservation until the batch holding the unit's tail
/// commits, but none of them holds an admission place: the governed admission gate counts no
/// live admission while the tail waits (designer M10-SW-Q1 binding 2: a slow store must not
/// shrink serving capacity before the stall limit says so).
#[tokio::test]
async fn after_request_end_the_cold_slot_holds_no_admission_place_while_its_tail_waits() {
    for d in dispositions() {
        let (cold, _) = driven(340, d, Drive::Cold).await;
        assert!(
            !cold.slot.tail_committed(),
            "{}: the tail is not committed",
            d.name
        );
        assert_eq!(
            cold.gov.admissions().live(),
            0,
            "{}: the waiting slot holds a governed admission place",
            d.name
        );
        // The admission object itself is still alive here (the rig holds it, as the slot does).
        let _still_held = &cold.admitted;
    }
}
