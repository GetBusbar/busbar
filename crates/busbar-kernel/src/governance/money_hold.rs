// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money hold of a spend budget: admission holds the operator's estimate of the unit of work,
//! priced at the member core routed to, in every money-capped window the unit charges.
//!
//! The hold rides the admission's one hold on capped windows (`unit_window`), beside the holds of its
//! budgets of a unit, under the same lock rule: its cell is (the bucket's stored name, the window,
//! [`MONEY_LEG`]) and its counts are minor units. The settled part of a leg is the window's derived
//! spend, read under the bucket's shard guard, plus the admission's own fee when it is not yet
//! charged. A hold that does not fit is the budget's own refusal, so exhaustion follows the budget's
//! `on_exhaust` (refuse, or name its `downgrade_to`) exactly as a dry budget does.
//!
//! A member whose usage cannot be priced (its plane has no rate card, or the rate card names no entry for it,
//! or no price for a thing the operator estimates) has no hold: a principal with a spend budget is
//! refused it (`unpriced_class`), never held or billed at nothing.

use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::{ClassPrice, Money, NANOS_PER_CENT};

use super::{bucket_refusal, shared_name, LegNames, LegScratch};
use crate::governance::unit_window::{CellKey, Leg, UnitWindows};
use crate::governance::{AdmitGrant, BudgetCell, LimitBlocked};

/// Where admission prices a unit of work's money hold.
#[derive(Clone, Copy, Debug, Default)]
pub enum HoldAt<'a> {
    /// No member is known and none is to be: nothing is held for money.
    #[default]
    Nowhere,
    /// The member core routed to, by its pricing lane.
    Member(&'a str),
    /// The member is not known at admission (its upstream picks after the call): the dearest price
    /// among the walk's candidates, by their pricing lanes.
    Dearest(&'a [Arc<str>]),
}

/// The unit name of a money leg in the hold table. The control character keeps it apart from every
/// unit name the registry can state.
pub(super) const MONEY_LEG: &str = "\u{1e}money";

/// The metric word of the refusal of usage that cannot be priced, for a principal with a spend
/// budget.
pub(crate) const UNPRICED_CLASS: &str = "unpriced_class";

fn money_unit() -> Arc<str> {
    static UNIT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(MONEY_LEG));
    Arc::clone(&UNIT)
}

/// The money a unit of work's estimates hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HeldMoney {
    /// No member to price at: nothing is held.
    Nothing,
    /// This many minor units, rounded up.
    Minor(i64),
    /// The member's usage cannot be priced.
    Unpriced,
}

/// The money `estimates` hold priced at `hold`.
pub(super) fn held_money(
    cost: &crate::cost::CostBasis,
    hold: HoldAt<'_>,
    estimates: &[(&str, Count)],
) -> HeldMoney {
    match hold {
        HoldAt::Nowhere => HeldMoney::Nothing,
        HoldAt::Member(lane) => lane_money(cost, lane, estimates),
        HoldAt::Dearest(lanes) => {
            let mut dearest = HeldMoney::Nothing;
            for lane in lanes {
                match lane_money(cost, lane, estimates) {
                    HeldMoney::Unpriced => return HeldMoney::Unpriced,
                    HeldMoney::Minor(minor) => {
                        if !matches!(dearest, HeldMoney::Minor(held) if held >= minor) {
                            dearest = HeldMoney::Minor(minor);
                        }
                    }
                    HeldMoney::Nothing => {}
                }
            }
            dearest
        }
    }
}

/// The money `estimates` cost on `lane` at the rate card in force, rounded up to a minor unit.
fn lane_money(cost: &crate::cost::CostBasis, lane: &str, estimates: &[(&str, Count)]) -> HeldMoney {
    let pricing = cost.rate_card().lane_pricing(lane);
    if !pricing.lane_named() || !pricing.rate_card.pricing_enabled() {
        return HeldMoney::Unpriced;
    }
    let mut nanos: u128 = 0;
    for &(class, count) in estimates {
        let micros = u128::try_from(count.micros()).unwrap_or(0);
        let rate = match pricing.class_price(class) {
            ClassPrice::Nanos(rate) => u128::from(rate),
            ClassPrice::FeeMinor(minor) => u128::try_from(minor)
                .unwrap_or(0)
                .saturating_mul(NANOS_PER_CENT),
            ClassPrice::Unpriced => return HeldMoney::Unpriced,
        };
        nanos = nanos.saturating_add(micros.saturating_mul(rate).div_ceil(1_000_000));
    }
    HeldMoney::Minor(i64::try_from(nanos.div_ceil(NANOS_PER_CENT)).unwrap_or(i64::MAX))
}

/// The bucket's stored name as the hold table keys it.
fn bucket_name(bucket: &crate::cost::ChainBucket<'_>) -> Arc<str> {
    match bucket.bucket_text {
        Some(name) => shared_name(name),
        None => crate::cold::governance::state::state_shared_name(bucket.bucket_id),
    }
}

/// `minor` units as a hold-table count. A negative amount counts nothing.
fn minor_count(minor: i64) -> Count {
    Count::from_integer(i128::from(minor.max(0))).unwrap_or(Count::MAX)
}

/// The window `cell` counts: the bucket's window at `window`, or the newer one a later clock already
/// rolled the cell to.
fn counted_window(cell: Option<&BudgetCell>, window: u64) -> (Option<&BudgetCell>, u64) {
    let live = cell.filter(|cell| cell.window_start >= window);
    (live, live.map_or(window, |cell| cell.window_start))
}

/// The money every live admission holds on `bucket`'s spend budget in `window`, in minor units; 0 for
/// a bucket with no spend budget. The caller holds the bucket's shard guard and read `cell` under it.
pub(super) fn money_reserved(
    windows: &UnitWindows,
    bucket: &crate::cost::ChainBucket<'_>,
    cell: Option<&BudgetCell>,
    window: u64,
) -> i64 {
    if bucket.budget_cap.is_none() {
        return 0;
    }
    let (_, window) = counted_window(cell, window);
    held_minor(windows.reserved(&CellKey {
        bucket: bucket_name(bucket),
        window,
        unit: money_unit(),
    }))
}

/// The money live admissions hold on the spend budget of the bucket stored as `bucket`, in the
/// window starting `window`.
#[cfg(test)]
pub(super) fn reserved_minor(windows: &UnitWindows, bucket: &str, window: u64) -> i64 {
    held_minor(windows.reserved(&CellKey {
        bucket: Arc::from(bucket),
        window,
        unit: money_unit(),
    }))
}

fn held_minor(held: Count) -> i64 {
    i64::try_from(held.micros().div_euclid(1_000_000)).unwrap_or(i64::MAX)
}

/// The money leg of `bucket`'s spend budget for a hold of `minor`: none for a bucket with no spend
/// budget or a hold of nothing. `fee` is the admission's own fee when the cell does not carry it yet.
/// A spend that cannot be derived reads as the cap, so the leg never fits (admission's own rule
/// refuses such a bucket first).
pub(super) fn money_leg(
    bucket: &crate::cost::ChainBucket<'_>,
    at: usize,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
    fee: i64,
    minor: i64,
    legs: &mut LegScratch,
    names: &mut LegNames,
) {
    let Some(cap) = bucket.budget_cap else {
        return;
    };
    if minor <= 0 {
        return;
    }
    let (live, window) = counted_window(cell, window);
    let spent = live
        .map_or(Ok(0), |cell| {
            cell.spend(cost, true).and_then(Money::minor_i64)
        })
        .unwrap_or(cap);
    legs.push(Leg {
        cell: CellKey {
            bucket: bucket_name(bucket),
            window,
            unit: money_unit(),
        },
        cap: minor_count(cap),
        settled: minor_count(spent.saturating_add(fee)),
        estimate: minor_count(minor),
    });
    names.push((at, MONEY_LEG));
}

/// The refusal of a hold that does not fit `bucket`'s spend budget: exactly the refusal of that
/// budget dry (metric `budget`, its `downgrade_to`, the wait to the window's end).
pub(super) fn money_refusal(bucket: &crate::cost::ChainBucket<'_>, now: u64) -> LimitBlocked {
    bucket_refusal(
        bucket,
        "budget",
        None,
        bucket.downgrade_text,
        crate::governance::window_end(bucket.window, now).map(|end| end.saturating_sub(now).max(1)),
    )
}

/// The refusal of usage that cannot be priced for a principal whose chain carries `bucket`'s spend
/// budget. Nothing downgrades it and no wait clears it.
pub(super) fn unpriced_refusal(bucket: &crate::cost::ChainBucket<'_>) -> LimitBlocked {
    bucket_refusal(bucket, UNPRICED_CLASS, None, None, None)
}

impl AdmitGrant {
    /// Whether the admission's hold was priced at a member (or the dearest candidate), so each
    /// member its walk takes re-holds at that member's price. An admission held at no member keeps
    /// what it holds.
    pub(crate) fn follows_member(&self) -> bool {
        self.follows_member.load(Ordering::Acquire)
    }

    pub(super) fn hold_at(&self, hold: HoldAt<'_>) {
        self.follows_member
            .store(!matches!(hold, HoldAt::Nowhere), Ordering::Release);
    }
}
