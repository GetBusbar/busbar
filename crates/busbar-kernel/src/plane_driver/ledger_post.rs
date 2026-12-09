// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's side of the generic ledger (SDK rc.2 money ruling): every kind's LEDGER rows, posted once.
//!
//! The loader keeps each row a non-plane plugin states on the request its call was made for
//! (`busbar_ports::ledger`): the latest total per (request, kind/instance, thing). Here:
//! - [`post_unit`]: when a plane unit settles, its request's kept rows are posted onto the unit's own account
//!   (its key, its budget chain, its member set, its arrival and rate era), each stater under its subject lane
//!   `kind/instance` (`measurement_lane`), the lane the rate card prices it on.
//! - [`KernelLedgerSink`]: every row is audit-recorded as core's ledger channel delivers it, in the order it was
//!   stated; a row no open request holds (a call made for no request: the store backend, a transport connection,
//!   an export delivery, a boot check) and the rows of a request that ended without a billable unit are posted to
//!   the stating plugin's system identity, with no budget target (recorded and metered, never charged to a
//!   principal).
//!
//! Every count is posted, priced or not. An unpriced thing (its subject lane has no price for it at the posting's
//! rate era) is recorded like any other (its counts land on the account, can be limited by count and are metered)
//! and prices at nothing on read: never billed, never a refusal. It is logged, once per (subject, thing) per
//! process, and counted.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock, PoisonError, Weak};

use busbar_contract::Count;
use busbar_kernel_ledger::cost::{measurement_lane, ClassPrice, RateCard, RawRateEra};
use busbar_ports::ledger::{LedgerKey, LedgerSink, Stater};

use super::money::UnitMoney;
use super::AuditSink as _;
use crate::governance::GovState;

/// The counter an unpriced ledger row is counted in, by kind.
const UNPRICED_TOTAL: &str = "busbar_plugin_ledger_unpriced_total";
/// The counter a ledger row stated for no open request is counted in, by kind.
const UNATTRIBUTED_TOTAL: &str = "busbar_plugin_ledger_unattributed_total";

/// The subject lane a stater's things are priced, ledgered and metered under: `kind/instance`.
#[must_use]
pub fn lane_of(stater: &Stater) -> String {
    measurement_lane(stater.kind.word(), &stater.instance)
}

/// Whether `rates` prices `thing` on `lane` (a price of 0 is a price: the thing is free).
fn prices(rates: &RateCard, lane: &str, thing: &str) -> bool {
    matches!(
        rates.lane_pricing(lane).class_price(thing),
        ClassPrice::Nanos(_)
    )
}

/// Whether `thing` is priced on `lane` at `era`, read where every posting is priced: the dated rate history
/// (config apply and signed amendments), else, with no history, the generation's own rate card.
fn priced(
    fallback: Option<&RateCard>,
    lane: &str,
    thing: &str,
    era: RawRateEra,
    at_s: u64,
) -> bool {
    match crate::rate_apply::dated_history() {
        Some(history) => history
            .current()
            .rate_card_for_raw_era(era, at_s.saturating_mul(1000))
            .is_some_and(|(_, rates)| prices(rates, lane, thing)),
        None => fallback.is_some_and(|rates| prices(rates, lane, thing)),
    }
}

/// One stater's kept totals as the counts a posting takes: every thing at its latest total (micros), priced or
/// not; each unpriced one is also logged once and counted (it is recorded, never billed).
fn posted_counts<'r>(
    stater: &Stater,
    lane: &str,
    rows: impl IntoIterator<Item = (&'r str, u64)>,
    fallback: Option<&RateCard>,
    era: RawRateEra,
    at_s: u64,
) -> BTreeMap<String, Count> {
    let mut counts = BTreeMap::new();
    for (thing, total) in rows {
        if !priced(fallback, lane, thing, era, at_s) {
            unpriced(stater, thing);
        }
        counts.insert(String::from(thing), Count::from_micros(i128::from(total)));
    }
    counts
}

/// An unpriced thing: posted, never billed. Logged once per (subject, thing) per process, counted every time.
#[cold]
fn unpriced(stater: &Stater, thing: &str) {
    // The (subject, thing) pairs already logged, by stater (its subject `kind/instance`): looked up by the
    // borrowed thing, copied in only on first sight.
    static SEEN: OnceLock<Mutex<foldhash::HashMap<Stater, foldhash::HashSet<Box<str>>>>> =
        OnceLock::new();
    metrics::counter!(UNPRICED_TOTAL, "kind" => stater.kind.word()).increment(1);
    let first = {
        let mut seen = SEEN
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match seen.get_mut(stater) {
            Some(things) if things.contains(thing) => false,
            Some(things) => things.insert(Box::<str>::from(thing)),
            None => {
                let mut things = foldhash::HashSet::default();
                things.insert(Box::<str>::from(thing));
                seen.insert(stater.clone(), things);
                true
            }
        }
    };
    if first {
        tracing::warn!(
            subject = %format_args!("{}/{}", stater.kind.word(), stater.instance),
            thing,
            "a plugin ledger thing has no price on its subject: its counts are posted and audited, never billed"
        );
    }
}

/// Post a settling plane unit's request rows onto the unit's own account: each stater under its subject lane,
/// over the budget chain and rate era its admission carried, at its arrival window. Posted once: the rows are
/// taken from the request's ledger here.
pub(crate) fn post_unit(
    gov: &GovState,
    m: &UnitMoney,
    rows: BTreeMap<Stater, BTreeMap<String, u64>>,
) {
    let era = m.charge.raw_era();
    for (stater, things) in rows {
        let lane = lane_of(&stater);
        let counts = posted_counts(
            &stater,
            &lane,
            things.iter().map(|(thing, total)| (thing.as_str(), *total)),
            Some(m.cost.rate_card()),
            era,
            m.arrived,
        );
        if counts.is_empty() {
            continue;
        }
        if let Err(error) = gov.record_counts_served_on(
            &m.cost,
            &m.key,
            m.charge.chain(),
            &m.member_set,
            &lane,
            None,
            &counts,
            m.arrived,
            era,
        ) {
            tracing::error!(
                %error,
                subject = %format_args!("{}/{}", stater.kind.word(), stater.instance),
                "a plugin's ledger rows were refused at posting (not billed)"
            );
        }
    }
}

/// Post one stater's rows with no request account: to the plugin's system identity, no budget target, at the
/// current rate era (recorded and metered, never charged to a principal).
fn post_system<'r>(
    gov: &GovState,
    stater: &Stater,
    rows: impl IntoIterator<Item = (&'r str, u64)>,
) {
    let now = crate::store::now();
    let era = crate::rate_apply::era_at(now.saturating_mul(1000));
    let lane = lane_of(stater);
    let units = posted_counts(stater, &lane, rows, None, era, now);
    if units.is_empty() {
        return;
    }
    let snapshot = crate::governance::selected::UnitCheckpoint {
        id: crate::door::op_id().0,
        revision: 0,
        unit: 0,
        principal: crate::host_measurement::system_identity(stater.kind.word(), &stater.instance),
        group: String::new(),
        arrived: now,
        budget_by_arrival_day: true,
        lane,
        provider: None,
        era_at: era.effective_from,
        era_entry: era.entry_id.map(|id| id.0),
        units,
        targets: Vec::new(),
        metered: false,
        ended: true,
        audit: None,
        measurement: None,
        unread: None,
    };
    if let Err(error) = gov.accrue_measured_terminal(&snapshot) {
        tracing::error!(
            %error,
            subject = %format_args!("{}/{}", stater.kind.word(), stater.instance),
            "a plugin's system ledger rows were refused at posting (not billed)"
        );
    }
}

/// Core's ledger sink: what core's ledger channel is drained into from the moment the governor is built.
pub struct KernelLedgerSink {
    gov: Weak<GovState>,
}

impl KernelLedgerSink {
    #[must_use]
    pub fn new(gov: Weak<GovState>) -> Self {
        Self { gov }
    }
}

/// One `plugin_ledger` audit row for `stater` on request `key`: resource `request:<key> <kind>/<instance> <tail>`,
/// principal `plugin:<kind>/<instance>`. Both are written into one buffer sized for them.
fn record_row(
    key: LedgerKey,
    stater: &Stater,
    outcome: &'static str,
    tail_len: usize,
    tail: std::fmt::Arguments<'_>,
) {
    let kind = stater.kind.word();
    let subject_len = kind.len() + 1 + stater.instance.len();
    // "request:" + key (at most 20 digits) + " " + subject + " " + tail, then "plugin:" + subject.
    let mut text = String::with_capacity(8 + 20 + 2 + tail_len + 7 + 2 * subject_len);
    // Writing into a String cannot fail.
    let _ = write!(text, "request:{} ", key.get());
    text.push_str(kind);
    text.push('/');
    text.push_str(&stater.instance);
    text.push(' ');
    let _ = text.write_fmt(tail);
    let resource_end = text.len();
    text.push_str("plugin:");
    text.push_str(kind);
    text.push('/');
    text.push_str(&stater.instance);
    let (resource, principal) = text.split_at(resource_end);
    super::CoreAudit.record("plugin_ledger", resource, outcome, principal);
}

impl LedgerSink for KernelLedgerSink {
    fn audited(&self, key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64) {
        // "=" + total (at most 20 digits).
        record_row(
            key,
            stater,
            "applied",
            thing.len() + 21,
            format_args!("{thing}={total_micros}"),
        );
    }

    fn unread(&self, key: LedgerKey, stater: &Stater, reason: u8) {
        // "unread:" + reason (at most 3 digits).
        record_row(key, stater, "degraded", 10, format_args!("unread:{reason}"));
    }

    fn unattributed(&self, _key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64) {
        metrics::counter!(UNATTRIBUTED_TOTAL, "kind" => stater.kind.word()).increment(1);
        if let Some(gov) = self.gov.upgrade() {
            post_system(&gov, stater, std::iter::once((thing, total_micros)));
        }
    }

    fn unposted(&self, _key: LedgerKey, rows: BTreeMap<Stater, BTreeMap<String, u64>>) {
        if let Some(gov) = self.gov.upgrade() {
            for (stater, things) in &rows {
                post_system(
                    &gov,
                    stater,
                    things.iter().map(|(thing, total)| (thing.as_str(), *total)),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::types::KindCode;

    /// A stater's subject lane is the measurement lane `kind/instance` (the rate card's key for it).
    #[test]
    fn a_stater_is_priced_on_its_subject_lane() {
        let stater = Stater {
            kind: KindCode::Auth,
            instance: "corp-ldap".into(),
        };
        assert_eq!(lane_of(&stater), measurement_lane("auth", "corp-ldap"));
    }
}
