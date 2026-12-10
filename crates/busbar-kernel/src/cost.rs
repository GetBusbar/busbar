// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{BTreeMap, HashMap};

use busbar_contract::kept::off_path::text;
use busbar_contract::kept::Text;
use busbar_contract::records::ScopeRef;

use crate::config::groups::LimitMetric;

pub use busbar_kernel_ledger::cost::{
    budget_remaining, measurement_lane, plane_fee_lane, price_era, price_ledger,
    split_measurement_lane, Author, EntryId, EntryKey, History, HistorySeq, HistoryView,
    LedgerEntry, MeteredRow, Money, MoneyError, PlaneFees, PriceEntryDraft, RateCard, RawRateEra,
    Tally, PER_SESSION, PLANE_LANE_SEP, STANDARD_TIER_BP,
};

pub const GROUP_BUCKET_PREFIX: &str = "group:";

pub(crate) fn group_bucket_id(name: &str, window: &str, scope: Option<&ScopeRef>) -> String {
    match scope {
        Some(scope) => format!(
            "{GROUP_BUCKET_PREFIX}{name}@{window}#{}:{}",
            scope.kind, scope.value
        ),
        None => format!("{GROUP_BUCKET_PREFIX}{name}@{window}"),
    }
}

fn unit_counts(
    units: &BTreeMap<String, u64>,
) -> impl Iterator<Item = (&str, busbar_kernel_ledger::cost::Count)> + '_ {
    units
        .iter()
        .map(|(class, n)| (class.as_str(), busbar_kernel_ledger::cost::whole(*n)))
}

/// One (group, window, member set?) ENFORCEMENT BUCKET, resolved from the group's windowed limits:
/// every limit of the group that shares this window AND member set scope enforces against this one
/// ledger cell. The windowed metrics are independent caps on the same cell's counters
/// (requests / each named unit's count / derived spend).
#[derive(Debug, Clone, Default)]
pub struct GroupBucket {
    /// The store/ledger bucket id: `group:<name>@<window>`, or `group:<name>@<window>#<member set>`
    /// for a member set-scoped bucket.
    pub bucket_id: String,
    /// The window word (`minute` | `hour` | `day` | `month` | `total`) - the `budget_window`
    /// period sentinel AND the metrics/error vocabulary.
    pub window: &'static str,
    /// Request-count cap per window (`{ requests: N, per: <window> }`), if any.
    pub requests_cap: Option<u64>,
    /// Every count cap this bucket enforces (`{ <unit>: N, per: <window> }`), keyed by the unit's
    /// name as the limit names it (minimum per name when several limits name it). Best-effort: a
    /// count lands post-response, so a cap blocks the NEXT request once crossed.
    pub unit_caps: smallvec::SmallVec<[(&'static str, u64); 2]>,
    /// Spend cap per window (`{ budget: N, per: <window> }`) in abstract cents, if any. Derived at
    /// check time from the cell's token ledger x the current rate card (+ the flat per-request
    /// fee x requests).
    pub budget_cap: Option<i64>,
    /// `Some(scope)` = this bucket accounts ONLY traffic dispatched through that scope (limits
    /// scoped to one member set by name); `None` = group-wide (every request through
    /// the group).
    pub scope: Option<ScopeRef>,
    /// Where BUDGET-exhausted traffic goes instead of a rejection (`on_exhaust: downgrade,
    /// downgrade_to: <member set>` on the governing budget limit). `None` = block (the default). When
    /// several budget limits merge into this bucket, the MOST RESTRICTIVE (minimum) cap's
    /// behavior governs - it is the one that actually blocks.
    pub downgrade_to: Option<ScopeRef>,
    /// `true` when the governing (minimum) budget limit of this bucket declared `on_exhaustion:
    /// finish`: a live session or stream unit it runs dry on finishes instead of being cut.
    pub budget_finish: bool,
    /// Every budget this bucket enforces on a unit of the one list (`{ budget: N, of: <unit>,
    /// per: <window> }`), one per unit name in the order first named: the minimum cap when several
    /// limits name the unit, with that governing limit's `downgrade_to` and `on_exhaustion`, as
    /// [`Self::budget_cap`] keeps them for money. Money is never here.
    pub unit_budgets: smallvec::SmallVec<[UnitBudget; 1]>,
    /// `bucket_id`, `scope`'s value and `downgrade_to`'s value as shared text, made once when the
    /// rates are resolved: a charge, a refusal or a unit's target names the bucket by sharing
    /// these, never by copying them.
    pub(crate) id_text: Text,
    pub(crate) scope_text: Option<Text>,
    pub(crate) downgrade_text: Option<Text>,
}

impl GroupBucket {
    /// The count cap this bucket enforces on the unit named `total`, if any.
    pub fn unit_cap(&self, total: &str) -> Option<u64> {
        unit_cap_in(&self.unit_caps, total)
    }
}

fn unit_cap_in(caps: &[(&'static str, u64)], total: &str) -> Option<u64> {
    caps.iter()
        .find(|(name, _)| *name == total)
        .map(|&(_, cap)| cap)
}

/// Fold one limit into `caps`: the first limit naming `name` sets its cap, each later one keeps the
/// minimum.
fn min_unit_cap(
    caps: &mut smallvec::SmallVec<[(&'static str, u64); 2]>,
    name: &'static str,
    amount: u64,
) {
    match caps.iter_mut().find(|(n, _)| *n == name) {
        Some((_, cap)) => *cap = (*cap).min(amount),
        None => caps.push((name, amount)),
    }
}

/// One budget a bucket enforces on a unit of the one list: the hard mode of a count cap
/// (design c3). Admission refuses the next unit of work once the unit's settled count in the
/// bucket's window reaches `cap`; the downgrade and finish facts are the governing limit's, as the
/// money budget keeps them on its bucket.
#[derive(Debug, Clone)]
pub struct UnitBudget {
    /// The unit's name, as the registry states it.
    pub unit: &'static str,
    /// The cap, in whole units of `unit`, per window.
    pub cap: u64,
    /// Where traffic goes instead of a refusal when this budget is dry (`on_exhaust: downgrade`);
    /// `None` blocks.
    pub downgrade_to: Option<ScopeRef>,
    /// `true` when the governing limit declared `on_exhaustion: finish`: a live session unit this
    /// budget runs dry on finishes instead of being cut.
    pub finish: bool,
    /// `downgrade_to`'s value as shared text, made once when the rates are resolved.
    pub(crate) downgrade_text: Option<Text>,
    /// `unit` as a shared handle, made once when the rates are resolved: a hold on the unit's
    /// capped window (`governance::unit_window`) names the unit by sharing it, never by copying.
    pub(crate) unit_text: std::sync::Arc<str>,
}

/// Fold one `{ budget: amount, of: unit }` limit into `budgets`: the first limit naming the unit
/// sets its budget, each later one keeps the minimum, and the limit holding the minimum governs
/// the downgrade and finish facts (the money budget's rule).
fn min_unit_budget(
    budgets: &mut smallvec::SmallVec<[UnitBudget; 1]>,
    unit: &'static str,
    limit: &crate::config::groups::LimitCfg,
) {
    let governs = |budget: &mut UnitBudget| {
        budget.cap = limit.amount;
        budget.downgrade_to.clone_from(&limit.downgrade_to);
        budget.finish = limit.on_exhaustion.is_some();
    };
    match budgets.iter_mut().find(|budget| budget.unit == unit) {
        Some(budget) => {
            if limit.amount < budget.cap {
                governs(budget);
            }
        }
        None => {
            let mut budget = UnitBudget {
                unit,
                cap: limit.amount,
                downgrade_to: None,
                finish: false,
                downgrade_text: None,
                unit_text: std::sync::Arc::from(unit),
            };
            governs(&mut budget);
            budgets.push(budget);
        }
    }
}

/// One resolved group: its enabled flag, in-flight cap, per-window enforcement buckets, and parent
/// (by index, so the chain walk is index-chasing with zero hashing).
#[derive(Debug, Clone)]
pub struct GroupRuntime {
    pub name: String,
    /// `false` FREEZES the group: every request charging through it (its own keys AND every
    /// descendant's) is rejected while history is kept.
    pub enabled: bool,
    /// The instantaneous in-flight cap (`{ concurrent: N }` - no window), if any.
    pub concurrent_cap: Option<u64>,
    /// The group's windowed enforcement buckets, one per distinct window its limits use (config
    /// order of first use). Empty for a group with only a `concurrent` limit (or none).
    pub buckets: Vec<GroupBucket>,
    pub parent: Option<usize>,
    /// `name` as shared text, made once when the rates are resolved.
    pub(crate) name_text: Text,
}

/// One bucket of a resolved enforcement chain (borrowed views into the key / the `CostBasis`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ChainBucket<'a> {
    /// The store/ledger bucket id (the key id, or `group:<name>@<window>[#<member set>]`).
    pub bucket_id: &'a str,
    /// The operator-facing group name for diagnostics; `None` for the key's own bucket.
    pub group_name: Option<&'a str>,
    /// The bucket's window word - the `budget_window` period sentinel (`total` for the key's own
    /// attribution bucket). `'static`: both sources (the group buckets and the key's `total`) are
    /// compile-time sentinels.
    pub window: &'static str,
    pub requests_cap: Option<u64>,
    /// The group bucket's [`GroupBucket::unit_caps`], borrowed; empty for the key's own bucket.
    pub unit_caps: &'a [(&'static str, u64)],
    /// The group bucket's [`GroupBucket::unit_budgets`], borrowed; empty for the key's own bucket.
    pub unit_budgets: &'a [UnitBudget],
    pub budget_cap: Option<i64>,
    /// `Some(scope)` = the bucket is scope-qualified: it checks/charges/accrues ONLY when the
    /// request was dispatched through that scope (today, always a member set). `None` = applies
    /// to every request through the group.
    pub scope: Option<&'a ScopeRef>,
    /// A group bucket's id as the resolved rates' shared text; `None` for the key's own bucket, whose id
    /// is the key's.
    pub bucket_text: Option<&'a Text>,
    /// `group_name` as the resolved rates' shared text.
    pub group_text: Option<&'a Text>,
    /// `scope`'s value as the resolved rates' shared text.
    pub scope_text: Option<&'a Text>,
    /// The budget limit's `downgrade_to` member set, when it declared `on_exhaust: downgrade`, as the
    /// resolved rates' shared text.
    pub downgrade_text: Option<&'a Text>,
    /// The bucket's budget limit lets a live session or stream unit finish when it runs dry
    /// ([`GroupBucket::budget_finish`]); `false` cuts it (the default, and the key's own bucket).
    pub budget_finish: bool,
}

impl ChainBucket<'_> {
    /// The count cap this bucket enforces on the unit named `total`, if any.
    #[cfg(test)]
    pub fn unit_cap(&self, total: &str) -> Option<u64> {
        unit_cap_in(self.unit_caps, total)
    }

    /// Whether a request the plane instance `plane` served, walked on its member set `member_set`
    /// (the two halves of the unit's qualified member set `<instance>\x1f<set>`,
    /// `split_plane_lane`; an unqualified one has the empty instance, the fallback plane's), checks
    /// and charges this bucket: always for a group-wide bucket; for a scoped one, when its scope
    /// names that set AND its kind is one the serving plane declares
    /// ([`registry::instance_declares_kind`](crate::plane_driver::registry::instance_declares_kind)).
    /// So a set name two planes both use is charged only by the limit scoped under the serving
    /// plane's kind, and no kind is spelled here.
    pub fn applies_to(&self, plane: &str, member_set: &str) -> bool {
        self.scope.is_none_or(|s| {
            s.value == member_set
                && crate::plane_driver::registry::instance_declares_kind(plane, &s.kind)
        })
    }
}

pub(crate) struct Chain<'a> {
    buckets: Vec<ChainBucket<'a>>,
    groups: Vec<usize>,
}

impl<'a> Chain<'a> {
    pub fn iter(&self) -> std::slice::Iter<'_, ChainBucket<'a>> {
        self.buckets.iter()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn group_indices(&self) -> &[usize] {
        &self.groups
    }

    /// This chain as a carried plan: `carried` itself when it names these groups (no copy).
    pub fn plan(&self, carried: Option<&ChainPlan>) -> ChainPlan {
        match carried {
            Some(plan) if plan.0[..] == self.groups[..] => plan.clone(),
            _ => ChainPlan(self.groups.as_slice().into()),
        }
    }
}

pub struct CostBasis {
    rate_card: busbar_kernel_ledger::cost::RateCard,
    routing_prices: std::sync::Arc<BTreeMap<String, BTreeMap<String, f64>>>,
    groups: Vec<GroupRuntime>,
    group_idx: HashMap<String, usize>,

    capped_bucket_ids: std::collections::HashSet<String>,

    /// Some bucket of some group declares `on_exhaust: downgrade` (a money budget or a budget of a
    /// unit naming `downgrade_to`): decided once when the rates are resolved at config apply. When
    /// `false` no refusal can name a downgrade, so the up-front downgrade read is absent from the
    /// request pipeline (`RequestAllocation::downgraded`; DECIDE-ONCE 4/8).
    declares_downgrade: bool,

    generation: u64,
}

impl CostBasis {
    pub fn resolve_parts(
        rate_card: Option<&std::collections::BTreeMap<String, crate::config::RateEntryCfg>>,
        per_request_fee: i64,
        groups_cfg: &std::collections::BTreeMap<String, crate::config::GroupCfg>,
    ) -> Self {
        // Every class each lane prices, a sum priced as its members (`class_rates_on`).
        let rates = busbar_kernel_ledger::cost::RateCard::from_config(
            rate_card.map(|table| {
                table
                    .iter()
                    .map(|(lane, r)| (lane.as_str(), r.class_rates_on(lane)))
            }),
            per_request_fee,
        );
        let (groups, group_idx) = Self::project_groups(groups_cfg);
        Self {
            capped_bucket_ids: Self::capped_bucket_ids(&groups),
            declares_downgrade: Self::declares_downgrade_in(&groups),
            generation: crate::trust::validate::next_generation(),
            rate_card: rates,
            routing_prices: std::sync::Arc::new(
                rate_card
                    .into_iter()
                    .flatten()
                    .map(|(lane, entry)| {
                        // Every class the lane prices, as its generic price view names it, in
                        // micro-units per unit. A rate the rate card cannot hold has no entry: it
                        // refuses that class, so `routing_price` answers None for it either way.
                        let prices = entry
                            .class_rates_on(lane)
                            .iter()
                            .filter_map(|(class, nanos)| {
                                nanos.map(|nanos| (class.to_owned(), nanos as f64 / 1_000.0))
                            })
                            .collect();
                        (lane.clone(), prices)
                    })
                    .collect(),
            ),
            groups,
            group_idx,
        }
    }

    pub fn with_groups(
        &self,
        groups_cfg: &std::collections::BTreeMap<String, crate::config::GroupCfg>,
    ) -> Self {
        let (groups, group_idx) = Self::project_groups(groups_cfg);
        Self {
            capped_bucket_ids: Self::capped_bucket_ids(&groups),
            declares_downgrade: Self::declares_downgrade_in(&groups),
            generation: crate::trust::validate::next_generation(),
            rate_card: self.rate_card.clone(),
            routing_prices: std::sync::Arc::clone(&self.routing_prices),
            groups,
            group_idx,
        }
    }

    fn capped_bucket_ids(groups: &[GroupRuntime]) -> std::collections::HashSet<String> {
        groups
            .iter()
            .flat_map(|g| g.buckets.iter())
            .filter(|b| {
                b.requests_cap.is_some()
                    || !b.unit_caps.is_empty()
                    || !b.unit_budgets.is_empty()
                    || b.budget_cap.is_some()
            })
            .map(|b| b.bucket_id.clone())
            .collect()
    }

    pub fn bucket_enforces_a_cap(&self, bucket_id: &str) -> bool {
        self.capped_bucket_ids.contains(bucket_id)
    }

    /// Whether any budget of these rates declares `on_exhaust: downgrade`: a group bucket's money
    /// budget or one of its budgets of a unit names a `downgrade_to`. These are exactly the facts
    /// a budget refusal reads its downgrade from (the key's own bucket never declares one), so
    /// `false` means no admission on these rates can answer with a downgrade.
    fn declares_downgrade_in(groups: &[GroupRuntime]) -> bool {
        groups.iter().flat_map(|g| g.buckets.iter()).any(|b| {
            b.downgrade_to.is_some() || b.unit_budgets.iter().any(|u| u.downgrade_to.is_some())
        })
    }

    /// Some budget of these rates declares `on_exhaust: downgrade`, decided once when the rates
    /// were resolved. `false`: a request's walk is never re-routed, so its pipeline carries no
    /// up-front downgrade read and its chain is resolved once, by its admission's plan.
    #[must_use]
    pub fn declares_downgrade(&self) -> bool {
        self.declares_downgrade
    }

    fn project_groups(
        groups_cfg: &std::collections::BTreeMap<String, crate::config::GroupCfg>,
    ) -> (Vec<GroupRuntime>, HashMap<String, usize>) {
        let group_idx: HashMap<String, usize> = groups_cfg
            .keys()
            .enumerate()
            .map(|(i, name)| (name.clone(), i))
            .collect();
        let groups: Vec<GroupRuntime> = groups_cfg
            .iter()
            .map(|(name, g)| {
                let mut buckets: Vec<GroupBucket> = Vec::new();
                let mut concurrent_cap: Option<u64> = None;
                for l in &g.limits {
                    match (l.metric, l.per) {
                        (LimitMetric::Concurrent, _) => {
                            concurrent_cap =
                                Some(concurrent_cap.map_or(l.amount, |c: u64| c.min(l.amount)));
                        }
                        (metric, Some(window)) => {
                            let w = window.as_str();
                            let bucket = match buckets
                                .iter_mut()
                                .find(|b| b.window == w && b.scope == l.scope)
                            {
                                Some(b) => b,
                                None => {
                                    let bucket_id = group_bucket_id(name, w, l.scope.as_ref());
                                    buckets.push(GroupBucket {
                                        bucket_id,
                                        window: w,
                                        scope: l.scope.clone(),
                                        ..GroupBucket::default()
                                    });
                                    buckets.last_mut().expect("just pushed")
                                }
                            };
                            let min_u = |cur: Option<u64>| {
                                Some(cur.map_or(l.amount, |c: u64| c.min(l.amount)))
                            };
                            match metric {
                                LimitMetric::Requests => {
                                    bucket.requests_cap = min_u(bucket.requests_cap)
                                }
                                LimitMetric::Unit(name) => {
                                    min_unit_cap(&mut bucket.unit_caps, name, l.amount);
                                }
                                // A budget of a unit is a count, never money.
                                LimitMetric::Budget if l.of.is_some() => {
                                    if let Some(unit) = l.of {
                                        min_unit_budget(&mut bucket.unit_budgets, unit, l);
                                    }
                                }
                                LimitMetric::Budget => {
                                    let amount = i64::try_from(l.amount).unwrap_or(i64::MAX);

                                    if bucket.budget_cap.is_none_or(|c| amount < c) {
                                        bucket.downgrade_to.clone_from(&l.downgrade_to);
                                        bucket.budget_finish = l.on_exhaustion.is_some();
                                    }
                                    bucket.budget_cap = Some(
                                        bucket.budget_cap.map_or(amount, |c: i64| c.min(amount)),
                                    );
                                }
                                LimitMetric::Concurrent => unreachable!("matched above"),
                            }
                        }

                        (_, None) => {}
                    }
                }
                for bucket in &mut buckets {
                    if bucket.budget_finish {
                        tracing::info!(
                            limit = %bucket.bucket_id,
                            "budget limit is soft (on_exhaustion: finish): a live session or \
                             stream on it finishes when it runs dry; each overshoot is audited \
                             (budget_overshoot) and counted (busbar_budget_overshoot_micros_total)"
                        );
                    }
                    bucket.id_text = text(&bucket.bucket_id);
                    bucket.scope_text = bucket.scope.as_ref().map(|s| text(&s.value));
                    bucket.downgrade_text = bucket.downgrade_to.as_ref().map(|s| text(&s.value));
                    for budget in &mut bucket.unit_budgets {
                        budget.downgrade_text =
                            budget.downgrade_to.as_ref().map(|s| text(&s.value));
                    }
                }
                GroupRuntime {
                    name_text: text(name),
                    name: name.clone(),
                    enabled: g.enabled,
                    concurrent_cap,
                    buckets,

                    parent: g.parent.as_deref().and_then(|p| group_idx.get(p).copied()),
                }
            })
            .collect();
        (groups, group_idx)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn flat(price_per_request_cents: i64) -> Self {
        Self {
            rate_card: busbar_kernel_ledger::cost::RateCard::absent(price_per_request_cents),
            routing_prices: std::sync::Arc::default(),
            groups: Vec::new(),
            group_idx: HashMap::new(),
            capped_bucket_ids: std::collections::HashSet::new(),
            declares_downgrade: false,
            generation: crate::trust::validate::next_generation(),
        }
    }

    pub fn resolve_lane_alias<'a>(&'a self, lane: &'a str) -> &'a str {
        lane
    }

    pub fn pricing_enabled(&self) -> bool {
        self.rate_card.pricing_enabled()
    }

    /// The fee one admission on `plane` by a route charging `units` is charged, in minor units: the
    /// sum of the plane's fees over those units, resolved once when its fees were set (designer
    /// 1A CHANGE (a)). Admission, the liability check, the downgrade read, the fleet lease and the
    /// spend ceiling read this one figure, and a refund hands it back whole (it takes back the
    /// admission's fee counts, one per unit charged, each priced at its own fee).
    pub fn request_fee_on(&self, plane: &str, units: busbar_kernel_ledger::cost::FeeUnits) -> i64 {
        // The plane's fee lane is priced by the rate card its key names: no lane is spelled to ask.
        self.rate_card
            .plane_fee_rate_card(plane)
            .admission_fee(units)
    }

    #[must_use]
    pub fn with_plane_fees(mut self, fees: &crate::config::PlaneFeesMap) -> Self {
        self.rate_card = self
            .rate_card
            .with_plane_fees(fees.iter().map(|(p, f)| (&**p, *f)));
        self.generation = crate::trust::validate::next_generation();
        self
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn rate_card(&self) -> &busbar_kernel_ledger::cost::RateCard {
        &self.rate_card
    }

    pub fn routing_price(&self, lane: &str, class: &str) -> Option<f64> {
        let pricing = self.rate_card.lane_pricing(lane);
        if !pricing.rate_card.pricing_enabled()
            || !matches!(
                pricing.class_price(class),
                busbar_kernel_ledger::cost::ClassPrice::Nanos(_)
            )
        {
            return None;
        }
        self.routing_prices
            .get(lane)?
            .get(class)
            .copied()
            .filter(|price| price.is_finite() && *price >= 0.0)
    }

    pub fn groups(&self) -> &[GroupRuntime] {
        &self.groups
    }

    pub fn group_named(&self, name: &str) -> Option<&GroupRuntime> {
        self.group_idx.get(name).map(|&i| &self.groups[i])
    }

    pub fn price_usage_nanos(
        &self,
        lane: &str,
        usage: &busbar_contract::billing::Usage,
    ) -> Option<u128> {
        let mut tally = busbar_kernel_ledger::cost::Tally::at_rate_card(&self.rate_card);
        tally
            .row(
                lane,
                0,
                busbar_kernel_ledger::cost::STANDARD_TIER_BP,
                unit_counts(&usage.usage_units),
                busbar_kernel_ledger::cost::whole(0),
            )
            .ok()?;
        busbar_kernel_ledger::cost::nanos_of_exact(tally.exact().ok()?).ok()
    }

    /// The exact reported measurements, priced by the same canonical tally as whole usage.
    pub fn price_counts_nanos(
        &self,
        lane: &str,
        counts: &BTreeMap<String, busbar_contract::Count>,
    ) -> Option<u128> {
        let mut tally = busbar_kernel_ledger::cost::Tally::at_rate_card(&self.rate_card);
        tally
            .row(
                lane,
                0,
                busbar_kernel_ledger::cost::STANDARD_TIER_BP,
                counts.iter().map(|(class, count)| (class.as_str(), *count)),
                busbar_contract::Count::ZERO,
            )
            .ok()?;
        busbar_kernel_ledger::cost::nanos_of_exact(tally.exact().ok()?).ok()
    }

    #[inline]
    pub fn lane_unpriced(&self, lane: &str) -> bool {
        self.rate_card.lane_unpriced(lane)
    }

    pub(crate) fn chain_for<'a>(
        &'a self,
        key: &'a busbar_contract::records::VirtualKey,
    ) -> Result<Chain<'a>, &'a str> {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::ChainFor);
        let mut groups: Vec<usize> = Vec::new();
        let group = key.group.as_deref();
        let mut next = group
            .map(|n| self.group_idx.get(n).copied().ok_or(n))
            .transpose()?;
        while let Some(i) = next {
            if groups.len() >= self.groups.len() {
                break;
            }
            groups.push(i);
            next = self.groups[i].parent;
        }
        Ok(self.chain_of(key, groups))
    }

    /// The key's chain over the groups its walk reached, in walk order: its own bucket, then
    /// each group's buckets.
    fn chain_of<'a>(
        &'a self,
        key: &'a busbar_contract::records::VirtualKey,
        groups: Vec<usize>,
    ) -> Chain<'a> {
        let mut buckets: Vec<ChainBucket<'a>> = Vec::with_capacity(8);
        buckets.push(ChainBucket {
            bucket_id: &key.id,
            window: crate::governance::WINDOW_TOTAL,
            ..ChainBucket::default()
        });
        for &i in &groups {
            let g = &self.groups[i];
            for b in &g.buckets {
                let bucket = ChainBucket {
                    bucket_id: &b.bucket_id,
                    group_name: Some(&g.name),
                    window: b.window,
                    requests_cap: b.requests_cap,
                    unit_caps: &b.unit_caps,
                    unit_budgets: &b.unit_budgets,
                    budget_cap: b.budget_cap,
                    scope: b.scope.as_ref(),
                    bucket_text: Some(&b.id_text),
                    group_text: Some(&g.name_text),
                    scope_text: b.scope_text.as_ref(),
                    downgrade_text: b.downgrade_text.as_ref(),
                    budget_finish: b.budget_finish,
                };
                buckets.push(bucket);
            }
        }
        Chain { buckets, groups }
    }

    /// Resolve the key's budget chain once, for its unit to carry ([`ChainPlan`]); `None` when a
    /// group it names is missing (a reader then resolves again and meets the same refusal).
    #[must_use]
    pub fn plan_chain(&self, key: &busbar_contract::records::VirtualKey) -> Option<ChainPlan> {
        self.chain_for(key).ok().map(|chain| chain.plan(None))
    }

    /// The key's chain from the plan its unit carried, without walking the groups again. A plan
    /// this basis's groups do not walk to for this key (a plan from another basis, or none) is
    /// resolved afresh, so a carried plan never names a chain the key does not have.
    pub(crate) fn chain_carried<'a>(
        &'a self,
        key: &'a busbar_contract::records::VirtualKey,
        plan: Option<&ChainPlan>,
    ) -> Result<Chain<'a>, &'a str> {
        match plan {
            Some(plan) if self.walks_to(key, &plan.0) => Ok(self.chain_of(key, plan.0.to_vec())),
            _ => self.chain_for(key),
        }
    }

    /// Read the actual admission's chain, refusing a mismatch instead of resolving another chain.
    pub(crate) fn admitted_chain<'a>(
        &'a self,
        key: &'a busbar_contract::records::VirtualKey,
        plan: &ChainPlan,
    ) -> Option<Chain<'a>> {
        self.walks_to(key, &plan.0)
            .then(|| self.chain_of(key, plan.0.to_vec()))
    }

    /// Whether [`Self::chain_for`]'s walk for `key` reaches exactly `groups`, in order: the key's
    /// group first, each next its predecessor's parent, ending where the walk ends.
    fn walks_to(&self, key: &busbar_contract::records::VirtualKey, groups: &[usize]) -> bool {
        if groups.len() > self.groups.len() {
            return false;
        }
        let Some(name) = key.group.as_deref() else {
            return groups.is_empty();
        };
        let Some(&first) = groups.first() else {
            return false;
        };
        if self.groups.get(first).is_none_or(|g| g.name != name) {
            return false;
        }
        let mut expected = Some(first);
        for &i in groups {
            if expected != Some(i) {
                return false;
            }
            expected = self.groups[i].parent;
        }
        expected.is_none() || groups.len() >= self.groups.len()
    }
}

/// A key's budget chain as one walk resolved it: the indices of the groups it reached, in walk
/// order. A unit resolves it once at admission and carries it on its grant
/// ([`crate::governance::FeeCharge::chain`]) to its charge and its settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPlan(std::sync::Arc<[usize]>);

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/cost_tests.rs"]
mod tests;
