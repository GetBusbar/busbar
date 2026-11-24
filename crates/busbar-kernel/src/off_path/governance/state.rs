// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::state` off-path code (see `crate::off_path::governance`).

use std::collections::{BTreeMap, VecDeque};
use std::ops::DerefMut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::count::Count;
use busbar_contract::kept::Text;
use busbar_contract::records::{LaneTokensDelta, ScopeRef};
use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::{
    BudgetCell, BudgetEra, LaneCell, MeterCounts, RecordStoreError, RecordStoreResult, UsageDelta,
    VirtualKey,
};

/// `mod`: a ledger row's stored name, rendered once per durable row write, read or correction.
pub(crate) fn mod_era_text(name: &dyn std::fmt::Display) -> String {
    name.to_string()
}

/// `mod`: a usage delta re-keyed under its rate card era, built for a budget flush or a failed
/// request's refund into a rolled window.
pub(crate) fn mod_dated_delta(delta: &UsageDelta, cohort: impl Into<BudgetEra>) -> UsageDelta {
    let cohort = cohort.into();
    if cohort == BudgetEra::from(0) {
        return UsageDelta::default();
    }
    let mut lanes: Vec<_> = delta
        .lanes
        .iter()
        .map(|model| LaneTokensDelta {
            lane: crate::governance::cohort_model(cohort, &model.lane),
            scale: model.scale,
            usage_units: model.usage_units.clone(),
        })
        .collect();
    if delta.billable_requests != 0 {
        let mut usage_units = BTreeMap::new();
        usage_units.insert(
            crate::governance::era_text(crate::governance::ERA_FEE_UNIT),
            i128::from(delta.billable_requests),
        );
        lanes.push(LaneTokensDelta {
            lane: crate::governance::cohort_tag(cohort),
            scale: 0,
            usage_units,
        });
    }
    UsageDelta {
        lanes,
        ..UsageDelta::default()
    }
}

/// `mod`: per-class reporting views of one lane's counts, for the metrics scrape and usage views.
pub(crate) fn mod_token_series(
    lane: &str,
    counts: &BTreeMap<String, Count>,
) -> Vec<(String, Count)> {
    use crate::plane_driver::registry::TOKEN_FAMILY;
    let owner = crate::governance::class_owner(lane);
    let mut series: Vec<(String, Count)> = owner
        .into_iter()
        .flat_map(|d| {
            (d.billable_classes.iter())
                .filter(|c| c.family == TOKEN_FAMILY && !d.fee_units.contains(&c.class))
                .map(|c| c.class)
        })
        .map(|class| {
            (
                class.to_string(),
                crate::governance::class_total(lane, counts, class).expect("validated class total"),
            )
        })
        .collect();
    for (class, n) in counts {
        if crate::governance::is_token_class(class)
            && !series.iter().any(|(named, _)| named == class)
        {
            series.push((class.clone(), *n));
        }
    }
    series
}

/// `mod`: per-class reporting views of the classes that count toward the unit named `total` on
/// one lane, for usage views: first each class the lane's plane declared, with its descendants,
/// then every other held class that counts toward the unit, as held.
pub(crate) fn mod_unit_series(
    total: &str,
    lane: &str,
    counts: &BTreeMap<String, Count>,
) -> Vec<(String, Count)> {
    use crate::governance::units::counts_toward;
    let owner = crate::governance::class_owner(lane);
    let mut series: Vec<(String, Count)> = owner
        .into_iter()
        .flat_map(|d| {
            (d.billable_classes.iter())
                .filter(|c| !d.fee_units.contains(&c.class) && counts_toward(total, lane, c.class))
                .map(|c| c.class)
        })
        .map(|class| {
            (
                class.to_string(),
                crate::governance::class_total(lane, counts, class).expect("validated class total"),
            )
        })
        .collect();
    for (class, n) in counts {
        if counts_toward(total, lane, class) && !series.iter().any(|(named, _)| named == class) {
            series.push((class.clone(), *n));
        }
    }
    series
}

/// `mod`: a key's grant list, built once per key mint or binding load (control plane): every
/// stated grant list in order, `None` only when no list is stated (an empty list is stated).
pub(crate) fn mod_grant_scopes(
    grants: impl IntoIterator<Item = Option<Vec<ScopeRef>>>,
) -> Option<Vec<ScopeRef>> {
    let mut stated: Option<Vec<ScopeRef>> = None;
    for list in grants.into_iter().flatten() {
        stated.get_or_insert_with(Vec::new).extend(list);
    }
    stated
}

/// `mod`: a member set grant as scopes of core's member set kind, built once per mint, self-serve
/// refresh or binding load (control plane; read through [`crate::governance::member_set_grant`]).
pub(crate) fn member_set_scopes(allowed_sets: Option<Vec<String>>) -> Option<Vec<ScopeRef>> {
    let list = allowed_sets?;
    Some(list.into_iter().map(ScopeRef::set).collect())
}

/// `mod`: `n` symbols drawn uniformly-by-byte from `alphabet`, once per credential mint.
fn mod_draw(alphabet: &str, n: usize) -> Result<String, busbar_contract::crypto::RngError> {
    let symbols = alphabet.as_bytes();
    if symbols.is_empty() {
        return Ok(String::new());
    }
    let mut buf = vec![0u8; n];
    busbar_contract::crypto::fill(&mut buf)?;
    Ok(buf
        .iter()
        .map(|&b| char::from(symbols[usize::from(b) % symbols.len()]))
        .collect())
}

/// `mod`: a minted credential's public id and secret, built once per credential mint.
pub(crate) fn mod_issue_credential(
    shape: &busbar_contract::auth_calls::IssuedShape,
) -> Result<(String, String), busbar_contract::crypto::RngError> {
    let tail = shape.id_len.saturating_sub(shape.id_prefix.len());
    let tail = mod_draw(&shape.id_alphabet, tail)?;
    let id = format!("{}{tail}", shape.id_prefix);
    Ok((id, mod_draw(&shape.secret_alphabet, shape.secret_len)?))
}

/// `mod`: a cell's dead lane rows (no count, no baseline) dropped, in the periodic shard sweep.
pub(crate) fn mod_prune_dead_lanes(cell: &mut BudgetCell) {
    if cell.correction.is_some() {
        return;
    }
    cell.lanes.retain(|m| {
        crate::governance::has_units(&m.cur)
            || crate::governance::has_units(&m.flushed)
            || crate::governance::has_units(&m.flushed_era)
    });
}

/// `state`: a key's next binding generation, drawn from the OS CSPRNG, and its binding marker
/// (the row's `generation_hash`, `binding:<id>:<generation>`). Off the request path: drawn once
/// per key mint, rotation or revocation (control plane).
pub(crate) fn state_fresh_generation(id: &str) -> RecordStoreResult<(String, String)> {
    let mut raw = [0u8; 16];
    busbar_contract::crypto::fill(&mut raw).map_err(|e| {
        crate::governance::rendered_error(
            RecordStoreError::from,
            format_args!("OS CSPRNG unavailable: {e}"),
        )
    })?;
    let generation = hex::encode(raw);
    let marker = format!(
        "{}{id}:{generation}",
        crate::governance::BINDING_MARKER_PREFIX
    );
    Ok((generation, marker))
}

/// `state`: a new signed-token key's row and its binding generation. Off the request path: its
/// only callers are the signed-token key mints (`GovState::mint_signed*`, control plane).
pub(crate) fn state_signed_binding(
    spec: crate::governance::NewKeySpec,
    now: u64,
) -> RecordStoreResult<(crate::governance::VirtualKey, String)> {
    let mut raw = [0u8; 16];
    let drawn = busbar_contract::crypto::fill(&mut raw);
    drawn.map_err(|e| {
        crate::governance::rendered_error(
            RecordStoreError::from,
            format_args!("CSPRNG unavailable: {e}"),
        )
    })?;
    let id = format!("{}{}", crate::governance::VK_ID_PREFIX, hex::encode(raw));
    let (generation, generation_hash) = state_fresh_generation(&id)?;
    let binding = crate::governance::VirtualKey {
        id,

        generation_hash,
        name: spec.name,

        allowed_scopes: crate::governance::grant_scopes([
            crate::governance::member_set_grant(spec.allowed_pools),
            spec.plane_scopes,
        ]),
        enabled: true,
        created_at: now,
        group: spec.group,
        labels: spec.labels,
        expires_at: None,
        deleted_at: None,
        revision: 0,

        minted_by: spec.minted_by,
        binding_mode: spec.binding_mode,
        admin: spec.admin,
        ..Default::default()
    };
    Ok((binding, generation))
}

/// A key's binding marker, `binding:<id>:<generation>` (the row's `generation_hash`). Rendered
/// only off the request path: by the control-plane key mutations' fixtures and checks.
pub fn binding_marker(id: &str, generation: &str) -> String {
    format!(
        "{}{id}:{generation}",
        crate::governance::BINDING_MARKER_PREFIX
    )
}

impl crate::governance::GovState {
    /// The PUBLIC half of this deployment's subkey for `domain`, stamped with `kid_prefix`; `None`
    /// when no signing key is configured. Never the signer or its seed. Off the request path:
    /// resolved once when the planes start (`crate::boot`); its kid is the declared prefix + the
    /// deployment key id.
    pub fn published_key(
        &self,
        domain: &str,
        kid_prefix: &str,
    ) -> Option<crate::plane_driver::registry::PublishedKey> {
        let m = self.signing_material()?;
        let kid = format!("{kid_prefix}{}", m.signer.kid());
        Some(crate::plane_driver::registry::PublishedKey {
            kid,
            spki_base64: m.signer.subkey_key_info_base64(domain),
        })
    }
}

/// `state`: an operator's group delete reclaims the clean cells only that group owned.
pub(crate) fn state_reclaim_group_cells<G>(shards: impl Iterator<Item = G>, group: &str) -> usize
where
    G: DerefMut<Target = foldhash::HashMap<Text, BudgetCell>>,
{
    let mut dropped = 0usize;
    for mut shard in shards {
        let before = shard.len();
        shard.retain(|_, cell| {
            if cell.dirty
                || cell.flushing != 0
                || cell.correction.is_some()
                || !cell.group_owners.contains(group)
            {
                return true;
            }
            cell.group_owners.remove(group);
            !cell.group_owners.is_empty()
        });
        dropped += before - shard.len();
    }
    dropped
}

/// `state`: boot hydration's bucket list: every key's own bucket, then every group bucket.
pub(crate) fn state_hydration_buckets(
    keys: &[VirtualKey],
    cost: &crate::cost::CostBasis,
) -> Vec<(String, &'static str, Option<String>)> {
    let mut buckets = Vec::new();
    for key in keys {
        buckets.push((key.id.clone(), crate::governance::WINDOW_TOTAL, None));
    }
    for group in cost.groups() {
        for bucket in &group.buckets {
            buckets.push((
                bucket.bucket_id.clone(),
                bucket.window,
                Some(group.name.clone()),
            ));
        }
    }
    buckets
}

/// `state`: the budget shard sweep (the usage writer's tick, `GovState::sweep_budgets`): drops
/// aged clean cells, then prunes dead lane rows from the cells it keeps. The age is the longest
/// window a bucket has, a calendar month of at most 31 days.
pub(crate) fn state_sweep_budget_shard(
    map: &mut foldhash::HashMap<Text, BudgetCell>,
    cost: &crate::cost::CostBasis,
    now: u64,
) {
    let max_window = 31 * crate::governance::SECS_PER_DAY;
    map.retain(|id, c| {
        if c.window_start != 0 {
            return c.correction.is_some()
                || c.fee_obligations != 0
                || c.dirty
                || c.flushing != 0
                || c.window_start.saturating_add(max_window) > now;
        }

        c.correction.is_some()
            || c.fee_obligations != 0
            || cost.bucket_enforces_a_cap(id)
            || c.dirty
            || c.flushing != 0
            || c.last_touch.saturating_add(max_window) > now
    });

    for c in map.values_mut() {
        mod_prune_dead_lanes(c);
    }
}

/// `state`: shutdown custody inspection: whether any pending metering cell still holds a count.
pub(crate) fn state_metering_nonzero<K>(
    shards: &[Mutex<foldhash::HashMap<K, MeterCounts>>],
) -> bool {
    shards.iter().any(|shard| {
        shard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .any(|counts| !counts.is_zero())
    })
}

impl crate::governance::GovState {
    /// Inspect retained domain custody after request admission has stopped and
    /// the final drivers have returned. This is an owner-state observation, not
    /// a claim that a backend transaction or another process has quiesced.
    /// Off the request path: its callers are the shutdown drain and exit checks
    /// (`root::shutdown`), the upgrade candidate at boot (`root::boot_app`) and tests.
    pub fn has_unsettled_persistence(&self) -> bool {
        if self.budget_flush_runner.is_running()
            || !self
                .budget_flushes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
            || !self
                .deleting_budget_buckets
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
        {
            return true;
        }
        for index in 0..crate::governance::GOV_SHARDS {
            let map = self.budget.shard_at(index).read();
            if map.values().any(|cell| {
                cell.dirty
                    || cell.flushing != 0
                    || cell.correction.is_some()
                    || !cell.rolled.is_empty()
                    || !cell.rolled_eras.is_empty()
            }) {
                return true;
            }
        }
        let metering = &self.pending_metering;
        if metering.flush_runner.is_running()
            || !metering
                .flight
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_empty()
            || state_metering_nonzero(&metering.shards[..])
        {
            return true;
        }
        // Each retained correction is judged on a copy taken under the lock, so the judgement
        // (which takes the correction's own locks) runs without it.
        let corrections: Vec<_> = self
            .corrections
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        corrections
            .iter()
            .any(|correction| correction.has_unsettled_persistence())
            || self.has_unsettled_recovery()
            || self.has_unsettled_unit_checkpoints()
            || self.has_unsettled_ticket_operations()
    }
}

/// `state`: the budget flush's second walk over the selected shards. `visit` captures one dirty
/// cell's flights into the list and answers whether the cell is left dirty; a shard holding a
/// cell left dirty is handed to `reflag` while its lock is held.
pub(crate) fn state_flush_walk<G, T>(
    shards: impl Iterator<Item = (usize, G)>,
    mut visit: impl FnMut(&Text, &mut BudgetCell, &mut Vec<T>) -> bool,
    mut reflag: impl FnMut(usize),
) -> Vec<T>
where
    G: DerefMut<Target = foldhash::HashMap<Text, BudgetCell>>,
{
    let mut flights = Vec::new();
    for (index, mut map) in shards {
        let mut left_dirty = false;
        for (id, cell) in map.iter_mut() {
            left_dirty |= visit(id, cell, &mut flights);
        }
        if left_dirty {
            reflag(index);
        }
    }
    flights
}

/// `state`: a bucket's cell rebuilt from its durable rows (hydration, recovery, corrections and
/// operator usage views), never on the served path.
pub(crate) fn state_durable_cell(
    bucket_id: &str,
    row: busbar_contract::records::UsageLedger,
    eras: busbar_contract::records::UsageLedger,
    window: u64,
) -> RecordStoreResult<BudgetCell> {
    use crate::governance::{parse_cohort_tag, rendered_error, ERA_FEE_UNIT, ERA_LANE_SEP};
    let mut cell = BudgetCell::fresh(window);
    cell.requests = row.requests;
    cell.billable_requests = row.billable_requests;
    cell.flushed_requests = row.requests;
    cell.flushed_billable_requests = row.billable_requests;
    cell.lanes = state_durable_segments(bucket_id, row.lanes)?;
    // Only aggregate rows hold a remainder. A dated legacy-zero row is a separate cohort.
    let aggregate_rows = cell.lanes.len();
    let (mut fees, mut undated_fees) = (Vec::new(), row.billable_requests);
    for e in eras.lanes {
        for raw in e.usage_units.values() {
            let count = Count::from_stored(*raw, e.scale)
                .map_err(|e| rendered_error(RecordStoreError::from, e))?;
            if count.is_negative() {
                return Err(RecordStoreError("negative durable era usage total".into()));
            }
        }
        let (era, lane) = match e.lane.split_once(ERA_LANE_SEP) {
            Some((era, lane)) => (era, Some(lane)),
            None => (e.lane.as_str(), None),
        };
        let Some(cohort) = parse_cohort_tag(era)? else {
            continue;
        };
        if cohort == BudgetEra::from(0) {
            continue;
        }
        let Some(lane) = lane else {
            let count = Count::from_stored(
                e.usage_units.get(ERA_FEE_UNIT).copied().unwrap_or(0),
                e.scale,
            )
            .map_err(|e| rendered_error(RecordStoreError::from, e))?;
            if count.micros() % 1_000_000 != 0 {
                return Err(RecordStoreError("fractional fee count".into()));
            }
            let n = u64::try_from(count.micros() / 1_000_000)
                .map_err(|e| rendered_error(RecordStoreError::from, e))?
                .min(undated_fees);
            undated_fees -= n;
            fees.push((cohort, n));
            continue;
        };
        let rest = cell.lanes[..aggregate_rows]
            .iter_mut()
            .find(|m| *m.lane == *model);
        let Some(rest) = rest else {
            continue;
        };
        let mut cur = BTreeMap::new();
        for (unit, n) in e.usage_units {
            let left = rest.cur.get(&unit).copied().unwrap_or_default();
            let n = Count::from_stored(n, e.scale)
                .map_err(|e| rendered_error(RecordStoreError::from, e))?;
            let n = n.min(left);
            if n.is_zero() {
                continue;
            }
            if left == n {
                rest.cur.remove(&unit);
            } else {
                rest.cur.insert(
                    unit.clone(),
                    left.checked_sub(n)
                        .map_err(|e| rendered_error(RecordStoreError::from, e))?,
                );
            }
            cur.insert(unit, n);
        }
        let model = rest.lane.clone();
        cell.lanes.extend(LaneCell::in_cohort(
            model,
            cohort,
            cur,
            BTreeMap::new(),
            BTreeMap::new(),
        ));
    }
    // A fully dated lane has no undated segment to price. Keep explicitly stored class keys,
    // including zero-valued ones, so they still require a rate.
    cell.lanes.retain(|m| !m.cur.is_empty());
    for m in &mut cell.lanes {
        m.flushed = m.cur.clone();
        m.flushed_era = m.cur.clone();
    }
    cell.fee_eras = busbar_kernel_ledger::usage::FeeEras::of(fees);
    cell.flushed_fee_eras = cell.fee_eras.clone();
    Ok(cell)
}

/// `state`: a durable row's lane segments, each validated and rebuilt (see
/// [`state_durable_cell`]).
fn state_durable_segments(
    bucket_id: &str,
    rows: Vec<busbar_contract::records::LaneTokens>,
) -> RecordStoreResult<Vec<LaneCell>> {
    use crate::governance::rendered_error;
    let mut dropped = 0usize;
    let cells = rows
        .into_iter()
        .map(|m| -> RecordStoreResult<Option<LaneCell>> {
            let cur = m
                .usage_units
                .into_iter()
                .map(|(unit, n)| {
                    let count = Count::from_stored(n, m.scale)
                        .map_err(|e| rendered_error(RecordStoreError::from, e))?;
                    if count.is_negative() {
                        return Err(RecordStoreError("negative durable usage total".into()));
                    }
                    Ok((unit, count))
                })
                .collect::<RecordStoreResult<_>>()?;
            Ok(LaneCell::new(
                m.lane.into(),
                RawRateEra::legacy(0),
                cur,
                BTreeMap::new(),
                BTreeMap::new(),
            ))
        })
        .filter_map(|row| match row {
            Ok(None) => {
                dropped += 1;
                None
            }
            Ok(Some(row)) => Some(Ok(row)),
            Err(e) => Some(Err(e)),
        })
        .collect::<RecordStoreResult<Vec<_>>>()?;
    if dropped != 0 {
        // A Store written by a pre-fix 1.6.0 rc heals here: the row carries no count and no
        // flushed baseline, so it owes no money and creates no correction debt (UPG-H2).
        tracing::warn!(
            bucket = bucket_id,
            dropped,
            "usage ledger load: dropped {dropped} unnamed-lane rows with no counts"
        );
    }
    Ok(cells)
}

/// `sharded`: the budget flush tick swaps every shard's flag to clean and answers the flagged
/// shards as a mask (bit `i` = shard `i`).
pub(crate) fn sharded_take_flags<'a>(flags: impl Iterator<Item = &'a AtomicBool>) -> u64 {
    flags.enumerate().fold(0u64, |mask, (index, flag)| {
        if flag.swap(false, Ordering::AcqRel) {
            mask | (1u64 << index)
        } else {
            mask
        }
    })
}

/// `metering_flush`: open one flush tick: the keys of the writes the flight still retains from an
/// earlier tick, and whether the flight was empty, in which case `capture` fills it now (`true`).
/// Off the request path: once per background metering flush tick (and the final flush).
pub(crate) fn metering_flush_open<K, T>(
    flight: &Mutex<VecDeque<T>>,
    key: impl Fn(&T) -> &K,
    capture: impl FnOnce(&mut VecDeque<T>),
) -> (foldhash::HashSet<K>, bool)
where
    K: Clone + Eq + std::hash::Hash,
{
    let mut flight = flight.lock().unwrap_or_else(|p| p.into_inner());
    let retained: foldhash::HashSet<K> = flight.iter().map(key).cloned().collect();
    let captured = flight.is_empty();
    if captured {
        capture(&mut flight);
    }
    (retained, captured)
}

/// `metering_flush`: the flush tick moves every pending cell whose key the flight does not retain
/// into the flight, shard by shard.
pub(crate) fn metering_flush_take_unretained<K, V, T>(
    shards: &[Mutex<foldhash::HashMap<K, V>>],
    retained: &foldhash::HashSet<K>,
    flight: &mut VecDeque<T>,
    mut make: impl FnMut((K, V)) -> Option<T>,
) where
    K: Eq + std::hash::Hash,
{
    for shard in shards {
        let mut map = shard.lock().unwrap_or_else(|p| p.into_inner());
        let kept: Vec<(K, V)> = retained
            .iter()
            .filter_map(|key| map.remove_entry(key))
            .collect();
        flight.extend(map.drain().filter_map(&mut make));
        map.extend(kept);
    }
}

/// `metering_flush`: the fresh pending cells a failed shutdown flush leaves behind.
pub(crate) fn metering_flush_fresh_cells<K, V>(shards: &[Mutex<foldhash::HashMap<K, V>>]) -> usize {
    shards
        .iter()
        .map(|shard| shard.lock().unwrap_or_else(|p| p.into_inner()).len())
        .sum()
}

/// `identity_runtime`: re-read the identity snapshot and swap it into the key caches in ticket
/// order, then cut every live connection admitted on a row a peer disabled, rotated or deleted.
/// Off the request path: the boot and admin refresh (`GovState::refresh_async`) and the
/// revocation list's background re-sync.
pub(crate) async fn reload_native(
    core: &crate::persistence::facade::CoreStore,
    caches: &std::sync::RwLock<crate::governance::GovCaches>,
    order: &crate::governance::CacheOrder,
    denylist: &crate::governance::revocation::RevocationSync,
) -> RecordStoreResult<()> {
    let lapsed_tokens = loop {
        let ticket = order.ticket();
        let mut snapshot = core.identity().snapshot_for_refresh().await?;
        let denied = std::mem::take(&mut snapshot.denied);
        let revoked_tokens = std::mem::take(&mut snapshot.revoked_tokens);
        let lapsed_tokens = snapshot.revoked_tokens_lapsed;
        // Each attempt reads after its own snapshot: a later attempt sees a later time.
        let now = crate::store::now();
        let mut fresh = crate::governance::cache_snapshot(snapshot, now);
        match order.turn(ticket) {
            crate::governance::CacheTurn::Swap(_turn) => {
                let mut current = caches.write().unwrap_or_else(|p| p.into_inner());
                if fresh.revision < current.revision {
                    return Ok(());
                }
                for (id, revision) in &current.key_revisions {
                    fresh
                        .key_revisions
                        .entry(id.clone())
                        .and_modify(|held| *held = (*held).max(*revision))
                        .or_insert(*revision);
                }
                for (id, revision) in &current.credential_revisions {
                    fresh
                        .credential_revisions
                        .entry(id.clone())
                        .and_modify(|held| *held = (*held).max(*revision))
                        .or_insert(*revision);
                }
                for subject in denied {
                    denylist.insert(&subject);
                }
                for id in &revoked_tokens {
                    denylist.insert_token(id);
                }
                denylist.forget_expired_tokens(now);
                *current = fresh;
                drop(current);
                // The store's rows are in the cache and it is released: a live connection
                // admitted on a row a peer disabled, rotated or deleted is cut.
                denylist.cut_all_lapsed();
                break lapsed_tokens;
            }
            crate::governance::CacheTurn::Stale => return Ok(()),
            crate::governance::CacheTurn::Reload => continue,
        }
    };
    // Release both the cache write guard and the cache-order turn before awaiting store I/O.
    if lapsed_tokens {
        sweep_revoked_tokens(core).await;
    }
    Ok(())
}

/// `revocation`: delete from the store the revoked-token entries past their stated expiry plus
/// [`crate::governance::revocation::REVOKED_TOKEN_SWEEP_GRACE_SECS`], one bounded pass (one scan
/// page). Off the request path: run by the re-sync only when its snapshot skipped such an entry. A
/// failure leaves the entries for the next pass; they deny nothing meanwhile (each is expired).
async fn sweep_revoked_tokens(core: &crate::persistence::facade::CoreStore) {
    if let Err(error) = core
        .identity()
        .sweep_revoked_tokens(crate::governance::revocation::REVOKED_TOKEN_SWEEP_GRACE_SECS)
        .await
    {
        crate::diagnostics::diag_warn!(
            crate::diagnostics::REVOCATION_RESYNC_FAILED,
            error = %error,
            "revoked-token sweep failed; expired entries stay until the next re-sync"
        );
    }
}

impl crate::governance::revocation::RevocationSync {
    /// Every revocation this node learns enters here: its own revoke or delete, and a peer's,
    /// read by the re-sync. The set is written first and released; then every live connection
    /// watching `sub` is cut. The work is the subject's own watchers, nothing else. Off the
    /// request path: an operator revoke or delete, a self-serve hold seen at login, an identity
    /// publication, and the background re-sync.
    pub(crate) fn insert(&self, sub: &str) {
        self.insert_cut(sub, crate::governance::revocation::CutReason::Revoked);
    }

    pub(crate) fn insert_cut(&self, sub: &str, why: crate::governance::revocation::CutReason) {
        self.set
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sub.to_owned());
        self.cut_revoked(sub, why);
    }

    /// Every revoked delegated-token id this node learns enters here: its own revoke by id, and a
    /// peer's, read by the re-sync. As [`Self::insert`]: the set is written first and released,
    /// then every live connection watching the id (a request admitted on that token, or on a
    /// descendant whose chain names it) is cut. An id already listed cuts nothing again. Off the
    /// request path.
    pub(crate) fn insert_token(&self, id: &str) {
        let listed = self
            .revoked_tokens
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id);
        if listed {
            return;
        }
        self.revoked_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_owned());
        self.cut_revoked(id, crate::governance::revocation::CutReason::Revoked);
    }

    /// Drop the revoked-token ids whose stated expiry has passed by `now`: the verifier refuses
    /// such a token itself, and its live connections were cut at that expiry. Off the request
    /// path: the re-sync, at its one reading.
    pub(crate) fn forget_expired_tokens(&self, now: u64) {
        let mut revoked = self
            .revoked_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner());
        revoked.retain(|id| {
            crate::governance::delegate_token::token_id_exp(id).is_some_and(|exp| exp > now)
        });
        if revoked.is_empty() {
            // Release the table with the last entry (allocate, use, release).
            *revoked = foldhash::HashSet::default();
        }
    }

    /// Cut every live connection watching `sub`, taking its list.
    fn cut_revoked(&self, sub: &str, why: crate::governance::revocation::CutReason) {
        let watching = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sub);
        for (cut, ..) in watching.into_iter().flat_map(|listed| listed.into_values()) {
            if let Some(cut) = cut.upgrade() {
                cut.fire(sub, why);
            }
        }
    }

    /// `RevocationSync::cut_lapsed` for every subject a live request watches: after the re-sync
    /// swapped in the store's rows, any of which a peer may have disabled, rotated or deleted.
    /// Off the request path: its one caller is `reload_native`.
    pub(crate) fn cut_all_lapsed(&self) {
        let watched: Vec<Box<str>> = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        for sub in &watched {
            self.cut_lapsed(sub);
        }
    }
}

/// `tickets`: one maintenance pass over the retained ticket operations: a snapshot taken under the
/// lock, then `settle` driven on each in key order; answers how many it settled. Off the request
/// path: root maintenance, drain and shutdown (`GovState::settle_ticket_operations`).
pub(crate) async fn tickets_settle<K, T, Fut>(
    pending: &Mutex<BTreeMap<K, Arc<T>>>,
    mut settle: impl FnMut(Arc<T>) -> Fut,
) -> usize
where
    K: Copy,
    Fut: std::future::Future<Output = bool>,
{
    let snapshot: Vec<(K, Arc<T>)> = pending
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|(key, op)| (*key, Arc::clone(op)))
        .collect();
    let mut settled = 0;
    for (_, operation) in snapshot {
        if settle(operation).await {
            settled += 1;
        }
    }
    settled
}

/// `tickets`: shutdown custody inspection: whether any retained ticket operation is unsettled.
pub(crate) fn tickets_any_unsettled<K, T>(
    pending: &BTreeMap<K, Arc<T>>,
    unsettled: impl Fn(&T) -> bool,
) -> bool {
    pending.values().any(|operation| unsettled(operation))
}

/// The scope kinds a plane grant field grants: `allowed_<root term>` of a loaded plane grants every
/// kind that plane declares ([`crate::plane_grants::grant::grant_kinds`]). The carried member set
/// grant ([`crate::plane_grants::grant::carried_grant_field`]) and the kinds it grants are never a
/// plane grant here; any other spelling grants nothing (`None`). Off the
/// request path: read by configuration parse and validation (`crate::config::auth`,
/// `crate::config_validate`) and the admin key mint.
pub fn plane_grant_kinds(field: &str) -> Option<Vec<String>> {
    use crate::plane_grants::grant::{carried_grant_field, grant_kinds};
    let carried = grant_kinds(&carried_grant_field()).unwrap_or_default();
    let kinds: Vec<String> = grant_kinds(field)?
        .iter()
        .filter(|kind| !carried.contains(kind))
        .map(|kind| (*kind).to_string())
        .collect();
    (!kinds.is_empty()).then_some(kinds)
}

/// `tickets`: a 1.5.5 ticket's expiry marker at its migrated address. Off the request path: read
/// only by the migration import (`crate::persistence::import_target::records`) and
/// [`legacy_ticket_authorizes`].
pub(crate) fn legacy_ticket_expiry(
    id: &str,
    expires_at: u64,
) -> Result<
    (
        busbar_contract::persistence::Address,
        busbar_contract::redacted::Secret<Vec<u8>>,
    ),
    crate::governance::tickets::LegacyTicketError,
> {
    if !crate::governance::tickets::valid_ticket_id(id) {
        return Err(crate::governance::tickets::LegacyTicketError);
    }
    Ok((
        crate::persistence::scoped::migration_address(
            true,
            crate::governance::tickets::OWNER,
            crate::governance::tickets::EXPIRY_SCHEMA,
            &crate::governance::tickets::expiry_key(id, expires_at),
        )
        .map_err(|_| crate::governance::tickets::LegacyTicketError)?,
        busbar_contract::redacted::Secret::new(vec![1]),
    ))
}
/// `tickets`: whether a migrated address is one a 1.5.5 ticket owns. Off the request path: read
/// only by the migration import (`crate::persistence::import_target::records`).
pub(crate) fn legacy_ticket_authorizes(address: &busbar_contract::persistence::Address) -> bool {
    let Some(id) = address
        .key
        .get(address.key.len().saturating_sub(32)..)
        .and_then(|id| std::str::from_utf8(id).ok())
        .filter(|id| crate::governance::tickets::valid_ticket_id(id))
    else {
        return false;
    };
    if let Some(suffix) = address.key.get(address.key.len().saturating_sub(40)..) {
        if suffix.len() == 40 && suffix[8..] == *id.as_bytes() {
            let expiry = u64::from_be_bytes(suffix[..8].try_into().expect("eight byte expiry"));
            if legacy_ticket_expiry(id, expiry).is_ok_and(|(expected, _)| expected == *address) {
                return true;
            }
        }
    }
    [
        crate::governance::tickets::TICKET_RECORD_KIND,
        crate::governance::tickets::TICKET_SPENT_KIND,
    ]
    .iter()
    .any(|schema| {
        crate::persistence::scoped::migration_address(
            true,
            crate::governance::tickets::OWNER,
            schema,
            id.as_bytes(),
        )
        .is_ok_and(|expected| expected == *address)
    })
}

impl crate::governance::PendingMetering {
    /// Metering cells pending in the shards plus writes in flight: a count only, for the
    /// shutdown drain's progress line (SHUTDOWN-HANG F4 "Progress"). Never on the request path.
    #[must_use]
    pub fn pending_cells(&self) -> usize {
        let mut len = 0usize;
        for shard in self.shards.iter() {
            len += shard.lock().unwrap_or_else(|e| e.into_inner()).len();
        }
        len + self.flight.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}
