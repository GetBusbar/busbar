// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::runtime` off-path code (see `crate::off_path::governance`).

use crate::governance::recovery::{RecoveryError, RecoveryEvent, RecoverySelection};
use busbar_contract::json::{self, JsonValueMutTrait as _, JsonValueTrait as _};

/// `recovery`: summarize a replayed recovery Store into one verified selection per operation
/// (boot attach and recovery checks).
pub(crate) fn recovery_summarize_chains(
    events: Vec<RecoveryEvent>,
) -> Result<Vec<RecoverySelection>, RecoveryError> {
    let mut selections = std::collections::BTreeMap::<[u8; 16], RecoverySelection>::new();
    for event in events {
        if let Some(selection) = selections.get_mut(&event.operation_id) {
            event.follows(Some(&selection.selected))?;
            selection.selected = event;
        } else {
            event.follows(None)?;
            selections.insert(
                event.operation_id,
                RecoverySelection {
                    initial: event.clone(),
                    selected: event,
                },
            );
        }
    }
    Ok(selections.into_values().collect())
}

/// `recovery`: whether any operation still holds custody work (shutdown check).
pub(crate) fn recovery_any_unsettled<'a>(
    mut entries: impl Iterator<Item = &'a crate::governance::recovery::RecoveryEntry>,
) -> bool {
    entries.any(crate::governance::recovery::RecoveryEntry::unsettled)
}

/// `recovery`: `(staged, selected)` custody counts at a non-retired exit (SHUTDOWN-HANG §5).
pub(crate) fn recovery_custody_counts<'a>(
    entries: impl Iterator<Item = &'a crate::governance::recovery::RecoveryEntry>,
) -> (usize, usize) {
    entries.fold((0, 0), |(staged, selected), entry| {
        let (s, x) = entry.custody();
        (staged + usize::from(s), selected + usize::from(x))
    })
}

/// `raw_recovery`: whether a recovered child's payload equals its retained descriptor, both with
/// `origin` removed (recovery selection).
pub(crate) fn raw_recovery_same_child<E>(
    actual: &[u8],
    expected: &[u8],
    invalid: impl Fn(&dyn std::fmt::Display) -> E,
) -> Result<bool, E> {
    let mut actual: json::Value = json::parse_value(actual).map_err(|e| invalid(&e))?;
    actual
        .as_object_mut()
        .ok_or_else(|| invalid(&"child payload is not an object"))?
        .remove(&"origin");
    let mut expected: json::Value = json::parse_value(expected).map_err(|e| invalid(&e))?;
    expected
        .as_object_mut()
        .ok_or_else(|| invalid(&"child template is not an object"))?
        .remove(&"origin");
    Ok(actual == expected)
}

/// `raw_recovery`: a child Intent's raw body checked field for field against its parent's
/// template, which must carry no origin of its own (recovery origin proof).
pub(crate) fn raw_recovery_child_matches_template(
    child: &[u8],
    template: &[u8],
) -> Result<(), RecoveryError> {
    let invalid = |reason: &str| RecoveryError::Invalid(reason.to_owned());
    let mut actual: json::Value = json::parse_value(child).map_err(|error| {
        crate::governance::rendered_error(
            RecoveryError::Invalid,
            format_args!("invalid child payload: {error}"),
        )
    })?;
    actual
        .as_object_mut()
        .ok_or_else(|| invalid("child payload is not an object"))?
        .remove(&"origin");
    let mut expected: json::Value = json::parse_value(template).map_err(|error| {
        crate::governance::rendered_error(
            RecoveryError::Invalid,
            format_args!("invalid child template: {error}"),
        )
    })?;
    let expected_object = expected
        .as_object_mut()
        .ok_or_else(|| invalid("child template is not an object"))?;
    if expected_object
        .get(&"origin")
        .is_some_and(|origin| !origin.is_null())
    {
        return Err(invalid("child template already contains an origin"));
    }
    expected_object.remove(&"origin");
    if actual != expected {
        return Err(invalid("child raw body differs from exact parent template"));
    }
    Ok(())
}

/// `raw_recovery`: an operator's verdict on a migrated foreign operation rewrites its handoffs
/// once: every child the stored custody did not already hold gets its migrated identity. The
/// payload is rewritten as a tree so every other field keeps its exact stored form.
pub(crate) fn raw_recovery_identify_handoffs(
    payload: &[u8],
    preserved: &[crate::governance::recovery::RecoveryChild],
    mut identify: impl FnMut(
        &mut crate::governance::recovery::RecoveryChild,
        usize,
    ) -> Result<(), RecoveryError>,
) -> Result<Vec<u8>, RecoveryError> {
    let invalid = |error: &dyn std::fmt::Display| {
        crate::governance::rendered_error(RecoveryError::Invalid, error)
    };
    let mut value: json::Value = json::parse_value(payload).map_err(|e| invalid(&e))?;
    let mut handoffs: Vec<crate::governance::recovery::RecoveryChild> = json::from_value(
        &value
            .get("handoffs")
            .cloned()
            .unwrap_or_else(|| json::json!([])),
    )
    .map_err(|e| invalid(&e))?;
    for (index, child) in handoffs.iter_mut().enumerate() {
        if !preserved
            .iter()
            .any(|held| held.operation_id == child.operation_id)
        {
            identify(child, index)?;
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    if handoffs
        .iter()
        .any(|child| !seen.insert(child.operation_id))
    {
        return Err(RecoveryError::Invalid(
            "migrated handoff identity collision".into(),
        ));
    }
    let object = value
        .as_object_mut()
        .ok_or_else(|| RecoveryError::Invalid("raw custody is not an object".into()))?;
    let handoffs = json::to_value(&handoffs).map_err(|e| invalid(&e))?;
    object.insert("handoffs", handoffs);
    json::to_vec(&value).map_err(|e| invalid(&e))
}

/// `raw_recovery`: a child template stamped with its origin, once, when recovery selects it.
/// The template is extended as a tree so every field keeps its exact stored form.
pub(crate) fn raw_recovery_stamp_origin<E>(
    template: &[u8],
    origin: &crate::governance::recovery::RecoveryOrigin,
    invalid: impl Fn(&dyn std::fmt::Display) -> E,
) -> Result<Vec<u8>, E> {
    let mut payload: json::Value = json::parse_value(template).map_err(|e| invalid(&e))?;
    let object = payload
        .as_object_mut()
        .ok_or_else(|| invalid(&"child template is not an object"))?;
    if object
        .get(&"origin")
        .is_some_and(|origin| !origin.is_null())
    {
        return Err(invalid(&"child template already has an origin"));
    }
    let origin = json::to_value(origin).map_err(|e| invalid(&e))?;
    object.insert("origin", origin);
    json::to_vec(&payload).map_err(|e| invalid(&e))
}

use crate::governance::exact_debt::{
    BudgetFlushFlight, ExactLaneDelta, ExactUsageDelta, SegmentedUsage, UsageSegment,
};
use busbar_contract::count::{Count, CountError, COUNT_SCALE};
use busbar_contract::records::UsageDelta;

/// `exact_debt`: whether every lane row of a flush debt is zero (flusher and window roll).
pub(crate) fn exact_debt_lanes_zero(lanes: &[ExactLaneDelta]) -> bool {
    lanes
        .iter()
        .all(|lane| lane.usage_units.values().all(|count| *count == 0))
}

/// `exact_debt`: the row of a flush debt that names this lane (flusher and window roll).
pub(crate) fn exact_debt_lane_index(lanes: &[ExactLaneDelta], lane: &str) -> Option<usize> {
    lanes.iter().position(|row| row.lane == lane)
}

/// `exact_debt`: `ExactUsageDelta::unit` for the dated row of `lane` in `era`, whose name is
/// `era SEP lane`: an existing row is found by comparing the three parts where they lie, and the
/// dated name is built only for a new row, which keeps it. Off the request path: flush debt is
/// segmented by the background flusher, operator corrections and recovery
/// (`SegmentedUsage::deltas`).
pub(crate) fn exact_debt_unit_in_era(
    debt: &mut ExactUsageDelta,
    era: &str,
    separator: char,
    lane: &str,
    unit: &str,
    change: i128,
) {
    if change == 0 {
        return;
    }
    let position = debt.lanes.iter().position(|row| {
        row.lane
            .strip_prefix(era)
            .and_then(|rest| rest.strip_prefix(separator))
            == Some(lane)
    });
    let row = match position {
        Some(position) => &mut debt.lanes[position],
        None => {
            debt.lanes.push(ExactLaneDelta {
                lane: format!("{era}{separator}{lane}"),
                scale: COUNT_SCALE,
                usage_units: std::collections::BTreeMap::new(),
            });
            debt.lanes.last_mut().expect("just inserted raw lane")
        }
    };
    let slot = row.usage_units.entry(unit.into()).or_default();
    *slot = slot
        .checked_add(change)
        .expect("raw debt exceeds Count range");
}

impl ExactUsageDelta {
    /// `exact_debt`: an acknowledged signed chunk as exact flush debt. Off the request path: read
    /// by raw recovery custody (quarantine of an unacknowledged chunk) and its tests.
    pub(crate) fn from_signed(delta: &UsageDelta) -> Self {
        Self::try_from_signed(delta).expect("internally generated raw debt has a valid scale")
    }

    /// `exact_debt`: an acknowledged signed delta as exact flush debt, or its scale error. Off the
    /// request path: raw recovery custody validation (`validate_raw_recovery`) and `from_signed`.
    pub(crate) fn try_from_signed(delta: &UsageDelta) -> Result<Self, CountError> {
        Ok(ExactUsageDelta {
            requests: i128::from(delta.requests),
            billable_requests: i128::from(delta.billable_requests),
            lanes: delta
                .lanes
                .iter()
                .map(|row| {
                    Ok(ExactLaneDelta {
                        lane: row.lane.clone(),
                        scale: COUNT_SCALE,
                        usage_units: row
                            .usage_units
                            .iter()
                            .map(|(unit, count)| {
                                Count::from_stored(*count, row.scale)
                                    .map(|n| (unit.clone(), n.micros()))
                            })
                            .collect::<Result<_, _>>()?,
                    })
                })
                .collect::<Result<_, CountError>>()?,
        })
    }

    /// `exact_debt`: this debt as the signed wire delta a flush chunk sends, when it fits. The
    /// debt is handed over: each lane and unit name moves into the chunk's own rows. Off the
    /// request path: read only by `SegmentedUsage::chunk` below (and tests).
    pub(crate) fn signed(self) -> Option<UsageDelta> {
        Some(UsageDelta {
            requests: i64::try_from(self.requests).ok()?,
            billable_requests: i64::try_from(self.billable_requests).ok()?,
            lanes: self
                .lanes
                .into_iter()
                .map(|row| {
                    let scale = row.scale;
                    Some(busbar_contract::records::LaneTokensDelta {
                        lane: row.lane,
                        scale: COUNT_SCALE,
                        usage_units: row
                            .usage_units
                            .into_iter()
                            .filter(|(_, count)| *count != 0)
                            .map(|(unit, count)| {
                                Count::from_stored(count, scale)
                                    .ok()
                                    .map(|count| (unit, count.micros()))
                            })
                            .collect::<Option<_>>()?,
                    })
                })
                .collect::<Option<_>>()?,
        })
    }
}

impl SegmentedUsage {
    /// `exact_debt`: the next wire chunk of this debt, plain and dated, each field clamped to what
    /// the signed wire delta carries. Off the request path: its callers are the background budget
    /// flusher (`drive_budget_flush_flight`) and raw recovery custody (`usage_recovery_child`).
    pub(crate) fn chunk(&self) -> (UsageDelta, UsageDelta) {
        let mut plain = ExactUsageDelta::default();
        let mut dated = ExactUsageDelta::default();
        for (segment, count) in &self.0 {
            let current = match segment {
                UsageSegment::Requests => plain.requests,
                UsageSegment::Fee(_) => plain.billable_requests,
                UsageSegment::Unit {
                    lane: lane, unit, ..
                } => plain
                    .lanes
                    .iter()
                    .find(|row| row.lane == *lane)
                    .and_then(|row| row.usage_units.get(unit))
                    .copied()
                    .unwrap_or(0),
            };
            let count = match segment {
                UsageSegment::Requests | UsageSegment::Fee(_) => (*count).clamp(
                    i128::from(i64::MIN) - current,
                    i128::from(i64::MAX) - current,
                ),
                UsageSegment::Unit { .. } => match current.checked_add(*count) {
                    Some(_) => *count,
                    None if *count > 0 => i128::MAX - current,
                    None => i128::MIN - current,
                },
            };
            Self::add(&mut plain, &mut dated, segment, count);
        }
        (
            plain.signed().expect("chunk aggregate bounded per field"),
            dated
                .signed()
                .expect("chunk dated segments bounded per field"),
        )
    }
}

/// `exact_debt`: keep only the positive segments of a custody's raw usage, in place (custody
/// capture): the map the caller owns is narrowed; nothing is copied.
pub(crate) fn exact_debt_keep_positive<K: Ord>(segments: &mut std::collections::BTreeMap<K, i128>) {
    segments.retain(|_, count| *count > 0);
}

/// `exact_debt`: whether every segment of a custody's raw usage is zero (custody capture).
pub(crate) fn exact_debt_all_zero<K>(segments: &std::collections::BTreeMap<K, i128>) -> bool {
    segments.values().all(|count| *count == 0)
}

/// `exact_debt`: the windows a cell has debt in, ascending: its current window and every parked
/// one (the flusher, once per cell).
pub(crate) fn exact_debt_flush_windows(
    current: u64,
    rolled: impl Iterator<Item = u64>,
    rolled_eras: impl Iterator<Item = u64>,
) -> std::collections::BTreeSet<u64> {
    let mut windows = std::collections::BTreeSet::from([current]);
    windows.extend(rolled);
    windows.extend(rolled_eras);
    windows
}

/// `exact_debt`: drop a window's parked debt once its flight captured it (the flusher).
pub(crate) fn exact_debt_unpark<T>(parked: &mut Vec<(u64, T)>, window: u64) {
    parked.retain(|(at, _)| *at != window);
}

/// `exact_debt`: the budget flush flights, keyed by (bucket, window).
pub(crate) type ExactDebtFlights = std::sync::Mutex<
    std::collections::BTreeMap<
        (busbar_contract::kept::Text, u64),
        std::sync::Arc<BudgetFlushFlight>,
    >,
>;

/// `exact_debt`: drive each flush flight in turn (the flusher's resume pass): `flights`, or every
/// in-flight flight when `None`; answers the receipts it confirmed and one rendered error per
/// flight that failed. Off the request path: the background budget flusher and its final flush
/// at shutdown.
pub(crate) async fn exact_debt_resume_flights(
    state: &crate::governance::GovState,
    flushes: &ExactDebtFlights,
    flights: Option<Vec<std::sync::Arc<BudgetFlushFlight>>>,
    final_flush: bool,
) -> (usize, Vec<String>) {
    let flights = match flights {
        Some(flights) => flights,
        None => flushes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect(),
    };
    let mut confirmed = 0;
    let mut errors = Vec::new();
    for flight in flights {
        let (done, error) = state.drive_budget_flush_flight(&flight, final_flush).await;
        confirmed += done;
        if let Some(error) = error {
            errors.push(format!("{}@{}: {error}", flight.bucket, flight.window));
        }
    }
    (confirmed, errors)
}

/// `exact_debt`: a deleted bucket's in-flight flush flights, each driven to its outcome, then its
/// raw usage custody confirmed. Off the request path: once per key or group deletion (control
/// plane).
pub(crate) async fn exact_debt_settle_bucket_flights(
    state: &crate::governance::GovState,
    flushes: &ExactDebtFlights,
    bucket: &str,
) -> RecordStoreResult<()> {
    let flights: Vec<std::sync::Arc<BudgetFlushFlight>> = flushes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter(|((id, _), _)| id == bucket)
        .map(|(_, flight)| flight.clone())
        .collect();
    for flight in flights {
        if let (_, Some(error)) = state.drive_budget_flush_flight(&flight, false).await {
            return Err(error);
        }
    }
    if state.has_unsettled_raw_bucket(bucket)? {
        return Err(RecordStoreError(
            "deletion requires confirmed raw usage custody".into(),
        ));
    }
    Ok(())
}

use crate::governance::unit_checkpoint::UnitCheckpoint;
use busbar_contract::records::{RecordStoreError, RecordStoreResult};

/// `unit_checkpoint`: a running-unit checkpoint's shape checked (boot replay, the flusher, the
/// checkpoint Store).
pub(crate) fn unit_checkpoint_validate(snapshot: &UnitCheckpoint) -> RecordStoreResult<()> {
    let error = |message: &'static str| RecordStoreError::fixed(message);
    if let Some(partitions) = &snapshot.partitions {
        partitions.validate(snapshot)?;
    }
    if let Some(evidence) = &snapshot.measurement {
        evidence
            .validate(snapshot)
            .map_err(|_| error("invalid host measurement origin"))?;
    }
    if snapshot.principal.is_empty()
        || snapshot
            .units
            .iter()
            .any(|(class, count)| class.is_empty() || count.is_negative())
    {
        return Err(error("invalid running money principal or quantity"));
    }
    let mut targets = std::collections::BTreeSet::new();
    if snapshot
        .targets
        .iter()
        .any(|target| target.bucket.is_empty() || !targets.insert((&target.bucket, target.window)))
    {
        return Err(error("duplicate or empty running money target"));
    }
    if let Some(events) = &snapshot.terminal {
        if !snapshot.ended {
            return Err(error("running checkpoint contains terminal operations"));
        }
        let mut operations = std::collections::BTreeSet::new();
        for event in events {
            event
                .follows(None)
                .map_err(|e| RecordStoreError::from(e.to_string()))?;
            if !operations.insert(event.operation_id) {
                return Err(error("duplicate unit terminal operation"));
            }
        }
    }
    Ok(())
}

/// `unit_checkpoint/book`: the flush pass's ids, every `first` entry before every `then` entry,
/// each group in map order (SHUTDOWN-HANG F3.3: terminal before moved running entries).
pub(crate) fn unit_checkpoint_book_flush_order<'a, T: 'a>(
    entries: impl Iterator<Item = (&'a [u8; 16], &'a T)>,
    first: impl Fn(&T) -> bool,
    then: impl Fn(&T) -> bool,
) -> Vec<[u8; 16]> {
    let mut firsts = Vec::new();
    let mut thens = Vec::new();
    for (id, entry) in entries {
        if first(entry) {
            firsts.push(*id);
        } else if then(entry) {
            thens.push(*id);
        }
    }
    firsts.extend(thens);
    firsts
}

/// `unit_checkpoint/book`: whether every pending checkpoint satisfies `f` (boot only).
pub(crate) fn unit_checkpoint_book_all<'a, T: 'a>(
    mut entries: impl Iterator<Item = &'a T>,
    f: impl FnMut(&'a T) -> bool,
) -> bool {
    entries.all(f)
}

/// `unit_checkpoint_counts`: a terminal unit's usage recovery Intents, one per target that
/// carries debt, staged once per terminal unit (the flusher).
pub(crate) fn unit_checkpoint_counts_events<T>(
    staged: impl Iterator<Item = RecordStoreResult<Option<T>>>,
) -> RecordStoreResult<Vec<T>> {
    let mut events = Vec::new();
    for event in staged {
        if let Some(event) = event? {
            events.push(event);
        }
    }
    Ok(events)
}

/// `unit_checkpoint_counts`: a selected terminal unit's recovery vector, collected from the
/// children `fill` feeds, once per sealed or measured terminal.
pub(crate) fn unit_checkpoint_selected_events<T>(
    fill: impl FnOnce(&mut dyn FnMut(T) -> RecordStoreResult<()>) -> RecordStoreResult<()>,
) -> RecordStoreResult<Vec<T>> {
    let mut events = Vec::new();
    fill(&mut |event: T| {
        events.push(event);
        Ok(())
    })?;
    Ok(events)
}

#[cfg(any(test, feature = "test-support"))]
/// `GovState::record_metering`: a legacy usage report's four integer fields as class counts
/// (`TokenUsage::legacy_class_counts`), a zero count left off. The test and embedder entry only.
pub(crate) fn legacy_usage_counts(
    usage: &busbar_contract::billing::TokenUsage,
) -> std::collections::BTreeMap<String, Count> {
    usage
        .legacy_class_counts()
        .into_iter()
        .filter(|(_, n)| *n != 0)
        .map(|(class, n)| (class.to_owned(), crate::governance::whole_count(n)))
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
/// `door::metering_row`: the same legacy fields as whole stored counts (scale 0), a zero count left
/// off.
pub(crate) fn legacy_usage_whole(
    usage: &busbar_contract::billing::TokenUsage,
) -> std::collections::BTreeMap<String, i128> {
    usage
        .legacy_class_counts()
        .into_iter()
        .filter(|(_, n)| *n != 0)
        .map(|(class, n)| (class.to_owned(), i128::from(n)))
        .collect()
}

/// `unit_checkpoint_counts`: the raw units a terminal unit meters, once per terminal unit.
pub(crate) fn unit_checkpoint_counts_usage_units(
    units: &std::collections::BTreeMap<String, Count>,
    keep: impl Fn(&str, &Count) -> bool,
) -> std::collections::BTreeMap<String, Count> {
    units
        .iter()
        .filter(|(name, count)| keep(name, count))
        .map(|(name, count)| (name.clone(), *count))
        .collect()
}

/// `unit_checkpoint_counts`: the distinct shards a recovered unit's targets live in, ascending
/// (once per recovered-unit reload).
pub(crate) fn unit_checkpoint_counts_shards(indices: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut shards: Vec<usize> = indices.collect();
    shards.sort();
    shards.dedup();
    shards
}

/// `unit_checkpoint_counts`: whether an ordinary flush flight still holds this bucket
/// (recovered-unit reload).
pub(crate) fn unit_checkpoint_counts_in_flight(
    flights: &std::collections::BTreeMap<
        (busbar_contract::kept::Text, u64),
        std::sync::Arc<BudgetFlushFlight>,
    >,
    bucket: &str,
) -> bool {
    flights.keys().any(|(held, _)| held == bucket)
}

/// `unit_checkpoint_store`: a recovered unit's original audit line, found by one historical
/// journal replay once per terminal unit (A27c §8b bounds it), confirmed against the live head.
pub(crate) async fn unit_checkpoint_store_find_audit(
    journal: &crate::persistence::journal::runtime::RuntimeJournal,
    unit: u64,
    incarnation: u64,
) -> RecordStoreResult<Option<(u64, busbar_kernel_audit::AuditRecord)>> {
    use busbar_kernel_wal::{JournalRecord, RecordClass};
    let error = |e: &dyn std::fmt::Debug| RecordStoreError::from(format!("unit checkpoint: {e:?}"));
    journal.flush().await.map_err(|e| error(&e))?;
    let history = journal.history().map_err(|e| error(&e))?;
    // One walk from the replay base (SEALING-FIX §3.9): a cut during it restarts it, with its
    // duplicate check; the target is above the floor by (b), so a restart still finds it. Kept
    // copies are context, never audit lines.
    use crate::persistence::journal::Error as WalkError;
    type Found = (Option<(u64, busbar_kernel_audit::AuditRecord)>, bool);
    let walked = history
        .walk(
            || (None, false),
            |(found, duplicate): &mut Found, original, kept| {
                if kept || *duplicate {
                    return Ok(());
                }
                let record =
                    JournalRecord::decode(&original.body).map_err(|_| WalkError::Corrupt)?;
                if record.class != RecordClass::Transaction {
                    return Ok(());
                }
                let audit = busbar_kernel_audit::from_journal_body(
                    &record.body,
                    &crate::Registration::meter_class,
                )
                .map_err(|_| WalkError::Corrupt)?;
                if let Some(audit) = audit {
                    if audit.what.unit_key.get() == unit && audit.what.incarnation == incarnation {
                        *duplicate = found.is_some();
                        *found = Some((original.node_seq, audit));
                    }
                }
                Ok(())
            },
        )
        .await;
    let ((found, duplicate), proof) = walked.map_err(|e| error(&e))?;
    if duplicate {
        return Err(RecordStoreError(
            "duplicate original audit for recovered unit".into(),
        ));
    }
    // The scan ran without the driver; confirm its prefix against the live
    // head so a concurrent append is not mistaken for lost authority.
    journal
        .confirm_live_owned(Some(&proof))
        .await
        .map_err(|e| error(&e))?;
    Ok(found)
}

/// `unit_checkpoint_store`: the key prefix of this node's checkpoint slots.
pub(crate) fn unit_checkpoint_store_prefix(family: &[u8], node: u64) -> Vec<u8> {
    let mut key = family.to_vec();
    key.extend_from_slice(&node.to_be_bytes());
    key
}

/// `unit_checkpoint_store`: a checkpoint head or body, encoded once per persisted revision.
pub(crate) fn unit_checkpoint_store_encode<T: serde::Serialize>(
    value: &T,
) -> Result<Vec<u8>, json::Error> {
    json::to_vec(value)
}

/// `unit_checkpoint_store`: the replayed checkpoints in id order (boot, when the sink attaches).
pub(crate) fn unit_checkpoint_store_replayed(
    replayed: std::collections::BTreeMap<[u8; 16], UnitCheckpoint>,
) -> Vec<UnitCheckpoint> {
    replayed.into_values().collect()
}

use crate::governance::{CredentialIndex, CredentialSecret, VirtualKey};

/// `identity_runtime`: drop the cached credentials an identity mutation retired (control plane).
pub(crate) fn identity_runtime_retain_credentials(
    index: &mut CredentialIndex,
    mut keep: impl FnMut(&(std::sync::Arc<VirtualKey>, CredentialSecret)) -> bool,
) {
    index.retain(|_, entry| keep(entry));
}

impl crate::governance::GovState {
    /// `identity_runtime`: apply only exact rows returned after a native Applied decision.
    /// Tombstone revisions survive eviction, and older same-key deltas cannot resurrect it.
    /// Off the request path: its callers are the identity mutations (mint, rotate, update,
    /// delete, revoke, self-serve issue) once each has its confirmed commit (control plane).
    pub(crate) fn publish_identity(
        &self,
        commit: crate::off_path::governance::persistence::identity::IdentityCommit,
    ) {
        use crate::governance::{admit_key_row, install_live_key};
        let now = crate::store::now();
        // The subjects whose key rows this commit publishes: once the cache holds them, the live
        // connections admitted on a row that no longer stands are cut (disabled, rotated,
        // deleted), as a revocation cuts them.
        let published: Vec<String> = commit.keys.iter().map(|key| key.id.clone()).collect();
        self.refresh_order.patch(|| {
            let mut cache = self.caches_write();
            cache.revision = cache.revision.max(commit.revision);
            for subject in commit.denied {
                self.denylist.insert(&subject);
            }
            for id in &commit.revoked_tokens {
                self.denylist.insert_token(id);
            }
            for key in commit.keys {
                if admit_key_row(&mut cache, &key) {
                    install_live_key(&mut cache, std::sync::Arc::new(key));
                }
            }
            for credential in commit.credentials {
                if cache
                    .credential_revisions
                    .get(&credential.meta.id)
                    .is_some_and(|rev| *rev > credential.meta.revision)
                {
                    continue;
                }
                cache
                    .credential_revisions
                    .insert(credential.meta.id.clone(), credential.meta.revision);
                identity_runtime_retain_credentials(&mut cache.by_credential, |(_, old)| {
                    old.meta.id != credential.meta.id
                });
                if credential.meta.is_live(now) {
                    if let Some(owner) = cache.by_id.get(&credential.meta.key_id).cloned() {
                        if cache
                            .by_credential
                            .get(&(
                                credential.meta.kind.clone(),
                                credential.meta.public_id.clone(),
                            ))
                            .is_some_and(|(_, current)| {
                                current.meta.revision > credential.meta.revision
                            })
                        {
                            continue;
                        }
                        cache.by_credential.insert(
                            (
                                credential.meta.kind.clone(),
                                credential.meta.public_id.clone(),
                            ),
                            (owner, credential),
                        );
                    }
                }
            }
        });
        // The cache is written and released: the cut reads the published rows, then the lists.
        for subject in &published {
            self.denylist.cut_lapsed(subject);
        }
    }
}

/// `identity_runtime`: a minted credential's id, once per signed-token mint (control plane).
/// The minted key's recoverable credential: a fresh id drawn from the CSPRNG, its row, and its
/// secret sealed under the node's at-rest key. Off the request path: its one caller is the
/// signed-token mint (`GovState::mint_signed_with_credential_claimed_async`, control plane).
pub(crate) fn identity_runtime_sealed_credential(
    keys: &crate::governance::at_rest::AtRestKeys,
    key_id: &str,
    kind: &str,
    public_id: &str,
    plain: &[u8],
    now: u64,
) -> RecordStoreResult<CredentialSecret> {
    let mut random = [0u8; 16];
    busbar_contract::crypto::fill(&mut random)
        .map_err(|e| crate::cold::governance::runtime::identity_runtime_csprng_refusal(&e))?;
    let meta = busbar_contract::records::CredentialMeta {
        id: format!("cred_{}", hex::encode(random)),
        key_id: key_id.to_owned(),
        kind: kind.into(),
        slot: 0,
        public_id: public_id.to_owned(),
        secret_form: busbar_contract::records::SecretForm::Recoverable,
        created_at: now,
        updated_at: now,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    };
    let secret = keys.seal(&meta, plain).map_err(RecordStoreError::from)?;
    Ok(CredentialSecret {
        meta,
        secret: secret.into(),
    })
}

impl crate::governance::GovState {
    /// `identity_runtime`: re-seal every stale recoverable credential under the node's current
    /// at-rest key, then audit the pass once. Off the request path: its callers are the
    /// at-rest rewrap at boot and signing-key reload (`rewrap_credentials_async`).
    pub async fn rewrap_rows_async(
        &self,
        rows: Vec<CredentialSecret>,
        _now: u64,
    ) -> RecordStoreResult<crate::governance::at_rest::Rewrap> {
        let Some(keys) = self.at_rest_keys() else {
            return Ok(Default::default());
        };
        let mut pass = crate::governance::at_rest::Rewrap::default();
        for row in rows {
            if row.meta.revoked_at.is_some() {
                continue;
            }
            let Some(plain) = crate::governance::at_rest::stale(&keys, &row.meta, &row.secret)
            else {
                continue;
            };
            let _claim = self.identity_key_guard(&row.meta.key_id).await;
            let sealed = keys
                .seal(&row.meta, plain.as_bytes())
                .map_err(RecordStoreError::from)?;
            let commit = self.core.identity().rewrap_committed(&row, &sealed).await?;
            if commit.changed {
                pass.resealed += 1;
                self.publish_identity(commit);
            } else {
                pass.pending += 1;
            }
        }
        if pass.resealed > 0 {
            crate::audit_ring::AUDIT.record_by(
                "credential.at_rest.rewrap",
                &format!("kid:{} rows:{}", keys.kid(), pass.resealed),
                crate::audit_ring::OUTCOME_APPLIED,
                "busbar",
            );
        }
        Ok(pass)
    }
}

/// The identity cache maps: key revisions, credential revisions, live keys by id, credentials.
pub(crate) type IdentityCacheMaps = (
    foldhash::HashMap<String, u64>,
    foldhash::HashMap<String, u64>,
    foldhash::HashMap<String, std::sync::Arc<VirtualKey>>,
    CredentialIndex,
);

/// `identity_runtime`: the identity cache's revision, key and credential maps, rebuilt from a
/// confirmed snapshot (boot and refresh).
pub(crate) fn identity_runtime_cache_maps(
    keys: Vec<VirtualKey>,
    credentials: Vec<CredentialSecret>,
    now: u64,
) -> IdentityCacheMaps {
    let key_revisions = keys
        .iter()
        .map(|key| (key.id.clone(), key.revision))
        .collect();
    let credential_revisions = credentials
        .iter()
        .map(|cred| (cred.meta.id.clone(), cred.meta.revision))
        .collect();
    let by_id: foldhash::HashMap<_, _> = keys
        .into_iter()
        .filter(|key| key.deleted_at.is_none())
        .map(|key| (key.id.clone(), std::sync::Arc::new(key)))
        .collect();
    let by_credential = credentials
        .into_iter()
        .filter(|cred| cred.meta.is_live(now))
        .filter_map(|cred| {
            by_id.get(&cred.meta.key_id).map(|key| {
                (
                    (cred.meta.kind.clone(), cred.meta.public_id.clone()),
                    (key.clone(), cred),
                )
            })
        })
        .collect();
    (key_revisions, credential_revisions, by_id, by_credential)
}

/// `mint_policy`: the runtime mint policy, resolved once at boot from `auth.policy`.
pub(crate) fn mint_policy_from_auth(
    auth: Option<&crate::config::AuthCfg>,
) -> crate::governance::mint_policy::MintPolicy {
    use crate::governance::mint_policy::{MintPolicy, RoleCeiling};
    let Some(policy) = auth.map(|a| &a.policy) else {
        return MintPolicy::default();
    };
    let modes_to_wire = |m: &Option<Vec<crate::config::BindingMode>>| {
        m.as_ref()
            .map(|list| list.iter().map(|b| b.as_str().to_string()).collect())
    };
    let ceilings = policy
        .mint_ceilings
        .iter()
        .map(|(role, c)| {
            (
                role.clone(),
                RoleCeiling {
                    max_ttl_secs: c
                        .max_ttl
                        .as_deref()
                        .and_then(|s| crate::config::parse::parse_duration_secs(s).ok()),
                    grants: c.plane_grants.clone(),
                    binding_modes: modes_to_wire(&c.binding_modes),
                },
            )
        })
        .collect();
    MintPolicy {
        self_mint: policy.self_mint,
        block_max_ttl_secs: policy
            .max_ttl
            .as_deref()
            .and_then(|s| crate::config::parse::parse_duration_secs(s).ok()),
        block_binding_modes: modes_to_wire(&policy.binding_modes),
        ceilings,
        delegated: crate::governance::delegate_mint::DelegatedMintPolicy::from_cfg(
            &policy.delegated_mint,
        ),
    }
}

/// `group_provision`: validation messages, written `; `-separated.
struct GroupProvisionJoined<'a>(&'a [String]);

impl std::fmt::Display for GroupProvisionJoined<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, message) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            f.write_str(message)?;
        }
        Ok(())
    }
}

/// `group_provision`: the next App snapshot with one group added and the tree re-validated
/// (operator group changes and mint auto-provisioning, control plane).
pub(crate) fn group_provision_build(
    current: &crate::state::App,
    name: &str,
    cfg: crate::config::GroupCfg,
) -> Result<crate::state::App, crate::config::transaction::TxnError> {
    use crate::config::transaction::TxnError;
    use crate::governance::group_provision::{member_set_known, MAX_GROUP_NAME_LEN};
    if name.trim().is_empty() {
        return Err(TxnError::Validation("group name must not be empty".into()));
    }
    if name.len() > MAX_GROUP_NAME_LEN {
        return Err(TxnError::Validation(format!(
            "group name is {} chars; must be <= {MAX_GROUP_NAME_LEN}",
            name.len()
        )));
    }

    let mut groups = current.groups_registry.clone();
    groups.insert(name.to_string(), cfg);
    let mut errors = Vec::new();
    crate::config::groups::validate_groups(&groups, &|p| member_set_known(current, p), &mut errors);
    // A scoped unit limit or budget must be able to count on its scope's plane, here as at
    // validation: a group change made through the admin surface is no way around the rule.
    crate::config_validate::scoped_units::judge_groups(&groups, &current.grammar, &mut errors);
    if !errors.is_empty() {
        return Err(TxnError::Validation(format!(
            "invalid group `{name}`: {}",
            GroupProvisionJoined(&errors)
        )));
    }
    let mut next = current.clone();
    next.config_version = current.config_version.wrapping_add(1);
    next.replace_groups(groups).map_err(|errors| {
        TxnError::Validation(format!(
            "invalid group `{name}`: {}",
            GroupProvisionJoined(&errors)
        ))
    })?;
    Ok(next)
}

/// `group_provision`: an existing group's parent as a refusal names it: `` `name` ``, or
/// `<root>`.
struct GroupProvisionParent<'a>(Option<&'a str>);

impl std::fmt::Display for GroupProvisionParent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(p) => write!(f, "`{p}`"),
            None => f.write_str("<root>"),
        }
    }
}

/// `group_provision`: plan a key mint's group, auto-provisioning a leaf under `parent` when the
/// group does not exist yet. Off the request path: its only callers are the admin key mint
/// (`busbar-core-admin` keys) and the self-serve mint's handle provisioner (`auth::self_keys`),
/// both control-plane mints.
pub(crate) fn group_provision_plan_mint(
    current: &std::sync::Arc<crate::state::App>,
    group: &str,
    parent: Option<&str>,
    actor: &str,
) -> Result<Option<std::sync::Arc<crate::state::App>>, crate::config::transaction::TxnError> {
    use crate::config::transaction::TxnError;
    use crate::governance::group_provision::{refusal, MAX_GROUP_NAME_LEN};
    if current.cost.group_named(group).is_some() {
        if let Some(want) = parent {
            let actual = current
                .groups_registry
                .get(group)
                .and_then(|g| g.parent.as_deref());
            if actual != Some(want) {
                return Err(refusal(
                    TxnError::Conflict,
                    format_args!(
                        "group `{group}` already exists with parent {}; the mint named parent \
                         `{want}` — a mint cannot re-home an existing group (PATCH the group to \
                         re-parent it, or drop `parent` to bind as-is)",
                        GroupProvisionParent(actual),
                    ),
                ));
            }
        }
        return Ok(None);
    }

    let Some(parent) = parent else {
        return Err(refusal(
            TxnError::Validation,
            format_args!(
                "group '{group}' does not exist in the top-level groups block; either configure it \
                 first, or pass `parent: <existing-group>` to auto-provision it as a leaf (e.g. \
                 `parent: team-payments` creates {group} under team-payments and binds the key)"
            ),
        ));
    };
    if parent.len() > MAX_GROUP_NAME_LEN {
        return Err(refusal(
            TxnError::Validation,
            format_args!(
                "parent name is {} chars; must be <= {}",
                parent.len(),
                MAX_GROUP_NAME_LEN
            ),
        ));
    }

    if current.cost.group_named(parent).is_none() {
        return Err(refusal(
            TxnError::Validation,
            format_args!(
                "cannot auto-provision `{group}`: its `parent: {parent}` does not exist in the \
                 top-level groups block; name an existing team/org group"
            ),
        ));
    }

    if current.base_group_names.contains(group) {
        return Err(refusal(
            TxnError::Conflict,
            format_args!(
                "group `{group}` is defined in the base config file; edit config.yaml (the API \
                 cannot silently shadow operator file config)"
            ),
        ));
    }

    let ceiling = current.max_auto_provisioned_groups;
    if ceiling > 0 && current.groups_registry.len() >= ceiling {
        return Err(refusal(
            TxnError::Conflict,
            format_args!(
                "cannot auto-provision `{group}`: this server already has {} group(s), at the \
                 `limits.max_auto_provisioned_groups` ceiling of {ceiling}. Delete an unused \
                 group, raise the ceiling, or bind the key to an existing group",
                current.groups_registry.len(),
            ),
        ));
    }
    let leaf = crate::config::groups::provision_child(&current.groups_registry, parent);
    match group_provision_build(current, group, leaf) {
        Ok(next) => Ok(Some(std::sync::Arc::new(next))),
        Err(e) => {
            let resource = crate::cold::governance::runtime::group_provision_resource(group);
            crate::audit_ring::AUDIT.record_by(
                "group.provision",
                &resource,
                crate::audit_ring::OUTCOME_REJECTED,
                actor,
            );
            Err(e)
        }
    }
}

use crate::governance::BudgetCell;
use crate::persistence::observations::BudgetTotal;

/// `native_runtime`: each scraped bucket's usage cell and its (bucket, window), read in bucket
/// order (the /metrics scrape).
pub(crate) async fn native_runtime_scrape_cells<'b>(
    state: &crate::governance::GovState,
    buckets: &[(&'b str, &str)],
    now: u64,
) -> RecordStoreResult<(Vec<BudgetCell>, Vec<(&'b str, u64)>)> {
    let mut cells = Vec::with_capacity(buckets.len());
    let mut windows = Vec::with_capacity(buckets.len());
    for (id, period) in buckets {
        let window = crate::governance::budget_window(period, now);
        cells.push(state.bucket_cell_async(id, window).await?);
        windows.push((*id, window));
    }
    Ok((cells, windows))
}

impl crate::governance::money_view::Inputs {
    /// `money_view`: everything one bucket's derived figure depends on, read for one usage view.
    /// `now_ms` is the viewing operation's wall reading: one scrape views every bucket at it. Off
    /// the request path: the admin usage views and the /metrics scrape (`GovState::viewed_usage`).
    pub(crate) fn of(
        cost: &crate::cost::CostBasis,
        period: &str,
        include_fee: bool,
        cell: &BudgetCell,
        now_ms: u64,
    ) -> Self {
        let history = crate::rate_apply::dated_history().map(|h| {
            let view = h.current();
            let (len, in_force) = (
                view.entries().len(),
                view.entry_at(now_ms).map(|entry| entry.id()),
            );
            (h, len, in_force)
        });
        Self {
            period: period.to_owned(),
            include_fee,
            facts: crate::governance::money_view::Facts {
                window_start: cell.window_start,
                requests: cell.requests,
                billable_requests: cell.billable_requests,
                fee_eras: cell.fee_eras.clone(),
                lanes: (cell.lanes.iter())
                    .map(|m| (m.lane.clone(), m.cohort(), m.cur.clone()))
                    .collect(),
            },
            cost_generation: cost.generation(),
            history,
        }
    }
}

impl crate::governance::money_view::MoneyView {
    /// `money_view`: keep a bucket's derived figure (or its refusal) and the inputs it was priced
    /// from. A bucket already in the memo is re-keyed in place; only its first figure spells its
    /// key. Off the request path: the admin usage views and the /metrics scrape.
    pub(crate) fn keep(
        &self,
        bucket_id: &str,
        inputs: crate::governance::money_view::Inputs,
        usage: Result<crate::governance::DerivedUsage, busbar_kernel_ledger::cost::MoneyError>,
    ) {
        let mut memo = self.memo.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(kept) = memo.get_mut(bucket_id) {
            *kept = (inputs, usage);
            return;
        }
        memo.insert(bucket_id.to_owned(), (inputs, usage));
    }
}

impl crate::governance::GovState {
    /// `native_runtime`: one bucket's viewed usage from a cell and observation total already
    /// read, viewed at the caller's wall reading `now_ms`, its priced figure memoized per bucket.
    /// Off the request path: the admin usage views (`viewed_bucket_usage_async`) and the /metrics
    /// scrape (`scrape_usage_async`).
    pub(crate) fn viewed_usage(
        &self,
        cost: &crate::cost::CostBasis,
        bucket_id: &str,
        budget_period: &str,
        include_request_fee: bool,
        cell: &BudgetCell,
        observed: &BudgetTotal,
        now_ms: u64,
    ) -> RecordStoreResult<crate::governance::DerivedUsage> {
        use crate::governance::money_refusal;
        if observed.spent_nanos != 0 || !observed.units.is_empty() {
            return self
                .price_observed_cell(cost, include_request_fee, cell, observed)?
                .map_err(|error| money_refusal(bucket_id, &error));
        }
        let inputs = crate::governance::money_view::Inputs::of(
            cost,
            budget_period,
            include_request_fee,
            cell,
            now_ms,
        );
        let priced = match self.money_view.fresh(bucket_id, &inputs) {
            Some(priced) => priced,
            None => {
                let priced = self.price_cell(cost, include_request_fee, cell)?;
                self.money_view.keep(bucket_id, inputs, priced.clone());
                priced
            }
        };
        priced.map_err(|error| money_refusal(bucket_id, &error))
    }

    /// `native_runtime`: the /metrics view of many buckets (keys or group buckets, each with its
    /// budget period) in one pass: the accounting marker once, each bucket's usage cell once
    /// (shared by spend, unit counts and per-lane totals) and the observation budgets in batches. A key
    /// listing the caller just read is the authority for this scrape, so no key record is re-read.
    /// Off the request path: the /metrics scrape.
    pub async fn scrape_usage_async(
        &self,
        cost: &crate::cost::CostBasis,
        buckets: &[(&str, &str)],
        now: u64,
    ) -> RecordStoreResult<Vec<crate::governance::KeyScrape>> {
        let (cells, windows) = native_runtime_scrape_cells(self, buckets, now).await?;
        let observed = self.observation_totals_async(&windows).await?;
        // One reading for the scrape, after its last await: every bucket is viewed at it.
        let now_ms = crate::store::now_ms();
        buckets
            .iter()
            .zip(cells)
            .zip(observed)
            .map(|((&(id, period), cell), observed)| {
                let lanes = crate::governance::lanes(&cell, &observed)?;
                let usage = self.viewed_usage(cost, id, period, true, &cell, &observed, now_ms)?;
                Ok::<_, RecordStoreError>(crate::governance::KeyScrape { usage, lanes })
            })
            .collect()
    }
}

/// `native_runtime`: observation totals for many (bucket, window) pairs: one store open, one
/// accounting-marker read, budgets read in batches of the store scan limit (admin views and the
/// /metrics scrape).
pub(crate) async fn native_runtime_observation_totals(
    state: &crate::governance::GovState,
    core: &std::sync::Arc<crate::persistence::facade::CoreStore>,
    buckets: &[(&str, u64)],
) -> RecordStoreResult<Vec<BudgetTotal>> {
    use crate::persistence::observations::ObservationStore;
    let none = || buckets.iter().map(|_| BudgetTotal::default()).collect();
    if buckets.is_empty() || !ObservationStore::supports(core) {
        return Ok(none());
    }
    let store =
        ObservationStore::open(core.clone()).map_err(|e| RecordStoreError::from(e.to_string()))?;
    if !store
        .has_accounting()
        .await
        .map_err(|e| RecordStoreError::from(e.to_string()))?
    {
        return Ok(none());
    }
    let ids: Vec<String> = buckets
        .iter()
        .map(|(bucket, window)| crate::plane_driver::observation_budget_id(bucket, *window))
        .collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    // Hold every participating cell through the batched read and publication.
    // Overlapping batches acquire each distinct claim once in a common order.
    let mut ordered = ids.clone();
    ordered.sort_unstable();
    ordered.dedup();
    let mut claims = Vec::with_capacity(ordered.len());
    for id in ordered {
        claims.push(state.observation_claims.claim_async(id.to_owned()).await);
    }
    let totals = store
        .budgets(&ids)
        .await
        .map_err(|e| RecordStoreError::from(e.to_string()))?;
    for ((bucket, window), total) in buckets.iter().zip(&totals) {
        state.cache_observation_total(bucket, *window, total.clone());
    }
    Ok(totals)
}

/// `native_runtime`: one bucket's per-lane totals, the cell's lane counts plus the observed
/// lanes (admin views and the /metrics scrape).
pub(crate) fn native_runtime_lanes<'a>(
    counted: impl Iterator<Item = (&'a str, &'a std::collections::BTreeMap<String, Count>)> + Clone,
    observed: &BudgetTotal,
) -> RecordStoreResult<Vec<(String, std::collections::BTreeMap<String, Count>)>> {
    use std::collections::BTreeMap;
    let overflow = std::cell::Cell::new(false);
    let counted = counted.map(|(lane, cur)| (lane, cur.clone()));
    let by_lane = busbar_kernel_ledger::usage::by_lane(counted, |a, b| {
        a.checked_add(b).unwrap_or_else(|_| {
            overflow.set(true);
            Count::ZERO
        })
    });
    if overflow.get() {
        return Err(RecordStoreError("lane count total overflow".into()));
    }
    let mut by_lane: BTreeMap<String, BTreeMap<String, Count>> = by_lane.into_iter().collect();
    for (lane, units) in &observed.units {
        let counts = by_lane.entry(lane.clone()).or_default();
        for (class, count) in units {
            let entry = counts.entry(class.clone()).or_default();
            *entry = entry
                .checked_add(*count)
                .map_err(|_| RecordStoreError("observation lane count overflow".into()))?;
        }
    }
    Ok(by_lane.into_iter().collect())
}

/// Build a provisioned group tree with fresh native owners, under the current configuration
/// transaction. The serving App is only a planning snapshot; it cannot be published again.
pub(crate) async fn group_provision_generation(
    current: &crate::state::App,
    groups: std::collections::BTreeMap<String, crate::config::GroupCfg>,
) -> Result<
    (
        crate::state::App,
        Option<crate::GovCredentialRotation>,
        crate::InstalledLimits,
    ),
    crate::config::transaction::TxnError,
> {
    use crate::config::grammar::{Fetch, PhaseOneIn};
    use crate::config::transaction::TxnError;
    use std::sync::Arc;
    let config_path = current.config_path.as_deref().ok_or_else(|| {
        TxnError::Validation("group provisioning requires a configuration file".into())
    })?;
    let grammar = current
        .grammar
        .get()
        .map_err(|error| TxnError::Validation(error.into()))?;
    let overlay = current.overlay_path.clone().ok_or_else(|| {
        "running config has no Store overlay anchor; restart to bootstrap it".to_owned()
    });
    let read = crate::appbuild::read_disk_candidate(
        config_path,
        current.providers_override.as_deref(),
        crate::config::EnvSubst::Strict,
        &*current.root_rules,
        overlay,
        grammar,
    )
    .await
    .map_err(TxnError::Validation)?;
    crate::config::security_policy::precheck(current, &read.candidate)?;
    let plugins = read.candidate.plugins.clone();
    let pins = read.pins().clone();
    let blocked = read.candidate.blocked_metadata_hosts.clone();
    let rules = Arc::clone(&current.root_rules);
    let prepared = tokio::task::spawn_blocking(move || {
        crate::appbuild::fetch_for_read(&plugins, &blocked)?;
        crate::config::grammar::prepare_read_for(
            &PhaseOneIn {
                plugins: &plugins,
                dir: std::path::Path::new(&plugins.dir),
                pins: &pins,
                fetch: Fetch::Reload,
            },
            &*rules,
        )
        .map(Arc::new)
        .map_err(String::from)
    })
    .await
    .map_err(|_| TxnError::Internal)?
    .map_err(TxnError::Validation)?;
    let mut loaded = read
        .typed_prepared(
            config_path,
            current.providers_override.as_deref(),
            crate::config::EnvSubst::Strict,
            &*current.root_rules,
            prepared,
        )
        .map_err(TxnError::Validation)?;
    let mut cfg = loaded.disk_candidate().map_err(TxnError::Validation)?;
    let base_hooks = loaded.resource_ownership.hook_names().clone();
    let base_groups = loaded.resource_ownership.group_names().clone();
    if let Some(doc) = loaded.overlay_doc.take() {
        crate::config::overlay::merge_into(&mut cfg, doc);
    }
    cfg.groups = groups;
    let (mut next, rotation, limits) = Box::pin(crate::build_app_from_config(
        cfg,
        loaded.deploy.plugins.clone(),
        loaded.overlay_path,
        base_hooks,
        base_groups,
        (Some(config_path.to_owned()), Some(loaded.providers_path)),
        Some(current),
        &current.root_rules,
    ))
    .await
    .map_err(TxnError::Validation)?;
    crate::config::readback::ConfiguredView::capture_documents(
        &mut next,
        &loaded.deploy,
        &loaded.defs,
    );
    Ok((next, rotation, limits))
}
