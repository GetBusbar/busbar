// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 17: engine events as rows of the one `/audit` feed. Each carries the
//! principal `node:<id>` (the stable node id, which names the chain), is sealed in the admin chain
//! on the cold path, and is emitted on a state transition only. Rows are coalesced per (action,
//! instance) to at most one per second; the folded ones are counted in `data.coalesced`.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Mutex;

use super::auditlog::{try_emit_engine_row, AuditRowInput};
use crate::audit_ring::AuditData;
use busbar_contract::vocab::{OUTCOME_APPLIED, OUTCOME_DEGRADED};

/// Principal of every engine event on a node whose identity is not yet published.
const UNPUBLISHED_NODE: &str = "node:unpublished";

/// One engine event, before it is a row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineEvent {
    pub action: &'static str,
    pub kind: Option<String>,
    pub instance: Option<String>,
    /// `info`, `warning` or `error`; empty is `info`.
    pub severity: &'static str,
    pub outcome: Option<&'static str>,
    pub message: String,
    /// A JSON object; empty means `{}`.
    pub data: String,
}

/// The principal of an engine event: `node:<node_id>`.
#[must_use]
pub fn node_principal(node_id: Option<&str>) -> String {
    match node_id {
        Some(id) => format!("node:{id}"),
        None => UNPUBLISHED_NODE.to_string(),
    }
}

/// `data` with `"coalesced": folded` added when `folded` is not zero.
#[must_use]
pub fn data_with_coalesced(data: &str, folded: u64) -> String {
    let data = if data.trim().is_empty() {
        "{}"
    } else {
        data.trim()
    };
    if folded == 0 {
        return data.to_string();
    }
    let body = data.strip_suffix('}').unwrap_or(data).trim_end();
    let sep = if body.ends_with('{') { "" } else { "," };
    format!("{body}{sep}\"coalesced\":{folded}}}")
}

/// The audit row of `event` as written by `node_id`, with `folded` earlier events coalesced into it.
#[must_use]
pub fn event_row(event: &EngineEvent, node_id: Option<&str>, folded: u64) -> AuditRowInput {
    let resource = match (&event.kind, &event.instance) {
        (Some(kind), Some(instance)) => format!("{kind}:{instance}"),
        (None, Some(instance)) => instance.clone(),
        _ => node_id.map_or_else(|| "node".to_string(), |id| format!("node:{id}")),
    };
    AuditRowInput {
        action: event.action.to_string(),
        resource,
        outcome: event.outcome.unwrap_or(OUTCOME_APPLIED).to_string(),
        principal: node_principal(node_id),
        kind: event.kind.clone(),
        instance: event.instance.clone(),
        severity: event.severity.to_string(),
        message: event.message.clone(),
        data: AuditData::from_json(&data_with_coalesced(&event.data, folded)).unwrap_or_default(),
        ..Default::default()
    }
}

/// The most transition rows a refusing audit queue holds apart, in order ([`Coalescer`]); the rest are counted into
/// one summary row per key.
pub(crate) const TRANSITIONS_HELD_MAX: usize = 1_024;

/// Per (action, instance) state: the second of the last row and the events folded since.
#[derive(Debug, Default)]
pub struct Coalescer {
    seen: HashMap<(&'static str, String), (u64, u64)>,
    /// Rows the admin audit queue refused (PERF-1-AUDIT C.2): each stays due here, with every
    /// later event of its key folded into its `data.coalesced`, until the queue takes it. At most
    /// one per key, so this is bounded by the key set.
    held: HashMap<(&'static str, String), (EngineEvent, u64)>,
    /// Transition rows (`engine_transition`) the queue refused, each due on its own, in order: never
    /// coalesced. At most [`TRANSITIONS_HELD_MAX`]; past it a refused transition folds into its key's one held
    /// summary row in `held`, which counts it.
    transitions: Vec<EngineEvent>,
}

impl Coalescer {
    /// `Some(folded)` when a row is due at second `now` (`folded` events were absorbed since the last
    /// row); `None` when this event folds into the row already written this second, or into the
    /// row its key holds.
    pub fn admit(&mut self, action: &'static str, instance: &str, now: u64) -> Option<u64> {
        let key = (action, instance.to_string());
        if let Some((_, folded)) = self.held.get_mut(&key) {
            *folded += 1;
            return None;
        }
        match self.seen.get_mut(&key) {
            Some((last, folded)) if *last == now => {
                *folded += 1;
                None
            }
            Some((last, folded)) => {
                let due = *folded;
                *last = now;
                *folded = 0;
                Some(due)
            }
            None => {
                self.seen.insert(key, (now, 0));
                Some(0)
            }
        }
    }

    /// Keep `event`, refused by the queue with `folded` events in it, due under its key.
    pub fn hold(&mut self, event: EngineEvent, folded: u64) {
        let key = (event.action, event.instance.clone().unwrap_or_default());
        let entry = self.held.entry(key).or_insert((event, 0));
        entry.1 = entry.1.saturating_add(folded);
    }

    /// Keep a transition row the queue refused, in order and apart from every other: a later transition of the
    /// same instance is never folded into it.
    fn hold_distinct(&mut self, event: EngineEvent) {
        if self.transitions.len() < TRANSITIONS_HELD_MAX {
            self.transitions.push(event);
            return;
        }
        // Full (designer 2A point 8): the row is not kept on its own, and it is not lost either: the first past the
        // cap is its key's summary row, and every later one is counted into it (`data.coalesced`).
        let key = (event.action, event.instance.clone().unwrap_or_default());
        match self.held.get_mut(&key) {
            Some((_, folded)) => *folded = folded.saturating_add(1),
            None => {
                self.held.insert(key, (event, 0));
            }
        }
    }

    /// Every held row, to be offered again (each with the events folded into it).
    pub fn take_held(&mut self) -> Vec<(EngineEvent, u64)> {
        self.held.drain().map(|(_, held)| held).collect()
    }

    /// How many rows are held.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }
}

static COALESCER: Mutex<Option<Coalescer>> = Mutex::new(None);

thread_local! {
    /// Writing a row may itself log a diagnostic; that diagnostic must not become another row.
    static EMITTING: Cell<bool> = const { Cell::new(false) };
}

fn with_coalescer<T>(work: impl FnOnce(&mut Coalescer) -> T) -> T {
    work(
        COALESCER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert_with(Coalescer::default),
    )
}

/// Write `event` to the admin audit, coalesced. Cold path only: it takes a lock and seals a row.
/// A row the queue refuses is never lost: it stays due in the coalescer (PERF-1-AUDIT C.2).
pub fn engine_event(event: EngineEvent) {
    if EMITTING.with(Cell::get) {
        return;
    }
    let instance = event.instance.as_deref().unwrap_or_default();
    let due = with_coalescer(|c| c.admit(event.action, instance, busbar_kernel::store::now()));
    let Some(folded) = due else { return };
    seal(event, folded);
}

/// Offer `event`'s row (`folded` events in it); a refusal holds it in the coalescer.
fn seal(event: EngineEvent, folded: u64) {
    let node =
        crate::persistence::boot_identity::live().map(|live| live.identity().stable.to_string());
    EMITTING.with(|flag| flag.set(true));
    let queued = try_emit_engine_row(event_row(&event, node.as_deref(), folded));
    EMITTING.with(|flag| flag.set(false));
    if !queued {
        with_coalescer(|c| c.hold(event, folded));
    }
}

/// Write a state TRANSITION as its own row: never coalesced (PLUGIN-FAULT-POLICY v3 N8: two transitions of one
/// instance in one second are two rows, each with its own state). Cold path only, like [`engine_event`]; a row
/// the queue refuses is held apart and offered again in order, never folded into another.
pub fn engine_transition(event: EngineEvent) {
    if EMITTING.with(Cell::get) {
        return;
    }
    seal_transition(event);
}

/// Offer a transition row; a refusal holds it apart.
fn seal_transition(event: EngineEvent) {
    let node =
        crate::persistence::boot_identity::live().map(|live| live.identity().stable.to_string());
    EMITTING.with(|flag| flag.set(true));
    let queued = try_emit_engine_row(event_row(&event, node.as_deref(), 0));
    EMITTING.with(|flag| flag.set(false));
    if !queued {
        with_coalescer(|c| c.hold_distinct(event));
    }
}

/// Offer every held engine row again: the drain freed room.
pub fn retry_held_events() {
    if EMITTING.with(Cell::get) {
        return;
    }
    for (event, folded) in with_coalescer(Coalescer::take_held) {
        seal(event, folded);
    }
    for event in with_coalescer(|c| std::mem::take(&mut c.transitions)) {
        seal_transition(event);
    }
}

/// `audit.backpressure`: the admin audit queue refused a row of `class` (an operator place, or
/// a row its owner now holds). Coalesced like every engine event; nothing was lost.
#[must_use]
pub fn audit_backpressure(class: &'static str) -> EngineEvent {
    EngineEvent {
        action: "audit.backpressure",
        instance: Some(class.to_string()),
        severity: "warning",
        message:
            "the admin audit queue is full; the row is held by its owner or its action was refused"
                .into(),
        data: format!("{{\"class\":{}}}", json_str(class)),
        ..Default::default()
    }
}

fn json_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `node.boot`: the node is up. `posture` names each unsafe posture it booted in (an open relay, an
/// ephemeral store, an overlay that was ignored).
#[must_use]
pub fn node_boot(posture: &[&str]) -> EngineEvent {
    let words: Vec<String> = posture.iter().map(|word| json_str(word)).collect();
    EngineEvent {
        action: "node.boot",
        severity: if posture.is_empty() {
            "info"
        } else {
            "warning"
        },
        message: "node booted".into(),
        data: format!("{{\"posture\":[{}]}}", words.join(",")),
        ..Default::default()
    }
}

/// `node.drain`: the node began its shutdown drain.
#[must_use]
pub fn node_drain() -> EngineEvent {
    EngineEvent {
        action: "node.drain",
        message: "node draining".into(),
        ..Default::default()
    }
}

/// `store.restored`: this node found the Store behind its restore witness and bumped the restore
/// epoch (#331). Everything the Store held after the backup point is gone; see the operations guide.
#[must_use]
pub fn store_restored(
    check: crate::persistence::restore::RestoreCheck,
    rewind: crate::persistence::restore::Rewind,
) -> EngineEvent {
    EngineEvent {
        action: "store.restored",
        severity: "error",
        message: "the Store was restored to an older backup".into(),
        data: format!(
            "{{\"restore_epoch\":{},\"detected_at\":{},\"witnessed_seq\":{},\"witnessed_epoch\":{},\"stored_seq\":{},\"stored_epoch\":{}}}",
            check.band.epoch,
            check.band.at,
            rewind.witnessed_seq,
            rewind.witnessed_epoch,
            rewind.stored_seq,
            rewind.stored_epoch
        ),
        ..Default::default()
    }
}

/// `store.disconnected`: the audit flusher has not committed to the Store for longer than the stall
/// limit (BUSBAR-2060), so requests that need a record are refused. Written once per outage, when
/// the stall is first reported; the row is queued in memory and is sealed once the Store commits
/// again. The flusher's error text is not carried: it may name the Store's endpoint (see the log).
/// If the process exits before the Store commits again, this row is lost: the Store is the audit
/// medium, so that outage's record is the BUSBAR-2060 log line and the `DURABILITY_STALLED`
/// diagnostic count, not an audit row.
#[must_use]
pub fn store_disconnected() -> EngineEvent {
    EngineEvent {
        action: "store.disconnected",
        kind: Some("store".into()),
        severity: "error",
        outcome: Some(OUTCOME_DEGRADED),
        message: "records have not been committed to the Store for longer than the stall limit; \
                  requests that need a record are refused"
            .into(),
        ..Default::default()
    }
}

/// `store.connected`: the audit flusher committed again after a reported stall; durable service
/// resumed. Written only after a `store.disconnected`, so the two bound every outage.
#[must_use]
pub fn store_connected() -> EngineEvent {
    EngineEvent {
        action: "store.connected",
        kind: Some("store".into()),
        severity: "info",
        message: "records commit to the Store again; durable service resumed".into(),
        ..Default::default()
    }
}

/// `plugin.health`: the live plugin instance `instance` of `kind` changed health state, one row per
/// transition of its breaker (PLUGIN-FAULT-POLICY v3), written with [`engine_transition`] so no two
/// are folded. `data` carries two closed words (the host's `HealthState` and `HealthCause`,
/// plugin-loader `instance`): `state` is `open` (its callers are refused until it recovers by
/// itself), `probing` (one recovery probe may enter), `closed` (recovered), `stopped` (integrity
/// evidence: refused until a restart or a reload opens it again from a verified image) or `reopened`
/// (the operator reopened an open instance); `cause` is `fault`, `hung`, `integrity`, `cooldown`, `probe`, `returned` or `operator`.
/// `open` and `stopped` are errors, `probing` a warning, the rest info. Nothing the plugin said is
/// carried.
#[must_use]
pub fn plugin_health(
    kind: &str,
    instance: &str,
    state: &'static str,
    cause: &'static str,
) -> EngineEvent {
    let (severity, outcome) = match state {
        "closed" | "reopened" => ("info", None),
        "probing" => ("warning", Some(OUTCOME_DEGRADED)),
        _ => ("error", Some(OUTCOME_DEGRADED)),
    };
    EngineEvent {
        action: "plugin.health",
        kind: Some(kind.to_string()),
        instance: Some(instance.to_string()),
        severity,
        outcome,
        message: "a plugin instance changed health state".into(),
        data: format!(
            "{{\"cause\":{},\"state\":{}}}",
            json_str(cause),
            json_str(state)
        ),
    }
}

/// `plugin.declined` (OWNER, the one generic load step: settings > validate > load or fail): the plugin refused to
/// load instance `instance` of kind `kind` with FAIL `code` and its own `reason`, which the loader already scrubbed
/// and cut as every plugin text. The instance is not loaded. An error; the message is
/// `plugin declined to load: <reason>`, the reason and the code also in the data.
#[must_use]
pub fn plugin_declined(kind: &str, instance: &str, code: u32, reason: &str) -> EngineEvent {
    EngineEvent {
        action: "plugin.declined",
        kind: Some(kind.to_string()),
        instance: Some(instance.to_string()),
        severity: "error",
        outcome: Some(OUTCOME_DEGRADED),
        message: format!("plugin declined to load: {reason}"),
        data: format!("{{\"code\":{code},\"reason\":{}}}", json_str(reason)),
    }
}

/// `diagnostic.raised`: a diagnostic of severity `Actionable` fired (`count` is the times so far).
#[must_use]
pub fn diagnostic_raised(code: u16, name: &str, count: u64) -> EngineEvent {
    EngineEvent {
        action: "diagnostic.raised",
        instance: Some(code.to_string()),
        severity: "warning",
        message: name.to_string(),
        data: format!(
            "{{\"code\":{code},\"count\":{count},\"name\":{}}}",
            json_str(name)
        ),
        ..Default::default()
    }
}

static RAISED: Mutex<Option<HashMap<u16, u64>>> = Mutex::new(None);

/// Count one raising of diagnostic `code` and write its `diagnostic.raised` row (coalesced).
pub fn note_diagnostic(code: u16, name: &str) {
    let count = {
        let mut guard = RAISED.lock().unwrap_or_else(|p| p.into_inner());
        let n = guard
            .get_or_insert_with(HashMap::new)
            .entry(code)
            .or_insert(0);
        *n += 1;
        *n
    };
    engine_event(diagnostic_raised(code, name, count));
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/events_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/transition_rows_tests.rs"]
mod transition_rows_tests;
