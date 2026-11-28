// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic ledger's posting context (SDK rc.2 money ruling): every kind's LEDGER rows, kept per request
//! and handed to core's poster once, at the request's end.
//!
//! A LEDGER row is `{thing, total_micros}`: the request's total so far of a thing the stating image declared
//! (D_LEDGER). Core keeps the LATEST total per (request, kind, instance, thing): a later row replaces an earlier
//! one (a lower total lowers the bill), the same row twice changes nothing (idempotent), and the kept totals are
//! posted once, when the request ends ([`RequestLedger::take`]).
//!
//! Which request a row belongs to is the call's own context ([`crate::CallCx::ledger`], a [`LedgerKey`]): the
//! kernel names the unit of work a call is made for at each kind's call site; a call made for no request (an
//! export delivery, a background tick, a boot check) carries [`LedgerKey::NONE`]. The kernel opens a request's
//! ledger when it registers the unit ([`open`]) and holds it for the unit's life; a row for a key no open ledger
//! holds is handed to the process [`LedgerSink`] as an unattributed row (never silently dropped).
//!
//! Every row, attributed or not, is handed to the sink's audit first ([`LedgerSink::audited`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use busbar_plugin_sdk::types::KindCode;

/// The request a call is made for, as its ledger knows it: the unit number the kernel registered for it.
/// [`Self::NONE`]: the call is made for no request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LedgerKey(u64);

impl LedgerKey {
    /// No request: a row stated in this call's answer is unattributed.
    pub const NONE: Self = Self(0);

    /// The ledger of unit `unit` (0 is [`Self::NONE`]).
    #[must_use]
    pub const fn unit(unit: u64) -> Self {
        Self(unit)
    }

    /// The unit number, 0 for [`Self::NONE`].
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Who stated a row: the instance's kind and configured name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Stater {
    pub kind: KindCode,
    pub instance: Box<str>,
}

impl Ord for Stater {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        ((self.kind as u32), &self.instance).cmp(&((other.kind as u32), &other.instance))
    }
}

impl PartialOrd for Stater {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One request's kept rows: the latest total per (stater, thing).
#[derive(Debug, Default)]
pub struct RequestLedger {
    rows: Mutex<BTreeMap<(Stater, Box<str>), u64>>,
}

impl RequestLedger {
    fn keep(&self, stater: &Stater, thing: &str, total_micros: u64) {
        // The latest total replaces the earlier one (a lower total lowers it; the same total changes nothing).
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((stater.clone(), thing.into()), total_micros);
    }

    /// Move every row of `earlier` here. A row this ledger already keeps for the same (stater, thing) is
    /// newer and stays.
    fn adopt(&self, earlier: &Self) {
        let rows =
            std::mem::take(&mut *earlier.rows.lock().unwrap_or_else(PoisonError::into_inner));
        let mut kept = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for (row, total) in rows {
            kept.entry(row).or_insert(total);
        }
    }

    /// The kept rows, taken once: grouped by stater, each thing's latest total. A second take is empty, so the
    /// request is posted once whatever ends it.
    #[must_use]
    pub fn take(&self) -> BTreeMap<Stater, BTreeMap<String, u64>> {
        let rows = std::mem::take(&mut *self.rows.lock().unwrap_or_else(PoisonError::into_inner));
        let mut out: BTreeMap<Stater, BTreeMap<String, u64>> = BTreeMap::new();
        for ((stater, thing), total) in rows {
            out.entry(stater).or_default().insert(thing.into(), total);
        }
        out
    }
}

/// Core's side of the ledger, installed once per process ([`install`]).
pub trait LedgerSink: Send + Sync {
    /// Every row as it is stated, before it is kept: the audit record of the row.
    fn audited(&self, key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64);
    /// A row no open request holds (the call named no request, or its request already ended): it cannot be
    /// posted to an account. The sink records it (coded and counted); it is never billed.
    fn unattributed(&self, key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64);
    /// An answer said its ledger could not be read (LEDGER_UNREAD, `ledger::LU_*`): recorded (coded).
    fn unread(&self, key: LedgerKey, stater: &Stater, reason: u8);
    /// A request ended with rows no one posted (it opened no billable unit): recorded, never billed.
    fn unposted(&self, key: LedgerKey, rows: BTreeMap<Stater, BTreeMap<String, u64>>);
}

static SINK: OnceLock<Arc<dyn LedgerSink>> = OnceLock::new();

/// Install core's sink; the first install wins (one per process).
pub fn install(sink: Arc<dyn LedgerSink>) {
    let _ = SINK.set(sink);
}

fn sink() -> Option<&'static Arc<dyn LedgerSink>> {
    SINK.get()
}

/// The open requests by unit number, held weakly: a request's ledger lives as long as the unit holds it.
fn open_ledgers() -> &'static Mutex<HashMap<u64, Weak<OpenLedger>>> {
    static OPEN: OnceLock<Mutex<HashMap<u64, Weak<OpenLedger>>>> = OnceLock::new();
    OPEN.get_or_init(Mutex::default)
}

/// A request's ledger as its unit holds it: its rows, and on drop the hand-off of any row no one posted.
#[derive(Debug)]
pub struct OpenLedger {
    key: LedgerKey,
    rows: RequestLedger,
}

impl OpenLedger {
    #[must_use]
    pub fn key(&self) -> LedgerKey {
        self.key
    }

    /// The kept rows, taken once ([`RequestLedger::take`]): what the request's end posts.
    #[must_use]
    pub fn take(&self) -> BTreeMap<Stater, BTreeMap<String, u64>> {
        self.rows.take()
    }
}

impl Drop for OpenLedger {
    fn drop(&mut self) {
        let rows = self.rows.take();
        let mut open = open_ledgers()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if open
            .get(&self.key.get())
            .is_some_and(|held| held.strong_count() == 0)
        {
            open.remove(&self.key.get());
        }
        drop(open);
        if !rows.is_empty() {
            if let Some(sink) = sink() {
                sink.unposted(self.key, rows);
            }
        }
    }
}

/// Open the ledger of unit `unit` (the kernel, when it registers the unit). A later open of the same number
/// replaces the earlier one for new rows; the earlier holder keeps its own rows. `None` for unit 0.
#[must_use]
pub fn open(unit: u64) -> Option<Arc<OpenLedger>> {
    if unit == 0 {
        return None;
    }
    let ledger = Arc::new(OpenLedger {
        key: LedgerKey(unit),
        rows: RequestLedger::default(),
    });
    let mut open = open_ledgers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    open.retain(|_, held| held.strong_count() > 0);
    open.insert(unit, Arc::downgrade(&ledger));
    Some(ledger)
}

/// The key space of preparing ledgers: the top bit, which no registered unit number reaches.
const PREPARING: u64 = 1 << 63;

/// Open a request's PREPARING ledger, before its unit is registered: the ledger of the calls made while
/// the request is verified (an auth instance's credential check). Its key is passed in those calls'
/// context; the unit adopts its rows when it opens ([`adopt`]), so they post on the request's own account.
/// Rows no unit adopts are handed on as unposted when it drops (recorded, never billed to a principal).
#[must_use]
pub fn preparing() -> Arc<OpenLedger> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & !PREPARING;
    let ledger = Arc::new(OpenLedger {
        key: LedgerKey(PREPARING | n.max(1)),
        rows: RequestLedger::default(),
    });
    let mut open = open_ledgers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    open.retain(|_, held| held.strong_count() > 0);
    open.insert(ledger.key.get(), Arc::downgrade(&ledger));
    drop(open);
    ledger
}

/// The unit `unit` opened for the request `preparing` was kept for: every row stated while the request was
/// prepared moves to the unit's ledger (a row the unit already keeps for the same thing is newer and stays).
/// `false`: no ledger of `unit` is open, and the rows stay where they are.
pub fn adopt(preparing: &OpenLedger, unit: u64) -> bool {
    let Some(ledger) = held(unit) else {
        return false;
    };
    ledger.rows.adopt(&preparing.rows);
    true
}

/// Audit one row a kind posts on its own path (the plane, whose session rows its own walk keeps and its unit bills):
/// handed to the sink's audit exactly as every other kind's rows are ([`LedgerSink::audited`]).
pub fn audit(key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64) {
    if let Some(sink) = sink() {
        sink.audited(key, stater, thing, total_micros);
    }
}

/// The open ledger of unit `unit`, if one is open: what the request's money takes at its end to post the rows.
#[must_use]
pub fn held(unit: u64) -> Option<Arc<OpenLedger>> {
    if unit == 0 {
        return None;
    }
    open_ledgers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&unit)
        .and_then(Weak::upgrade)
}

/// One instance's ledger door, made at open from its describe: what it may state (its D_LEDGER things).
#[derive(Clone, Debug)]
pub struct InstanceLedger {
    stater: Stater,
    things: Arc<[Box<str>]>,
}

/// A row an instance may not state: a thing its image did not declare (D_LEDGER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undeclared;

impl InstanceLedger {
    #[must_use]
    pub fn new(kind: KindCode, instance: &str, things: Arc<[Box<str>]>) -> Self {
        Self {
            stater: Stater {
                kind,
                instance: instance.into(),
            },
            things,
        }
    }

    #[must_use]
    pub fn stater(&self) -> &Stater {
        &self.stater
    }

    /// Whether the image declared `thing`.
    #[must_use]
    pub fn declares(&self, thing: &str) -> bool {
        self.things.iter().any(|declared| **declared == *thing)
    }

    /// Check every row of one answer first (all or nothing): `Err` when any names a thing the image did not
    /// declare, and nothing is kept.
    pub fn check<'a>(&self, rows: impl IntoIterator<Item = &'a str>) -> Result<(), Undeclared> {
        rows.into_iter()
            .all(|thing| self.declares(thing))
            .then_some(())
            .ok_or(Undeclared)
    }

    /// The answer of a call made for `key` said its ledger could not be read (`ledger::LU_*`).
    pub fn unread(&self, key: LedgerKey, reason: u8) {
        if let Some(sink) = sink() {
            sink.unread(key, &self.stater, reason);
        }
    }

    /// Keep one row of a call made for `key` (already checked): audited, then kept as the request's latest
    /// total of the thing, or handed on as unattributed when no open request holds `key`.
    pub fn keep(&self, key: LedgerKey, thing: &str, total_micros: u64) {
        if let Some(sink) = sink() {
            sink.audited(key, &self.stater, thing, total_micros);
        }
        let held = (!key.is_none())
            .then(|| {
                open_ledgers()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key.get())
                    .and_then(Weak::upgrade)
            })
            .flatten();
        match held {
            Some(ledger) => ledger.rows.keep(&self.stater, thing, total_micros),
            None => {
                if let Some(sink) = sink() {
                    sink.unattributed(key, &self.stater, thing, total_micros);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn door(kind: KindCode) -> InstanceLedger {
        InstanceLedger::new(kind, "one", Arc::from(vec![Box::<str>::from("calls")]))
    }

    /// SDK rc.2 (owner): the latest total per (request, thing) wins, a lower total lowers it, the same
    /// row twice changes nothing, and the request's rows are taken once.
    #[test]
    fn the_latest_total_per_request_and_thing_is_kept_and_taken_once() {
        let ledger = open(u64::MAX - 7).expect("a unit");
        let auth = door(KindCode::Auth);
        let hook = door(KindCode::Hook);
        auth.keep(ledger.key(), "calls", 5_000_000);
        auth.keep(ledger.key(), "calls", 3_000_000);
        auth.keep(ledger.key(), "calls", 3_000_000);
        hook.keep(ledger.key(), "calls", 1_000_000);
        let rows = ledger.take();
        assert_eq!(rows[auth.stater()]["calls"], 3_000_000);
        assert_eq!(rows[hook.stater()]["calls"], 1_000_000);
        assert!(ledger.take().is_empty(), "posted once");
    }

    #[test]
    fn a_thing_the_image_did_not_declare_is_refused_whole() {
        let door = door(KindCode::Store);
        assert_eq!(door.check(["calls"]), Ok(()));
        assert_eq!(door.check(["calls", "bytes"]), Err(Undeclared));
    }

    /// A row stated before its request's unit is registered (an auth instance's row during a data
    /// request's credential check) is kept on the request's preparing ledger and adopted by the unit
    /// when it opens: it posts on the unit's account, the request's principal, never to the stating
    /// plugin's system identity. A row the unit states itself is newer and wins over an adopted one.
    #[test]
    fn a_row_stated_before_the_unit_opens_is_adopted_by_the_unit() {
        let preparing = preparing();
        assert!(!preparing.key().is_none());
        let auth = door(KindCode::Auth);
        let hook = door(KindCode::Hook);
        auth.keep(preparing.key(), "calls", 2_000_000);
        hook.keep(preparing.key(), "calls", 9_000_000);
        let unit = open(u64::MAX - 11).expect("a unit");
        hook.keep(unit.key(), "calls", 4_000_000);
        assert!(adopt(&preparing, unit.key().get()), "an open unit adopts");
        assert!(preparing.take().is_empty(), "adopted once, nothing left");
        let rows = unit.take();
        assert_eq!(
            rows[auth.stater()]["calls"],
            2_000_000,
            "the auth row moved"
        );
        assert_eq!(
            rows[hook.stater()]["calls"],
            4_000_000,
            "the unit's own later total wins"
        );
    }

    /// With no unit open to adopt them, the preparing ledger keeps its rows: its drop hands them on
    /// as unposted (recorded, never billed to a principal).
    #[test]
    fn rows_no_unit_adopts_stay_on_the_preparing_ledger() {
        let preparing = preparing();
        let auth = door(KindCode::Auth);
        auth.keep(preparing.key(), "calls", 1_000_000);
        assert!(!adopt(&preparing, u64::MAX - 13), "no unit is open");
        assert_eq!(preparing.take()[auth.stater()]["calls"], 1_000_000);
    }

    /// What reached a sink, one line per call, for the rows of one instance.
    #[derive(Default)]
    struct Recording(Mutex<Vec<String>>);

    impl Recording {
        fn push(&self, line: String) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(line);
        }

        fn seen(&self, instance: &str) -> Vec<String> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .filter(|line| line.contains(&format!(" {instance}/")))
                .cloned()
                .collect()
        }
    }

    impl LedgerSink for Recording {
        fn audited(&self, _key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64) {
            self.push(format!(
                "audited {}/{thing}={total_micros}",
                stater.instance
            ));
        }

        fn unattributed(&self, _key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64) {
            self.push(format!(
                "unattributed {}/{thing}={total_micros}",
                stater.instance
            ));
        }

        fn unread(&self, _key: LedgerKey, stater: &Stater, reason: u8) {
            self.push(format!("unread {}/{reason}", stater.instance));
        }

        fn unposted(&self, _key: LedgerKey, rows: BTreeMap<Stater, BTreeMap<String, u64>>) {
            for (stater, things) in rows {
                for (thing, total) in things {
                    self.push(format!("unposted {}/{thing}={total}", stater.instance));
                }
            }
        }
    }

    /// A row stated before core's ledger takes rows (a store call at boot, before the governor exists)
    /// is not lost: once core's sink takes rows it receives that row, its audit first.
    #[test]
    fn a_row_stated_before_the_governor_exists_reaches_it_audit_first() {
        let door = InstanceLedger::new(
            KindCode::Store,
            "before-governor",
            Arc::from(vec![Box::<str>::from("calls")]),
        );
        door.keep(LedgerKey::NONE, "calls", 7);
        let sink = Arc::new(Recording::default());
        install(sink.clone());
        assert_eq!(
            sink.seen("before-governor"),
            [
                "audited before-governor/calls=7",
                "unattributed before-governor/calls=7"
            ],
            "the row reaches core's sink, audited first"
        );
    }

    #[test]
    fn a_row_for_no_open_request_is_not_kept() {
        let ledger = open(u64::MAX - 9).expect("a unit");
        let door = door(KindCode::Secret);
        door.keep(LedgerKey::NONE, "calls", 1);
        door.keep(LedgerKey::unit(u64::MAX - 10), "calls", 1);
        assert!(ledger.take().is_empty());
    }
}
