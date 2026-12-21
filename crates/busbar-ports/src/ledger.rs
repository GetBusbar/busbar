// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-request ledger collection and bounded audit channel for plugin `LEDGER` rows.
//!
//! Each open request retains the latest `{thing, total_micros}` per `(stater, thing)` and posts
//! once on completion via [`RequestLedger::take`]. Every row is audited first via [`LedgerSink`];
//! channel overflow refuses the entire answer ([`LedgerFull`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use busbar_plugin_sdk::types::KindCode;
use tokio::sync::mpsc;

/// Request unit identifier for ledger attribution (`0` = [`Self::NONE`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LedgerKey(u64);

impl LedgerKey {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn unit(unit: u64) -> Self {
        Self(unit)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Plugin instance identity that stated a ledger row.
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

/// Per-request ledger keeping the latest total per `(stater, thing)`.
#[derive(Debug, Default)]
pub struct RequestLedger {
    rows: Mutex<BTreeMap<(Stater, Box<str>), u64>>,
}

impl RequestLedger {
    fn keep(&self, stater: &Stater, thing: &str, total_micros: u64) {
        self.rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((stater.clone(), thing.into()), total_micros);
    }

    fn adopt(&self, earlier: &Self) {
        let rows =
            std::mem::take(&mut *earlier.rows.lock().unwrap_or_else(PoisonError::into_inner));
        let mut kept = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        for (row, total) in rows {
            kept.entry(row).or_insert(total);
        }
    }

    /// Drains kept rows once, grouped by stater; subsequent calls return empty.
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

/// Kernel sink receiving ordered ledger audit, unattributed, unread, and unposted events.
pub trait LedgerSink: Send + Sync {
    fn audited(&self, key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64);
    fn unattributed(&self, key: LedgerKey, stater: &Stater, thing: &str, total_micros: u64);
    fn unread(&self, key: LedgerKey, stater: &Stater, reason: u8);
    fn unposted(&self, key: LedgerKey, rows: BTreeMap<Stater, BTreeMap<String, u64>>);
}

/// Bounded capacity of core's ledger channel before answers fail with [`LedgerFull`].
pub const BACKLOG: usize = 65_536;

#[derive(Debug)]
enum Delivery {
    Stated {
        key: LedgerKey,
        stater: Stater,
        thing: Box<str>,
        total_micros: u64,
        unattributed: bool,
    },
    Unread {
        key: LedgerKey,
        stater: Stater,
        reason: u8,
    },
    Unposted {
        key: LedgerKey,
        rows: BTreeMap<Stater, BTreeMap<String, u64>>,
    },
}

impl Delivery {
    fn deliver(self, sink: &dyn LedgerSink) {
        match self {
            Self::Stated {
                key,
                stater,
                thing,
                total_micros,
                unattributed,
            } => {
                sink.audited(key, &stater, &thing, total_micros);
                if unattributed {
                    sink.unattributed(key, &stater, &thing, total_micros);
                }
            }
            Self::Unread {
                key,
                stater,
                reason,
            } => sink.unread(key, &stater, reason),
            Self::Unposted { key, rows } => sink.unposted(key, rows),
        }
    }
}

/// Sender handle for core's ledger channel.
#[derive(Clone, Debug)]
pub struct LedgerTx(mpsc::Sender<Delivery>);

/// Receiver handle drained by the kernel into its [`LedgerSink`].
#[derive(Debug)]
pub struct LedgerRx(mpsc::Receiver<Delivery>);

/// Returned when the ledger channel lacks capacity for an entire answer (all-or-nothing refusal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerFull;

#[must_use]
pub fn channel() -> (LedgerTx, LedgerRx) {
    bounded(BACKLOG)
}

#[must_use]
pub fn bounded(backlog: usize) -> (LedgerTx, LedgerRx) {
    let (tx, rx) = mpsc::channel(backlog.max(1));
    (LedgerTx(tx), LedgerRx(rx))
}

struct Room<'a>(Option<mpsc::PermitIterator<'a, Delivery>>);

impl LedgerTx {
    fn room(&self, n: usize) -> Result<Room<'_>, LedgerFull> {
        if n == 0 {
            return Ok(Room(None));
        }
        match self.0.try_reserve_many(n) {
            Ok(permits) => Ok(Room(Some(permits))),
            Err(mpsc::error::TrySendError::Full(())) => Err(LedgerFull),
            Err(mpsc::error::TrySendError::Closed(())) => Ok(Room(None)),
        }
    }
}

impl Room<'_> {
    fn send(&mut self, delivery: Delivery) {
        if let Some(permit) = self.0.as_mut().and_then(Iterator::next) {
            permit.send(delivery);
        }
    }
}

impl LedgerRx {
    /// Delivers all currently queued items to `sink` in FIFO order without awaiting.
    pub fn deliver_ready(&mut self, sink: &dyn LedgerSink) {
        while let Ok(delivery) = self.0.try_recv() {
            delivery.deliver(sink);
        }
    }

    /// Continuously drains deliveries to `sink` in FIFO order until all senders drop.
    pub async fn drain(mut self, sink: impl LedgerSink) {
        while let Some(delivery) = self.0.recv().await {
            delivery.deliver(&sink);
        }
    }
}

fn open_ledgers() -> &'static Mutex<HashMap<u64, Weak<OpenLedger>>> {
    static OPEN: OnceLock<Mutex<HashMap<u64, Weak<OpenLedger>>>> = OnceLock::new();
    OPEN.get_or_init(Mutex::default)
}

/// Open request ledger; forwards any unposted rows to `core` on drop.
#[derive(Debug)]
pub struct OpenLedger {
    key: LedgerKey,
    rows: RequestLedger,
    core: Option<LedgerTx>,
}

impl OpenLedger {
    fn new(key: LedgerKey, core: Option<LedgerTx>) -> Arc<Self> {
        Arc::new(Self {
            key,
            rows: RequestLedger::default(),
            core,
        })
    }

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
        if rows.is_empty() {
            return;
        }
        let Some(core) = &self.core else {
            return;
        };
        match core.room(1) {
            Ok(mut room) => room.send(Delivery::Unposted {
                key: self.key,
                rows,
            }),
            // A drop cannot refuse what it holds: the rows are named in the error log instead.
            Err(LedgerFull) => tracing::error!(
                request = self.key.get(),
                rows = ?rows,
                "core's ledger channel is full: a request's unposted ledger rows were not handed on (never billed)"
            ),
        }
    }
}

/// Opens a ledger for `unit` (`None` for unit 0).
#[must_use]
pub fn open(unit: u64, core: Option<LedgerTx>) -> Option<Arc<OpenLedger>> {
    if unit == 0 {
        return None;
    }
    let ledger = OpenLedger::new(LedgerKey(unit), core);
    let mut open = open_ledgers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    open.retain(|_, held| held.strong_count() > 0);
    open.insert(unit, Arc::downgrade(&ledger));
    Some(ledger)
}

// High-bit namespace reserved for preparing ledgers so keys never collide with registered units.
const PREPARING: u64 = 1 << 63;

/// Opens a pre-unit preparing ledger for auth/setup calls; call [`adopt`] once the unit opens.
#[must_use]
pub fn preparing(core: Option<LedgerTx>) -> Arc<OpenLedger> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & !PREPARING;
    let ledger = OpenLedger::new(LedgerKey(PREPARING | n.max(1)), core);
    let mut open = open_ledgers()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    open.retain(|_, held| held.strong_count() > 0);
    open.insert(ledger.key.get(), Arc::downgrade(&ledger));
    drop(open);
    ledger
}

/// Moves rows from `preparing` into the open ledger of `unit` (keeping newer unit rows).
pub fn adopt(preparing: &OpenLedger, unit: u64) -> bool {
    let Some(ledger) = held(unit) else {
        return false;
    };
    ledger.rows.adopt(&preparing.rows);
    true
}

/// Audits `rows` all-or-nothing on `core`; returns `Err(LedgerFull)` without sending if full.
pub fn audit<'a>(
    core: Option<&LedgerTx>,
    key: LedgerKey,
    stater: &Stater,
    rows: impl ExactSizeIterator<Item = (&'a str, u64)>,
) -> Result<(), LedgerFull> {
    let Some(core) = core else {
        return Ok(());
    };
    let mut room = core.room(rows.len())?;
    for (thing, total_micros) in rows {
        room.send(Delivery::Stated {
            key,
            stater: stater.clone(),
            thing: thing.into(),
            total_micros,
            unattributed: false,
        });
    }
    Ok(())
}

/// Returns the currently open ledger for `unit`, if any.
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

/// Per-instance ledger gate validating `D_LEDGER` declarations and reserving channel capacity.
#[derive(Clone, Debug)]
pub struct InstanceLedger {
    stater: Stater,
    things: Arc<[Box<str>]>,
    core: Option<LedgerTx>,
}

/// Row referenced a `thing` not declared in the image's `D_LEDGER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undeclared;

impl InstanceLedger {
    #[must_use]
    pub fn new(
        kind: KindCode,
        instance: &str,
        things: Arc<[Box<str>]>,
        core: Option<LedgerTx>,
    ) -> Self {
        Self {
            stater: Stater {
                kind,
                instance: instance.into(),
            },
            things,
            core,
        }
    }

    #[must_use]
    pub fn stater(&self) -> &Stater {
        &self.stater
    }

    #[must_use]
    pub fn declares(&self, thing: &str) -> bool {
        self.things.iter().any(|declared| **declared == *thing)
    }

    /// Validates all `rows` against declared `D_LEDGER` names (all-or-nothing).
    pub fn check<'a>(&self, rows: impl IntoIterator<Item = &'a str>) -> Result<(), Undeclared> {
        rows.into_iter()
            .all(|thing| self.declares(thing))
            .then_some(())
            .ok_or(Undeclared)
    }

    /// Reserves channel slots up front for an entire answer before recording any row.
    pub fn stating(&self, rows: usize, unread: bool) -> Result<Stating<'_>, LedgerFull> {
        let room = match &self.core {
            Some(core) => core.room(rows.saturating_add(usize::from(unread)))?,
            None => Room(None),
        };
        Ok(Stating { door: self, room })
    }

    pub fn keep(&self, key: LedgerKey, thing: &str, total_micros: u64) -> Result<(), LedgerFull> {
        self.stating(1, false)?.keep(key, thing, total_micros);
        Ok(())
    }

    pub fn unread(&self, key: LedgerKey, reason: u8) -> Result<(), LedgerFull> {
        self.stating(0, true)?.unread(key, reason);
        Ok(())
    }
}

/// Reserved ledger delivery batch returned by [`InstanceLedger::stating`].
pub struct Stating<'a> {
    door: &'a InstanceLedger,
    room: Room<'a>,
}

impl Stating<'_> {
    pub fn keep(&mut self, key: LedgerKey, thing: &str, total_micros: u64) {
        let held = (!key.is_none())
            .then(|| {
                open_ledgers()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key.get())
                    .and_then(Weak::upgrade)
            })
            .flatten();
        self.room.send(Delivery::Stated {
            key,
            stater: self.door.stater.clone(),
            thing: thing.into(),
            total_micros,
            unattributed: held.is_none(),
        });
        if let Some(ledger) = held {
            ledger.rows.keep(&self.door.stater, thing, total_micros);
        }
    }

    pub fn unread(&mut self, key: LedgerKey, reason: u8) {
        self.room.send(Delivery::Unread {
            key,
            stater: self.door.stater.clone(),
            reason,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn things() -> Arc<[Box<str>]> {
        Arc::from(vec![Box::<str>::from("calls")])
    }

    fn door(kind: KindCode) -> InstanceLedger {
        InstanceLedger::new(kind, "one", things(), None)
    }

    #[test]
    fn the_latest_total_per_request_and_thing_is_kept_and_taken_once() {
        let ledger = open(u64::MAX - 7, None).expect("a unit");
        let auth = door(KindCode::Auth);
        let hook = door(KindCode::Hook);
        auth.keep(ledger.key(), "calls", 5_000_000).expect("room");
        auth.keep(ledger.key(), "calls", 3_000_000).expect("room");
        auth.keep(ledger.key(), "calls", 3_000_000).expect("room");
        hook.keep(ledger.key(), "calls", 1_000_000).expect("room");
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
        let preparing = preparing(None);
        assert!(!preparing.key().is_none());
        let auth = door(KindCode::Auth);
        let hook = door(KindCode::Hook);
        auth.keep(preparing.key(), "calls", 2_000_000)
            .expect("room");
        hook.keep(preparing.key(), "calls", 9_000_000)
            .expect("room");
        let unit = open(u64::MAX - 11, None).expect("a unit");
        hook.keep(unit.key(), "calls", 4_000_000).expect("room");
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
        let preparing = preparing(None);
        let auth = door(KindCode::Auth);
        auth.keep(preparing.key(), "calls", 1_000_000)
            .expect("room");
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
        let (core, mut drain) = channel();
        let door = InstanceLedger::new(KindCode::Store, "before-governor", things(), Some(core));
        door.keep(LedgerKey::NONE, "calls", 7).expect("room");
        let sink = Recording::default();
        drain.deliver_ready(&sink);
        assert_eq!(
            sink.seen("before-governor"),
            [
                "audited before-governor/calls=7",
                "unattributed before-governor/calls=7"
            ],
            "the row reaches core's sink, audited first"
        );
    }

    /// Every delivery reaches the sink in the order it was sent: an attributed row is audited (and kept on
    /// its request), an unread mark is recorded, and a dropped request's rows are handed on as unposted.
    #[test]
    fn deliveries_reach_the_sink_in_the_order_they_were_sent() {
        let (core, mut drain) = channel();
        let door = InstanceLedger::new(KindCode::Hook, "in-order", things(), Some(core.clone()));
        let unit = open(u64::MAX - 17, Some(core)).expect("a unit");
        door.keep(unit.key(), "calls", 3).expect("room");
        door.unread(unit.key(), 2).expect("room");
        drop(unit);
        let sink = Recording::default();
        drain.deliver_ready(&sink);
        assert_eq!(
            sink.seen("in-order"),
            [
                "audited in-order/calls=3",
                "unread in-order/2",
                "unposted in-order/calls=3"
            ]
        );
    }

    /// A full channel refuses the whole answer: nothing of it is kept or sent, and the rows already waiting
    /// are delivered untouched.
    #[test]
    fn an_answer_that_finds_the_channel_full_is_refused_whole() {
        let (core, mut drain) = bounded(2);
        let door = InstanceLedger::new(KindCode::Auth, "full", things(), Some(core));
        let unit = open(u64::MAX - 19, None).expect("a unit");
        door.keep(unit.key(), "calls", 1).expect("room for one");
        assert_eq!(door.stating(2, false).err(), Some(LedgerFull));
        assert_eq!(door.keep(unit.key(), "calls", 1), Ok(()));
        assert_eq!(door.keep(unit.key(), "calls", 9), Err(LedgerFull));
        assert_eq!(
            unit.take()[door.stater()]["calls"],
            1,
            "the refused row is not kept"
        );
        let sink = Recording::default();
        drain.deliver_ready(&sink);
        assert_eq!(
            sink.seen("full"),
            ["audited full/calls=1", "audited full/calls=1"]
        );
    }

    /// The plane's own rows are audited all or nothing.
    #[test]
    fn the_planes_rows_are_audited_all_or_nothing() {
        let (core, mut drain) = bounded(1);
        let stater = Stater {
            kind: KindCode::Plane,
            instance: "plane".into(),
        };
        let key = LedgerKey::unit(5);
        let two = [("calls", 1), ("bytes", 2)];
        assert_eq!(
            audit(Some(&core), key, &stater, two.iter().copied()),
            Err(LedgerFull)
        );
        assert_eq!(
            audit(Some(&core), key, &stater, two[..1].iter().copied()),
            Ok(())
        );
        let sink = Recording::default();
        drain.deliver_ready(&sink);
        assert_eq!(sink.seen("plane"), ["audited plane/calls=1"]);
    }

    #[test]
    fn a_row_for_no_open_request_is_not_kept() {
        let ledger = open(u64::MAX - 9, None).expect("a unit");
        let door = door(KindCode::Secret);
        door.keep(LedgerKey::NONE, "calls", 1).expect("room");
        door.keep(LedgerKey::unit(u64::MAX - 10), "calls", 1)
            .expect("room");
        assert!(ledger.take().is_empty());
    }
}
