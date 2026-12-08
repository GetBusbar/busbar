// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MIN-3 watchdog: the §10.6 ceiling row an image's describe fixes (the clamp table, frozen in round 11) and
//! the registry's scan thread (IF §10.6, §11.2). The thread runs `watch::scan` over the registry's `SlotTable`;
//! it holds no Instance and no Image reference. The 1.5 crossing watchdog stays in `dispatch::watchdog`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_plugin_sdk::host_side::watch::{
    ENTRY_CANCEL, ENTRY_CLOSE, ENTRY_DESCRIBE, ENTRY_DRAIN, ENTRY_HEALTH, ENTRY_OPEN, ENTRY_RESUME,
};
use busbar_plugin_sdk::records::CEIL_OPEN;
use busbar_plugin_sdk::types::KindCode;

use crate::instance::SlotTable;

/// The thread that holds a hung entry, as the hang report names it. The watch table records, when a
/// thread claims its word (once per thread, cold), that thread's name and id; the scan hands the claim of
/// the word it found stuck. With it an operator (and the core watch) can tell a plugin that never
/// returns from a worker that is itself parked, which the slot and entry alone cannot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder<'a> {
    /// The thread's name; None for a thread started without one.
    pub name: Option<&'a str>,
    /// The thread's id as the standard library numbers it.
    pub id: u64,
    /// The index of the thread's watch word.
    pub word: u32,
}

impl Holder<'static> {
    /// A report with no claim behind it (a test driving `SlotTable::hung` directly).
    pub const UNKNOWN: Holder<'static> = Holder {
        name: None,
        id: 0,
        word: u32::MAX,
    };
}

impl<'a> Holder<'a> {
    /// From the watch table's record of the claim.
    pub fn of(held: &'a busbar_plugin_sdk::host_side::watch::Held) -> Holder<'a> {
        Holder {
            name: held.thread_name.as_deref(),
            id: held.thread_id,
            word: held.word,
        }
    }
}

/// The name of a watchdog entry index: a kind's method by its table index (the same index the one
/// crossing place calls), or one of the five header entries.
pub fn entry_name(kind: KindCode, entry: u8) -> &'static str {
    match entry {
        ENTRY_DESCRIBE => return "describe",
        ENTRY_OPEN => return "open",
        ENTRY_RESUME => return "resume",
        ENTRY_CANCEL => return "cancel",
        ENTRY_CLOSE => return "close",
        ENTRY_HEALTH => return "health",
        ENTRY_DRAIN => return "drain",
        _ => {}
    }
    let methods: &[&str] = match kind {
        // The kinds' own method tables (one alphabet): the same index the one crossing place calls.
        KindCode::Store => &busbar_plugin_sdk::store::METHODS,
        KindCode::Secret => &busbar_plugin_sdk::secret::METHODS,
        KindCode::Auth => &busbar_plugin_sdk::auth::METHODS,
        KindCode::Hook => &busbar_plugin_sdk::hook::METHODS,
        KindCode::Export => &busbar_plugin_sdk::export::METHODS,
        KindCode::Plane => &busbar_plugin_sdk::plane::METHODS,
        KindCode::Transport => &busbar_plugin_sdk::transport::METHODS,
    };
    methods
        .get(usize::from(entry))
        .copied()
        .unwrap_or("an entry this engine has no name for")
}

const MS: u64 = 1_000;
const S: u64 = 1_000_000;

/// S0 owns the scan thread; dropping that owner stops and joins it.
pub(crate) struct Watchdog {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    /// The thread's process-lifetime state exists when `start` returns (S0), never later: its arc-swap debt node
    /// (taken on the first slot read, leaked by arc-swap by design) is taken before the first tick, and the first
    /// tick (whose locks box their pthread mutexes on first use on Apple targets) has run. Created later, it would
    /// land in whatever the process measures at that moment: a custody test's allocation watch counted it as a
    /// live block of its scope (loader_bag_wipe, dev pipeline 92096, macOS).
    pub(crate) fn start(table: Arc<SlotTable>) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let (ready, started) = std::sync::mpsc::sync_channel::<()>(0);
        let thread = std::thread::Builder::new()
            .name("busbar-plugin-watchdog".into())
            .spawn(move || {
                drop(arc_swap::ArcSwapOption::<()>::empty().load_full());
                let mut ready = Some(ready);
                while !stopping.load(Ordering::Acquire) {
                    scan_once(&table);
                    #[cfg(feature = "crossing-witness")]
                    crate::abi_crossings::tick();
                    // The first tick has run: `start` returns (the sender's drop is the signal).
                    drop(ready.take());
                    std::thread::park_timeout(Duration::from_millis(100));
                }
            })
            .map_err(|error| format!("plugin watchdog thread: {error}"))?;
        // Err only when the thread ended before its first tick: it never runs ticks, as before.
        let _ = started.recv();
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

/// Entry indices below this are kind methods (the row's method column); the header entries (describe, open,
/// resume, cancel, close) sit above and keep their ceiling as the limit.
const METHOD_ENTRIES: u8 = 56;

/// PLUGIN-FAULT-POLICY: a method's ceiling is soft (a call that runs past it and returns is not a fault); its
/// hard limit is the larger of 20 x the ceiling and 2 s. Header entries and a 0 ceiling (never reported) are
/// unchanged; the product saturates at the row's u32 microseconds.
pub(crate) fn hard_limit_us(entry: u8, ceiling_us: u32) -> u32 {
    if ceiling_us == 0 || entry >= METHOD_ENTRIES {
        return ceiling_us;
    }
    (u64::from(ceiling_us).saturating_mul(20))
        .max(2 * S)
        .min(u64::from(u32::MAX)) as u32
}

/// One watchdog tick: one `scan_held` over the slot table, every report handed to `SlotTable::hung`, then one
/// pass over the open instances (`SlotTable::tend`: a stuck call that returned closes the instance its hang
/// opened), then one over the leased slots' scrub sets (a secret value replaced or removed is freed, wiped, once
/// its last reader let go, not at the instance's next rotation). The scan reports a method entry at its hard
/// limit, not at its soft ceiling: a call that runs past the ceiling and returns changes no state.
pub(crate) fn scan_once(table: &SlotTable) {
    busbar_plugin_sdk::host_side::watch::scan_held(
        |slot, entry| {
            let (ceiling_us, epoch) = table.watch_view(slot, entry);
            (hard_limit_us(entry, ceiling_us), epoch)
        },
        |slot, epoch, entry, busy_ms, held| {
            table.hung(slot, epoch, entry, busy_ms, &Holder::of(held))
        },
    );
    table.tend(crate::instance::unix_now());
    table
        .scrubs()
        .visit(busbar_plugin_sdk::host_side::scrub::Scrub::reclaim);
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Runtime teardown takes the already-constructed thread exactly once.
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

/// One declared value that fell outside its range and was clamped (logged once at `add`).
pub(crate) struct Clamp {
    pub entry: u8,
    pub declared: u64,
    pub clamped: u64,
}

/// The slot row for one image and the clamps `add` logs.
pub(crate) struct Row {
    pub row: [u32; 64],
    pub clamped: Vec<Clamp>,
}

/// A ceiling's default and clamp range in microseconds.
struct Range {
    default: u64,
    min: u64,
    max: u64,
}

/// The fixed describe row: every index 5 s (round 14).
pub(crate) fn describe_row() -> [u32; 64] {
    [(5 * S) as u32; 64]
}

/// §10.6 "the clamp ranges, frozen". `declared` is every D_CEILING `(method, micros)` of the image, `blocking` is
/// the store `F_BLOCKING_FILE` fact (the store-lane column). A declared value outside its range is clamped, never
/// refused; a method naming no entry (not exactly one bit of 0..=55, and not `CEIL_OPEN`) is `Err(have)`, the
/// caller's `DescribeInvalid`. Entries with no declared value take the default.
pub(crate) fn ceiling_row(declared: &[(u64, u64)], blocking: bool) -> Result<Row, String> {
    let method = if blocking {
        Range {
            default: 30 * S,
            min: 50 * MS,
            max: 120 * S,
        }
    } else {
        Range {
            default: 50 * MS,
            min: MS,
            max: S,
        }
    };
    let open = if blocking {
        Range {
            default: 30 * S,
            min: 5 * S,
            max: 3_600 * S,
        }
    } else {
        Range {
            default: 5 * S,
            min: 5 * S,
            max: 60 * S,
        }
    };
    let mut row = [(5 * S) as u32; 64];
    for slot in row.iter_mut().take(56) {
        *slot = method.default as u32;
    }
    row[usize::from(ENTRY_OPEN)] = open.default as u32;
    row[usize::from(ENTRY_RESUME)] = (2 * S) as u32;
    row[usize::from(ENTRY_DESCRIBE)] = (5 * S) as u32;
    row[usize::from(ENTRY_CANCEL)] = (5 * S) as u32;
    row[usize::from(ENTRY_CLOSE)] = (if blocking { 30 * S } else { 5 * S }) as u32;
    let mut clamped = Vec::new();
    for &(m, micros) in declared {
        let (entry, range) = if m == CEIL_OPEN {
            (ENTRY_OPEN, &open)
        } else if m.count_ones() == 1 && m.trailing_zeros() < 56 {
            (m.trailing_zeros() as u8, &method)
        } else {
            return Err(format!("method {m:#x}"));
        };
        let value = micros.clamp(range.min, range.max);
        if value != micros {
            clamped.push(Clamp {
                entry,
                declared: micros,
                clamped: value,
            });
        }
        row[usize::from(entry)] = value as u32;
    }
    Ok(Row { row, clamped })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_undeclared_row_takes_the_defaults() {
        let row = ceiling_row(&[], false).unwrap().row;
        assert_eq!(row[0], 50_000);
        assert_eq!(row[usize::from(ENTRY_OPEN)], 5_000_000);
        assert_eq!(row[usize::from(ENTRY_RESUME)], 2_000_000);
    }

    #[test]
    fn a_declared_value_is_clamped_and_reported() {
        let r = ceiling_row(&[(1 << 3, 10 * S), (CEIL_OPEN, S)], false).unwrap();
        assert_eq!(r.row[3], S as u32);
        assert_eq!(r.row[usize::from(ENTRY_OPEN)], (5 * S) as u32);
        assert_eq!(r.clamped.len(), 2);
    }

    #[test]
    fn the_store_lane_has_its_own_column() {
        let r = ceiling_row(&[(CEIL_OPEN, 3_600 * S)], true).unwrap();
        assert_eq!(r.row[usize::from(ENTRY_OPEN)], (3_600 * S) as u32);
        assert_eq!(r.row[usize::from(ENTRY_CLOSE)], (30 * S) as u32);
        assert!(r.clamped.is_empty());
    }

    #[test]
    fn a_method_naming_no_entry_is_refused() {
        assert!(ceiling_row(&[(0b11, S)], false).is_err());
        assert!(ceiling_row(&[(1 << 56, S)], false).is_err());
    }
}

#[cfg(test)]
mod holder_tests {
    use super::*;
    use crate::call::kinds;

    #[test]
    fn an_entry_is_named_by_the_index_the_crossing_place_calls() {
        assert_eq!(entry_name(KindCode::Plane, kinds::plane::PIECE), "piece");
        assert_eq!(
            entry_name(KindCode::Plane, kinds::plane::CHANNEL),
            "channel"
        );
        assert_eq!(
            entry_name(KindCode::Transport, kinds::transport::EMIT),
            "emit"
        );
        assert_eq!(entry_name(KindCode::Auth, kinds::auth::SERVE), "serve");
        assert_eq!(entry_name(KindCode::Auth, kinds::auth::FRAME), "frame");
        assert_eq!(
            entry_name(KindCode::Auth, kinds::auth::VERIFY_IO),
            "verify_io"
        );
        assert_eq!(
            entry_name(KindCode::Export, kinds::export::CONFIRM),
            "confirm"
        );
        assert_eq!(entry_name(KindCode::Store, kinds::store::INFO), "info");
        assert_eq!(entry_name(KindCode::Hook, kinds::hook::ON_IO), "on_io");
        assert_eq!(
            entry_name(KindCode::Secret, kinds::secret::RESOLVE),
            "resolve"
        );
    }

    #[test]
    fn the_header_entries_have_their_names_for_every_kind() {
        for kind in KindCode::ALL {
            assert_eq!(entry_name(kind, ENTRY_OPEN), "open");
            assert_eq!(entry_name(kind, ENTRY_RESUME), "resume");
            assert_eq!(entry_name(kind, ENTRY_CLOSE), "close");
        }
        assert_eq!(
            entry_name(KindCode::Secret, 9),
            "an entry this engine has no name for"
        );
    }

    #[test]
    fn a_report_carries_the_thread_the_watch_table_recorded() {
        let held = busbar_plugin_sdk::host_side::watch::Held {
            thread_name: Some("busbar-worker-3".into()),
            thread_id: 41,
            word: 7,
        };
        let holder = Holder::of(&held);
        assert_eq!(holder.name, Some("busbar-worker-3"));
        assert_eq!((holder.id, holder.word), (41, 7));
    }
}

#[cfg(test)]
mod soft_ceiling_tests {
    use std::sync::atomic::AtomicBool;

    use busbar_plugin_sdk::host_side::scrub::Scrub;
    use busbar_plugin_sdk::host_side::watch::{enter, init, leave};

    use super::*;
    use crate::call::kinds;
    use crate::instance::{ErrorBook, SlotLease, SlotRecord};

    /// Slots below this are held by throwaway leases, so the case's word carries a slot no other registry of
    /// this test binary allocates (slots are dense from 0) and no other watchdog thread's table answers for it.
    const FAR_SLOT: u32 = 4_096;

    /// Leaves the entry on drop, so a failed assertion cannot leave this thread's word busy.
    struct Entered;

    impl Entered {
        fn at(slot: u32, entry: u8) -> Entered {
            init();
            enter(slot, entry);
            Entered
        }
    }

    impl Drop for Entered {
        fn drop(&mut self) {
            leave();
        }
    }

    fn record(kind: KindCode, name: &str) -> SlotRecord {
        SlotRecord {
            kind,
            name: Arc::from(name),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        }
    }

    /// An instance shaped like the admin-tokens one: an auth instance whose row takes the default method
    /// ceiling (50 ms for `verify`), leased at `FAR_SLOT` or above. The throwaway leases come back too.
    fn admin_tokens_like(table: &Arc<SlotTable>) -> (SlotLease, Vec<SlotLease>) {
        let row = ceiling_row(&[], false).expect("the default row").row;
        assert_eq!(
            row[usize::from(kinds::auth::VERIFY)],
            50_000,
            "verify: 50 ms"
        );
        let mut held = Vec::new();
        loop {
            let lease = table.alloc(record(KindCode::Auth, "admin-tokens"), &row);
            if lease.slot() >= FAR_SLOT {
                return (lease, held);
            }
            held.push(lease);
        }
    }

    /// PLUGIN-FAULT-POLICY N2 (R3): a `verify` that runs 120 ms against its 50 ms ceiling and then returns is
    /// not a fault. The watchdog scans every 100 ms, so a 120 ms call is seen at first sight and at most two
    /// more ticks (200 ms busy); after it returns, the instance is still LIVE and the next request is judged
    /// by the plugin, not refused as quarantined.
    #[test]
    fn one_slow_call_changes_nothing() {
        let table = Arc::new(SlotTable::new());
        let (lease, _held) = admin_tokens_like(&table);
        {
            let _verify = Entered::at(lease.slot(), kinds::auth::VERIFY);
            for _ in 0..3 {
                scan_once(&table);
            }
        }
        scan_once(&table);
        assert!(
            lease.is_live(),
            "one slow call that returned quarantined the instance: the next request would be refused"
        );
        assert!(
            lease.cell().is_live(lease.epoch()),
            "the state word the call gate reads is still LIVE"
        );
        assert_eq!(table.hung_total(), 0, "a slow call is not a hang");
    }

    #[test]
    fn the_hard_limit_is_twenty_ceilings_and_at_least_2_s() {
        assert_eq!(hard_limit_us(kinds::auth::VERIFY, 50_000), 2_000_000);
        assert_eq!(hard_limit_us(kinds::auth::VERIFY, 1_000_000), 20_000_000);
        assert_eq!(hard_limit_us(3, 120_000_000), 2_400_000_000);
        assert_eq!(
            hard_limit_us(3, 0),
            0,
            "a slot with no row is never reported"
        );
        assert_eq!(hard_limit_us(3, u32::MAX), u32::MAX);
        assert_eq!(hard_limit_us(ENTRY_OPEN, 5_000_000), 5_000_000);
        assert_eq!(hard_limit_us(ENTRY_DESCRIBE, 5_000_000), 5_000_000);
    }

    /// The control: a call that has not returned at the hard limit (the larger of 20 x the ceiling and 2 s)
    /// still quarantines its instance, as before (until the breaker takes over).
    #[test]
    fn a_call_past_the_hard_limit_still_quarantines() {
        let table = Arc::new(SlotTable::new());
        let (lease, _held) = admin_tokens_like(&table);
        let _verify = Entered::at(lease.slot(), kinds::auth::VERIFY);
        // First sight, then 21 ticks of 100 ms: 2.1 s busy.
        for _ in 0..22 {
            scan_once(&table);
        }
        assert!(
            !lease.is_live(),
            "a call stuck past the hard limit quarantines"
        );
        assert_eq!(table.hung_total(), 1, "counted once as a hang");
    }
}
