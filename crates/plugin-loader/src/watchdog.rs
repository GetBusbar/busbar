// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin watchdog: per-image ceiling clamping and background scan thread over `SlotTable`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_plugin_sdk::host_side::watch::{
    ENTRY_CANCEL, ENTRY_CLOSE, ENTRY_DESCRIBE, ENTRY_DRAIN, ENTRY_HEALTH, ENTRY_OPEN, ENTRY_RESUME,
};
use busbar_plugin_sdk::records::CEIL_OPEN;
use busbar_plugin_sdk::types::KindCode;

use crate::instance::SlotTable;

/// Thread identity holding a hung watchdog entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder<'a> {
    pub name: Option<&'a str>,
    pub id: u64,
    pub word: u32,
}

impl Holder<'static> {
    /// Sentinel used when driving `SlotTable::hung` without a live watch claim.
    pub const UNKNOWN: Holder<'static> = Holder {
        name: None,
        id: 0,
        word: u32::MAX,
    };
}

impl<'a> Holder<'a> {
    pub fn of(held: &'a busbar_plugin_sdk::host_side::watch::Held) -> Holder<'a> {
        Holder {
            name: held.thread_name.as_deref(),
            id: held.thread_id,
            word: held.word,
        }
    }
}

/// Maps a watchdog entry index to its header or kind method name.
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

/// Owns the watchdog scan thread; dropping stops and joins it.
pub(crate) struct Watchdog {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    // Wait for the first tick so one-time process allocations (arc-swap debt node, macOS mutex boxing)
    // happen during startup rather than inside later allocation-scoped tests.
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
                    drop(ready.take());
                    std::thread::park_timeout(Duration::from_millis(100));
                }
                // What crossed since the last tick still belongs in the verdict.
                #[cfg(feature = "crossing-witness")]
                crate::abi_crossings::tick();
            })
            .map_err(|error| format!("plugin watchdog thread: {error}"))?;
        let _ = started.recv();
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

// Indices 0..56 are kind methods; header entries (describe, open, resume, cancel, close) sit above.
const METHOD_ENTRIES: u8 = 56;

// Method ceilings are soft; hard hang limit is max(20 * ceiling, 2s). Header entries and 0 ceilings pass through unchanged.
pub(crate) fn hard_limit_us(entry: u8, ceiling_us: u32) -> u32 {
    if ceiling_us == 0 || entry >= METHOD_ENTRIES {
        return ceiling_us;
    }
    (u64::from(ceiling_us).saturating_mul(20))
        .max(2 * S)
        .min(u64::from(u32::MAX)) as u32
}

// Runs one watchdog pass: report hard-limit hangs, tend instance breakers, and reclaim scrubbed secret buffers.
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
    table.tend(crate::instance::steady_now());
    table
        .scrubs()
        .visit(busbar_plugin_sdk::host_side::scrub::Scrub::reclaim);
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

pub(crate) struct Clamp {
    pub entry: u8,
    pub declared: u64,
    pub clamped: u64,
}

pub(crate) struct Row {
    pub row: [u32; 64],
    pub clamped: Vec<Clamp>,
}

struct Range {
    default: u64,
    min: u64,
    max: u64,
}

pub(crate) fn describe_row() -> [u32; 64] {
    [(5 * S) as u32; 64]
}

// Builds a per-entry microsecond ceiling row, clamping out-of-range declarations and rejecting invalid method masks.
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
