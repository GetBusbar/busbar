// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::Path;
#[cfg(test)]
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use busbar_contract::services::codes::{
    DISK_APPEND_FAILED, DISK_OPEN_FAILED, DISK_RENAME_FAILED, DISK_RETENTION_FAILED,
    DISK_SHIFT_FAILED,
};
use busbar_contract::services::{DiskDest, DiskReport, DiskRotate, Later};

pub const LANE_BOUND: usize = 4096;

// A blocked destination can occupy one worker and its own bounded queue, never the
// entire backlog. Exhausting all workers/destinations still imposes backpressure.
const APPEND_WORKERS: usize = 16;
const DESTINATION_LIMIT: usize = 64;
const DESTINATION_BOUND: usize = LANE_BOUND / DESTINATION_LIMIT;

pub const MAX_KEEP: u32 = 64;

pub const LANE_FULL: &str = "the host's disk lane is full";

pub(crate) const LANE_GONE: &str = "the host's disk lane is not running";

/// The operating system's words for each step of a failed rotation. Host-side only: they reach the server log
/// (7075-7077), never the plugin-facing [`DiskReport`], whose `error` stays empty for an append that landed.
/// Empty for a step that did not fail. Carries OS error text only, never a record, header or request byte.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotationWords {
    pub retention: &'static str,
    pub shift: &'static str,
    pub rename: &'static str,
}

/// Where the lane leaves one append's [`RotationWords`] for the submitter, before it answers `later`.
pub type RotationSink = Arc<Mutex<RotationWords>>;

struct Append {
    dest: DiskDest,
    bytes: busbar_contract::secure::SecureVec,
    later: Later,
    words: Option<RotationSink>,
}

/// Bounded, destination-ordered appends.
/// Filesystem operations cannot be interrupted by cancellation. A destination retains
/// its worker and FIFO ownership until append and completion return; other destinations
/// can use the remaining workers. Accepted writes drain when this executor is dropped.
/// Destination identity is the configured path string (not the manifest key). Operators
/// must not configure overlapping files/archives or filesystem aliases as separate sinks:
/// resolving aliases here could itself block admission on a stalled filesystem.
#[derive(Debug, Default)]
pub struct DiskLane {
    appends: OnceLock<Option<AppendExecutor>>,
    // Existing custody tests inject a held queue; production always uses the scheduler.
    #[cfg(test)]
    tx: OnceLock<Option<SyncSender<Append>>>,
}

impl DiskLane {
    pub fn submit(&self, dest: DiskDest, bytes: Vec<u8>, later: Later) -> Result<(), DiskReport> {
        self.submit_noted(dest, bytes, later, None)
    }

    /// [`Self::submit`], also leaving the rotation's OS words in `words` before `later` runs.
    pub fn submit_noted(
        &self,
        dest: DiskDest,
        bytes: Vec<u8>,
        later: Later,
        words: Option<RotationSink>,
    ) -> Result<(), DiskReport> {
        let job = Append {
            dest,
            bytes: busbar_contract::secure::SecureVec::from(bytes),
            later,
            words,
        };
        #[cfg(test)]
        if let Some(tx) = self.tx.get() {
            return match tx {
                Some(tx) => match tx.try_send(job) {
                    Ok(()) => Ok(()),
                    Err(TrySendError::Full(_)) => Err(refused(LANE_FULL)),
                    Err(TrySendError::Disconnected(_)) => Err(refused(LANE_GONE)),
                },
                None => Err(refused(LANE_GONE)),
            };
        }
        let Some(executor) = self.appends.get_or_init(start) else {
            return Err(refused(LANE_GONE));
        };
        executor.submit(job)
    }
}

pub const LANE_THREAD: &str = "busbar-disk-lane";

const fn refused(why: &'static str) -> DiskReport {
    DiskReport {
        step: DISK_OPEN_FAILED,
        rotated: false,
        faults: 0,
        error: why,
    }
}

#[derive(Default)]
struct Destination {
    queued: VecDeque<Append>,
    busy: bool,
}

#[derive(Default)]
struct AppendState {
    // Keyed by the destination's shared path: entering and leaving a key moves a reference.
    destinations: HashMap<Arc<str>, Destination>,
    ready: VecDeque<Arc<str>>,
    queued: usize,
    closing: bool,
}

#[derive(Default)]
struct AppendShared {
    state: Mutex<AppendState>,
    changed: Condvar,
}

struct AppendExecutor {
    shared: Arc<AppendShared>,
}

impl std::fmt::Debug for AppendExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppendExecutor").finish_non_exhaustive()
    }
}

impl AppendExecutor {
    fn submit(&self, job: Append) -> Result<(), DiskReport> {
        // `job` is declared before the guard: refusal drops callback custody only
        // after unlocking, including callbacks whose Drop re-enters admission.
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closing {
            return Err(refused(LANE_GONE));
        }
        let existing = state.destinations.get(&job.dest.path);
        if state.queued >= LANE_BOUND
            || existing.is_some_and(|lane| lane.queued.len() >= DESTINATION_BOUND)
            || (existing.is_none() && state.destinations.len() >= DESTINATION_LIMIT)
        {
            return Err(refused(LANE_FULL));
        }
        let path = Arc::clone(&job.dest.path);
        let lane = state.destinations.entry(Arc::clone(&path)).or_default();
        let ready = !lane.busy && lane.queued.is_empty();
        lane.queued.push_back(job);
        state.queued += 1;
        if ready {
            state.ready.push_back(path);
            self.shared.changed.notify_one();
        }
        Ok(())
    }
}

impl Drop for AppendExecutor {
    fn drop(&mut self) {
        // Do not join: an OS write may never return. Workers retain accepted
        // custody, drain what they can, and exit without retaining this executor.
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closing = true;
        self.shared.changed.notify_all();
    }
}

fn start() -> Option<AppendExecutor> {
    let executor = AppendExecutor {
        shared: Arc::default(),
    };
    for _ in 0..APPEND_WORKERS {
        let shared = Arc::clone(&executor.shared);
        std::thread::Builder::new()
            .name(LANE_THREAD.into())
            .spawn(move || append_worker(&shared))
            .ok()?;
    }
    Some(executor)
}

fn append_worker(shared: &AppendShared) {
    loop {
        let (
            path,
            Append {
                dest,
                bytes,
                later,
                words,
            },
        ) = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if let Some(path) = state.ready.pop_front() {
                    let lane = state
                        .destinations
                        .get_mut(&path)
                        .expect("ready destination");
                    lane.busy = true;
                    let job = lane.queued.pop_front().expect("ready append");
                    state.queued -= 1;
                    break (path, job);
                }
                if state.closing {
                    return;
                }
                state = shared
                    .changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        };
        let (report, rotation) = append_noted(&dest, &bytes);
        if let Some(sink) = words {
            *sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = rotation;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            later(report.stored());
        }));
        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lane = state
            .destinations
            .get_mut(&path)
            .expect("active destination");
        lane.busy = false;
        if lane.queued.is_empty() {
            state.destinations.remove(&path);
        } else {
            state.ready.push_back(path);
            shared.changed.notify_one();
        }
    }
}

#[must_use]
pub fn append(dest: &DiskDest, bytes: &[u8]) -> DiskReport {
    append_noted(dest, bytes).0
}

/// [`append`], also returning the OS words of any failed rotation step for the host's own log.
#[must_use]
pub fn append_noted(dest: &DiskDest, bytes: &[u8]) -> (DiskReport, RotationWords) {
    let due = dest
        .rotate_at
        .is_some_and(|limit| std::fs::metadata(&*dest.path).is_ok_and(|m| m.len() >= limit));

    let truncate = due && dest.rotate == DiskRotate::Truncate;
    let (renamed, faults, words) = match dest.rotate {
        DiskRotate::Rename { keep } if due => rotate(&dest.path, keep),
        _ => (false, 0, RotationWords::default()),
    };
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(!truncate)
        .truncate(truncate)
        .open(&*dest.path);
    let rotated = renamed;
    let report = |step, error| DiskReport {
        step,
        rotated,
        faults,
        error,
    };
    let report = match opened {
        Ok(mut file) => match file.write_all(bytes) {
            Ok(()) => report(0, ""),
            Err(e) => report(DISK_APPEND_FAILED, os_words(&e)),
        },
        Err(e) => report(DISK_OPEN_FAILED, os_words(&e)),
    };
    (report, words)
}

#[must_use]
pub fn rotate(path: &str, keep: u32) -> (bool, u8, RotationWords) {
    let keep = keep.clamp(1, MAX_KEEP);
    let mut faults = 0;
    let mut words = RotationWords::default();
    let oldest = format!("{path}.{keep}");
    if Path::new(&oldest).exists() {
        if let Err(e) = std::fs::remove_file(&oldest) {
            faults |= DISK_RETENTION_FAILED;
            words.retention = os_words(&e);
        }
    }
    for i in (1..keep).rev() {
        let from = format!("{path}.{i}");
        if !Path::new(&from).exists() {
            continue;
        }
        if let Err(e) = std::fs::rename(&from, format!("{path}.{}", i + 1)) {
            // Lower archives cannot move into an occupied slot without losing data.
            // Keep the live file in place and let append continue without truncation.
            let why = os_words(&e);
            words.shift = why;
            words.rename = why;
            return (
                false,
                faults | DISK_SHIFT_FAILED | DISK_RENAME_FAILED,
                words,
            );
        }
    }
    let renamed = match std::fs::rename(path, format!("{path}.1")) {
        Ok(()) => true,
        Err(e) => {
            faults |= DISK_RENAME_FAILED;
            words.rename = os_words(&e);
            false
        }
    };
    (renamed, faults, words)
}

const MAX_WORDS: usize = 256;

pub(crate) const OS_REFUSED: &str = "the operating system refused the write";

/// The longest OS words a fault line carries, in bytes.
pub(crate) const MAX_WORDS_BYTES: usize = 256;

/// `text` with control characters escaped (one fault is one log line) and cut to [`MAX_WORDS_BYTES`] on a char boundary.
fn bounded_words(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_WORDS_BYTES));
    for c in text.chars() {
        let piece: String = if c.is_control() {
            c.escape_default().collect()
        } else {
            c.to_string()
        };
        if out.len() + piece.len() > MAX_WORDS_BYTES {
            break;
        }
        out.push_str(&piece);
    }
    out
}

fn os_words(e: &std::io::Error) -> &'static str {
    static WORDS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let text = bounded_words(&e.to_string());
    let mut words = WORDS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(held) = words.get(text.as_str()) {
        return held;
    }
    if words.len() >= MAX_WORDS {
        return OS_REFUSED;
    }
    let held: &'static str = Box::leak(text.into_boxed_str());
    words.insert(held);
    held
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/host_disk_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/host_disk_lane_tests.rs"]
mod lane_tests;
