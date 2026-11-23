// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What `framer` fixes once per process: the host clock's epoch, read by the process's first
//! reading and never again. Beside it, the framed session's housekeeping-tick walk over the read
//! blocks a listener's connections hold (once per tick, never per request).

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::conns::framed_stream::session::{keep_read_block, ReadHolders};

impl ReadHolders {
    /// THE HOUSEKEEPING TICK'S WALK: each holder is kept or asked to let its block go
    /// ([`keep_read_block`]); entries of connections that are gone are dropped. No lock is held
    /// while a connection is woken. Returns how many were asked.
    pub fn walk(&self) -> usize {
        let mut held = std::mem::take(
            &mut *self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let mut asked: usize = 0;
        held.retain(|keep| {
            if Arc::strong_count(keep) == 1 {
                return false;
            }
            if keep_read_block(keep.active.swap(false, Ordering::AcqRel)) {
                return true;
            }
            keep.release.store(true, Ordering::Release);
            keep.wake.wake();
            asked += 1;
            false
        });
        let mut now = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Whoever registered during the walk is kept after the walked list, in one array.
        held.append(&mut *now);
        *now = held;
        drop(now);
        // The counted connections (nothing read since accept): those that joined before the last
        // tick saw no byte since it, so they are asked; those that joined since are kept a tick.
        let quiet_asked = {
            let mut quiet = self
                .quiet
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let since_last = std::mem::take(&mut quiet.since_last);
            let asked = std::mem::replace(&mut quiet.before_last, since_last);
            quiet.tick = quiet.tick.wrapping_add(1);
            asked
        };
        if quiet_asked > 0 {
            self.ticked.notify_waiters();
        }
        asked.saturating_add(quiet_asked)
    }
}

/// The one instant every host-clock reading (`framer::now_ns`) and every instant it names
/// (`framer::instant_of`) counts from.
static EPOCH: OnceLock<Instant> = OnceLock::new();

/// [`EPOCH`], fixed by the process's first reading: the OS clock is read for it once per process.
pub(crate) fn epoch() -> Instant {
    *EPOCH.get_or_init(Instant::now)
}

/// The OS monotonic clock read, as the time since [`epoch`]: the one place the host clock is read
/// for `framer::now_ns`.
pub(crate) fn since_epoch() -> std::time::Duration {
    epoch().elapsed()
}

/// One reading of the clock a MIN-3 transport session runs on (IF §8.7): the OS monotonic instant and,
/// taken with it, the host's `mono` nanoseconds (`Host::mono`, the one clock WAKE_AT and
/// `ConnIn.mono_ns` are stated in). The session task reads it once per wake and passes it down.
pub(crate) fn session_clock() -> (Instant, u64) {
    (
        Instant::now(),
        busbar_plugin_abi::host_side::host_vt::vt::mono(),
    )
}
