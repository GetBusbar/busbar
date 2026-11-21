// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin-visible contract, and nothing else: the traits a plugin implements, the closed

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

#[allow(missing_docs)]
pub mod auth;
pub mod digest;
pub mod extensions;
pub mod measurement;
pub mod observation;
pub mod observe;
pub mod rendering;
pub mod route;
pub mod versions;
/// The one crypto API (CRYPTO-SEAM): every hash, MAC, key, signature, random draw and TLS config.
pub use busbar_crypto as crypto;
pub mod auth_calls;
pub mod authz;

#[allow(unsafe_code, missing_docs, missing_debug_implementations)]
pub mod abi;

#[cfg(any(test, feature = "test-support"))]
pub mod abi_scan;

/// The Q24 wipe proof (`WipeProof`): the one home of the scan this crate's own wipe tests and the
/// plugin test facade (`busbar_plugin_test::canary_scan`) both use. Test-only: it rides
/// `test-support`.
#[cfg(any(test, feature = "test-support"))]
pub mod canary_scan;

#[cfg(test)]
#[path = "tests/allocation_observer.rs"]
mod alloc_counter;

/// DIAGNOSTIC (RSS-PER-CALL, removed before landing): live allocations by size class, counted
/// under the test build's counting allocator without allocating.
#[cfg(feature = "test-support")]
#[allow(unsafe_code, missing_docs, missing_debug_implementations)]
pub mod size_census {
    use std::alloc::{GlobalAlloc, Layout};
    use std::sync::atomic::{AtomicI64, Ordering};

    /// Sizes up to `FINE` bytes are counted in 16-byte steps, larger ones by power of two.
    const FINE: usize = 64 << 10;
    const FINE_SLOTS: usize = FINE / 16 + 1;
    const SLOTS: usize = FINE_SLOTS + 64;
    static COUNT: [AtomicI64; SLOTS] = [const { AtomicI64::new(0) }; SLOTS];
    static BYTES: [AtomicI64; SLOTS] = [const { AtomicI64::new(0) }; SLOTS];

    fn slot(size: usize) -> usize {
        if size <= FINE {
            size.div_ceil(16)
        } else {
            FINE_SLOTS + ((usize::BITS - size.leading_zeros()) as usize).min(63)
        }
    }

    /// Stacks of the 225..=240 B and over-8 KiB blocks allocated while `TRACE` is set and still
    /// live, with their live counts and bytes: a block freed again leaves its stack.
    pub static TRACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static STACKS: std::sync::Mutex<Vec<(String, u32, usize)>> = std::sync::Mutex::new(Vec::new());
    /// The traced blocks still live: address to its stack's index in `STACKS` and its size.
    static LIVE: std::sync::Mutex<std::collections::BTreeMap<usize, (usize, usize)>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    static TRACKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    thread_local! { static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

    fn traced(size: usize) -> bool {
        (225..=240).contains(&size) || size > 8192
    }

    /// Runs `step` unless this thread is already inside the census (its own allocations).
    fn outside(step: impl FnOnce()) {
        if INSIDE
            .try_with(|inside| inside.replace(true))
            .unwrap_or(true)
        {
            return;
        }
        step();
        let _ = INSIDE.try_with(|inside| inside.set(false));
    }

    fn trace(size: usize, block: usize) {
        if !traced(size) || !TRACE.load(Ordering::Relaxed) {
            return;
        }
        outside(|| {
            let text = std::backtrace::Backtrace::force_capture().to_string();
            let frames: Vec<&str> = text
                .lines()
                .filter(|line| line.contains("busbar") || line.contains("tokio"))
                .filter(|line| !line.contains("size_census"))
                .take(14)
                .collect();
            let key = frames.join("\n");
            let (Ok(mut stacks), Ok(mut live)) = (STACKS.lock(), LIVE.lock()) else {
                return;
            };
            let at = match stacks.iter().position(|(seen, _, _)| *seen == key) {
                Some(at) => at,
                None => {
                    stacks.push((key, 0, 0));
                    stacks.len() - 1
                }
            };
            if let Some(row) = stacks.get_mut(at) {
                row.1 += 1;
                row.2 += size;
            }
            if live.insert(block, (at, size)).is_none() {
                TRACKED.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    fn untrace(size: usize, block: usize) {
        if !traced(size) || TRACKED.load(Ordering::Relaxed) == 0 {
            return;
        }
        outside(|| {
            let (Ok(mut stacks), Ok(mut live)) = (STACKS.lock(), LIVE.lock()) else {
                return;
            };
            if let Some((at, size)) = live.remove(&block) {
                TRACKED.fetch_sub(1, Ordering::Relaxed);
                if let Some(row) = stacks.get_mut(at) {
                    row.1 = row.1.saturating_sub(1);
                    row.2 = row.2.saturating_sub(size);
                }
            }
        });
    }

    /// The stacks of the traced blocks still live (count, bytes), most bytes first; clears the
    /// census.
    pub fn take_stacks() -> Vec<(String, u32, usize)> {
        let mut rows = Vec::new();
        outside(|| {
            let (Ok(mut stacks), Ok(mut live)) = (STACKS.lock(), LIVE.lock()) else {
                return;
            };
            rows = std::mem::take(&mut *stacks);
            live.clear();
            TRACKED.store(0, Ordering::Relaxed);
        });
        rows.retain(|row| row.1 > 0);
        rows.sort_by_key(|row| std::cmp::Reverse(row.2));
        rows
    }

    /// One line naming a stack's first two functions and where the first one is.
    pub fn headline(stack: &str) -> String {
        let mut functions = stack
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("at "))
            .map(|line| line.split_once(": ").map_or(line, |(_, name)| name));
        let place = stack
            .lines()
            .map(str::trim)
            .find_map(|line| line.strip_prefix("at "))
            .unwrap_or("?");
        let first = functions.next().unwrap_or("?");
        let second = functions.next().unwrap_or("?");
        format!("{first} @ {place} < {second}")
    }

    fn note(size: usize, sign: i64, block: usize) {
        if sign > 0 {
            trace(size, block);
        } else {
            untrace(size, block);
        }
        let at = slot(size);
        COUNT[at].fetch_add(sign, Ordering::Relaxed);
        BYTES[at].fetch_add(sign * size as i64, Ordering::Relaxed);
    }

    /// A slot's size, for printing: its upper edge in 16-byte steps, else its power of two.
    fn label(at: usize) -> usize {
        if at < FINE_SLOTS {
            at * 16
        } else {
            1usize << (at - FINE_SLOTS)
        }
    }

    pub struct Census<A>(pub A);

    // SAFETY: every call is forwarded to the wrapped allocator unchanged; the counting touches
    // only static atomics and never allocates.
    unsafe impl<A: GlobalAlloc> GlobalAlloc for Census<A> {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract, forwarded.
            let block = unsafe { self.0.alloc(layout) };
            if !block.is_null() {
                note(layout.size(), 1, block.addr());
            }
            block
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract, forwarded.
            let block = unsafe { self.0.alloc_zeroed(layout) };
            if !block.is_null() {
                note(layout.size(), 1, block.addr());
            }
            block
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            note(layout.size(), -1, block.addr());
            // SAFETY: the caller's contract, forwarded.
            unsafe { self.0.dealloc(block, layout) }
        }

        unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: the caller's contract, forwarded.
            let moved = unsafe { self.0.realloc(block, layout, new_size) };
            if !moved.is_null() {
                note(layout.size(), -1, block.addr());
                note(new_size, 1, moved.addr());
            }
            moved
        }
    }

    /// Every slot's (live count, live bytes) now.
    pub fn snapshot() -> Vec<(i64, i64)> {
        (0..SLOTS)
            .map(|at| {
                (
                    COUNT[at].load(Ordering::Relaxed),
                    BYTES[at].load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    /// The `top` size slots by live bytes grown from `before` to `after`, one per line.
    pub fn grown(before: &[(i64, i64)], after: &[(i64, i64)], top: usize) -> Vec<String> {
        let mut rows: Vec<(usize, i64, i64)> = before
            .iter()
            .zip(after)
            .enumerate()
            .map(|(at, (was, now))| (label(at), now.0 - was.0, now.1 - was.1))
            .filter(|row| row.2 != 0)
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.2));
        rows.truncate(top);
        rows.iter()
            .map(|(size, count, bytes)| format!("size<={size} B: {count} blocks, {bytes} B"))
            .collect()
    }
}

#[cfg(test)]
#[path = "tests/wipe_support.rs"]
mod support;

#[allow(missing_docs, missing_debug_implementations)]
pub mod billing;
pub mod bounded;
pub mod caps;
pub mod civil;
pub mod clock;
#[allow(missing_docs, missing_debug_implementations)]
pub mod codec;
pub mod config;
pub mod config_time;
pub mod confined_path;
pub mod conn;
pub use busbar_count::count;
pub mod dest;

pub mod diagnostic;
pub mod duration;
pub mod export_calls;
pub mod export_stream;
pub mod framing_scope;
pub mod grammar;
pub mod header;

#[allow(missing_docs, missing_debug_implementations)]
pub mod hook_wire;
#[allow(missing_docs)]
pub mod hooks;
pub mod host_records;
pub mod ids;

pub mod json;
pub mod jsonrpc;
pub mod kept;
pub mod kinds;

#[allow(missing_docs, missing_debug_implementations)]
pub mod media;
pub mod mono_instant;

pub mod net;
#[allow(missing_docs)]
pub mod operation;
pub mod persistence;
pub mod plane;
pub mod plane_calls;
pub mod plugin;
pub mod plugin_rows;
#[allow(missing_docs, missing_debug_implementations)]
pub mod protocol;

pub mod provider_keys;
pub mod redacted;
pub mod response_delivery;
pub mod retry;

#[allow(missing_docs)]
pub mod records;
#[allow(missing_docs)]
pub mod secret;
pub mod secure;

pub mod secret_ref;
/// Settings sensitivity: every plugin setting is sensitive unless its schema declares it public.
pub mod settings_public;

pub mod plugin_settings;

pub mod secret_fields;
pub mod section;
/// SemVer 2.0 precedence for plugin version floors (#359 SEC-L11); owned by the artifact metadata
/// crate so the standalone artifact verifier compares floors with the same one comparator.
pub use busbar_artifact_metadata::semver;
pub mod services;
pub mod signal;

pub mod spans;
pub mod stage_probe;
pub mod storage;
pub mod surface;
pub mod transport;
pub mod unit;
/// The config stamp and the one upgrade line for a refused pre-1.6.0 config (MIGRATE-ON-BOOT).
pub mod upgrade;
pub mod upstream;
pub mod vocab;
pub mod wire;
pub mod work_count;
/// YAML: serde-saphyr pinned to 1.5.5's meaning, with ciborium's ordered `Value` as the tree.
pub mod yaml;

/// THE HEADER VOCABULARY the protocol-seam shapes name (`HeaderMap`, `HeaderName`, `HeaderValue`,
pub use http;

/// Milliseconds on the kernel's monotonic clock.
pub type Millis = u64;

pub use bounded::{
    BoundedVec, FactValue, Facts, FactsExhausted, Labels, Overflow, PlaneAlloc, PlaneAllocBudget,
    ScratchBytes, SlabBytes, Span, MAX_CURSOR_BYTES, MAX_KEYS, MAX_LEGS, MAX_LEG_REPLIES,
    MAX_NEEDMORE_FRAMES, MAX_RECORD_BYTES, MAX_SESSION_UPSTREAMS, MAX_USAGE_LINES,
    SCRATCH_BASE_BYTES,
};
pub use count::{
    read_count, read_count_bytes, Count, CountError, COUNT_SCALE, MAX_ACROSS_A_64_BIT_COLUMN,
    MIN_ACROSS_A_64_BIT_COLUMN, SCALE_MICRO_UNITS, SCALE_WHOLE_UNITS,
};
pub use dest::{
    ClientMode, DestinationFacts, DestinationId, Leg, RoutePlan, SecretOnce, SecretSlot,
    TransportKeyHandle, UpstreamAddress, VerifiedDestination,
};

pub use grammar::{
    ArrivalLocation, Claim, Idempotency, Location, MaskKind, PathSeg, ReplayMatch, Selector,
    SelectorFamily, SelectorForm, SignedOver,
};
pub use ids::{
    AdminVerbId, BucketRef, BucketScope, ClaimKey, ClassDirection, ClassEstimate, Estimate, LaneId,
    MeterClassId, OpClassId, PrincipalId, RecordSchemaId, SchemeAlt, SchemeKey, SessionId,
    StreamId, TransportId, UnitKey, UpstreamIdx,
};
pub use kinds::{Challenge, ChallengeState, Head, RecordBytes, SecretRef, StoreError};
pub use plugin::{AbiVersion, Kind, KindMarker, Plugin};
pub use redacted::{constant_time_eq, sha256_hex, OwnerSeal, Secret, SharedSecret};
pub use signal::{Signal, SignalBag, SignalValue};
pub use unit::{AuditFacts, FinishClass, RefusalReason, ResourceLocator, ScopeFacts};
pub use wire::{
    ArrivalRecord, CertFacts, CloseReason, Conn, ConnHandle, Decode, Direction, DiscardCode,
    Encode, Frame, FrameCursor, FrameMeta, Framing, Handoff, RawIo, RawStream, StatusAt,
    TransportError, Unit0Trigger, WireFault, WireStatus, WireStatusClass,
};

/// The default admin-scope CEILING for an identity provider that names none (`read-only`). Relocated
pub const DEFAULT_MAX_ADMIN_SCOPE: &str = "read-only";

/// This crate's own test binary counts its allocations through [`alloc_counter::Counting`], the
#[cfg(test)]
extern crate self as busbar_contract;

#[cfg(test)]
#[global_allocator]
static ALLOC: alloc_counter::Counting = alloc_counter::Counting::new();
