// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The bodies of the process-wide `Host` vtable (IF §5, §5.2, §10.7; W1-H0): the per-thread scratch arena,
//! `contain`, the `random`/`crypto` entries over core's injected crypto bodies ([`HostCrypto`]: core builds its table with [`host`]), the fault counters, the deployment id
//! and the log sink.
//!
//! Safe Rust only (owner, 2026-11-15: no `unsafe`). The raw side is busbar-ffi's (UNSAFE-MIN r3.1): `Host`,
//! `HostFns`, `Ctx`, `CryptoRet` and the `Arena` that lends an output are its types, so every entry of
//! the table [`host`] builds is a safe `extern "C" fn` over a body here, and nothing in this file needs `unsafe`.
//!
//! `random` and `crypto` write their output into a scratch buffer that is zeroed on every path, then lend it
//! from this thread's `crate::ffi::host::Arena` (append-only, valid until the outermost entry returns).
//! Outside an entry (`entry::owner()` is none) there is no arena span that could be reclaimed, so both
//! answer `CryptoRet::empty(ctx, RNG)`; a full arena answers `empty(ctx, LIMIT)`. `grow` is
//! `crate::ffi::host::grow` on the entry's own `&mut RawOut` (W1-H1's buffer queues feed the `OutLease` it matches).
//! The outermost entry guard (W1-H1) calls [`reset_arena`] once at its exit, never while a `Host::scoped`
//! call is live: it zeroes everything lent in that entry (I11). `migrate_admit` is K9's seam, valid only in
//! a store's open chain, whose operation-owned admission is scoped by the entry guard.

use core::cell::RefCell;
use core::panic::AssertUnwindSafe;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroize as _;

use crate::ffi::host as ffi_host;
use crate::ffi::host::Arena;
use crate::ffi::{CryptoReq, CryptoRet, Ctx, DeploymentId, Host, HostFns, RawOut, Str};

use crate::host::{alg, crypto_status as status};
use crate::host_side::entry;

/// Round 20: host-side fault counters, `[SELF_TEST, HOST_PANIC, LOG_UNATTRIBUTED]` (indices 0, 1 and, round 24, 2:
/// a log line the sink got with no slot, §10.7 `set_log_sink`), written only on the failure paths (one Relaxed
/// `fetch_add`), read by the registry's watchdog thread every tick (§5.2, I10).
pub static HOST_FAULTS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
/// The `HOST_FAULTS` index core's [`HostCrypto`] moves on a failed self-test.
pub const SELF_TEST: usize = 0;
const HOST_PANIC: usize = 1;

/// The scratch arena's fixed size: 1 MiB + 64 for the whole outermost entry (r4 H3).
const ARENA_CAP: usize = (1 << 20) + 64;
/// The most bytes one `random` call answers.
const RANDOM_MAX: usize = 65_536;

/// Round 20 (I10): runs `body`, and answers `fallback` if it panics. A caught panic bumps
/// `HOST_FAULTS[HOST_PANIC]` and nothing else: no log call, no allocation here (the payload is dropped).
fn contain<R>(fallback: R, body: impl FnOnce() -> R) -> R {
    let run = AssertUnwindSafe(|| {
        #[cfg(any(test, feature = "conformance"))]
        injection::fire();
        body()
    });
    match std::panic::catch_unwind(run) {
        Ok(answer) => answer,
        Err(_) => {
            HOST_FAULTS[HOST_PANIC].fetch_add(1, Relaxed);
            #[cfg(any(test, feature = "conformance"))]
            injection::count();
            fallback
        }
    }
}

/// The injection point at the top of `contain` (C-PANIC-HOST): the unit tests' and, through the dev-only
/// `conformance` feature ([`conformance`]), the conformance crate's. Its negative control is `conformance::uncontained_now`.
#[cfg(any(test, feature = "conformance"))]
mod injection {
    use core::cell::Cell;

    std::thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        /// The `HOST_PANIC`s caught on this thread: `HOST_FAULTS` is process-wide, so a test that counts
        /// its own panics exactly reads this, never the shared counter other tests bump in parallel.
        static CAUGHT: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn count() {
        CAUGHT.with(|caught| caught.set(caught.get() + 1));
    }

    /// The `HOST_PANIC`s `contain` caught on this thread so far.
    pub(super) fn caught() -> u64 {
        CAUGHT.with(Cell::get)
    }

    /// The next `contain` on this thread panics once, inside its guarded body.
    pub(super) fn arm_panic() {
        ARMED.with(|armed| armed.set(true));
    }

    pub(super) fn fire() {
        if ARMED.with(|armed| armed.replace(false)) {
            std::panic::resume_unwind(Box::new("C-PANIC-HOST injection"));
        }
    }
}

/// The conformance crate's handle on the injection point (feature `conformance`, dev-only): an arm runs it
/// inside a real entry of `entry::guard` and reads back what `contain` caught on that thread.
#[cfg(feature = "conformance")]
pub mod conformance {
    /// The next `contain` on this thread panics once, inside its guarded body.
    pub fn arm_panic() {
        super::injection::arm_panic();
    }

    /// The `HOST_PANIC`s `contain` caught on this thread so far (`HOST_FAULTS` is process-wide).
    pub fn caught() -> u64 {
        super::injection::caught()
    }

    /// The negative control of C-PANIC-HOST: the `now` entry with no `contain` around its body. It arms the
    /// injection and fires it, so the panic unwinds out of an `extern "C"` fn, which is a process abort
    /// (SIGABRT). The test runs it only in a child process: it never returns.
    pub extern "C" fn uncontained_now(_ctx: crate::ffi::Ctx<'_>) -> u64 {
        super::injection::arm_panic();
        super::injection::fire();
        super::now_ns()
    }
}

/// This thread's crypto arena (r4 H3): busbar-ffi's append-only `Arena`, allocated once at its cap on the thread's
/// first output (`vec![0; ..]` is `alloc_zeroed`, so pages never written are never committed) and never grown, so
/// no realloc can free a block holding an earlier output. [`reset_arena`] zeroes what an entry lent, and the
/// thread's exit zeroes it before the free (I11).
struct ThreadArena(Arena);

impl Drop for ThreadArena {
    fn drop(&mut self) {
        self.0.drain().zeroize();
    }
}

std::thread_local! {
    static ARENA: RefCell<ThreadArena> = RefCell::new(ThreadArena(Arena::new(ARENA_CAP)));
    /// Set before the arena lends anything; cleared by the reset that zeroes it. An entry that lent nothing
    /// (every transport, plane and auth call that asks no `random`/`crypto`) skips the reset (IF §0 I5, §10.7).
    static ARENA_LENT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The outermost entry guard's exit: zero everything lent in the entry and start the arena over (I11).
/// Contract (W1-H1): call it only at the outermost exit of this thread's entries, never while a `Host::scoped`
/// call is live, since every `RawLent` handed out in the entry ends here. Untouched since the last reset: nothing
/// to zero, and the arena is not even reached.
pub fn reset_arena() {
    if !ARENA_LENT
        .try_with(|lent| lent.replace(false))
        .unwrap_or(true)
    {
        return;
    }
    let _ = ARENA.try_with(|cell| {
        if let Ok(mut arena) = cell.try_borrow_mut() {
            arena.0.drain().zeroize();
        }
    });
}

/// A `random`/`crypto` answer before it is lent: a `crypto_status` and the output (empty on every non-OK
/// status). The output is zeroed when this is dropped, on every path including an unwind (I11); `vt::random`
/// and `vt::crypto` lend it from the thread's arena and answer `CryptoRet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoOut {
    status: u32,
    bytes: Vec<u8>,
}

impl Drop for CryptoOut {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl CryptoOut {
    /// An answer of `status` and no output.
    pub const fn status(status: u32) -> CryptoOut {
        CryptoOut {
            status,
            bytes: Vec::new(),
        }
    }

    /// The `crypto_status`.
    pub fn crypto_status(&self) -> u32 {
        self.status
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// A `CryptoReq` with its views read: what core's [`HostCrypto::crypto`] serves.
pub struct Req<'a> {
    pub alg: u32,
    pub key_form: u32,
    pub param: u64,
    pub key: &'a [u8],
    pub data: &'a [u8],
    pub aux: &'a [u8],
    pub aad: &'a [u8],
}

/// Core's crypto bodies (IF §5.2), the one part of the `Host` table that is core's and not the codec's: core
/// implements it over its crypto facade and builds its process-wide table with [`host`]. Every body runs inside
/// `contain` and, for `crypto` and `random`, only inside an entry; a failure is a `crypto_status`
/// (`host::crypto_status`), never a panic. A self-test failure is RNG and moves `HOST_FAULTS[SELF_TEST]`.
pub trait HostCrypto: 'static {
    /// One crypto operation, exactly one call of the facade per request (§5.2 table): an alg or key form the
    /// contract does not list for it is INVALID before any call.
    fn crypto(r: &Req<'_>) -> CryptoOut;
    /// Fills `out` (1..=65,536 bytes, checked here) with random bytes, or answers a `crypto_status`.
    fn random(out: &mut [u8]) -> Result<(), u32>;
    /// HMAC-SHA-256 over `parts`, in order, without joining them (`core_service::HMAC_PARTS`), or a
    /// `crypto_status`.
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32>;
    /// rc.2 HOSTDIGEST: a fresh incremental digest of `digest` (an `alg::SHA*` number) for a plugin's digest
    /// stream ([`crate::host_side::digest_streams`] keeps it, per instance), or a `crypto_status`: INVALID for a
    /// number the contract does not stream (MD5, anything not a digest), UNAVAILABLE when the backend has no
    /// incremental form of it.
    fn digest_stream(digest: u32) -> Result<Box<dyn StreamDigest>, u32>;
}

/// One running digest of core's crypto backend, held for a plugin's digest stream (`alg::DIGEST_*`). Its
/// state is wiped when it is dropped, which is how every stream ends (finished, aborted, or left open when
/// its instance closes).
pub trait StreamDigest: Send + 'static {
    /// Absorbs `data`.
    fn update(&mut self, data: &[u8]);
    /// The digest of everything absorbed, in order; consumes (so wipes) the state.
    fn finish(self: Box<Self>) -> CryptoOut;
}

impl CryptoOut {
    /// A `len`-byte output written by `write` into a zeroed scratch buffer this value's drop zeroes again; on
    /// `Err(status)` the answer is that status with no output.
    pub fn written(len: usize, write: impl FnOnce(&mut [u8]) -> Result<(), u32>) -> CryptoOut {
        let mut out = CryptoOut {
            status: status::OK,
            bytes: vec![0; len],
        };
        match write(&mut out.bytes) {
            Ok(()) => out,
            Err(status) => CryptoOut::status(status),
        }
    }

    /// The output (empty on every non-OK status).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// `len` (1..=65,536) random bytes from core's `random` (round 21: the backend's error through the facade's
/// `map`, so a failed self-test is counted and audited like every other crypto call).
fn random_body<C: HostCrypto>(len: usize) -> CryptoOut {
    if len == 0 || len > RANDOM_MAX {
        return CryptoOut::status(status::INVALID);
    }
    CryptoOut::written(len, C::random)
}

/// UTC nanoseconds since the Unix epoch, from the host clock.
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        })
}

/// Monotonic nanoseconds since the process's first reading: the one clock WAKE_AT is stated in.
pub(crate) fn mono_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Round 29: the deployment id, published once with all 16 bytes.
static DEPLOYMENT: OnceLock<DeploymentId> = OnceLock::new();

/// Round 28: the deployment id `Host::deployment` answers. **Round 29: held as one
/// `static DEPLOYMENT: OnceLock<DeploymentId>`** (round 28's two `AtomicU64` with two Relaxed loads could be read
/// torn by a step-2a/2b instance on another thread: one word set, the other still 0, which `deployment_id()` would
/// have returned as `Some` of a half-written id). `set_deployment` is `DEPLOYMENT.set(DeploymentId(id))` (release
/// publication of all 16 bytes at once); `deployment`'s body is `*DEPLOYMENT.get().unwrap_or(&DeploymentId([0; 16]))`
/// under `contain` (one Acquire load, no lock on the read path, no allocation). An all-zero `id` is refused by a
/// debug assert and not stored. Called once by L2's `BootPlan` right after step 2b, with the id the kernel's boot
/// identity read or wrote (boot_identity.rs keep-once pattern, `busbar.deployment.v1`/`id`; K-side, ADMIN-API-1.6
/// AR-01), before the step-2a/2b re-check and before any step-2c instance is migrated or opened (§11.2); a second
/// call with a different id panics in debug and is ignored in release (the row is keep-once).
pub fn set_deployment(id: [u8; 16]) {
    debug_assert!(
        id != [0; 16],
        "set_deployment: an all-zero id is not a deployment id"
    );
    if id == [0; 16] {
        return;
    }
    let kept = DEPLOYMENT.get_or_init(|| DeploymentId(id));
    debug_assert!(
        kept.0 == id,
        "set_deployment: a second, different id (the row is keep-once)"
    );
}

fn deployment_body() -> DeploymentId {
    DEPLOYMENT.get().copied().unwrap_or(DeploymentId([0; 16]))
}

/// The installed log sink (`set_log_sink`, once).
type LogSink = fn(slot: Option<u32>, level: u32, error: u32, msg: &str);
static SINK: OnceLock<LogSink> = OnceLock::new();

/// Where `Host::log` lines go. The registry installs it once (`Registry::new`; a later call is ignored): it maps the slot from
/// `watch::current_slot()` to the **slot record** (round 8: never to an `Instance`; the record holds kind,
/// configured name and `Arc<Scrub>` and lives from slot allocation until its lease is released after close or
/// after the last cancel of an Image-owned chain), runs `record.scrub.text(msg)` (§12.16; round 17: 2 RMWs on the
/// thread's own arc-swap debt slot per line, I5's fourth stated exception, and never a free) and emits the scrubbed
/// line attributed to (`kind`, `instance` = configured name) — operator vocabulary only, never the stamp name
/// except inside a core-written code (round 34, I2's exception: `plugin_diag` and the joined text that starts
/// with it), so the line can go to STREAM_LOGS exporters unchanged (I2, round 6). **Round 34
/// (PLUGIN-ERROR-CODES):** the sink gets `log`'s `error` as the raw `u32` and resolves it through the slot
/// record's `ErrorBook` (§11.2 `ErrorBook::resolve`): 0 = no code; above 9999 (checked as a `u32`, before any
/// narrowing, so 65,607 never becomes 71) or not in the book = not declared (no code, one WARN per slot via the
/// record's latch); a refused book = no code, no WARN; else the code. The emitted line carries `kind`,
/// `instance`, `plugin_diag` (only when there is a code) and `text`: a plain `&str` field, never `message` and never
/// `%`/`?`, holding the scrubbed line, or with a code the joined `"{code}: {text}"` written into a fixed stack buffer
/// (≤ 76 + 2 + 512 bytes, no allocation); §12.16 states the quoting rule. A describe-time line renders no code and
/// no WARN (the book does not exist yet). No rate cap: GetBusbar/busbar #241. An Image-owned entry (describe, migrate, open)
/// attributes to the instance-to-be's configured name (describe: `kind` only). Before installation, or outside an
/// entry, lines are dropped. **Round 24, normative:** the sink gets `None` only outside an entry (every guard sets
/// `OWNER`, watched or not); a `None` line, or a slot whose record is already gone, is dropped and counted
/// (`HOST_FAULTS[LOG_UNATTRIBUTED]`, metric `plugin_host_fault_total{fault="log_unattributed"}`), **never emitted
/// unscrubbed** (I14). Round 20: the sink runs inside `log`'s `contain`; a panicking sink drops that line
/// and counts one `HOST_PANIC`, never an abort.
pub fn set_log_sink(sink: fn(slot: Option<u32>, level: u32, error: u32, msg: &str)) {
    let _ = SINK.set(sink);
}

/// `log`'s body: the line, its level and its raw `error` (round 34: unchanged, never narrowed) go to the sink
/// with the slot of the entry running on this thread.
fn log_body(level: u32, error: u32, msg: &str) {
    if let Some(sink) = SINK.get() {
        sink(entry::owner(), level, error, msg);
    }
}

/// The most verbose log level enabled (0 = off), answered by `Host::log_level`. The registry raises it with
/// [`set_log_level`] when it installs the sink; until then the plugins format nothing.
static LOG_LEVEL: AtomicU32 = AtomicU32::new(0);

/// Sets the level `Host::log_level` answers.
pub fn set_log_level(level: u32) {
    LOG_LEVEL.store(level, Relaxed);
}

/// Lends `out` from this thread's arena as `ctx`'s entry brand. A non-OK answer, and one that does not fit after
/// the entry's earlier outputs (LIMIT: written nowhere, earlier outputs intact), carry an EMPTY output.
fn lend<'e>(ctx: Ctx<'e>, out: &CryptoOut) -> CryptoRet<'e> {
    if out.status != status::OK {
        return CryptoRet::empty(ctx, out.status);
    }
    ARENA_LENT.with(|lent| lent.set(true));
    match ARENA.with_borrow_mut(|arena| arena.0.lend(ctx, &out.bytes)) {
        Some(lent) => CryptoRet {
            status: status::OK,
            _r: 0,
            out: lent,
        },
        None => CryptoRet::empty(ctx, status::LIMIT),
    }
}

/// The bodies of `Host`'s fields, in safe Rust, each inside `contain` (I10): `crypto` and `random` answer RNG with
/// an empty output (round 24: the safe layer's `Err(Rng)`, FAILED, never REFUSED), `now`/`mono` 0, `deployment`
/// all zero, `grow` false, and `log` drops the line. Outside an entry (no `entry::owner()`) `random` and `crypto`
/// answer the same empty RNG: there is no outermost exit to reclaim an arena span. The `extern "C"` entries
/// [`HOST`] points at wrap these one to one.
pub mod vt {
    use super::*;

    pub fn now() -> u64 {
        if entry::deny_service() {
            0
        } else {
            contain(0, now_ns)
        }
    }

    pub fn mono() -> u64 {
        if entry::deny_service() {
            0
        } else {
            contain(0, mono_ns)
        }
    }

    pub fn random<C: HostCrypto>(ctx: Ctx<'_>, len: usize) -> CryptoRet<'_> {
        contain(CryptoRet::empty(ctx, status::RNG), || {
            if entry::deny_service() || entry::owner().is_none() {
                return CryptoRet::empty(ctx, status::RNG);
            }
            lend(ctx, &random_body::<C>(len))
        })
    }

    /// A digest-stream step (`alg::DIGEST_*`) is served for the instance whose entry is running
    /// ([`crate::host_side::digest_streams`]); every other alg is one call of core's bodies.
    pub fn crypto<'e, C: HostCrypto>(ctx: Ctx<'e>, req: &CryptoReq<'_>) -> CryptoRet<'e> {
        contain(CryptoRet::empty(ctx, status::RNG), || {
            if entry::deny_service() {
                return CryptoRet::empty(ctx, status::RNG);
            }
            let Some(slot) = entry::owner() else {
                return CryptoRet::empty(ctx, status::RNG);
            };
            let r = Req {
                alg: req.alg,
                key_form: req.key_form,
                param: req.param,
                key: req.key.get(),
                data: req.data.get(),
                aux: req.aux.get(),
                aad: req.aad.get(),
            };
            if crate::host_side::digest_streams::is_stream_step(r.alg) {
                lend(ctx, &crate::host_side::digest_streams::serve::<C>(slot, &r))
            } else {
                lend(ctx, &C::crypto(&r))
            }
        })
    }

    /// Round 34: `error` reaches the sink as the raw `u32` it arrived as.
    pub fn log(level: u32, error: u32, msg: &str) {
        if !entry::deny_service() {
            contain((), || log_body(level, error, msg));
        }
    }

    pub fn log_level() -> u32 {
        if entry::deny_service() {
            0
        } else {
            contain(0, || LOG_LEVEL.load(Relaxed))
        }
    }

    /// Grows this thread's ACTIVE out buffer by `need` (I10, §10.1); false on any refusal or a caught panic.
    pub fn grow(raw: &mut RawOut, need: usize) -> bool {
        contain(false, || ffi_host::grow(raw, need))
    }

    pub fn deployment() -> DeploymentId {
        if entry::deny_service() {
            DeploymentId([0; 16])
        } else {
            contain(DeploymentId([0; 16]), deployment_body)
        }
    }
}

extern "C" fn host_now(_ctx: Ctx<'_>) -> u64 {
    vt::now()
}

extern "C" fn host_mono(_ctx: Ctx<'_>) -> u64 {
    vt::mono()
}

extern "C" fn host_random<C: HostCrypto>(ctx: Ctx<'_>, len: usize) -> CryptoRet<'_> {
    vt::random::<C>(ctx, len)
}

extern "C" fn host_crypto<'e, C: HostCrypto>(ctx: Ctx<'e>, req: &CryptoReq<'_>) -> CryptoRet<'e> {
    vt::crypto::<C>(ctx, req)
}

/// The plugin guarantees UTF-8 (IF §2) but core does not take its word: an invalid line is logged lossily.
extern "C" fn host_log(_ctx: Ctx<'_>, level: u32, error: u32, msg: Str<'_>) {
    vt::log(level, error, &String::from_utf8_lossy(msg.bytes().get()));
}

extern "C" fn host_log_level(_ctx: Ctx<'_>) -> u32 {
    vt::log_level()
}

extern "C" fn host_grow(_ctx: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
    vt::grow(raw, need)
}

extern "C" fn host_deployment(_ctx: Ctx<'_>) -> DeploymentId {
    vt::deployment()
}

/// HMAC over parts (`core_service::HMAC_PARTS`, interface revision E.1): `call`'s first blob is the key,
/// every further blob one part of the message, in order. Each part is read where the plugin lent it and
/// fed to the backend's incremental HMAC: no part is copied, and nothing here allocates (the views and
/// the tag live on this frame; the tag goes straight into the plugin's answer block and is wiped here).
///
/// The answer is a `crypto_status` and, only when it is OK, the tag. A request this cannot read (a head
/// shorter than the alg, no key blob, a block with no room for a status) is the entry's FAULT with
/// nothing written. Like `crypto`, it answers RNG outside an entry and under a pure selection (where the
/// attempt is also recorded). SHA-256 is the one hash core's facade MACs parts with; the other HMACs are
/// UNAVAILABLE, never served over a joined copy.
fn hmac_parts_body<C: HostCrypto>(
    call: &crate::ffi::Call<'_>,
    out: &mut RawOut,
) -> crate::ffi::Status {
    use crate::host::core_service::HMAC_PARTS_MAX;
    const STATUS_LEN: usize = 4;
    const TAG_LEN: usize = 32;
    let denied = entry::deny_service() || entry::owner().is_none();
    let Some(alg) = call
        .head()
        .first_chunk::<STATUS_LEN>()
        .map(|head| u32::from_le_bytes(*head))
    else {
        return crate::ffi::Status::FAULT;
    };
    let Some((key, lent)) = call.blobs().split_first() else {
        return crate::ffi::Status::FAULT;
    };
    let room = out.cap().saturating_sub(out.len());
    if room < STATUS_LEN {
        return crate::ffi::Status::FAULT;
    }
    let mut answer = [0_u8; STATUS_LEN + TAG_LEN];
    let mut written = STATUS_LEN;
    let outcome = if denied {
        status::RNG
    } else if lent.len() > HMAC_PARTS_MAX {
        status::INVALID
    } else {
        match alg {
            alg::HMAC_SHA256 if room < STATUS_LEN + TAG_LEN => status::LIMIT,
            alg::HMAC_SHA256 => {
                let mut parts: [&[u8]; HMAC_PARTS_MAX] = [&[]; HMAC_PARTS_MAX];
                for (slot, part) in parts.iter_mut().zip(lent) {
                    *slot = part.get();
                }
                let parts = parts.get(..lent.len()).unwrap_or(&[]);
                match C::hmac_sha256_parts(key.get(), parts) {
                    Ok(mut mac) => {
                        if let Some(tag) = answer.get_mut(STATUS_LEN..) {
                            tag.copy_from_slice(&mac);
                        }
                        mac.zeroize();
                        written = STATUS_LEN + TAG_LEN;
                        status::OK
                    }
                    Err(status) => status,
                }
            }
            alg::HMAC_SHA384 | alg::HMAC_SHA512 | alg::HMAC_SHA1 => status::UNAVAILABLE,
            _ => status::INVALID,
        }
    };
    if let Some(head) = answer.get_mut(..STATUS_LEN) {
        head.copy_from_slice(&outcome.to_le_bytes());
    }
    let lent_out = ffi_host::answer(out, answer.get(..written).unwrap_or(&[]));
    answer.zeroize();
    if lent_out {
        crate::ffi::Status::OK
    } else {
        crate::ffi::Status::FAULT
    }
}

/// The one entry for every kind's own host services (core 2.0). The host states which ids it serves; an
/// unknown id is FAULT. Store service 1 is the store-open recoverable gate: head = the count (`u64`), no
/// answer records, OK or REFUSED. Core service 1 (`core_service::HMAC_PARTS`) is the HMAC over parts.
/// Plane services 1 and 2 (`plane::SVC_HOLD_BODY`, `SVC_RELEASE_BODY`, SR5c) hold and give back a lent request body
/// (`host_side::lend`).
extern "C" fn host_service<C: HostCrypto>(
    _ctx: Ctx<'_>,
    id: u64,
    call: &crate::ffi::Call<'_>,
    out: &mut RawOut,
) -> crate::ffi::Status {
    contain(crate::ffi::Status::FAULT, || match id {
        crate::store::SERVICE_MIGRATE_ADMIT => {
            let recoverable = call
                .head()
                .get(..8)
                .and_then(|head| head.try_into().ok())
                .map(u64::from_le_bytes);
            match recoverable {
                Some(count) if entry::migration_admitted(count) => crate::ffi::Status::OK,
                Some(_) => crate::ffi::Status::REFUSED,
                None => crate::ffi::Status::FAULT,
            }
        }
        crate::host::core_service::HMAC_PARTS => hmac_parts_body::<C>(call, out),
        crate::plane::SVC_HOLD_BODY => crate::host_side::lend::hold(call, out),
        crate::plane::SVC_RELEASE_BODY => crate::host_side::lend::release(call),
        _ => crate::ffi::Status::FAULT,
    })
}

/// The host table over core's crypto bodies `C`: core holds the one process-wide `static` it builds with this.
/// Store recovery authority comes from the current open operation.
pub const fn host<C: HostCrypto>() -> Host {
    Host::new(
        0,
        HostFns {
            now: Some(host_now),
            mono: Some(host_mono),
            random: Some(host_random::<C>),
            crypto: Some(host_crypto::<C>),
            log: Some(host_log),
            log_level: Some(host_log_level),
            grow: Some(host_grow),
            deployment: Some(host_deployment),
            service: Some(host_service::<C>),
        },
    )
}

/// The sdk's own tests' crypto bodies: deterministic, no crypto at all (core's real bodies and their published
/// answers are busbar-plugin-loader `host_fns`'s tests). `crypto` answers a mix of the alg, the key and the message
/// bytes in order, as long as that alg's real output (`test_out_len`: a SHA-1 digest is 20 bytes, SHA-384 48,
/// SHA-512 64, anything else 32), so the plugin side's exact-length check accepts it; the HMAC over parts answers
/// the 32-byte mix, so parts give the mix of their concatenation; `random` answers bytes that differ on every call.
#[cfg(test)]
pub(crate) struct TestCrypto;

/// FNV-1a over the alg, the key and the message parts in order, widened to 32 bytes (four lanes).
#[cfg(test)]
pub(crate) fn test_mix(alg: u32, key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&test_lane(alg, key, parts, lane).to_le_bytes());
    }
    out
}

/// [`test_mix`] widened (or cut) to `len` bytes: lane `n` is the same word in both, so the first 32 bytes of a
/// longer mix are `test_mix`.
#[cfg(test)]
pub(crate) fn test_mix_len(alg: u32, key: &[u8], parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&test_lane(alg, key, parts, lane).to_le_bytes()[..chunk.len()]);
    }
    out
}

/// The length of `alg`'s real output, which `TestCrypto` answers in.
#[cfg(test)]
pub(crate) const fn test_out_len(number: u32) -> usize {
    match number {
        alg::SHA1 | alg::HMAC_SHA1 => 20,
        alg::SHA384 | alg::HMAC_SHA384 => 48,
        alg::SHA512 | alg::HMAC_SHA512 | alg::PBKDF2_HMAC_SHA512 => 64,
        _ => 32,
    }
}

/// One 8-byte lane of the mix: FNV-1a 64 seeded with the lane number.
#[cfg(test)]
fn test_lane(alg: u32, key: &[u8], parts: &[&[u8]], lane: usize) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
    let key_len = (key.len() as u64).to_le_bytes();
    let head = alg.to_le_bytes();
    for byte in head
        .iter()
        .chain(&key_len)
        .chain(key)
        .chain(parts.iter().copied().flatten())
    {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
impl HostCrypto for TestCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        // Core 2.2 raw AES-CBC answers exactly as many bytes as it was given (whole blocks), as the real body does;
        // a partial block or a key or IV of the wrong length is INVALID.
        let len = match r.alg {
            alg::AES_CBC_ENCRYPT | alg::AES_CBC_DECRYPT => {
                if !r.data.len().is_multiple_of(16) || r.key.len() != 32 || r.aux.len() != 16 {
                    return CryptoOut::status(status::INVALID);
                }
                r.data.len()
            }
            _ => test_out_len(r.alg),
        };
        let mix = test_mix_len(r.alg, r.key, &[r.data], len);
        CryptoOut::written(mix.len(), |out| {
            out.copy_from_slice(&mix);
            Ok(())
        })
    }

    fn random(out: &mut [u8]) -> Result<(), u32> {
        static CALLS: AtomicU64 = AtomicU64::new(1);
        let call = CALLS.fetch_add(1, Relaxed);
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            let word = test_mix(0, &call.to_le_bytes(), &[&(i as u64).to_le_bytes()]);
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }

    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        Ok(test_mix(alg::HMAC_SHA256, key, parts))
    }

    fn digest_stream(digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
        match digest {
            alg::SHA256 | alg::SHA384 | alg::SHA512 | alg::SHA1 => Ok(Box::new(TestStream {
                alg: digest,
                bytes: Vec::new(),
            })),
            _ => Err(status::INVALID),
        }
    }
}

/// The sdk's own tests' running digest: it keeps what it absorbed (a test needs no constant-size state) and
/// finishes to the same mix `TestCrypto::crypto` answers for the whole message at once. Its drop zeroes
/// those bytes and counts itself on the dropping thread ([`test_streams_wiped`]).
#[cfg(test)]
struct TestStream {
    alg: u32,
    bytes: Vec<u8>,
}

#[cfg(test)]
std::thread_local! {
    static TEST_STREAMS_WIPED: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// How many test streams this thread has dropped (and so wiped) so far.
#[cfg(test)]
pub(crate) fn test_streams_wiped() -> u64 {
    TEST_STREAMS_WIPED.with(core::cell::Cell::get)
}

#[cfg(test)]
impl StreamDigest for TestStream {
    fn update(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }

    fn finish(self: Box<Self>) -> CryptoOut {
        let mix = test_mix_len(self.alg, b"", &[&self.bytes], test_out_len(self.alg));
        CryptoOut::written(mix.len(), |out| {
            out.copy_from_slice(&mix);
            Ok(())
        })
    }
}

#[cfg(test)]
impl Drop for TestStream {
    fn drop(&mut self) {
        self.bytes.zeroize();
        TEST_STREAMS_WIPED.with(|wiped| wiped.set(wiped.get() + 1));
    }
}

/// The table the sdk's own tests call through (core's process-wide one is busbar-plugin-loader `host_fns::HOST`).
#[cfg(test)]
pub(crate) static HOST: Host = host::<TestCrypto>();

#[cfg(test)]
mod tests {
    //! The H0 arms of C-CRYPTO-SELFTEST, C-RANDOM, C-PANIC-HOST, C-DEPLOYMENT-ID (e) and the C-HEADER arena
    //! arm (IF §5, §5.2, §10.7, §14), over the bodies `HOST` points at.

    use super::*;
    use crate::ffi::Bytes;
    use crate::host::key_form;
    use core::cell::Cell;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn req<'a>(alg: u32, key_form: u32, key: &'a [u8], data: &'a [u8], aux: &'a [u8]) -> Req<'a> {
        Req {
            alg,
            key_form,
            param: 0,
            key,
            data,
            aux,
            aad: b"",
        }
    }

    /// The bytes of an answer.
    fn bytes(out: CryptoOut) -> Vec<u8> {
        assert_eq!(out.status, status::OK, "{out:?}");
        out.bytes.clone()
    }

    /// A host with no entries: the tests need only its `Ctx` brand.
    const NO_HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );

    /// Status and a copy of the lent bytes of one answer.
    fn seen(ret: CryptoRet<'_>) -> (u32, Vec<u8>) {
        (ret.status, ret.out.get().to_vec())
    }

    fn faults(index: usize) -> u64 {
        HOST_FAULTS[index].load(Relaxed)
    }

    /// Runs `f` on a fresh thread, so it starts with an empty arena.
    fn fresh<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::spawn(f).join().expect("test thread")
    }

    /// I11 / W1-H1: every top-level entry's crypto output is lent until that entry returns, and the outermost
    /// exit starts the arena over. A long-lived thread that serves many separate entries never runs the arena
    /// out: here, more full-size outputs than the arena holds, one per top-level entry, all answer OK.
    #[test]
    fn many_top_level_entries_on_one_thread_never_exhaust_the_arena() {
        fresh(|| {
            let entries = ARENA_CAP / RANDOM_MAX + 4;
            let mut first: Option<(usize, usize)> = None;
            for n in 0..entries {
                let mut buf = [0u8; 64];
                let status = crate::host_side::driver::step_fixed(7, 0, &mut buf, |_lease| {
                    NO_HOST.scoped(|ctx| {
                        let ret = vt::random::<TestCrypto>(ctx, RANDOM_MAX);
                        if n == 0 {
                            let out = ret.out.get();
                            first = Some((out.as_ptr().addr(), out.len()));
                        }
                        ret.status
                    })
                });
                assert_eq!(status, Some(status::OK), "top-level entry {n} of {entries}");
            }
            assert!(first.is_some());
        });
    }

    #[test]
    fn c_header_arena_outputs_are_append_only_and_intact() {
        fresh(|| {
            entry::within(7, || {
                NO_HOST.scoped(|ctx| {
                    let kat = test_mix(
                        alg::HMAC_SHA256,
                        b"Jefe",
                        &[b"what do ya want for nothing?"],
                    );
                    let hmac = |data: &[u8]| {
                        vt::crypto::<TestCrypto>(
                            ctx,
                            &CryptoReq {
                                alg: alg::HMAC_SHA256,
                                key_form: key_form::RAW,
                                param: 0,
                                key: Bytes::new(b"Jefe"),
                                data: Bytes::new(data),
                                aux: Bytes::EMPTY,
                                aad: Bytes::EMPTY,
                            },
                        )
                    };
                    let first = hmac(b"what do ya want for nothing?");
                    let second = hmac(b"provided");
                    assert_eq!((first.status, second.status), (status::OK, status::OK));
                    let (f, s) = (first.out.get(), second.out.get());
                    assert!(f.as_ptr().addr() + f.len() <= s.as_ptr().addr());
                    assert_eq!(f, kat);
                    assert_ne!(s, kat);
                    let random = vt::random::<TestCrypto>(ctx, 64);
                    assert_eq!(random.status, status::OK);
                    let r = random.out.get();
                    assert!(s.as_ptr().addr() + s.len() <= r.as_ptr().addr());
                    assert_eq!(
                        first.out.get(),
                        kat,
                        "the first output is intact after two more"
                    );

                    // Filling to the cap: the output that does not fit is LIMIT, written nowhere, and the
                    // earlier outputs stay.
                    let mut used = 32 + 32 + 64;
                    while used + RANDOM_MAX <= ARENA_CAP {
                        assert_eq!(vt::random::<TestCrypto>(ctx, RANDOM_MAX).status, status::OK);
                        used += RANDOM_MAX;
                    }
                    let room = ARENA_CAP - used;
                    assert_eq!(
                        seen(vt::random::<TestCrypto>(ctx, RANDOM_MAX)),
                        (status::LIMIT, vec![])
                    );
                    assert_eq!(
                        seen(vt::random::<TestCrypto>(ctx, room + 1)),
                        (status::LIMIT, vec![])
                    );
                    if room > 0 {
                        assert_eq!(vt::random::<TestCrypto>(ctx, room).status, status::OK);
                    }
                    assert_eq!(
                        seen(vt::random::<TestCrypto>(ctx, 1)),
                        (status::LIMIT, vec![])
                    );
                    assert_eq!(first.out.get(), kat);

                    // The outermost exit zeroes what was lent (I11) and the arena starts over.
                    reset_arena();
                    assert!(first.out.get().iter().all(|&b| b == 0));
                    assert!(r.iter().all(|&b| b == 0));
                    let again = vt::random::<TestCrypto>(ctx, 64);
                    assert_eq!(again.status, status::OK);
                    assert_eq!(again.out.get().as_ptr(), f.as_ptr());
                });
            });
        });
    }

    #[test]
    fn c_random_bounds_and_distinct_outputs() {
        fresh(|| {
            assert_eq!(
                random_body::<TestCrypto>(0),
                CryptoOut::status(status::INVALID)
            );
            assert_eq!(
                random_body::<TestCrypto>(RANDOM_MAX + 1),
                CryptoOut::status(status::INVALID)
            );
            let (a, b) = (random_body::<TestCrypto>(32), random_body::<TestCrypto>(32));
            assert_ne!(bytes(a.clone()), bytes(b));
            assert_ne!(bytes(a), [0; 32]);
            entry::within(1, || {
                NO_HOST.scoped(|ctx| {
                    let raw = seen(vt::random::<TestCrypto>(ctx, 16));
                    assert_eq!((raw.0, raw.1.len()), (status::OK, 16));
                    // Moved here from the plugin-test crate's c_random.rs: `vt::random` answers only inside an
                    // entry, and only this module can enter one (`entry::within`).
                    for len in [0, RANDOM_MAX + 1] {
                        assert_eq!(
                            seen(vt::random::<TestCrypto>(ctx, len)),
                            (status::INVALID, vec![]),
                            "{len}"
                        );
                    }
                    let (st, full) = seen(vt::random::<TestCrypto>(ctx, RANDOM_MAX));
                    assert_eq!(st, status::OK);
                    assert_eq!(full.len(), RANDOM_MAX);
                    assert!(full.iter().any(|&b| b != 0));
                });
            });
        });
    }

    #[test]
    fn random_and_crypto_outside_an_entry_answer_empty_with_a_failure_status() {
        fresh(|| {
            NO_HOST.scoped(|ctx| {
                let (status, bytes) = seen(vt::random::<TestCrypto>(ctx, 16));
                assert_ne!(status, status::OK);
                assert!(bytes.is_empty());
                let req = CryptoReq {
                    alg: alg::SHA256,
                    key_form: key_form::RAW,
                    param: 0,
                    key: Bytes::EMPTY,
                    data: Bytes::new(b"abc"),
                    aux: Bytes::EMPTY,
                    aad: Bytes::EMPTY,
                };
                let (status, bytes) = seen(vt::crypto::<TestCrypto>(ctx, &req));
                assert_ne!(status, status::OK);
                assert!(bytes.is_empty());
            });
            // Nothing was lent, so the arena is untouched and the next entry starts at its beginning.
            entry::within(1, || {
                NO_HOST
                    .scoped(|ctx| assert_eq!(vt::random::<TestCrypto>(ctx, 8).status, status::OK));
            });
        });
    }

    #[test]
    fn the_host_static_carries_the_safe_trampolines() {
        fresh(|| {
            let fns = HOST.fns();
            assert!(fns.now.is_some() && fns.mono.is_some() && fns.log.is_some());
            assert!(fns.log_level.is_some() && fns.grow.is_some() && fns.deployment.is_some());
            assert!(
                fns.service.is_some(),
                "the native gate is wired and denies outside a Store open"
            );
            let random = fns.random.expect("random");
            let crypto = fns.crypto.expect("crypto");
            let now = fns.now.expect("now");
            HOST.scoped(|ctx| {
                assert!(now(ctx) > 1_600_000_000_000_000_000);
                let outside = random(ctx, 16);
                assert_ne!(outside.status, status::OK);
                assert!(outside.out.is_empty());
                entry::within(3, || {
                    let ok = random(ctx, 16);
                    assert_eq!((ok.status, ok.out.get().len()), (status::OK, 16));
                    let req = CryptoReq {
                        alg: alg::SHA256,
                        key_form: key_form::RAW,
                        param: 0,
                        key: Bytes::EMPTY,
                        data: Bytes::new(b"abc"),
                        aux: Bytes::EMPTY,
                        aad: Bytes::EMPTY,
                    };
                    let sha = crypto(ctx, &req);
                    assert_eq!(sha.out.get(), test_mix(alg::SHA256, b"", &[b"abc"]));
                });
                reset_arena();
            });
        });
    }

    /// One HMAC_PARTS service call through the entry `HOST` carries: the entry status and what was written
    /// into an answer block of `room` bytes.
    fn hmac_parts(
        alg: u32,
        key: &[u8],
        parts: &[&[u8]],
        room: usize,
    ) -> (crate::ffi::Status, Vec<u8>) {
        let head = alg.to_le_bytes();
        let mut blobs = vec![Bytes::new(key)];
        blobs.extend(parts.iter().map(|part| Bytes::new(part)));
        let call = crate::ffi::Call::new(0, &head, &[], &blobs);
        let mut block = vec![0xa5_u8; room];
        let mut out = RawOut::over(&mut block);
        let status = NO_HOST.scoped(|ctx| {
            host_service::<TestCrypto>(ctx, crate::host::core_service::HMAC_PARTS, &call, &mut out)
        });
        let written = out.len();
        (status, block[..written].to_vec())
    }

    /// An OK answer: the OK `crypto_status`, then `tag`.
    fn ok_tag(tag: &[u8]) -> (crate::ffi::Status, Vec<u8>) {
        let mut block = status::OK.to_le_bytes().to_vec();
        block.extend_from_slice(tag);
        (crate::ffi::Status::OK, block)
    }

    /// An answer that is a `crypto_status` and no tag.
    fn no_tag(crypto: u32) -> (crate::ffi::Status, Vec<u8>) {
        (crate::ffi::Status::OK, crypto.to_le_bytes().to_vec())
    }

    /// E.1: the service hands core's MAC every part where it lies, so its answer is core's one-shot MAC of the
    /// concatenation wherever the message is cut (over the RFC 4231 messages, test cases 1, 2, 3 and 7; the
    /// published tags themselves are checked against core's facade in busbar-plugin-loader `host_fns`).
    #[test]
    fn hmac_parts_is_the_one_shot_mac_of_the_concatenation_at_every_cut() {
        fresh(|| {
            let long_key = [0xaa_u8; 131];
            let vectors: [(&[u8], Vec<u8>, &str); 4] = [
                (
                    &[0x0b; 20],
                    b"Hi There".to_vec(),
                    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                ),
                (
                    b"Jefe",
                    b"what do ya want for nothing?".to_vec(),
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                ),
                (
                    &[0xaa; 20],
                    vec![0xdd; 50],
                    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                ),
                (
                    &long_key,
                    b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
                    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                ),
            ];
            entry::within(7, || {
                for (key, msg, _rfc_tag) in &vectors {
                    let (key, msg): (&[u8], &[u8]) = (key, msg);
                    let want = ok_tag(&test_mix(alg::HMAC_SHA256, key, &[msg]));
                    let one_shot =
                        TestCrypto::crypto(&req(alg::HMAC_SHA256, key_form::RAW, key, msg, b""));
                    assert_eq!(ok_tag(&bytes(one_shot)), want);
                    assert_eq!(hmac_parts(alg::HMAC_SHA256, key, &[msg], 80), want);
                    for i in 0..=msg.len() {
                        let (head, tail) = msg.split_at(i);
                        assert_eq!(
                            hmac_parts(alg::HMAC_SHA256, key, &[head, tail], 80),
                            want,
                            "cut at {i}"
                        );
                        for j in 0..=tail.len() {
                            let (mid, end) = tail.split_at(j);
                            assert_eq!(
                                hmac_parts(alg::HMAC_SHA256, key, &[head, b"", mid, end], 80),
                                want,
                                "cut at {i} and {}",
                                i + j
                            );
                        }
                    }
                    // The most parts one call takes: seven single bytes and the rest (the vectors are longer).
                    let (singles, rest) =
                        msg.split_at(crate::host::core_service::HMAC_PARTS_MAX - 1);
                    let mut most: Vec<&[u8]> = singles.chunks(1).collect();
                    most.push(rest);
                    assert_eq!(hmac_parts(alg::HMAC_SHA256, key, &most, 80), want);
                }
            });
        });
    }

    #[test]
    fn hmac_parts_of_no_parts_and_of_empty_parts_is_the_mac_of_the_empty_message() {
        fresh(|| {
            entry::within(7, || {
                let key = [0x0b_u8; 20];
                let want = ok_tag(&test_mix(alg::HMAC_SHA256, &key, &[]));
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[], 80), want);
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[b""], 80), want);
                assert_eq!(
                    hmac_parts(alg::HMAC_SHA256, &key, &[b"", b"", b""], 80),
                    want
                );
                // The smallest block that holds the answer: the status and the 32-byte tag, exactly.
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[], 36), want);
            });
        });
    }

    /// What the service refuses, and how: a request it cannot read is the entry's FAULT with nothing
    /// written; one it reads and will not serve is a `crypto_status` with no tag after it.
    #[test]
    fn hmac_parts_refuses_what_it_does_not_serve_and_never_answers_a_partial_tag() {
        fresh(|| {
            let key = [0x0b_u8; 20];
            let fault = (crate::ffi::Status::FAULT, Vec::new());
            entry::within(7, || {
                // More parts than the contract's most: INVALID, never the MAC of the first eight.
                let over = [&b"p"[..]; crate::host::core_service::HMAC_PARTS_MAX + 1];
                assert_eq!(
                    hmac_parts(alg::HMAC_SHA256, &key, &over, 80),
                    no_tag(status::INVALID)
                );
                // An alg that is no HMAC, or no alg at all.
                for not_hmac in [alg::SHA256, alg::PBKDF2_HMAC_SHA256, alg::AEAD_SEAL, 0, 7] {
                    assert_eq!(
                        hmac_parts(not_hmac, &key, &[b"m"], 80),
                        no_tag(status::INVALID),
                        "alg {not_hmac}"
                    );
                }
                // The facade MACs parts with SHA-256 only: the other HMACs are told so, never served
                // over a copy and never answered with another hash's tag.
                for unserved in [alg::HMAC_SHA384, alg::HMAC_SHA512, alg::HMAC_SHA1] {
                    assert_eq!(
                        hmac_parts(unserved, &key, &[b"m"], 80),
                        no_tag(status::UNAVAILABLE),
                        "alg {unserved}"
                    );
                }
                // A block with room for the status but not for the tag: LIMIT, and no part of the tag.
                for room in [4, 5, 35] {
                    assert_eq!(
                        hmac_parts(alg::HMAC_SHA256, &key, &[b"m"], room),
                        no_tag(status::LIMIT),
                        "room {room}"
                    );
                }
                // No room for a status at all: FAULT, nothing written.
                for room in [0, 3] {
                    assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[b"m"], room), fault);
                }
                // A head shorter than the alg, and a call with no key blob.
                let mut block = [0_u8; 80];
                let mut out = RawOut::over(&mut block);
                let (short_head, head) = ([16_u8, 0, 0], alg::HMAC_SHA256.to_le_bytes());
                let no_key = [Bytes::EMPTY];
                let short = crate::ffi::Call::new(0, &short_head, &[], &no_key);
                let keyless = crate::ffi::Call::new(0, &head, &[], &[]);
                let id = crate::host::core_service::HMAC_PARTS;
                NO_HOST.scoped(|ctx| {
                    assert_eq!(
                        host_service::<TestCrypto>(ctx, id, &short, &mut out),
                        crate::ffi::Status::FAULT
                    );
                    assert_eq!(
                        host_service::<TestCrypto>(ctx, id, &keyless, &mut out),
                        crate::ffi::Status::FAULT
                    );
                    // An id no contract allots.
                    assert_eq!(
                        host_service::<TestCrypto>(ctx, id + 1, &keyless, &mut out),
                        crate::ffi::Status::FAULT
                    );
                });
                assert_eq!(out.len(), 0, "a FAULT writes nothing");
            });
            // Outside an entry the service answers like `crypto`: the module's failure, no tag.
            assert_eq!(
                hmac_parts(alg::HMAC_SHA256, &key, &[b"m"], 80),
                no_tag(status::RNG)
            );
        });
    }

    /// I10: a panic inside the service is the entry's FAULT and one HOST_PANIC, never an unwind into the plugin.
    #[test]
    fn hmac_parts_contains_a_panic_as_fault() {
        fresh(|| {
            entry::within(7, || {
                let before = faults(HOST_PANIC);
                injection::arm_panic();
                let (status, _) = hmac_parts(alg::HMAC_SHA256, &[0x0b; 20], &[b"m"], 80);
                assert_eq!(status, crate::ffi::Status::FAULT);
                assert!(faults(HOST_PANIC) > before);
            });
        });
    }

    /// What the sink saw: (slot, level, error, message length).
    type Seen = Option<(Option<u32>, u32, u32, usize)>;

    std::thread_local! {
        static SEEN: Cell<Seen> = const { Cell::new(None) };
        static SINK_PANICS: Cell<bool> = const { Cell::new(false) };
    }

    fn test_sink(slot: Option<u32>, level: u32, error: u32, msg: &str) {
        if SINK_PANICS.with(Cell::get) {
            panic!("sink failure");
        }
        SEEN.with(|seen| seen.set(Some((slot, level, error, msg.len()))));
    }

    #[test]
    fn c_panic_host_every_body_answers_its_fallback() {
        fresh(|| {
            let before = faults(HOST_PANIC);
            injection::arm_panic();
            assert_eq!(vt::now(), 0);
            injection::arm_panic();
            assert_eq!(vt::mono(), 0);
            injection::arm_panic();
            NO_HOST.scoped(|ctx| {
                entry::within(2, || {
                    assert_eq!(
                        seen(vt::random::<TestCrypto>(ctx, 16)),
                        (status::RNG, vec![])
                    );
                    injection::arm_panic();
                    let req = CryptoReq {
                        alg: alg::SHA256,
                        key_form: key_form::RAW,
                        param: 0,
                        key: Bytes::EMPTY,
                        data: Bytes::new(b"abc"),
                        aux: Bytes::EMPTY,
                        aad: Bytes::EMPTY,
                    };
                    assert_eq!(
                        seen(vt::crypto::<TestCrypto>(ctx, &req)),
                        (status::RNG, vec![])
                    );
                });
            });
            injection::arm_panic();
            assert_eq!(vt::deployment(), DeploymentId([0; 16]));
            injection::arm_panic();
            vt::log(3, 0, "dropped");
            // Exact counts are this thread's: HOST_FAULTS is shared with every test running in parallel.
            assert_eq!(injection::caught(), 6);
            assert!(vt::now() > 1_600_000_000_000_000_000);
            assert_eq!(injection::caught(), 6, "an armed injection fires once");

            // A sink that panics: the line is dropped and one HOST_PANIC counted, never an unwind.
            set_log_sink(test_sink);
            SINK_PANICS.with(|p| p.set(true));
            contain((), || log_body(1, 0, "line"));
            assert_eq!(injection::caught(), 7);
            assert!(
                faults(HOST_PANIC) >= before + 7,
                "every caught panic reaches the process-wide counter the watchdog reads"
            );
            SINK_PANICS.with(|p| p.set(false));
        });
    }

    #[test]
    fn log_lines_reach_the_sink_with_the_raw_error_and_no_slot_outside_an_entry() {
        fresh(|| {
            set_log_sink(test_sink);
            log_body(2, 65_607, "four");
            assert_eq!(SEEN.with(Cell::get), Some((None, 2, 65_607, 4)));
        });
    }

    #[test]
    fn mono_never_goes_back() {
        let a = vt::mono();
        let b = vt::mono();
        assert!(b >= a);
    }

    #[test]
    fn c_deployment_id_is_read_all_zero_or_whole() {
        assert_eq!(vt::deployment(), DeploymentId([0; 16]));
        if cfg!(debug_assertions) {
            assert!(std::panic::catch_unwind(|| set_deployment([0; 16])).is_err());
        }
        assert_eq!(
            deployment_body(),
            DeploymentId([0; 16]),
            "an all-zero id is not stored"
        );

        let id = [0xa5_u8; 16];
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..8)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut torn = 0_usize;
                    let mut reads = 0_usize;
                    while reads < 125_000 || !stop.load(Relaxed) {
                        let seen = vt::deployment().0;
                        torn += usize::from(seen != [0; 16] && seen != id);
                        reads += 1;
                    }
                    torn
                })
            })
            .collect();
        set_deployment(id);
        stop.store(true, Relaxed);
        for reader in readers {
            assert_eq!(reader.join().expect("reader"), 0);
        }
        assert_eq!(vt::deployment(), DeploymentId(id));
        set_deployment(id);
        if cfg!(debug_assertions) {
            assert!(std::panic::catch_unwind(|| set_deployment([1; 16])).is_err());
        }
        assert_eq!(deployment_body(), DeploymentId(id), "keep-once");
    }

    /// Core 2.2: the sdk's host double answers the three algorithms as the real bodies shape them, so a plugin's
    /// test over it sees real lengths: PBKDF2-HMAC-SHA512 64 bytes, AES-CBC exactly the input's length, and a
    /// partial block, a key that is not 32 bytes or an IV that is not 16 INVALID.
    #[test]
    fn the_host_double_answers_the_core_2_2_algorithms_in_their_shapes() {
        let pbkdf2 = TestCrypto::crypto(&req(33, key_form::RAW, b"pw", b"salt", b""));
        assert_eq!(bytes(pbkdf2).len(), 64);
        for cbc in [100, 101] {
            let out = bytes(TestCrypto::crypto(&req(
                cbc,
                key_form::RAW,
                &[1; 32],
                &[2; 48],
                &[3; 16],
            )));
            assert_eq!(out.len(), 48);
            assert_eq!(out, test_mix_len(cbc, &[1; 32], &[&[2; 48]], 48));
            for (key, data, iv) in [
                (&[1_u8; 32][..], &[2_u8; 47][..], &[3_u8; 16][..]),
                (&[1; 16][..], &[2; 48][..], &[3; 16][..]),
                (&[1; 32][..], &[2; 48][..], &[3; 12][..]),
            ] {
                let refused = TestCrypto::crypto(&req(cbc, key_form::RAW, key, data, iv));
                assert_eq!(
                    refused.status,
                    status::INVALID,
                    "{cbc}: {} {} {}",
                    key.len(),
                    data.len(),
                    iv.len()
                );
            }
        }
    }
}
