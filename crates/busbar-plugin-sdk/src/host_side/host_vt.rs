// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Process-wide `Host` vtable implementation (panic containment, per-thread zeroing crypto arena, fault counters, deployment ID, and log sink).
//!
//! The arena is wiped at the outermost entry exit, or as the last `Host::scoped` call enclosing that exit ends, so
//! no lent `RawLent` is rewritten while it can still be read and all lent bytes are wiped.

use core::cell::RefCell;
use core::marker::PhantomData;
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

/// Host-side fault counters `[SELF_TEST, HOST_PANIC, LOG_UNATTRIBUTED]`, polled by the watchdog.
pub static HOST_FAULTS: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
/// `HOST_FAULTS` index incremented on a crypto self-test failure.
pub const SELF_TEST: usize = 0;
const HOST_PANIC: usize = 1;

const ARENA_CAP: usize = (1 << 20) + 64;
const RANDOM_MAX: usize = 65_536;

// Contain panics across FFI callbacks; never allocate or log in the catch path.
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

// Fixed-capacity append-only thread arena; never grows (no realloc of live outputs) and wipes on reset/drop.
struct ThreadArena(Arena);

impl Drop for ThreadArena {
    fn drop(&mut self) {
        self.0.drain().zeroize();
    }
}

std::thread_local! {
    static ARENA: RefCell<ThreadArena> = RefCell::new(ThreadArena(Arena::new(ARENA_CAP)));
    static ARENA_LENT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Wipes and resets this thread's crypto arena at the outermost entry exit, or, when a `Host::scoped` call
/// encloses that exit, as the outermost such call ends.
pub(crate) fn reset_arena() {
    ffi_host::once_unscoped(wipe_arena);
}

fn wipe_arena() {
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
/// and `vt::crypto` lend it from the thread's arena and answer `CryptoRet`. `Debug` shows only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptoOut {
    status: u32,
    bytes: Vec<u8>,
}

impl core::fmt::Debug for CryptoOut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CryptoOut({}, {} bytes)", self.status, self.bytes.len())
    }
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

/// Host crypto backend invoked through the `Host` vtable (runs inside `contain`; never panics).
pub trait HostCrypto: 'static {
    /// Executes one crypto operation; unknown algs or key forms return `crypto_status::INVALID`.
    fn crypto(r: &Req<'_>) -> CryptoOut;
    /// Fills `out` (1..=65,536 bytes) with cryptographic random bytes.
    fn random(out: &mut [u8]) -> Result<(), u32>;
    /// Computes HMAC-SHA-256 over `parts` in order without concatenating them.
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32>;
    /// Starts an incremental digest stream for `digest` (`alg::SHA*`), returning `INVALID` or `UNAVAILABLE` if unsupported.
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

/// Fills `len` (1..=65,536) random bytes through `C::random`.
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

static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();

std::thread_local! {
    static WORKER_MONO_NS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Process-wide monotonic anchor backing [`vt::mono`] and `WAKE_AT`.
#[inline]
pub fn mono_epoch() -> Instant {
    *MONO_EPOCH.get_or_init(Instant::now)
}

/// Monotonic nanoseconds since the process's first reading: the one clock WAKE_AT is stated in.
#[inline]
pub(crate) fn mono_ns() -> u64 {
    u64::try_from(mono_epoch().elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Refreshes this worker thread's cached monotonic timestamp from `Instant::now()`.
#[inline]
pub fn refresh_mono_ns() -> u64 {
    let ns = mono_ns().max(1);
    WORKER_MONO_NS.with(|c| c.set(ns));
    ns
}

/// Updates this worker thread's cached monotonic timestamp from an already-read `Instant`.
#[inline]
pub fn set_mono_instant(now: Instant) -> u64 {
    let ns = u64::try_from(now.saturating_duration_since(mono_epoch()).as_nanos())
        .unwrap_or(u64::MAX)
        .max(1);
    WORKER_MONO_NS.with(|c| c.set(ns));
    ns
}

/// Clears this worker thread's cached monotonic timestamp so subsequent calls read live time.
#[inline]
pub fn clear_mono_cache() {
    WORKER_MONO_NS.with(|c| c.set(0));
}

/// Returns this worker thread's wake-cached monotonic nanoseconds, or reads live monotonic time if unset.
#[inline]
pub fn cached_mono_ns() -> u64 {
    let cached = WORKER_MONO_NS.with(core::cell::Cell::get);
    if cached != 0 { cached } else { mono_ns() }
}

/// Returns this worker thread's wake-cached monotonic `Instant`, or reads live `Instant::now()` if unset.
#[inline]
pub fn cached_mono_instant() -> Instant {
    let cached = WORKER_MONO_NS.with(core::cell::Cell::get);
    if cached != 0 {
        mono_epoch() + std::time::Duration::from_nanos(cached)
    } else {
        Instant::now()
    }
}

// Published once via `OnceLock` so all 16 bytes are observed atomically (never torn across words).
static DEPLOYMENT: OnceLock<DeploymentId> = OnceLock::new();

/// Publish the process-wide 16-byte deployment ID once (all-zero IDs are ignored; keep-once).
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

type LogSink = fn(slot: Option<u32>, level: u32, error: u32, msg: &str);
static SINK: OnceLock<LogSink> = OnceLock::new();

/// Install the process-wide plugin log sink once.
/// Unattributed lines (`slot == None` or stale slot) must be dropped and counted, never emitted unscrubbed.
pub fn set_log_sink(sink: fn(slot: Option<u32>, level: u32, error: u32, msg: &str)) {
    let _ = SINK.set(sink);
}

fn log_body(level: u32, error: u32, msg: &str) {
    if let Some(sink) = SINK.get() {
        sink(entry::owner(), level, error, msg);
    }
}

static LOG_LEVEL: AtomicU32 = AtomicU32::new(0);

/// Set the active verbosity threshold returned by `Host::log_level`.
pub fn set_log_level(level: u32) {
    LOG_LEVEL.store(level, Relaxed);
}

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

/// Panic-contained safe Rust implementations backing the `HostFns` FFI trampolines.
pub mod vt {
    use super::*;

    pub fn now() -> u64 {
        if entry::deny_service() {
            0
        } else {
            contain(0, now_ns)
        }
    }

    #[inline]
    pub fn mono() -> u64 {
        if entry::deny_service() {
            0
        } else {
            contain(0, || {
                let cached = WORKER_MONO_NS.with(core::cell::Cell::get);
                if cached != 0 { cached } else { mono_ns() }
            })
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

    /// Passes the raw `u32` error code straight through to the installed log sink.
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

    /// Grows this thread's active output buffer by `need`; returns false on refusal or caught panic.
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

// Do not trust plugin UTF-8 claims across FFI; log invalid bytes lossily.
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

// Zero-allocation incremental HMAC-SHA-256 over borrowed message parts; tag is written into `out` and wiped locally.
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
        _ => crate::ffi::Status::FAULT,
    })
}

/// What [`host`]'s table serves: [`host_service`], and holds of this thread's `lend::Offer`.
struct Served<C>(PhantomData<C>);

impl<C: HostCrypto> ffi_host::lend::Lender for Served<C> {
    const SERVICE: ffi_host::lend::Service = host_service::<C>;
    fn offered() -> Option<ffi_host::lend::Owner> {
        crate::host_side::lend::offer()
    }
    fn contain(body: impl FnOnce()) {
        contain((), body);
    }
}

/// The host table over core's crypto bodies `C`: core holds the one process-wide `static` it builds with this.
/// Store recovery authority comes from the current open operation.
pub const fn host<C: HostCrypto>() -> Host {
    ffi_host::lend::table::<Served<C>>(HostFns {
        now: Some(host_now),
        mono: Some(host_mono),
        random: Some(host_random::<C>),
        crypto: Some(host_crypto::<C>),
        log: Some(host_log),
        log_level: Some(host_log_level),
        grow: Some(host_grow),
        deployment: Some(host_deployment),
        service: None,
    })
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

    /// One entry of `slot` through the driver's own fixed-output step.
    fn entered<R>(slot: u32, call: impl FnOnce() -> R) -> R {
        let mut buf = [0u8; 64];
        crate::host_side::driver::step_fixed(slot, 0, &mut buf, |_lease| call())
            .expect("the entry ran")
    }

    /// The bytes this thread's arena has lent since it last started over. It rewinds the arena, so it is called
    /// only once every scope has ended.
    fn arena_used() -> usize {
        ARENA.with_borrow_mut(|arena| arena.0.drain().len())
    }

    /// Verifies that resetting the thread-local crypto arena on outermost exit prevents exhaustion across entries.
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
                let base = NO_HOST.scoped(|ctx| {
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

                    // A reset while this scope is live waits for its end: nothing lent changes or is reused.
                    let lent = r.to_vec();
                    reset_arena();
                    assert_eq!(first.out.get(), kat, "the first output after a reset");
                    assert_eq!(random.out.get(), lent, "the random output after a reset");
                    assert_eq!(
                        seen(vt::random::<TestCrypto>(ctx, 1)),
                        (status::LIMIT, vec![])
                    );
                    first.out.get().as_ptr().addr()
                });
                // The scope has ended, and with it every loan: the arena starts over.
                NO_HOST.scoped(|ctx| {
                    let again = vt::random::<TestCrypto>(ctx, 64);
                    assert_eq!(again.status, status::OK);
                    assert_eq!(again.out.get().as_ptr().addr(), base);
                });
            });
        });
    }

    /// A `Host::scoped` call that encloses entries keeps its loans past every exit, nested or outermost, and past
    /// the end of a scope inside it. The arena is reset as that scope ends, on return and on unwind, before
    /// anything can be lent again.
    #[test]
    fn a_loan_of_an_enclosing_scope_outlives_the_entries_inside_it() {
        fresh(|| {
            let base = NO_HOST.scoped(|ctx| {
                let (first, nested, lent) = entered(7, || {
                    let first = vt::random::<TestCrypto>(ctx, 64);
                    let nested = entered(9, || vt::random::<TestCrypto>(ctx, 32));
                    assert_eq!((first.status, nested.status), (status::OK, status::OK));
                    let lent = (first.out.get().to_vec(), nested.out.get().to_vec());
                    (first, nested, lent)
                });
                assert_eq!(first.out.get(), lent.0, "the first, after the exit");
                assert_eq!(nested.out.get(), lent.1, "the nested, after the exit");

                NO_HOST.scoped(|_inner| ());
                let later = entered(7, || vt::random::<TestCrypto>(ctx, 16));
                assert_eq!(later.status, status::OK);
                let nested_end = nested.out.get().as_ptr().addr() + nested.out.len();
                assert!(
                    nested_end <= later.out.get().as_ptr().addr(),
                    "a later entry reuses nothing that is still lent"
                );
                assert_eq!(first.out.get(), lent.0, "the first, after a later entry");
                assert_eq!(nested.out.get(), lent.1, "the nested, after a later entry");
                first.out.get().as_ptr().addr()
            });
            assert_eq!(arena_used(), 0, "the arena is reset as the scope ends");
            let next = entered(7, || {
                NO_HOST.scoped(|ctx| {
                    let next = vt::random::<TestCrypto>(ctx, 64);
                    next.out.get().as_ptr().addr()
                })
            });
            assert_eq!(next, base, "the next entry starts the arena over");

            let unwound: std::thread::Result<()> = std::panic::catch_unwind(|| {
                NO_HOST.scoped(|ctx| {
                    let lent = entered(7, || vt::random::<TestCrypto>(ctx, 64));
                    assert_eq!(lent.status, status::OK);
                    panic!("a scope that unwinds");
                })
            });
            assert!(unwound.is_err());
            assert_eq!(arena_used(), 0, "the arena is reset as the scope unwinds");
        });
    }

    /// A crypto output can be a key, a plaintext or a MAC: its `Debug` states the length, never a byte.
    #[test]
    fn fix1_crypto_out_debug_shows_no_output_bytes() {
        let out = CryptoOut::written(4, |out| {
            out.copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            Ok(())
        });
        let shown = format!("{out:?}");
        assert!(!shown.contains("222, 173, 190, 239"), "{shown}");
        assert!(shown.contains("4 bytes"), "{shown}");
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

    #[test]
    fn mono_cache_respects_pure_and_deny_service_guards() {
        clear_mono_cache();
        let pinned = set_mono_instant(mono_epoch() + std::time::Duration::from_millis(42));
        assert_eq!(pinned, 42_000_000);
        assert_eq!(vt::mono(), pinned);
        let live = refresh_mono_ns();
        assert_eq!(vt::mono(), live);
        {
            let _pure = entry::Pure::enter();
            assert_eq!(
                vt::mono(),
                0,
                "cached mono_ns must still return 0 inside pure entry"
            );
        }
        clear_mono_cache();
        assert!(vt::mono() >= live.saturating_sub(1));
    }
}
