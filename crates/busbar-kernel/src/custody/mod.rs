// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Custody: SECRET Needs, kernel secrets and the outbound-credential cache (IF §12.2), and the scrub
//! registration that goes with every per-instance miss (IF §12.16). The verdict cache is `auth::verdicts`.

use core::future::Future;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use busbar_contract::secret_ref::{SecretRef, SourceReference, TemplateRefused};
use busbar_contract::secure::{SecureString, SecureVec};
use busbar_contract::Secret;
use busbar_plugin_sdk::fail::refused::R_NOT_FOUND;
use busbar_plugin_sdk::host_side::caller::{BoxFut, CallStack, Caller};
use busbar_plugin_sdk::host_side::scrub::{Scrub, MIN_NEEDLE};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::secret::SecretPort;
use busbar_ports::{CallCx, PortError};
use foldhash::HashMap;

mod cred;

pub use cred::{
    CredCache, CredEvent, CredGet, CredOutcome, CredentialCache, CONFIRM_AFTER, REPORT_WINDOW,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyDenied {
    ForeignHandle,
    NoSuchSecretSource,
    Cycle,
    NotFound,
    Unavailable,
    Denied,
}

/// A kernel-internal resolve's refusal ([`Custody::resolve_ref_reasoned`]): the denial and, when the secret
/// source itself answered REFUSED or FAILED, that answer's kind and the fixed core text of its class (the source's own text is dropped, SA-14;
/// `busbar_contract::secret::SecretRefused::class_text`). It
/// never reaches a plugin: a plugin-facing resolve keeps only [`Self::denied`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRefusal {
    pub denied: CustodyDenied,
    pub reason: Option<busbar_contract::secret::SecretRefused>,
}

impl From<CustodyDenied> for SourceRefusal {
    fn from(denied: CustodyDenied) -> Self {
        Self {
            denied,
            reason: None,
        }
    }
}
/// SECRET Needs (by handle) and every secret the kernel itself needs (mTLS certs, upstream keys).
/// 1. Resolve `handle` in `bindings.secret(who.instance, handle)` (§12.7). None => ForeignHandle, audited
///    `secret_handle_foreign` with the instance's kind and configured name (§12.20 attribution rule) (C-SECRET-FOREIGN).
/// 2. SecretRef::None => NotFound. Source{module, settings} => the secret instance configured as `module`;
///    Template => fill each placeholder through step 3 and render the template text; **round 17: custody keeps
///    every fill value (Zeroizing) beside the rendered value until step 5 has registered them all**.
/// 3. Cycle refusal: `cx = CallCx { stack: who.stack.push(who.instance)?, .. }` (push fails at depth 4 =>
///    Cycle); if `cx.stack.contains(target.instance())` => Cycle. Then `target.resolve(cx, settings_json)`;
///    the target's adapter copies cx.stack into its Caller, so a nested SECRET from the target arrives here
///    with the whole chain (C-SECRET-CYCLE: A -> B -> A refused at the second hop, no recursion to deadline).
/// 4. Cache per policy and F_LEASE_S, zeroize, audit the resolve. Never names the secret source in any
///    error that reaches a plugin (every variant maps to NeedErr::Denied/Absent/Unavailable with no text).
///    **Round 7 (I14): the plugin-facing cache is keyed by `(who.instance, handle)`** — the runtime instance
///    id, so the new instance after `migrate`, reconfigure or reopen starts with an empty cache. Nothing in it
///    is shared with another instance or with `resolve_ref`. Fetches from the secret plugin *may* be
///    de-duplicated underneath by a source-level cache keyed by the canonical SecretRef (shared with
///    `resolve_ref` and between instances binding the same source), but a source-level hit is still a miss of
///    the per-instance cache and goes through step 5. `CustodyKey { instance: u64, handle: u32 }` is the
///    per-instance key; `generation(who, handle)` reads that entry; unbind/close drops the instance's entries.
/// 5. **On a per-instance cache miss only** (the instance's first resolve of the handle, a lease renewal or a
///    rotation, whether or not the source-level cache hit), register the value in `who`'s instance scrub set
///    under the binding handle: `scrub.register(handle, &[&value])` (§12.16), before returning it. **Round 17
///    (I14): a Template registers the rendered value and every fill in the same call,
///    `scrub.register(handle, &[&rendered, &fill_1, .., &fill_n])`** (same lock rule, same digest compare, one
///    rebuild), so a plugin line holding only a fill (`token <fill> rejected`, a scheme stripped off `Bearer
///    <fill>`) is masked; a fill shorter than `MIN_NEEDLE` is audited `secret_too_short_to_scrub` like any value.
///    The fills come from the same resolve (origin/dev secret_ref.rs:220-252 `resolve_template_typed` order), never
///    from a second one. **Round 19 (I14), normative: register, then publish.** A miss runs in exactly this
///    order: resolve (step 3); `scrub.register(..)` **returns** (its `ArcSwap::swap` is done); the value is
///    published in the per-instance cache entry (a `Release` store, read by the hit path with `Acquire`);
///    `generation` is bumped; the value is returned. So no consumer of the per-instance cache (a SECRET Need, the
///    connector's `CertDigests`, a kernel-slot user) can obtain a value before the instance's scrub snapshot
///    masks it, and a FAIL or log line built from it is scrubbed by a snapshot that holds it. Misses of one
///    `CustodyKey` are **single-flight**: the entry holds one in-flight resolve per value generation
///    (`tokio::sync::OnceCell::get_or_try_init` semantics; a lease renewal or rotation installs a fresh cell under
///    the shard lock, compare-and-replace on the expired cell only); every other caller that misses on that key
///    awaits it and returns the published value without registering; if the leading future is dropped (chain
///    cancel) or fails, one waiter becomes the leader, and a failure is never cached. An expired value is never
///    served while its renewal is in flight. Publishing first and registering after is forbidden (it opens a window
///    in which a hit returns a value no snapshot masks, §16.155). A per-instance cache hit does nothing but an
///    `Acquire` load and a clone of the published Arc: no lock, no allocation, no registration — and that
///    instance's scrub snapshot already masks that value, because its publish happened after the swap. The
///    kernel's own slots (`slot >= 0x1_0000`, §12.16) follow the same order. A value whose SHA-256 equals what that
///    handle already holds is a no-op in `register`; a new value **replaces** the handle's current value, and
///    **round 18 (I14): the value it replaces stays registered as that handle's previous generation**, masked until
///    the handle changes again or the instance closes (`Scrub::register` shifts, §12.16): a chain that resolved v1
///    before a renewal and fails after it, or v1 kept in instance state since `open` (connection credentials, an
///    outbound key), still has v1 masked. The generation before that is dropped (zeroized); never more than two. `resolve_ref` registers in no instance's set
///    (it has no instance; kernel-internal secrets for an instance use the kernel slots, §12.16).
///
/// Not dyn: `resolve` is RPITIT (I5: no SECRET step boxes); HostNeeds and every other consumer is generic over
/// `C: SecretCustody`. A cache hit returns a clone of the cached Arc (no allocation). `generation(who, handle)`
/// changes whenever step 5 stores a new value for that handle; the connector's `CertDigests` cache (§13) compares
/// it to know when to re-hash a client cert, so OPEN never resolves a cert just to build its connection key.
pub trait SecretCustody: Send + Sync + 'static {
    // The IF's value type is `zeroize::Zeroizing<Vec<u8>>`, which core bans (clippy-crate-wide disallowed-types,
    // LR-094); custody uses its replacement `busbar_contract::secure::SecureVec` (W0-ABI).
    fn resolve(
        &self,
        who: &Caller<'_>,
        handle: u32,
    ) -> impl Future<Output = Result<Arc<SecureVec>, CustodyDenied>> + Send;
    /// One Relaxed load: the value generation of (who.instance, handle), 0 = never resolved.
    fn generation(&self, who: &Caller<'_>, handle: u32) -> u64;
    /// Kernel-internal callers (no plugin caller): by SecretRef directly, with an empty stack. The answer
    /// carries its lease end, so a rotation poll schedules itself on it (DES-454 §2.2). A leased value comes
    /// from the source-level cache while it lasts; the cache is never bypassed.
    fn resolve_ref<'a>(
        &'a self,
        cx: CallCx,
        r: &'a SecretRef,
    ) -> BoxFut<'a, Result<Leased, CustodyDenied>>;
    /// DES-454 §4.2: install `values` as `instance`'s seed overlay. A per-instance miss of `instance` consults it
    /// by source id before it fetches, and the miss still runs through the leader (register, then publish). A
    /// leader of `instance` already in flight is superseded: it neither registers nor publishes (§3.1).
    fn seed(&self, instance: u64, values: RoundValues);
    /// Remove `instance`'s seed overlay (after the swap, or when the instance closes).
    fn unseed(&self, instance: u64);
    /// What `(instance, handle)` publishes now: the SHA-256 of its value and its lease end. None: nothing
    /// published. A rotation poll compares unleased handles with it (DES-454 §2.2 step 3).
    fn held(&self, instance: u64, handle: u32) -> Option<HeldView>;
}

/// A kernel-internal resolve's answer: the value and its lease end (None: unleased).
pub struct Leased {
    pub value: SecureVec,
    pub until: Option<Instant>,
}

/// What a per-instance handle publishes: the SHA-256 of its value and its lease end (None: unleased).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldView {
    pub digest: [u8; 32],
    pub until: Option<Instant>,
}

/// One rotation round's values by source id ([`source_id`]): what a successor's seed overlay answers, so the
/// successor opens with exactly the values the round compared, with no further resolve (DES-454 §4.2, T23).
#[derive(Clone, Default)]
pub struct RoundValues(HashMap<[u8; 32], Held>);

impl RoundValues {
    /// The value the round read for the source `id`, with its lease end.
    pub fn insert(&mut self, id: [u8; 32], value: Arc<SecureVec>, until: Option<Instant>) {
        self.0.insert(id, Held::new(value, until));
    }

    /// The value the round holds for the source `id`.
    #[must_use]
    pub fn value(&self, id: &[u8; 32]) -> Option<Arc<SecureVec>> {
        self.0.get(id).map(|held| Arc::clone(&held.value))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A source reference's identity: SHA-256 over the module's length, the module and the encoded settings. The
/// source-level cache, the seed overlay and the rotation refresher key on it. None: the settings do not encode.
#[must_use]
pub fn source_id(source: &SourceReference) -> Option<[u8; 32]> {
    let encoded = source.settings.encode().ok()?;
    let reference = encoded.expose(&crate::seal::lend());
    let module_len = u32::try_from(source.module.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes();
    Some(busbar_contract::crypto::sha256_parts(&[
        &module_len,
        source.module.as_bytes(),
        reference,
    ]))
}

/// Outbound credentials from auth plugins (F_CACHE_S > 0). Core-owned custody. The key separates every input
/// that changes the credential: a down-scoped token (RFC 8693, one per scope) never serves another scope, and a
/// caller-grant credential never serves another caller.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CredKey {
    pub auth_instance: u64,
    pub upstream: u64,
    pub scope: [u8; 32], /* SHA-256 of O_SCOPE, zero = none or a binding without STYLE_SCOPE */
    pub caller: [u8; 32], /* SHA-256 of ID_SUBJECT for a caller-mode binding (STYLE_CALLER), zero = none */
}
/// Round 23 (185, 235): the outbound-mint choices no auth plugin makes for itself (single-flight cells and parked
/// tickets, refresh skew, the mint-rate floor, the post-failure window, the scope-cell cap, the mint deadline)
/// are core's, here, and nowhere else. Config `auth.outbound.*`, core vocabulary, read once at load (K2 parses it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredPolicy {
    /// Refresh-ahead margin (`refresh_ahead_s`, default 300, 0..=3600). Sent to the
    /// plugin as FACT(F_MIN_VALID_S) on every outbound call (§8.3).
    pub refresh_ahead_s: u32,
    /// Least time between two mint starts for one key (`min_mint_interval_s`, default 5, 1..=60).
    pub min_mint_interval_s: u32,
    /// The mint call's own deadline (`mint_deadline_s`, default 30, 1..=120), independent of any one request.
    pub mint_deadline_s: u32,
    /// Most keys one auth instance holds (`max_keys_per_instance`, default 256).
    pub max_keys_per_instance: u32,
    /// Round 24: the longest core holds one minted value, whatever lifetime its issuer stated (`max_hold_s`,
    /// default 86,400, 60..=604,800),
    /// so a revoked token is not presented for the process's life.
    pub max_hold_s: u32,
}

impl CredPolicy {
    /// The defaults the IF states for every key.
    pub const DEFAULT: CredPolicy = CredPolicy {
        refresh_ahead_s: 300,
        min_mint_interval_s: 5,
        mint_deadline_s: 30,
        max_keys_per_instance: 256,
        max_hold_s: 86_400,
    };

    /// The config loader's range check for `auth.outbound.*` (K7 reads the keys and calls this); the refusal is
    /// core text naming the key.
    pub fn checked(self) -> Result<Self, &'static str> {
        if self.refresh_ahead_s > 3_600 {
            return Err("auth.outbound.refresh_ahead_s must be 0..=3600");
        }
        if !(1..=60).contains(&self.min_mint_interval_s) {
            return Err("auth.outbound.min_mint_interval_s must be 1..=60");
        }
        if !(1..=120).contains(&self.mint_deadline_s) {
            return Err("auth.outbound.mint_deadline_s must be 1..=120");
        }
        if self.max_keys_per_instance == 0 {
            return Err("auth.outbound.max_keys_per_instance must be at least 1");
        }
        if !(60..=604_800).contains(&self.max_hold_s) {
            return Err("auth.outbound.max_hold_s must be 60..=604800");
        }
        Ok(self)
    }
}

impl Default for CredPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How often the rotation poll ([`Custody::rotate`]) re-reads every unleased value an instance holds: the
/// interval BUSBAR-8028 states.
pub const ROTATION_POLL: Duration = Duration::from_secs(30);

/// The audit action of a rotation poll's outcome (BUSBAR-8028).
pub const ROTATE_ACTION: &str = "plugin.credential.rotate";

/// The audit action of a confirmed revocation at source (BUSBAR-8027): the security event of a dropped value.
pub const REVOKE_ACTION: &str = "plugin.credential.revoke";

/// The per-instance key of the plugin-facing cache (round 7, I14): the runtime instance id and the binding
/// handle. A new instance (reconfigure, reopen, an `open` that converted its data) starts with no entries.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CustodyKey {
    pub instance: u64,
    pub handle: u32,
}

/// What custody reads from the registry and the config binder. The registry implements it over its slot table,
/// its secret instances and `ConfigBinder::secret`; tests implement it over fixed tables.
pub trait CustodyHost: Send + Sync + 'static {
    /// §12.7 `ConfigBinder::secret(key.instance, key.handle)`: None for an unknown instance or an unbound handle.
    fn binding(&self, key: CustodyKey) -> Option<SecretRef>;
    /// The scrub set of `who`'s instance (its watchdog slot record, §10.6). None: the instance has no live slot,
    /// and custody hands out nothing it could not mask.
    fn scrub(&self, who: &Caller<'_>) -> Option<Arc<Scrub>>;
    /// The secret instance configured as `module` (operator vocabulary), if one is open.
    fn source(&self, module: &str) -> Option<SecretSource>;
    /// One audit row, attributed to `who`'s kind and configured name (§12.20). Core text only: no value, no source.
    fn audit(&self, who: &Caller<'_>, handle: u32, event: CustodyEvent);
    /// The monotonic clock leases are measured on.
    fn now(&self) -> Instant;
}

/// One open secret instance: its runtime id (the cycle check compares it with the call stack) and its port.
#[derive(Clone)]
pub struct SecretSource {
    pub instance: u64,
    pub port: Arc<dyn SecretPort>,
}

/// The rows custody writes (§12.2 steps 1, 4, 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyEvent {
    /// `secret_handle_foreign`: the instance asked for a handle it was never bound (C-SECRET-FOREIGN).
    HandleForeign,
    /// `secret_too_short_to_scrub`: a value (or a template fill) shorter than `MIN_NEEDLE` is not masked.
    TooShortToScrub,
    /// `secret_resolve`: a per-instance miss resolved, registered and published a value.
    Resolved,
}

/// Test-only control of the miss path (C-SCRUB-HIT publish-order arm). Never in the shipped binary: the feature is
/// enabled only from a `[dev-dependencies]` table.
#[cfg(feature = "conformance")]
pub struct Probe {
    /// Awaited by every leading miss after its resolve and before `register` (so before its publish).
    pub park: Arc<dyn Fn(CustodyKey) -> BoxFut<'static, ()> + Send + Sync>,
    /// The negative control: publish first, then park, then register (the order §12.2 forbids).
    pub publish_first: bool,
}

/// The one custody: the plugin-facing cache keyed by `(instance, handle)`, single-flight per key, register then
/// publish, and a source-level cache of leased values underneath it.
pub struct Custody<H: CustodyHost> {
    host: H,
    /// instance id -> its handles. Copied on write: an insert happens once per (instance, handle) and on close.
    instances: ArcSwap<HashMap<u64, Arc<Handles>>>,
    grow: Mutex<()>,
    /// The source-level cache (§12.2 step 4): leased values only, keyed by SHA-256 over the canonical reference,
    /// shared between instances and `resolve_ref`. A hit here is still a per-instance miss (step 5 runs).
    sources: Mutex<HashMap<[u8; 32], Held>>,
    /// DES-454 §4.2: a rotation successor's seed overlay, by instance id. Its misses take a seeded source's
    /// value from here instead of fetching it; every other instance never sees it.
    seeds: Mutex<HashMap<u64, Arc<RoundValues>>>,
    /// BUSBAR-8028 at WARN once a [`REPORT_WINDOW`] per instance ([`Self::rotate`]).
    rotation_gate: crate::refresh::Throttle,
    #[cfg(feature = "conformance")]
    probe: ArcSwapOption<Probe>,
}

struct Handles {
    map: ArcSwap<HashMap<u32, Arc<Entry>>>,
    grow: Mutex<()>,
    /// Set by the instance's first leading miss: what the rotation poll registers into and names.
    owner: OnceLock<Owner>,
}

/// The instance a rotation poll re-reads for: its scrub set, its kind and configured name, and whether its
/// last poll failed.
struct Owner {
    scrub: Arc<Scrub>,
    kind: KindCode,
    name: Box<str>,
    failing: AtomicBool,
}

impl Owner {
    fn kind_word(&self) -> String {
        let kind = self.kind;
        format!("{kind:?}").to_ascii_lowercase()
    }

    /// The audit resource and the report window's key: `<kind>:<name>`.
    fn resource(&self) -> String {
        format!("{}:{}", self.kind_word(), self.name)
    }
}

/// One per-instance entry: the published value (read lock-free by the hit path), its generation, and the
/// single-flight cell of the generation being resolved.
#[derive(Default)]
struct Entry {
    published: ArcSwapOption<Held>,
    generation: AtomicU64,
    cell: Mutex<Arc<tokio::sync::OnceCell<Arc<Held>>>>,
    /// The rotation poll's first not-found or denied answer for this unleased value, awaiting its confirming read.
    revoked_since: Mutex<Option<Instant>>,
}

#[derive(Clone)]
struct Held {
    value: Arc<SecureVec>,
    until: Option<Instant>,
    digest: [u8; 32],
}

impl Held {
    fn new(value: Arc<SecureVec>, until: Option<Instant>) -> Self {
        let digest = busbar_contract::crypto::sha256_parts(&[value.as_slice()]);
        Held {
            value,
            until,
            digest,
        }
    }

    fn fresh(&self, now: Instant) -> bool {
        self.until.is_none_or(|until| now < until)
    }
}

/// One resolve: the value, every template fill (registered beside it, round 17) and the earliest lease end.
struct Resolved {
    value: Arc<SecureVec>,
    fills: Vec<Arc<SecureVec>>,
    until: Option<Instant>,
}

impl<H: CustodyHost> Custody<H> {
    pub fn new(host: H) -> Self {
        Custody {
            host,
            instances: ArcSwap::from_pointee(HashMap::default()),
            grow: Mutex::new(()),
            sources: Mutex::new(HashMap::default()),
            seeds: Mutex::new(HashMap::default()),
            rotation_gate: crate::refresh::Throttle::new(REPORT_WINDOW),
            #[cfg(feature = "conformance")]
            probe: ArcSwapOption::empty(),
        }
    }

    /// Unbind or close: the instance's entries go (a value an in-flight leader publishes afterwards lands in an
    /// entry nothing can reach). Its scrub set closes with its slot, and its seed overlay goes with it.
    pub fn drop_instance(&self, instance: u64) {
        lock(&self.seeds).remove(&instance);
        let _grow = lock(&self.grow);
        let current = self.instances.load_full();
        if current.contains_key(&instance) {
            let mut next = (*current).clone();
            next.remove(&instance);
            self.instances.store(Arc::new(next));
        }
    }

    /// Every in-flight leader of `instance` is superseded: each entry gets a fresh cell under its lock, so the
    /// next miss leads anew and a leader of the old cell neither registers nor publishes (§3.1).
    fn supersede(&self, instance: u64) {
        let instances = self.instances.load();
        let Some(handles) = instances.get(&instance) else {
            return;
        };
        for entry in handles.map.load().values() {
            *lock(&entry.cell) = Arc::new(tokio::sync::OnceCell::new());
        }
    }

    /// THE ROTATION POLL (#142, BUSBAR-8028; DES-454 §2.2): re-read every unleased value an instance has
    /// published (a leased one renews at its lease end, through the lease path) and, where the source now
    /// answers different bytes, register the new value in the instance's scrub set and publish it, so the
    /// instance's next SECRET Need takes it with no reload. The value it replaces stays masked as the handle's
    /// previous generation. A re-read that fails keeps what is published, reports BUSBAR-8028 (cause
    /// unresolvable) at WARN at most once a [`REPORT_WINDOW`] per instance (debug otherwise) and is audited
    /// [`ROTATE_ACTION`] degraded; an applied change, and the first good poll after a failure, are audited
    /// applied. Each re-read carries the instance on its call stack (a self-reference is a cycle) and is
    /// bounded by `timeout`. Off every request path: the host refresher drives it every [`ROTATION_POLL`].
    ///
    /// REVOKED AT SOURCE (the owner-signed revocation rule of 2026-11-12, as the credential cache applies it):
    /// a re-read the source answers not-found or permission-denied is definitive, not an outage. The first
    /// such answer keeps the value (BUSBAR-8028, as any failed re-read); the same answer again, at least
    /// [`CONFIRM_AFTER`] later, drops it: nothing is published for the handle any more, so the instance's next
    /// SECRET Need reads the source and is refused, and an upstream credential minted from it lapses
    /// (BUSBAR-8027). Every dropped value is reported BUSBAR-8027 and audited [`REVOKE_ACTION`] rejected, one
    /// line and one row per value, after the first answer's BUSBAR-8028 and [`ROTATE_ACTION`] degraded row.
    /// The dropped value stays masked. Returns true when a first definitive answer awaits its
    /// confirming read: the driver polls again [`CONFIRM_AFTER`] later instead of a whole [`ROTATION_POLL`].
    pub async fn rotate(&self, timeout: Duration, report: &dyn crate::refresh::Report) -> bool {
        let instances = self.instances.load_full();
        let mut confirm = false;
        for (&instance, handles) in instances.iter() {
            let Some(owner) = handles.owner.get() else {
                continue;
            };
            let mut failed: Option<(u32, String)> = None;
            let mut dropped: Vec<(u32, String)> = Vec::new();
            let mut applied = false;
            let entries = handles.map.load_full();
            for (&handle, entry) in entries.iter() {
                let key = CustodyKey { instance, handle };
                match self.rotate_one(key, entry, owner, timeout).await {
                    Ok(Rotated::Unchanged) => {}
                    Ok(Rotated::Applied) => applied = true,
                    Ok(Rotated::Dropped(reference)) => dropped.push((handle, reference)),
                    Err((text, revoking)) => {
                        confirm |= revoking;
                        if failed.is_none() {
                            failed = Some((handle, text));
                        }
                    }
                }
            }
            // Every drop is reported, one by one (access to a whole source removed drops every handle of the
            // instance in one poll). Drops are this instance's report for the poll (they are not a recovery);
            // its other handles' outcomes are reported by the next poll's.
            if dropped.is_empty() {
                self.report_rotation(owner, failed, applied, report);
            }
            for (handle, reference) in &dropped {
                Self::report_revoked(owner, *handle, reference, report);
            }
        }
        confirm
    }

    /// A value its source answered not-found or denied twice, [`CONFIRM_AFTER`] apart, was dropped:
    /// BUSBAR-8027 at ERROR (cause revoked-at-source) and one security audit row ([`REVOKE_ACTION`], rejected)
    /// for this value at the moment it is dropped, naming the instance and the source reference's module.
    /// Called once per dropped value.
    fn report_revoked(
        owner: &Owner,
        handle: u32,
        reference: &str,
        report: &dyn crate::refresh::Report,
    ) {
        use crate::audit_ring::OUTCOME_REJECTED;
        use crate::diagnostics::UPSTREAM_CREDENTIAL_LAPSED;
        owner.failing.store(true, Ordering::Release);
        report.diag(
            &UPSTREAM_CREDENTIAL_LAPSED,
            tracing::Level::ERROR,
            "a plugin instance's secret reference is revoked at its source; the value it held is dropped",
            &[
                ("instance", owner.name.to_string()),
                ("kind", owner.kind_word()),
                ("handle", handle.to_string()),
                ("reference", reference.to_owned()),
                ("cause", String::from("revoked-at-source")),
            ],
        );
        report.audit(
            REVOKE_ACTION,
            &format!("{}/secret:{reference}", owner.resource()),
            OUTCOME_REJECTED,
        );
    }

    /// One handle of the poll. `Err((text, revoking))`: the re-read failed and the value is kept; `revoking`
    /// when that was a first definitive answer whose confirming read is still to come.
    async fn rotate_one(
        &self,
        key: CustodyKey,
        entry: &Entry,
        owner: &Owner,
        timeout: Duration,
    ) -> Result<Rotated, (String, bool)> {
        let unleased =
            Option::as_ref(&*entry.published.load()).is_some_and(|held| held.until.is_none());
        if !unleased {
            return Ok(Rotated::Unchanged);
        }
        let Some(binding) = self.host.binding(key) else {
            return Ok(Rotated::Unchanged);
        };
        let cell = Arc::clone(&*lock(&entry.cell));
        let stack = pushed(CallStack::default(), key.instance)
            .ok_or_else(|| (String::from("the call stack is full"), false))?;
        let cx = CallCx {
            deadline: Instant::now() + timeout,
            request_id: 0,
            stack,
            mono_ns: crate::store::monotonic_ns(),
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        let resolved = match self.resolved(cx, &binding, None).await {
            Ok(resolved) => {
                *lock(&entry.revoked_since) = None;
                resolved
            }
            Err(refusal) => {
                if !revoked(&refusal) {
                    *lock(&entry.revoked_since) = None;
                    return Err((refusal_text(refusal), false));
                }
                let now = self.host.now();
                let since = *lock(&entry.revoked_since).get_or_insert(now);
                if now.saturating_duration_since(since) < CONFIRM_AFTER {
                    return Err((refusal_text(refusal), true));
                }
                // Confirmed: drop what is published and supersede the cell, so no miss answers it again.
                let mut current = lock(&entry.cell);
                if !Arc::ptr_eq(&*current, &cell) {
                    return Ok(Rotated::Unchanged);
                }
                *lock(&entry.revoked_since) = None;
                entry.published.store(None);
                entry.generation.fetch_add(1, Ordering::Release);
                *current = Arc::new(tokio::sync::OnceCell::new());
                return Ok(Rotated::Dropped(reference_of(&binding)));
            }
        };
        let held = Arc::new(Held::new(Arc::clone(&resolved.value), resolved.until));
        let mut values: Vec<&[u8]> = Vec::with_capacity(1 + resolved.fills.len());
        values.push(resolved.value.as_slice());
        values.extend(resolved.fills.iter().map(|fill| fill.as_slice()));
        let mut current = lock(&entry.cell);
        // A renewal, a seed or a miss's leader replaced the cell since this read began: theirs stands.
        if !Arc::ptr_eq(&*current, &cell) {
            return Ok(Rotated::Unchanged);
        }
        let unchanged = Option::as_ref(&*entry.published.load())
            .is_some_and(|published| published.digest == held.digest);
        if unchanged {
            return Ok(Rotated::Unchanged);
        }
        if values.iter().any(|value| value.len() < MIN_NEEDLE) {
            tracing::info!(
                target: "busbar::audit",
                event = "secret_too_short_to_scrub",
                kind = ?owner.kind,
                instance = &*owner.name,
                handle = key.handle,
            );
        }
        // Register, then publish (round 19), and the cell answers the new value to any later miss.
        owner.scrub.register(key.handle, &values);
        publish(entry, &held);
        *current = Arc::new(tokio::sync::OnceCell::new_with(Some(held)));
        Ok(Rotated::Applied)
    }

    /// One instance's poll outcome: BUSBAR-8028 and a degraded audit on a failure (once a window), an applied
    /// audit on a change or on the first good poll after a failure.
    fn report_rotation(
        &self,
        owner: &Owner,
        failed: Option<(u32, String)>,
        applied: bool,
        report: &dyn crate::refresh::Report,
    ) {
        use crate::audit_ring::{OUTCOME_APPLIED, OUTCOME_DEGRADED};
        use crate::diagnostics::PLUGIN_CREDENTIAL_ROTATION_FAILED;
        let resource = owner.resource();
        let recovered = failed.is_none() && owner.failing.swap(false, Ordering::AcqRel);
        if applied || recovered {
            report.audit(ROTATE_ACTION, &resource, OUTCOME_APPLIED);
        }
        if recovered {
            report.info(
                "the plugin instance's secret references re-read again",
                &[("instance", owner.name.to_string())],
            );
        }
        let Some((handle, error)) = failed else {
            return;
        };
        owner.failing.store(true, Ordering::Release);
        let message =
            "a plugin instance's secret reference could not be re-read; the value it holds is kept";
        let mut fields = vec![
            ("instance", owner.name.to_string()),
            ("kind", owner.kind_word()),
            ("handle", handle.to_string()),
            ("cause", String::from("unresolvable")),
            ("error", error),
        ];
        match self.rotation_gate.pass(&resource, self.host.now()) {
            Some(others) => {
                fields.push(("others", others.to_string()));
                report.diag(
                    &PLUGIN_CREDENTIAL_ROTATION_FAILED,
                    tracing::Level::WARN,
                    message,
                    &fields,
                );
                // A first, unconfirmed not-found/denied answer is audited degraded like any failed re-read;
                // a confirmed drop then writes its own revoke row ([`Self::report_revoked`]).
                report.audit(ROTATE_ACTION, &resource, OUTCOME_DEGRADED);
            }
            None => report.diag(
                &PLUGIN_CREDENTIAL_ROTATION_FAILED,
                tracing::Level::DEBUG,
                message,
                &fields,
            ),
        }
    }

    #[cfg(feature = "conformance")]
    pub fn set_probe(&self, probe: Option<Probe>) {
        self.probe.store(probe.map(Arc::new));
    }

    /// The hit path: loads and a clone of the published Arc; no lock, no allocation, no registration.
    fn hit(&self, key: CustodyKey) -> Option<Arc<SecureVec>> {
        let instances = self.instances.load();
        let handles = instances.get(&key.instance)?.map.load();
        let published = handles.get(&key.handle)?.published.load();
        let held = Option::as_ref(&published)?;
        if held.until.is_some_and(|until| self.host.now() >= until) {
            return None;
        }
        Some(Arc::clone(&held.value))
    }

    fn handles(&self, instance: u64) -> Arc<Handles> {
        if let Some(handles) = self.instances.load().get(&instance) {
            return Arc::clone(handles);
        }
        let _grow = lock(&self.grow);
        let current = self.instances.load_full();
        if let Some(handles) = current.get(&instance) {
            return Arc::clone(handles);
        }
        let handles = Arc::new(Handles {
            map: ArcSwap::from_pointee(HashMap::default()),
            grow: Mutex::new(()),
            owner: OnceLock::new(),
        });
        let mut next = (*current).clone();
        next.insert(instance, Arc::clone(&handles));
        self.instances.store(Arc::new(next));
        handles
    }

    fn entry(&self, key: CustodyKey) -> Arc<Entry> {
        let handles = self.handles(key.instance);
        if let Some(entry) = handles.map.load().get(&key.handle) {
            return Arc::clone(entry);
        }
        let _grow = lock(&handles.grow);
        let current = handles.map.load_full();
        if let Some(entry) = current.get(&key.handle) {
            return Arc::clone(entry);
        }
        let entry = Arc::new(Entry::default());
        let mut next = (*current).clone();
        next.insert(key.handle, Arc::clone(&entry));
        handles.map.store(Arc::new(next));
        entry
    }

    /// A per-instance miss: join the key's in-flight resolve, or lead a new one. An expired cell is replaced under
    /// the entry's lock (compare-and-replace on that cell only); a failed or dropped leader leaves the cell empty,
    /// so one waiter leads next and no failure is cached.
    async fn miss(
        &self,
        who: &Caller<'_>,
        key: CustodyKey,
    ) -> Result<Arc<SecureVec>, CustodyDenied> {
        let entry = self.entry(key);
        let cell = {
            let mut cell = lock(&entry.cell);
            if cell.get().is_some_and(|held| !held.fresh(self.host.now())) {
                *cell = Arc::new(tokio::sync::OnceCell::new());
            }
            Arc::clone(&*cell)
        };
        let held = cell
            .get_or_try_init(|| self.lead(who, key, &entry, &cell))
            .await?;
        Ok(Arc::clone(&held.value))
    }

    /// The leader of one miss, in the normative order: resolve; `register` returns; publish; bump `generation`.
    /// DES-454 §3.1: register and publish run under the entry's cell lock, and only while `cell` is still the
    /// entry's cell. A superseded leader (a seed or a renewal replaced its cell) does neither and answers its
    /// own waiters only, so a stale value never shifts a newer one out of the scrub set.
    async fn lead(
        &self,
        who: &Caller<'_>,
        key: CustodyKey,
        entry: &Entry,
        cell: &Arc<tokio::sync::OnceCell<Arc<Held>>>,
    ) -> Result<Arc<Held>, CustodyDenied> {
        let Some(binding) = self.host.binding(key) else {
            self.host
                .audit(who, key.handle, CustodyEvent::HandleForeign);
            return Err(CustodyDenied::ForeignHandle);
        };
        let stack = pushed(who.stack, who.instance).ok_or(CustodyDenied::Cycle)?;
        let scrub = self.host.scrub(who).ok_or(CustodyDenied::Unavailable)?;
        self.handles(key.instance).owner.get_or_init(|| Owner {
            scrub: Arc::clone(&scrub),
            kind: who.kind,
            name: Box::from(who.name),
            failing: AtomicBool::new(false),
        });
        // The caller's one clock reading for this operation (the node's monotonic clock), handed to the secret plugin;
        // the deadline stays the caller's own.
        let cx = CallCx {
            deadline: who.deadline,
            request_id: who.chain,
            stack,
            mono_ns: who.reading(crate::store::monotonic_ns),
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        let seeded = lock(&self.seeds).get(&key.instance).cloned();
        // Plugin-facing: the denial only, never the source's text (step 4).
        let resolved = self
            .resolved(cx, &binding, seeded.as_deref())
            .await
            .map_err(|refusal| refusal.denied)?;
        let mut values: Vec<&[u8]> = Vec::with_capacity(1 + resolved.fills.len());
        values.push(resolved.value.as_slice());
        values.extend(resolved.fills.iter().map(|fill| fill.as_slice()));
        if values.iter().any(|value| value.len() < MIN_NEEDLE) {
            self.host
                .audit(who, key.handle, CustodyEvent::TooShortToScrub);
        }
        let held = Arc::new(Held::new(Arc::clone(&resolved.value), resolved.until));
        #[cfg(feature = "conformance")]
        if let Some(probe) = self.probe.load_full() {
            if probe.publish_first {
                publish(entry, &held);
                (probe.park)(key).await;
                scrub.register(key.handle, &values);
                self.host.audit(who, key.handle, CustodyEvent::Resolved);
                return Ok(held);
            }
            (probe.park)(key).await;
        }
        {
            let current = lock(&entry.cell);
            if !Arc::ptr_eq(&*current, cell) {
                return Ok(held);
            }
            scrub.register(key.handle, &values);
            publish(entry, &held);
        }
        self.host.audit(who, key.handle, CustodyEvent::Resolved);
        Ok(held)
    }

    /// [`SecretCustody::resolve_ref`] for a kernel-internal reader that reports why a reference did not
    /// resolve (a boot refusal names the source's own reason): the same resolve and source-level cache, and
    /// the refusal keeps the source's value-free answer ([`SourceRefusal`]). Never handed to a plugin.
    pub async fn resolve_ref_reasoned(
        &self,
        cx: CallCx,
        r: &SecretRef,
    ) -> Result<Leased, SourceRefusal> {
        let resolved = self.resolved(cx, r, None).await?;
        Ok(Leased {
            value: SecureVec::from(resolved.value.as_slice()),
            until: resolved.until,
        })
    }

    async fn resolved(
        &self,
        cx: CallCx,
        binding: &SecretRef,
        seeded: Option<&RoundValues>,
    ) -> Result<Resolved, SourceRefusal> {
        match binding {
            SecretRef::None => Err(CustodyDenied::NotFound.into()),
            SecretRef::Source(source) => {
                let held = self.fetch(cx, source, seeded).await?;
                Ok(Resolved {
                    value: held.value,
                    fills: Vec::new(),
                    until: held.until,
                })
            }
            SecretRef::Template(_) => self.render(cx, binding, seeded).await,
        }
    }

    /// Step 3 for one source reference: the cycle check, then the seed overlay (DES-454 §4.2), then the
    /// source-level cache, then the secret instance. The plugin sees the reference's `settings` only, never its
    /// `module` (I2).
    async fn fetch(
        &self,
        cx: CallCx,
        source: &SourceReference,
        seeded: Option<&RoundValues>,
    ) -> Result<Held, SourceRefusal> {
        let target = self
            .host
            .source(&source.module)
            .ok_or(CustodyDenied::NoSuchSecretSource)?;
        if holds(&cx.stack, target.instance) {
            return Err(CustodyDenied::Cycle.into());
        }
        let encoded = source
            .settings
            .encode()
            .map_err(|_| CustodyDenied::Denied)?;
        let reference = encoded.expose(&crate::seal::lend());
        let id = source_id(source).ok_or(CustodyDenied::Denied)?;
        if let Some(held) = seeded.and_then(|round| round.0.get(&id)) {
            return Ok(held.clone());
        }
        let now = self.host.now();
        let cached = lock(&self.sources)
            .get(&id)
            .filter(|held| held.fresh(now))
            .cloned();
        if let Some(held) = cached {
            return Ok(held);
        }
        let answer = target.port.resolve(cx, reference).await.map_err(denied)?;
        let until = answer
            .lease_s
            .and_then(|lease| now.checked_add(Duration::from_secs(lease)));
        let held = Held::new(Arc::new(answer.value), until);
        if held.until.is_some() {
            lock(&self.sources).insert(id, held.clone());
        }
        Ok(held)
    }

    /// A template: its fills from one resolve each, in `resolve_template_typed`'s order (origin/dev
    /// secret_ref.rs), then the rendered text. The fills stay beside the rendered value until step 5 registers
    /// them all (round 17).
    async fn render(
        &self,
        cx: CallCx,
        template: &SecretRef,
        seeded: Option<&RoundValues>,
    ) -> Result<Resolved, SourceRefusal> {
        let wanted = {
            let wanted = RefCell::new(Vec::new());
            let asked = |fill: &SecretRef| -> Result<Secret<String>, CustodyDenied> {
                if let Some(source) = fill.source() {
                    wanted.borrow_mut().push(source.clone());
                }
                Ok(Secret::new(String::new()))
            };
            template
                .resolve_template_typed(&asked)
                .map_err(template_refused)?;
            wanted.into_inner()
        };
        let mut fills = Vec::with_capacity(wanted.len());
        let mut until = None;
        for source in &wanted {
            let held = self.fetch(cx, source, seeded).await?;
            until = earliest(until, held.until);
            fills.push(held.value);
        }
        let rendered = {
            let next = Cell::new(0_usize);
            let filled = |_: &SecretRef| -> Result<Secret<String>, CustodyDenied> {
                let at = next.get();
                next.set(at + 1);
                let fill = fills.get(at).ok_or(CustodyDenied::Denied)?;
                let text =
                    core::str::from_utf8(fill.as_slice()).map_err(|_| CustodyDenied::Denied)?;
                Ok(Secret::new(String::from(text)))
            };
            template
                .resolve_template_typed(&filled)
                .map_err(template_refused)?
        };
        let text = rendered.into_exposed(&crate::seal::lend());
        Ok(Resolved {
            value: Arc::new(SecureString::from(text).into_bytes()),
            fills,
            until,
        })
    }
}

impl<H: CustodyHost> SecretCustody for Custody<H> {
    fn resolve(
        &self,
        who: &Caller<'_>,
        handle: u32,
    ) -> impl Future<Output = Result<Arc<SecureVec>, CustodyDenied>> + Send {
        let who = *who;
        async move {
            let key = CustodyKey {
                instance: who.instance,
                handle,
            };
            match self.hit(key) {
                Some(value) => Ok(value),
                None => self.miss(&who, key).await,
            }
        }
    }

    fn generation(&self, who: &Caller<'_>, handle: u32) -> u64 {
        let instances = self.instances.load();
        let Some(handles) = instances.get(&who.instance) else {
            return 0;
        };
        handles
            .map
            .load()
            .get(&handle)
            .map_or(0, |entry| entry.generation.load(Ordering::Relaxed))
    }

    fn resolve_ref<'a>(
        &'a self,
        cx: CallCx,
        r: &'a SecretRef,
    ) -> BoxFut<'a, Result<Leased, CustodyDenied>> {
        Box::pin(async move {
            self.resolve_ref_reasoned(cx, r)
                .await
                .map_err(|refusal| refusal.denied)
        })
    }

    fn seed(&self, instance: u64, values: RoundValues) {
        lock(&self.seeds).insert(instance, Arc::new(values));
        self.supersede(instance);
    }

    fn unseed(&self, instance: u64) {
        lock(&self.seeds).remove(&instance);
    }

    fn held(&self, instance: u64, handle: u32) -> Option<HeldView> {
        let instances = self.instances.load();
        let handles = instances.get(&instance)?.map.load();
        let published = handles.get(&handle)?.published.load();
        let held = Option::as_ref(&published)?;
        Some(HeldView {
            digest: held.digest,
            until: held.until,
        })
    }
}

/// Publish (a Release store the hit path reads with Acquire), then bump the generation.
fn publish(entry: &Entry, held: &Arc<Held>) {
    entry.published.store(Some(Arc::clone(held)));
    entry.generation.fetch_add(1, Ordering::Release);
}

/// `CallStack::push`: None at depth 4 (custody refuses Cycle).
fn pushed(stack: CallStack, instance: u64) -> Option<CallStack> {
    let depth = usize::from(stack.depth);
    if depth >= stack.ids.len() {
        return None;
    }
    let mut next = stack;
    next.ids[depth] = instance;
    next.depth += 1;
    Some(next)
}

/// `CallStack::contains` over the live depth.
fn holds(stack: &CallStack, instance: u64) -> bool {
    stack
        .ids
        .iter()
        .take(usize::from(stack.depth))
        .any(|id| *id == instance)
}

fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

/// Every refusal maps to a variant with no text (step 4): nothing names the source to a plugin. A REFUSED or
/// FAILED answer also keeps its kind and the fixed core text of its class, never the source's own text (SA-14), for a kernel-internal reader only ([`SourceRefusal`]); a call fault keeps none.
fn denied(error: PortError) -> SourceRefusal {
    use busbar_contract::secret::codes::{
        ERROR_KIND_DENIED, ERROR_KIND_INTERNAL, ERROR_KIND_INVALID, ERROR_KIND_NOT_FOUND,
    };
    use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_DENIED, R_INVALID};
    // The source's own free text is dropped: it is source-authored and a source that echoes the value would
    // print it. Only the class survives, as fixed core text (SA-14).
    let reason = |error_kind: u32, _text: Box<str>| {
        Some(busbar_contract::secret::SecretRefused {
            error_kind,
            text: busbar_contract::secret::SecretRefused::class_text(error_kind).to_owned(),
        })
    };
    match error {
        PortError::Refused { code, text, .. } if code == R_NOT_FOUND => SourceRefusal {
            denied: CustodyDenied::NotFound,
            reason: reason(ERROR_KIND_NOT_FOUND, text),
        },
        PortError::Refused { code, text, .. } => SourceRefusal {
            denied: CustodyDenied::Denied,
            reason: reason(
                match code {
                    R_DENIED => ERROR_KIND_DENIED,
                    R_INVALID | R_CONFIG => ERROR_KIND_INVALID,
                    _ => ERROR_KIND_INTERNAL,
                },
                text,
            ),
        },
        PortError::Failed { text, .. } => SourceRefusal {
            denied: CustodyDenied::Unavailable,
            reason: reason(ERROR_KIND_INTERNAL, text),
        },
        PortError::Call(_) => CustodyDenied::Unavailable.into(),
    }
}

/// A rotation re-read's refusal as BUSBAR-8028's `error` field: the source's own value-free answer when it
/// gave one, else the denial.
fn refusal_text(refusal: SourceRefusal) -> String {
    match refusal.reason {
        Some(reason) => reason.text,
        None => format!("{:?}", refusal.denied),
    }
}

/// A re-read the source answered definitively: not found, or permission denied (the revocation rule's two
/// answers). Any other refusal, a failure or a deadline is an outage, and the value is kept.
fn revoked(refusal: &SourceRefusal) -> bool {
    match refusal.denied {
        CustodyDenied::NotFound => true,
        CustodyDenied::Denied => refusal.reason.as_ref().is_some_and(|reason| {
            reason.error_kind == busbar_contract::secret::codes::ERROR_KIND_DENIED
        }),
        _ => false,
    }
}

/// What one handle of the rotation poll did.
enum Rotated {
    /// Nothing changed: the same bytes, a leased value, or a newer resolve already stood.
    Unchanged,
    /// A changed value was registered and published.
    Applied,
    /// The source confirmed the value revoked: it was dropped.
    Dropped(String),
}

fn template_refused(refused: TemplateRefused<CustodyDenied>) -> CustodyDenied {
    match refused {
        TemplateRefused::Source(denied) => denied,
        TemplateRefused::TooLarge => CustodyDenied::Denied,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod cred_tests;

/// The name an audit row gives a secret's source: the module the reference is configured under (operator
/// vocabulary). Never the settings (a path, a key) and never the value.
fn reference_of(binding: &SecretRef) -> String {
    match binding {
        SecretRef::Source(source) => source.module.clone(),
        SecretRef::Template(_) => String::from("template"),
        SecretRef::None => String::from("none"),
    }
}
