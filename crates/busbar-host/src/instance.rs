// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin instance lifecycle: describe facts, dry-run `CHECK`, and `open` chain execution.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::errors::Refusal;
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::ffi::vt::Call;
use busbar_plugin_sdk::ffi::{
    CryptoReq, CryptoRet, Ctx, DeploymentId, Host as FfiHost, HostFns, Kind, KindCode, RawOut,
    Status, Str,
};
use busbar_plugin_sdk::host_side::codec::transport::decode_listener_slots;
use busbar_plugin_sdk::host_side::driver::{
    Driver, Finished, First, Image as Mapped, Instance, InstanceParts, NeedRow, SlotCell,
};
use busbar_plugin_sdk::host_side::entry::{guard_fixed, MigrationScope, StoreMigrationAdmission};
use busbar_plugin_sdk::host_side::watch::{self, ENTRY_CLOSE, ENTRY_OPEN};
use busbar_plugin_sdk::host_side::{BufQueues, CallStack, Caller, InstanceLimits, Needs, Scrub};
use busbar_plugin_sdk::plugin::OPEN_DRY_RUN;
use busbar_plugin_sdk::records::{tag, MaskRec, Records, U64Rec};

use crate::egress::{judged, Accept, Check, Endpoint};
use crate::image::{Image, HOST, OUT_MAX, PLUGIN_REFUSED, STORE_OUT_MAX};
use crate::needs::{Bound, Host, Opening};

const OPEN_DEADLINE: Duration = Duration::from_secs(30);
const STORE_OPEN_DEADLINE: Duration = Duration::from_secs(4 * 3600);

const EPOCH: u32 = 1;

/// Opened instance, its frozen CHECK endpoints, and optional settled `tag::CONFIG` bag.
pub type Opened = (Arc<Instance>, Box<[Endpoint]>, Option<Vec<u8>>);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

static SLOTS: Mutex<BTreeMap<u32, SlotEntry>> = Mutex::new(BTreeMap::new());

impl_one! {
    // Instance slots sit above every image's own slot and inside the watch word's 24 bits; no synchronous entry may
    // hold its thread for `HUNG_US`.
    const SLOT_BASE: u32 = 1 << 16; const HUNG_US: u32 = 30_000_000;
    // The faults in one cooldown window that open a slot, that window, and the most verbose plugin log level (warn).
    const FAULTS_MAX: u32 = 3; const COOLDOWN_MS: u64 = 2_000; const LOG_MAX: u32 = 2;
    /// What the process sinks know of one open instance. The SDK proxies serve a slot only while `cell` is LIVE.
    struct SlotEntry { cell: Arc<SlotCell>, scrub: Arc<Scrub>, label: String, streak: u32, until_ms: u64, stuck: Vec<(u32, u64)> }
    impl SlotEntry {
        /// Integrity evidence stops the slot for good; a panic, or the last fault a window allows, opens it for a cooldown.
        fn fault(&mut self, reason: FaultReason, now: u64) { if matches!(reason, FaultReason::BadToken | FaultReason::BadInstance | FaultReason::UnknownTag(tag::TOKEN)) { self.cell.stop(EPOCH); return; } self.streak = if now < self.until_ms { self.streak.saturating_add(1) } else { 1 }; self.until_ms = now + COOLDOWN_MS; if reason == FaultReason::Panic || self.streak >= FAULTS_MAX { self.cell.shift(EPOCH, SlotCell::LIVE, SlotCell::OPEN); } }
        /// Serves an open slot again once its cooldown is over and every hung call returned (its watch word moved on).
        fn settle(&mut self, now: u64) -> Option<String> { self.scrub.reclaim(); self.stuck.retain(|&(word, seen)| seen != 0 && watch::word(word) == seen); if now < self.until_ms || !self.stuck.is_empty() || !self.cell.shift(EPOCH, SlotCell::OPEN, SlotCell::LIVE) { return None; } self.until_ms = now + COOLDOWN_MS; Some(self.label.clone()) }
    }
    /// An instance's hold on its slot: the last thing the instance drops, after its `close` returned.
    struct SlotLease { slot: u32, cell: Arc<SlotCell> }
    impl Drop for SlotLease { fn drop(&mut self) { for from in [SlotCell::LIVE, SlotCell::OPEN, SlotCell::STOPPED] { self.cell.shift(EPOCH, from, SlotCell::CLOSING); } let _gone = crate::lock_of(&SLOTS).remove(&self.slot); busbar_plugin_sdk::host_side::digest_streams::close_slot(self.slot); } }
    /// Leases a free slot, with the instance id it belongs to.
    fn lease_slot(kind: KindCode, name: &str, scrub: &Arc<Scrub>) -> (SlotLease, u64) { ensure_sinks(); let label = format!("{} `{name}`", crate::image::kind_str(kind)); let cell = Arc::new(SlotCell::new(EPOCH, &[HUNG_US; 64])); let mut slots = crate::lock_of(&SLOTS); let id = loop { let id = NEXT_ID.fetch_add(1, Ordering::Relaxed); if !slots.contains_key(&slot_of(id)) { break id; } }; slots.insert(slot_of(id), SlotEntry { cell: Arc::clone(&cell), scrub: Arc::clone(scrub), label, streak: 0, until_ms: 0, stuck: Vec::new() }); (SlotLease { slot: slot_of(id), cell }, id) }
    /// A store's declared output bound capped by `STORE_OUT_MAX`; undeclared stores and other kinds keep `OUT_MAX`.
    pub(crate) fn out_bound(kind: KindCode, items: &[u8]) -> usize { let declared = Records::new(items).flatten().find(|rec| rec.tag == tag::D_MAX_OUT).and_then(|rec| rec.pod::<U64Rec>().ok()); match declared { Some(most) if kind == KindCode::Store => usize::try_from(most.value).unwrap_or(STORE_OUT_MAX).min(STORE_OUT_MAX), _ => OUT_MAX } }
    fn slot_of(id: u64) -> u32 { SLOT_BASE + (id % u64::from((1 << 24) - SLOT_BASE)) as u32 }
    fn now_ms() -> u64 { u64::try_from(busbar_plugin_sdk::host_side::mono_epoch().elapsed().as_millis()).unwrap_or(u64::MAX) }
    // A sink may run while a dropped session unwinds, so a closed stderr must not panic (as `eprintln!` would).
    fn say(level: u8, line: std::fmt::Arguments<'_>) { crate::console(level, format_args!(" {line}")); }
    /// One watchdog pass, every 100 ms: opens the slots of hung entries and serves the recovered ones again.
    fn tick(now: u64) { watch::scan_held(|slot, entry| crate::lock_of(&SLOTS).get(&slot).map_or((0, 0), |e| (e.cell.ceilings_us().get(usize::from(entry)).map_or(0, |us| us.load(Ordering::Relaxed)), EPOCH)), |slot, _, entry, busy_ms, held| hung(slot, entry, busy_ms, held.word, now)); let back: Vec<String> = crate::lock_of(&SLOTS).values_mut().filter_map(|e| e.settle(now)).collect(); for label in back { say(3, format_args!("INFO busbar: plugin {label} is served again after its cooldown")); } }
    // A hung `open` is only reported: nothing is served from it yet, and a long store migration is no fault.
    fn hung(slot: u32, entry: u8, busy_ms: u64, word: u32, now: u64) { let said = crate::lock_of(&SLOTS).get_mut(&slot).map(|e| { if entry != ENTRY_OPEN { e.until_ms = now + COOLDOWN_MS; e.stuck.push((word, watch::word(word))); e.cell.shift(EPOCH, SlotCell::LIVE, SlotCell::OPEN); } e.label.clone() }); if let Some(label) = said { say(1, format_args!("ERROR busbar: plugin {label} has held a thread for {busy_ms} ms in entry {entry}")); } }
    fn fault_sink(slot: u32, image_owned: bool, reason: FaultReason) { let now = now_ms(); let said = crate::lock_of(&SLOTS).get_mut(&slot).map(|e| { if !image_owned { e.fault(reason, now); } (e.label.clone(), e.cell.serving(EPOCH)) }); if let Some((label, serving)) = said { say(1, format_args!("ERROR busbar: plugin {label} broke the plugin contract ({reason:?}); {}", if serving { "it is still served" } else { "its calls are refused" })); } }
    /// The line shown for a plugin's log call: its secrets masked, on one line. An unattributed line is dropped.
    fn log_line(slot: Option<u32>, level: u32, error: u32, msg: &str) -> Option<String> { if !(1..=LOG_MAX).contains(&level) { return None; } let (scrub, label) = crate::lock_of(&SLOTS).get(&slot?).map(|e| (Arc::clone(&e.scrub), e.label.clone()))?; let shown = busbar_plugin_sdk::host_side::scrub::fail_text(&scrub, msg).replace(char::is_control, " "); Some(format!("{} busbar: plugin {label} [{error}]: {shown}", if level == 1 { "ERROR" } else { "WARN" })) }
    fn log_sink(slot: Option<u32>, level: u32, error: u32, msg: &str) { if let Some(line) = log_line(slot, level, error, msg) { say(if level == 1 { 1 } else { 2 }, format_args!("{line}")); } }
    /// Installs the SDK's watch table and process sinks once, and starts the thread that scans for hung entries.
    fn ensure_sinks() { use busbar_plugin_sdk::host_side as hs; static ONCE: std::sync::Once = std::sync::Once::new(); ONCE.call_once(|| { watch::init(); hs::set_fault_sink(fault_sink); hs::set_refusal_sink(|slot, reason| fault_sink(slot, false, reason)); hs::set_log_sink(log_sink); hs::set_log_level(LOG_MAX); let scan = || loop { tick(now_ms()); std::thread::sleep(Duration::from_millis(100)); }; if let Err(e) = std::thread::Builder::new().name("busbar-watchdog".into()).spawn(scan) { say(1, format_args!("ERROR busbar: the plugin watchdog did not start: {e}")); } }); }
}

impl Image {
    impl_one! { pub fn masks(&self) -> (u64, u64) { self.describe().map_or((0, 0), |items| masks(&items)) } }

    /// Listener slots (`listen`, `admin_listen`) declared by a transport image via `D_LISTENER_SLOT`.
    pub fn listener_slots(&self) -> Box<[Box<str>]> {
        if self.kind != KindCode::Transport {
            return Box::default();
        }
        let Ok(items) = self.describe() else {
            return Box::default();
        };
        let (_, facts) = masks(&items);
        let recs = Records::new(&items)
            .flatten()
            .map(|rec| (rec.tag, rec.body));
        decode_listener_slots(facts, recs).unwrap_or_default()
    }

    /// Runs `CHECK` (dry-run, all NEEDs/host services denied), validates endpoints, then opens a serving instance.
    pub fn open<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
    ) -> Result<(Arc<Instance>, Box<[Endpoint]>), Refusal> {
        let (instance, frozen, _) = self.open_settled::<K>(name, config, opening, accept)?;
        Ok((instance, frozen))
    }

    /// Like [`Image::open`], also returning any migrated/settled JSON settings bag (`tag::CONFIG`)
    /// the plugin emitted in its `OPEN` answer.
    ///
    /// # Errors
    /// Returns a [`Refusal`] when the plugin refuses `OPEN` or violates the ABI opening contract.
    pub fn open_settled<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
    ) -> Result<Opened, Refusal> {
        off_runtime(|| self.opened::<K>(name, config, opening, accept, None))
            .unwrap_or_else(|| Err(self.refused(name, "its open did not finish".into())))
    }

    /// Like [`Image::open_settled`] for a store plugin with an explicit [`StoreMigrationAdmission`].
    pub fn open_store_settled<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
        admission: Arc<StoreMigrationAdmission>,
    ) -> Result<Opened, Refusal> {
        off_runtime(|| self.opened::<K>(name, config, opening, accept, Some(admission)))
            .unwrap_or_else(|| Err(self.refused(name, "its open did not finish".into())))
    }

    /// Runs dry-run `CHECK` only (for `--validate`), deferring secret-reference reach checks to `open`.
    pub fn check<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        off_runtime(|| {
            self.on_runtime(name, async {
                let (_, lines) = self.checked::<K>(name, config, accept, None).await?;
                Ok(lines)
            })
        })
        .unwrap_or_else(|| Err(self.refused(name, "its check did not finish".into())))
    }

    /// Runs dry-run `CHECK` with unresolved references refused, returning structured [`Declined`] errors with `secrets` scrubbed.
    pub fn dry_run<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        secrets: &[&[u8]],
        accept: Accept,
    ) -> Result<(), Declined> {
        on_own_runtime(move || async move {
            self.dry_checked::<K>(name, config, secrets, accept)
                .await
                .map(drop)
        })
    }

    /// Runs `CHECK` and a full `open` over `opening`, then immediately closes the instance.
    pub fn probe<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        opening: &Opening,
        secrets: &[&[u8]],
        accept: Accept,
    ) -> Result<(), Declined> {
        on_own_runtime(move || async move {
            let frozen = self.dry_checked::<K>(name, config, secrets, accept).await?;
            let bound = opening.bound(name, frozen).accepting(accept);
            let (_lease, id) = lease_slot(self.kind, name, &Self::register_scrub(Some(opening)));
            let Finished { answer, instance } = self
                .chain::<K, _>(name, config, &bound, false, id, None)
                .await
                .map_err(|why| Declined::Other(format!("call: {why}")))?;
            let Some(live) = instance else {
                return Err(self.declined(&answer.answer(), secrets));
            };
            guard_fixed(slot_of(id), ENTRY_CLOSE, &mut [], |_| drop(live));
            Ok(())
        })
    }

    async fn dry_checked<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        secrets: &[&[u8]],
        accept: Accept,
    ) -> Result<Box<[Endpoint]>, Declined> {
        if self.kind != K::CODE {
            return Err(planned("it is another kind of plugin".into()));
        }
        let asked = format!("{name}: the plugin's config-only CHECK asked");
        let Finished { answer, instance } = self
            .chain::<K, _>(name, config, &Host, true, 0, None)
            .await
            .map_err(|why| {
                // A CHECK that invoked a forbidden host service surfaces as a config/plan error.
                if why.starts_with(&asked) {
                    planned(why)
                } else {
                    Declined::Other(format!("call: {why}"))
                }
            })?;
        if instance.is_some() {
            return Err(planned(format!("{name}: CHECK returned a live instance")));
        }
        let said = answer.answer();
        if said.status != Status::OK {
            return Err(self.declined(&said, secrets));
        }
        let describe = self.describe().unwrap_or_default();
        let check = Check {
            name,
            module: &self.name,
            accept,
            config,
            describe: &describe,
            defer: false,
            private_reach: &[],
        };
        let (frozen, _) = judged(said.records().rest(), &check).map_err(planned)?;
        Ok(frozen)
    }

    fn declined(
        &self,
        said: &busbar_plugin_sdk::host_side::answer::Answer<'_>,
        secrets: &[&[u8]],
    ) -> Declined {
        let refused = said.status == Status::REFUSED;
        let fault = || Declined::Other(format!("call: Fault(BadStatus({}))", said.status.0));
        if !refused && said.status != Status::FAILED {
            return fault();
        }
        let Some((code, text)) = said.fail() else {
            return fault();
        };
        let scrub = Scrub::from_needles(secrets.iter().copied());
        let text = busbar_plugin_sdk::host_side::scrub::fail_text(&scrub, text).into_owned();
        let error = self.plugin_code(said.fail_error());
        if refused {
            Declined::Config { code, text, error }
        } else {
            Declined::Failed { code, text, error }
        }
    }

    // Resolves `n` against the image's `D_ERRORS` book into `BUSBAR-<name>-<nnnn>`.
    fn plugin_code(&self, n: u32) -> Option<String> {
        if n == 0 || n > 9999 {
            return None;
        }
        let items = self.describe().ok()?;
        let bodies: Vec<&[u8]> = Records::new(&items)
            .flatten()
            .filter(|rec| rec.tag == tag::D_ERRORS)
            .map(|rec| rec.body)
            .collect();
        let [body] = bodies.as_slice() else {
            return None;
        };
        if body.is_empty() || !body.len().is_multiple_of(2) || body.len() > 512 {
            return None;
        }
        let mut numbers: Vec<u16> = Vec::with_capacity(body.len() / 2);
        for pair in body.as_chunks::<2>().0 {
            let number = u16::from_le_bytes(*pair);
            if number == 0 || number > 9999 || numbers.last().is_some_and(|prev| number <= *prev) {
                return None;
            }
            numbers.push(number);
        }
        let identity = self.name.as_str();
        let named = identity.len() <= 64
            && identity
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase())
            && identity
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !identity.ends_with('-');
        let number = u16::try_from(n).ok()?;
        (named && numbers.binary_search(&number).is_ok())
            .then(|| format!("BUSBAR-{identity}-{number:04}"))
    }

    fn refused(&self, name: &str, why: String) -> Refusal {
        Refusal::new(
            PLUGIN_REFUSED,
            format!("plugin `{}` did not open as `{name}`: {why}", self.alias),
        )
    }

    fn on_runtime<T>(
        &self,
        name: &str,
        work: impl Future<Output = Result<T, Refusal>>,
    ) -> Result<T, Refusal> {
        let runtime = crate::rt::current_thread()
            .map_err(|e| self.refused(name, format!("no runtime to open it on: {e}")))?;
        runtime.block_on(work)
    }

    impl_one! {
        fn register_scrub(opening: Option<&Opening>) -> Arc<Scrub> { let scrub = Arc::new(Scrub::new()); if let Some(op) = opening { for (i, secret) in op.secrets.iter().enumerate() { if let Ok(handle) = u32::try_from(i + 1) { scrub.register(handle, &[secret.as_slice()]); } } } scrub }
        fn migration_refused(&self, name: &str, count: u64) -> Refusal { self.refused(name, format!("STORE: {count} recoverable credential(s) require `auth.signing_key` before migrating; configure `auth.signing_key` and boot again (nothing was written)")) }
        fn build_parts(&self, name: &str, id: u64, scrub: Arc<Scrub>, lease: SlotLease) -> InstanceParts { let (methods, facts) = self.masks(); let max_out = out_bound(self.kind, &self.describe().unwrap_or_default()); InstanceParts { image: Arc::new(Mapped::Linked), identity: Arc::from(self.name.as_str()), name: Arc::from(name), id, slot: lease.slot, cell: Arc::clone(&lease.cell), epoch: EPOCH, limits: InstanceLimits::default(), max_out, methods, facts, scrub, tether: Box::new(lease) } }
        fn extract_settled_cfg(answer: &busbar_plugin_sdk::host_side::OwnedAnswer) -> Option<Vec<u8>> { answer.answer().records().flatten().find(|r| r.tag == tag::CONFIG).map(|r| r.body.to_vec()) }
        fn run_check<'a, K: Kind>(image: &'a Image, name: &'a str, config: &'a [u8]) -> OpenFut<'a, Result<(busbar_plugin_sdk::host_side::OwnedAnswer, bool), String>> { Box::pin(async move { let Finished { answer, instance } = image.chain::<K, _>(name, config, &Host, true, 0, None).await?; Ok((answer, instance.is_some())) }) } fn run_open<'a, K: Kind>(image: &'a Image, name: &'a str, config: &'a [u8], bound: Option<&'a Bound>, id: u64, migration: Option<Arc<StoreMigrationAdmission>>) -> OpenFut<'a, Result<ErasedOpen, String>> { Box::pin(async move { let Finished { answer, instance } = match bound { Some(b) => image.chain::<K, _>(name, config, b, false, id, migration).await?, None => image.chain::<K, _>(name, config, &Host, false, id, migration).await?, }; let make: Option<Box<dyn FnOnce(InstanceParts) -> Arc<Instance>>> = instance.map(|live| Box::new(move |parts| Instance::new::<K>(parts, live)) as _); Ok(ErasedOpen { answer, make }) }) } fn open_ops<K: Kind>() -> OpenOps { OpenOps { kind: K::CODE, check: Self::run_check::<K>, open: Self::run_open::<K> } } fn opened<K: Kind>(&self, name: &str, config: &[u8], opening: Option<&Opening>, accept: Accept, migration: Option<Arc<StoreMigrationAdmission>>) -> Result<Opened, Refusal> { self.opened_inner(Self::open_ops::<K>(), name, config, opening, accept, migration) } async fn checked<K: Kind>(&self, name: &str, config: &[u8], accept: Accept, opening: Option<Option<&Opening>>) -> Result<(Box<[Endpoint]>, Vec<String>), Refusal> { self.checked_inner(K::CODE, name, config, accept, opening, Self::run_check::<K>).await }
    }

    fn opened_inner(
        &self,
        ops: OpenOps,
        name: &str,
        config: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
        migration: Option<Arc<StoreMigrationAdmission>>,
    ) -> Result<Opened, Refusal> {
        let OpenOps { kind, check, open } = ops;
        if self.kind != kind {
            return Err(self.refused(name, "it is another kind of plugin".into()));
        }
        self.on_runtime(name, async {
            let (frozen, _) = self
                .checked_inner(kind, name, config, accept, Some(opening), check)
                .await?;
            let bound = match kind {
                KindCode::Transport => None,
                _ => opening.map(|opening| opening.bound(name, frozen.clone()).accepting(accept)),
            };
            let scrub = Self::register_scrub(opening);
            let mask = |text: String| {
                busbar_plugin_sdk::host_side::scrub::fail_text(&scrub, &text).into_owned()
            };
            let (lease, id) = lease_slot(self.kind, name, &scrub);
            let opened = open(self, name, config, bound.as_ref(), id, migration.clone()).await;
            if let Some(count) = migration.as_ref().and_then(|a| a.first_refused()) {
                let _denied = MigrationScope::deny();
                drop(opened);
                return Err(self.migration_refused(name, count));
            }
            let ErasedOpen { answer, make } =
                opened.map_err(|why| self.refused(name, mask(why)))?;
            let Some(make) = make else {
                return Err(self.refused(name, mask(said(&answer))));
            };
            let settled_cfg = Self::extract_settled_cfg(&answer);
            let parts = self.build_parts(name, id, scrub, lease);
            Ok((make(parts), frozen, settled_cfg))
        })
    }

    async fn checked_inner(
        &self,
        kind: KindCode,
        name: &str,
        config: &[u8],
        accept: Accept,
        opening: Option<Option<&Opening>>,
        run_check: CheckRunner,
    ) -> Result<(Box<[Endpoint]>, Vec<String>), Refusal> {
        if self.kind != kind {
            return Err(self.refused(name, "it is another kind of plugin".into()));
        }
        let (answer, has_instance) = run_check(self, name, config)
            .await
            .map_err(|why| self.refused(name, why))?;
        if has_instance {
            return Err(self.refused(name, format!("{name}: CHECK returned a live instance")));
        }
        if answer.answer().status != Status::OK {
            return Err(self.refused(name, said(&answer)));
        }
        let describe = self.describe().unwrap_or_default();
        let check = Check {
            name,
            module: &self.name,
            accept,
            config,
            describe: &describe,
            defer: opening.is_none(),
            private_reach: opening.flatten().map_or(&[][..], |o| &o.private_reach),
        };
        judged(answer.answer().records().rest(), &check).map_err(|why| {
            if why.starts_with("BUSBAR-3164") {
                if let Some(Some(opening)) = opening {
                    opening.reach_refused(name, &self.name);
                }
            }
            self.refused(name, why)
        })
    }

    async fn chain<K: Kind, N: Needs>(
        &self,
        name: &str,
        config: &[u8],
        needs: &N,
        check: bool,
        instance_id: u64,
        migration: Option<Arc<StoreMigrationAdmission>>,
    ) -> Result<Finished<K>, String> {
        let store_open = K::CODE == KindCode::Store && !check;
        let caller = Caller {
            plugin: &self.name,
            kind: K::CODE,
            name,
            instance: instance_id,
            slot: slot_of(instance_id),
            chain: 0,
            deadline: Instant::now()
                + if store_open {
                    STORE_OPEN_DEADLINE
                } else {
                    OPEN_DEADLINE
                },
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns: 0,
            limits: InstanceLimits::default(),
        };
        let req = BufQueues::global()
            .acquire_with(OUT_MAX, config)
            .map_err(|_| "its settings are larger than an answer may be".to_owned())?;
        let admitted = self.admitted;
        let mut driver = Driver::new(needs, caller).for_open();
        if check {
            driver = driver.with_row(NeedRow::EMPTY);
        } else if store_open {
            driver = driver.with_max_steps(u32::MAX);
            if let Some(admission) = migration {
                driver = driver.with_store_migration(admission);
            }
        }
        let max_out = if store_open {
            out_bound(K::CODE, self.describe_cached().unwrap_or(&[]))
        } else {
            OUT_MAX
        };
        let asked = AtomicBool::new(false);
        let asked_at = &asked;
        let run = driver.run::<K, _>(ENTRY_OPEN, max_out, req, move |req, lease| {
            if !check {
                return admitted
                    .open::<K>(&HOST, req.bytes().to_vec(), 0, lease)
                    .into();
            }
            let (answer, attempted) = checking(|host| {
                admitted.open::<K>(host, req.bytes().to_vec(), OPEN_DRY_RUN, lease)
            });
            if attempted {
                drop(answer);
                asked_at.store(true, Ordering::Relaxed);
                return First::Done(Status::FAULT, None);
            }
            answer.into()
        });
        Box::pin(run).await.map_err(|error| {
            if asked.load(Ordering::Relaxed) {
                format!(
                    "{name}: the plugin's config-only CHECK asked a host service (clock, random, crypto, log or a \
                     kind service), which CHECK does not offer; the check is refused ({error:?})"
                )
            } else {
                format!("{error:?}")
            }
        })
    }
}

impl_one! { type OpenFut<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + 'a>>; type CheckRunner = for<'a> fn(&'a Image, &'a str, &'a [u8]) -> OpenFut<'a, Result<(busbar_plugin_sdk::host_side::OwnedAnswer, bool), String>>; type OpenRunner = for<'a> fn(&'a Image, &'a str, &'a [u8], Option<&'a Bound>, u64, Option<Arc<StoreMigrationAdmission>>) -> OpenFut<'a, Result<ErasedOpen, String>>; struct ErasedOpen { answer: busbar_plugin_sdk::host_side::OwnedAnswer, make: Option<Box<dyn FnOnce(InstanceParts) -> Arc<Instance>>> } struct OpenOps { kind: KindCode, check: CheckRunner, open: OpenRunner } }

/// Structured refusal from a dry-run `CHECK` or probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Declined {
    Config {
        code: u32,
        text: String,
        error: Option<String>,
    },
    Failed {
        code: u32,
        text: String,
        error: Option<String>,
    },
    Other(String),
}

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let coded = |f: &mut std::fmt::Formatter<'_>,
                     word: &str,
                     code: u32,
                     text: &str,
                     error: &Option<String>| {
            write!(f, "{word} {code}")?;
            if let Some(error) = error {
                write!(f, " ({error})")?;
            }
            write!(f, ": {text}")
        };
        match self {
            Declined::Config { code, text, error } => coded(f, "config", *code, text, error),
            Declined::Failed { code, text, error } => coded(f, "failed", *code, text, error),
            Declined::Other(text) => f.write_str(text),
        }
    }
}

fn on_own_runtime<T: Send, F: Future<Output = Result<T, Declined>>>(
    work: impl FnOnce() -> F + Send,
) -> Result<T, Declined> {
    off_runtime(|| {
        let runtime = crate::rt::current_thread()
            .map_err(|e| Declined::Other(format!("no runtime to check it on: {e}")))?;
        runtime.block_on(work())
    })
    .unwrap_or_else(|| Err(Declined::Other("its check did not finish".into())))
}

fn planned(text: String) -> Declined {
    Declined::Config {
        code: busbar_plugin_sdk::fail::refused::R_CONFIG,
        text,
        error: None,
    }
}

fn said(answer: &busbar_plugin_sdk::host_side::OwnedAnswer) -> String {
    let answer = answer.answer();
    match answer.fail() {
        Some((_, text)) => text.to_owned(),
        None => format!("its open answered status {}", answer.status.0),
    }
}

/// Runs `work` outside any active tokio runtime: inline at boot, or during a reload on a helper thread that judges hosts
/// by the candidate's blocked list as this one does. `None` when that thread did not start or panicked.
pub fn off_runtime<T: Send>(work: impl FnOnce() -> T + Send) -> Option<T> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Some(work());
    }
    let cand = crate::needs::snapshot_candidate_blocked();
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("busbar-opener".into())
            .spawn_scoped(scope, move || crate::needs::with_candidate_arc(cand, work))
            .ok()?
            .join()
            .ok()
    })
}

thread_local! {
    static ASKED: Cell<bool> = const { Cell::new(false) };
}

impl_one! { fn asked() { ASKED.set(true); } }

extern "C" fn clock(_: Ctx<'_>) -> u64 {
    asked();
    0
}

extern "C" fn random(ctx: Ctx<'_>, _: usize) -> CryptoRet<'_> {
    asked();
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}

extern "C" fn crypto<'e>(ctx: Ctx<'e>, _: &CryptoReq<'_>) -> CryptoRet<'e> {
    asked();
    CryptoRet::empty(ctx, busbar_plugin_sdk::host::crypto_status::LIMIT)
}

extern "C" fn log(_: Ctx<'_>, _: u32, _: u32, _: Str<'_>) {
    asked();
}

extern "C" fn level(_: Ctx<'_>) -> u32 {
    asked();
    0
}

// Buffer growth and deployment ID reads are host mechanics, not blocked host services during CHECK.
extern "C" fn grow(_: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
    busbar_plugin_sdk::host_side::host_vt::vt::grow(raw, need)
}

extern "C" fn deployment(_: Ctx<'_>) -> DeploymentId {
    busbar_plugin_sdk::host_side::host_vt::vt::deployment()
}

extern "C" fn service(_: Ctx<'_>, _: u64, _: &Call<'_>, _: &mut RawOut) -> Status {
    asked();
    Status::REFUSED
}

// Config-only CHECK host vtable: denies clock, random, crypto, log, and kind services while flagging attempts.
static CHECK_HOST: FfiHost = FfiHost::new(
    0,
    HostFns {
        now: Some(clock),
        mono: Some(clock),
        random: Some(random),
        crypto: Some(crypto),
        log: Some(log),
        log_level: Some(level),
        grow: Some(grow),
        deployment: Some(deployment),
        service: Some(service),
    },
);

fn checking<T>(body: impl FnOnce(&'static FfiHost) -> T) -> (T, bool) {
    ASKED.set(false);
    let result = body(&CHECK_HOST);
    (result, ASKED.replace(false))
}

pub(crate) fn masks(items: &[u8]) -> (u64, u64) {
    let mut masks = (0, 0);
    for rec in Records::new(items).flatten() {
        match rec.tag {
            tag::D_METHODS => masks.0 = rec.pod::<MaskRec>().map_or(0, |m| m.mask),
            tag::D_FACTS => masks.1 = rec.pod::<MaskRec>().map_or(0, |m| m.mask),
            _ => {}
        }
    }
    masks
}

/// A linked transport that takes whatever it is fed, and panics when fed `panic`.
#[cfg(test)]
pub(crate) mod test_stub {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub(crate) struct Stub;

    impl Open for Stub {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &'static Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(t::M_BEGIN | t::M_INGEST | t::M_EMIT | t::M_OFFER)
                .facts(t::FB_SERVER | t::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for Stub {
        type Session = ();

        fn begin(&self, _h: &Host, _conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )?;
            Ok(())
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut (),
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            assert_ne!(bytes.get(), b"panic", "the stub panics on request");
            let value = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
            out.put_pod(tag::TAKEN, &U32Rec { value, _r: 0 })?;
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            _s: &mut (),
            _stream: u64,
            _pieces: u32,
            _arg: u32,
            _credit: u64,
            _parts: Slice<'_, Bytes<'_>>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn offer(&self, _h: &Host, _role: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Stub, name: "host-test-stub");

    /// The stub, opened as `name` the way boot opens every transport.
    pub(crate) fn opened(name: &str) -> crate::kinds::Transport {
        let linked = crate::Linked {
            alias: "host-test-stub",
            plugin: &PLUGIN,
        };
        let image = crate::admit(linked, 0).expect("admit the stub");
        crate::kinds::Transport::open(&image, name).expect("open the stub")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kinds::{Conn, Session, Transport, ROLE_CLIENT};
    use busbar_plugin_sdk::fail::CallError;

    fn entry<T>(slot: u32, see: impl FnOnce(&mut SlotEntry) -> T) -> T {
        let mut slots = crate::lock_of(&SLOTS);
        see(slots.get_mut(&slot).expect("a leased slot"))
    }

    fn begin(transport: &Transport) -> Result<Session, String> {
        let conn = Conn {
            role: ROLE_CLIENT,
            ..Conn::default()
        };
        let (session, _) = Session::begin(transport, &conn, &mut Vec::new(), &mut |_| {})?;
        Ok(session)
    }

    #[test]
    fn a_panicking_plugin_is_refused_until_its_cooldown_ends() {
        let transport = test_stub::opened("panics");
        let inst = Arc::clone(transport.proxy().instance());
        let mut session = begin(&transport).expect("a live slot serves");
        assert!(inst.is_live());
        let fed = session.ingest(b"panic", &mut Vec::new(), &mut |_| {});
        assert!(fed.is_err(), "the panic is the call's error");
        entry(inst.slot, |e| {
            // Held open, so the running watchdog cannot recover the slot under the assertions.
            e.until_ms = u64::MAX;
            assert!(!e.cell.serving(EPOCH), "one panic opens the slot");
        });
        let Err(refused) = begin(&transport) else {
            panic!("an open slot served a call");
        };
        assert!(refused.contains("Quarantined"), "{refused}");
        entry(inst.slot, |e| {
            e.until_ms = 5;
            assert!(e.settle(4).is_none(), "the cooldown is not over");
            assert!(e.settle(5).is_some(), "the cooldown is over");
        });
        drop(begin(&transport).expect("a recovered slot serves"));
    }

    #[test]
    fn integrity_evidence_stops_an_instance_for_good_through_either_sink() {
        let paths: [fn(&Instance, FaultReason) -> CallError; 2] =
            [Instance::fault, Instance::charge];
        for charge in paths {
            for reason in [
                FaultReason::BadToken,
                FaultReason::BadInstance,
                FaultReason::UnknownTag(tag::TOKEN),
            ] {
                let transport = test_stub::opened("forges");
                let inst = Arc::clone(transport.proxy().instance());
                assert_eq!(charge(&inst, reason), CallError::Fault(reason));
                entry(inst.slot, |e| {
                    assert_eq!(e.cell.state(EPOCH), Some(SlotCell::STOPPED));
                    assert!(e.settle(u64::MAX - COOLDOWN_MS).is_none());
                });
                assert!(begin(&transport).is_err(), "a stopped slot refuses");
            }
        }
    }

    #[test]
    fn lesser_faults_open_a_slot_only_when_they_come_in_a_row() {
        let (lease, _) = lease_slot(KindCode::Auth, "streak", &Arc::new(Scrub::new()));
        let soft = FaultReason::BadStatus(9);
        entry(lease.slot, |e| {
            e.fault(soft, 10_000);
            e.fault(soft, 10_001);
            assert!(e.cell.serving(EPOCH), "two in a row are served through");
            let past = 10_001 + COOLDOWN_MS;
            e.fault(soft, past);
            e.fault(soft, past + 1);
            assert!(e.cell.serving(EPOCH), "a quiet window restarts the count");
            e.fault(soft, past + 2);
            assert!(!e.cell.serving(EPOCH), "the third in a row opens the slot");
        });
    }

    #[test]
    fn a_fault_of_an_open_chain_never_quarantines_the_slot() {
        let (lease, _) = lease_slot(KindCode::Store, "opening", &Arc::new(Scrub::new()));
        fault_sink(lease.slot, true, FaultReason::Panic);
        assert!(lease.cell.serving(EPOCH));
        fault_sink(lease.slot, false, FaultReason::Panic);
        assert!(!lease.cell.serving(EPOCH));
    }

    #[test]
    fn a_hung_entry_keeps_its_slot_open_until_it_returns() {
        let (lease, _) = lease_slot(KindCode::Hook, "hangs", &Arc::new(Scrub::new()));
        watch::enter(lease.slot, 3);
        let word = (0..watch::WATCH_CAP)
            .find(|&word| watch::word(word) & 0x00FF_FFFF == u64::from(lease.slot))
            .expect("this thread's watch word");
        hung(lease.slot, ENTRY_OPEN, 30_000, word, now_ms());
        assert!(lease.cell.serving(EPOCH), "a slow open is only reported");
        hung(lease.slot, 3, 30_000, word, now_ms());
        entry(lease.slot, |e| {
            assert!(!e.cell.serving(EPOCH), "a hung call opens the slot");
            let late = e.until_ms + 1;
            assert!(e.settle(late).is_none(), "the call still holds its thread");
            watch::leave();
            assert!(e.settle(late).is_some(), "the call returned");
        });
    }

    #[test]
    fn a_logged_line_masks_the_instance_secrets_and_stays_one_line() {
        let scrub = Arc::new(Scrub::new());
        scrub.register(1, &[b"s3cr3t-value"]);
        let (lease, _) = lease_slot(KindCode::Auth, "logs", &scrub);
        let slot = lease.slot;
        let said = "bad token s3cr3t-value\nfrom idp";
        let line = log_line(Some(slot), 2, 7, said).expect("a line");
        assert_eq!(
            line,
            "WARN busbar: plugin auth `logs` [7]: bad token *** from idp"
        );
        let line = log_line(Some(slot), 1, 0, "down").expect("a line");
        assert!(line.starts_with("ERROR "), "{line}");
        assert_eq!(log_line(Some(slot), LOG_MAX + 1, 0, "chatter"), None);
        assert_eq!(log_line(None, 1, 0, "whose line is this"), None);
        drop(lease);
        assert_eq!(log_line(Some(slot), 1, 0, "s3cr3t-value"), None);
    }

    #[test]
    fn each_instance_holds_its_own_watched_slot_until_it_closes() {
        let (first, second) = (test_stub::opened("one"), test_stub::opened("two"));
        let slot = first.proxy().instance().slot;
        assert_ne!(slot, second.proxy().instance().slot);
        let cell = entry(slot, |e| Arc::clone(&e.cell));
        let watched = |us: &std::sync::atomic::AtomicU32| us.load(Ordering::Relaxed) != 0;
        assert!(cell.ceilings_us().iter().all(watched));
        drop(first);
        assert!(!crate::lock_of(&SLOTS).contains_key(&slot));
        assert_eq!(cell.state(EPOCH), Some(SlotCell::CLOSING));
        assert!(second.proxy().instance().is_live());
    }

    #[test]
    fn an_open_from_a_runtime_runs_to_its_end_on_an_opener_thread() {
        let runtime = crate::rt::current_thread().expect("a runtime");
        let here = std::thread::current().id();
        let there = runtime.block_on(async { off_runtime(|| std::thread::current().id()) });
        assert!(there.is_some_and(|id| id != here));
        assert_eq!(off_runtime(|| 7), Some(7));
    }

    #[test]
    fn a_check_that_asks_a_host_service_is_seen() {
        let (_, asked) = checking(|_| ());
        assert!(!asked);
        let (_, asked) = checking(|_| clock_asked());
        assert!(asked);
    }

    fn clock_asked() {
        asked();
    }

    #[test]
    fn describe_items_without_masks_state_none() {
        assert_eq!(masks(&[]), (0, 0));
    }

    #[test]
    fn a_declined_check_reads_as_rc1_open_text() {
        let config = Declined::Config {
            code: 3,
            text: "token_url: not an https URL".into(),
            error: Some("BUSBAR-busbar-auth-oauth-0007".into()),
        };
        assert_eq!(
            config.to_string(),
            "config 3 (BUSBAR-busbar-auth-oauth-0007): token_url: not an https URL"
        );
        let failed = Declined::Failed {
            code: 9,
            text: "boom".into(),
            error: None,
        };
        assert_eq!(failed.to_string(), "failed 9: boom");
        assert_eq!(
            Declined::Other("call: Fault(BadStatus(5))".into()).to_string(),
            "call: Fault(BadStatus(5))"
        );
    }

    #[test]
    fn the_credential_judgement_binds_the_resolved_value_where_the_handle_was() {
        let config = crate::mint::implicit_config(
            "jwt-bearer",
            true,
            Some("https://t.example/token"),
            None,
            None,
        );
        assert_eq!(
            config,
            format!(
                "{{\"style\":\"jwt-bearer\",\"credential\":{{\"$secret\":{}}},\"settings\":{{\"token_url\":\
                 \"https://t.example/token\"}}}}",
                crate::needs::CREDENTIAL
            )
        );
        let resolved =
            crate::mint::resolved_config(&config, b"a\"b\\c\nd").expect("a handle to replace");
        assert_eq!(
            std::str::from_utf8(resolved.as_slice()).expect("UTF-8"),
            "{\"style\":\"jwt-bearer\",\"credential\":\"a\\\"b\\\\c\\nd\",\"settings\":{\"token_url\":\
             \"https://t.example/token\"}}"
        );
        assert!(crate::mint::resolved_config("{\"style\":\"s\",\"settings\":{}}", b"v").is_none());
        assert!(crate::mint::resolved_config(&config, &[0xff]).is_none());
        assert_eq!(
            crate::mint::implicit_config("s", false, None, Some("x"), None),
            "{\"style\":\"s\",\"settings\":{\"scope\":\"x\"}}"
        );
    }

    #[test]
    fn core_refusing_a_check_or_an_open_reads_as_rc1_plan_error() {
        assert_eq!(
            planned("p-outbound: CHECK returned a live instance".into()).to_string(),
            "config 5: p-outbound: CHECK returned a live instance"
        );
    }
}
