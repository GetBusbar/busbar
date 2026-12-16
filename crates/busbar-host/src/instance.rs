// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instances (RC3-DESIGN §1.1 `instance.rs`): an admitted image's describe facts, its CHECK and its `open`, each run
//! as an Image-owned chain through the SDK's own `Driver`. The result is the SDK's host-side `Instance`, the one
//! value the SDK's kind proxies bind to, and the endpoints its CHECK froze ([`crate::egress`]).

use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_errors::Refusal;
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
use busbar_plugin_sdk::host_side::watch::{ENTRY_CLOSE, ENTRY_OPEN};
use busbar_plugin_sdk::host_side::{BufQueues, CallStack, Caller, InstanceLimits, Needs, Scrub};
use busbar_plugin_sdk::plugin::OPEN_DRY_RUN;
use busbar_plugin_sdk::records::{tag, MaskRec, Records};

use crate::egress::{judged, Accept, Check, Endpoint};
use crate::image::{Image, HOST, OUT_MAX, PLUGIN_REFUSED};
use crate::needs::{Host, Opening};

/// How long an `open` chain may run.
const OPEN_DEADLINE: Duration = Duration::from_secs(30);

/// The epoch of every instance's slot cell (each instance has a cell of its own).
const EPOCH: u32 = 1;

/// Result of opening an instance together with its frozen endpoints and optional settled `tag::CONFIG` bag.
pub type Opened = (Arc<Instance>, Box<[Endpoint]>, Option<Vec<u8>>);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Image {
    /// The image's D_METHODS and D_FACTS masks (0 for one it does not state, or when describe fails).
    pub fn masks(&self) -> (u64, u64) {
        self.describe().map_or((0, 0), |items| masks(&items))
    }

    /// The listener slots (`listen`, `admin_listen`) this image serves as their transport (D_LISTENER_SLOT,
    /// judged by the SDK); empty for any other kind or a declaration the SDK refuses.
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

    /// Opens a serving instance of kind `K` named `name` with `config` (the plugin's JSON settings), as rc1 opens one:
    /// its CHECK first (a DRY_RUN `open`, every NEED and host service denied), the endpoints it declares frozen and
    /// judged by OPERATOR-INFRASTRUCTURE R1, then the `open` chain itself, its NEEDs answered within its kind's row
    /// (`NeedRow::of(kind, true)`) over `opening` (`None`, and a transport's or store's, which ask for nothing
    /// here: DENIED). The chains run to their end on a runtime of their own: on this thread when it has none
    /// (boot), else on a dedicated opener thread (a reload, from the control runtime), so a reload opens as boot
    /// does. `accept` is the operator's transport acceptance its declared endpoints are judged by. The instance, and
    /// the endpoints its CHECK froze.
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

    /// `--validate`'s open (rc1's DRY_RUN `check`): the CHECK chain alone, every NEED and host service denied, and
    /// R1 over the endpoints it declares, a setting only a secret reference may name left to the open. `Ok` holds
    /// rc1's private-reach lines.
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

    /// rc1's DRY_RUN `check` with its declined answer kept as rc1's `OpenError` (`check_endpoints_with_refs` and
    /// `judge_credential`): the CHECK chain alone, every NEED and host service denied, then R1 over its frozen
    /// endpoints with an unresolved reference refused. A REFUSED or FAILED answer is the plugin's code, its FAIL text
    /// through `scrub::fail_text` over `secrets` (the resolved values bound into `config`, masked), and its ERROR
    /// number resolved through the image's D_ERRORS book; core's own refusal is rc1's `plan_error` (R_CONFIG).
    /// Its declared endpoints are judged under `accept` ([`judged`]).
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

    /// rc1's `--validate` open of an outbound binding (`open_auth_reserved` over the bootstrap NEEDs) and its close:
    /// the CHECK and R1 as [`Image::dry_run`], then the `open` chain with its NEEDs answered over `opening` (the
    /// credential it holds, the client transport's FETCHes), the live instance closed at once. Its refusal is rc1's
    /// `OpenError` as [`Image::dry_run`] reads it; a chain that fails is rc1's call error.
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
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let Finished { answer, instance } = self
                .chain::<K, _>(name, config, &bound, false, id, None)
                .await
                .map_err(|why| Declined::Other(format!("call: {why}")))?;
            let Some(live) = instance else {
                return Err(self.declined(&answer.answer(), secrets));
            };
            // Close runs as an entry too.
            guard_fixed(self.slot, ENTRY_CLOSE, &mut [], |_| drop(live));
            Ok(())
        })
    }

    /// The CHECK chain and R1 (rc1's `dry_run` then `judge_check_answer` and `judge_operator_reach`): its frozen
    /// endpoints, or rc1's `OpenError` for its refusal.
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
                // rc1: a CHECK that asked a host service is a plan error; any other chain failure its call error.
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
        };
        let (frozen, _) = judged(said.records().rest(), &check).map_err(planned)?;
        Ok(frozen)
    }

    /// rc1's `port_error` then `open_error` over a declined answer: REFUSED is `Config`, FAILED is `Failed`, any
    /// other status (or one with no FAIL) the call's fault.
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

    /// rc1's `ErrorBook::resolve`: the image's D_ERRORS book (one item, its numbers u16 LE strictly ascending in
    /// 1..=9999, the stamp name `^[a-z][a-z0-9-]{0,63}$` not ending in `-`) names `n` as `BUSBAR-<name>-<nnnn>`;
    /// 0, an undeclared number, no book or a bad one, none.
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

    /// The refusal of `name`'s open, in the plugin's or core's words.
    fn refused(&self, name: &str, why: String) -> Refusal {
        Refusal::new(
            PLUGIN_REFUSED,
            format!("plugin `{}` did not open as `{name}`: {why}", self.alias),
        )
    }

    /// `work` run to its end on a current-thread runtime of its own, built here.
    fn on_runtime<T>(
        &self,
        name: &str,
        work: impl Future<Output = Result<T, Refusal>>,
    ) -> Result<T, Refusal> {
        let runtime = crate::rt::current_thread()
            .map_err(|e| self.refused(name, format!("no runtime to open it on: {e}")))?;
        runtime.block_on(work)
    }

    /// [`Image::open`] on this thread: its CHECK, R1, then its `open` chain.
    fn opened<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
        migration: Option<Arc<StoreMigrationAdmission>>,
    ) -> Result<Opened, Refusal> {
        if self.kind != K::CODE {
            return Err(self.refused(name, "it is another kind of plugin".into()));
        }
        self.on_runtime(name, async {
            let (frozen, _) = self
                .checked::<K>(name, config, accept, Some(opening))
                .await?;
            let bound = match K::CODE {
                KindCode::Transport => None,
                _ => opening.map(|opening| opening.bound(name, frozen.clone()).accepting(accept)),
            };
            let scrub = Arc::new(Scrub::new());
            if let Some(op) = opening {
                for (i, secret) in op.secrets.iter().enumerate() {
                    if let Ok(handle) = u32::try_from(i + 1) {
                        scrub.register(handle, &[secret.as_slice()]);
                    }
                }
            }
            let mask = |text: String| {
                busbar_plugin_sdk::host_side::scrub::fail_text(&scrub, &text).into_owned()
            };
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let opened = match &bound {
                Some(b) => {
                    self.chain::<K, _>(name, config, b, false, id, migration.clone())
                        .await
                }
                None => {
                    self.chain::<K, _>(name, config, &Host, false, id, migration.clone())
                        .await
                }
            };
            if let Some(count) = migration.as_ref().and_then(|a| a.first_refused()) {
                let _denied = MigrationScope::deny();
                drop(opened);
                return Err(self.refused(
                    name,
                    format!(
                        "STORE: {count} recoverable credential(s) require `auth.signing_key` \
                         before migrating; configure `auth.signing_key` and boot again (nothing \
                         was written)"
                    ),
                ));
            }
            let Finished { answer, instance } =
                opened.map_err(|why| self.refused(name, mask(why)))?;
            let Some(live) = instance else {
                return Err(self.refused(name, mask(said(&answer))));
            };
            let settled_cfg = answer
                .answer()
                .records()
                .flatten()
                .find(|r| r.tag == tag::CONFIG)
                .map(|r| r.body.to_vec());
            let (methods, facts) = self.masks();
            let parts = InstanceParts {
                image: Arc::new(Mapped::Linked),
                identity: Arc::from(self.name.as_str()),
                name: Arc::from(name),
                id,
                slot: self.slot,
                cell: Arc::new(SlotCell::new(EPOCH, &[0; 64])),
                epoch: EPOCH,
                limits: InstanceLimits::default(),
                max_out: OUT_MAX,
                methods,
                facts,
                scrub,
                tether: Box::new(()),
            };
            Ok((Instance::new::<K>(parts, live), frozen, settled_cfg))
        })
    }

    /// The CHECK chain (rc1's DRY_RUN `open`): OK and no live instance, its answer judged as rc1 judges it
    /// ([`judged`]). `opening` is `None` at `--validate` (R1 defers what only a secret reference may name), else
    /// an open's answers, whose audit a BUSBAR-3164 refusal reaches.
    async fn checked<K: Kind>(
        &self,
        name: &str,
        config: &[u8],
        accept: Accept,
        opening: Option<Option<&Opening>>,
    ) -> Result<(Box<[Endpoint]>, Vec<String>), Refusal> {
        if self.kind != K::CODE {
            return Err(self.refused(name, "it is another kind of plugin".into()));
        }
        let Finished { answer, instance } = self
            .chain::<K, _>(name, config, &Host, true, 0, None)
            .await
            .map_err(|why| self.refused(name, why))?;
        if instance.is_some() {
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

    /// One `open` chain through the SDK's `Driver`, owned by the image and run under its slot; `check` runs it as
    /// rc1's config-only CHECK: OPEN_DRY_RUN, no NEED (`NeedRow::EMPTY`), no host service.
    async fn chain<K: Kind, N: Needs>(
        &self,
        name: &str,
        config: &[u8],
        needs: &N,
        check: bool,
        instance_id: u64,
        migration: Option<Arc<StoreMigrationAdmission>>,
    ) -> Result<Finished<K>, String> {
        let caller = Caller {
            plugin: &self.name,
            kind: K::CODE,
            name,
            instance: instance_id,
            slot: self.slot,
            chain: 0,
            deadline: Instant::now() + OPEN_DEADLINE,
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
        } else if K::CODE == KindCode::Store {
            if let Some(admission) = migration {
                driver = driver.with_store_migration(admission);
            }
        }
        let asked = AtomicBool::new(false);
        let asked_at = &asked;
        let run = driver.run::<K, _>(ENTRY_OPEN, OUT_MAX, req, move |req, lease| {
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

/// A DRY_RUN check's refusal as rc1's `OpenError`, displayed as rc1's `OpenText`: `config <code> (<plugin code>):
/// <text>` for a REFUSED answer, `failed <code> (<plugin code>): <text>` for a FAILED one, else core's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Declined {
    /// REFUSED: the plugin refused its own settings.
    Config {
        code: u32,
        text: String,
        error: Option<String>,
    },
    /// FAILED.
    Failed {
        code: u32,
        text: String,
        error: Option<String>,
    },
    /// Core's own refusal of the check (a fault, R1, no runtime).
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

/// The future `work` builds, run to its end on a current-thread runtime of its own, off any current runtime (as
/// [`Image::open`] runs its chains).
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

/// rc1's `plan_error`: core's own refusal of a check or an open, as the config's (R_CONFIG, no plugin code).
fn planned(text: String) -> Declined {
    Declined::Config {
        code: busbar_plugin_sdk::fail::refused::R_CONFIG,
        text,
        error: None,
    }
}

/// A chain's refusal in the plugin's own words (its FAIL text), else by the status.
fn said(answer: &busbar_plugin_sdk::host_side::OwnedAnswer) -> String {
    let answer = answer.answer();
    match answer.fail() {
        Some((_, text)) => text.to_owned(),
        None => format!("its open answered status {}", answer.status.0),
    }
}

/// `work` run where no runtime is current: here when this thread has none (boot), else on a dedicated opener
/// thread (a reload, called from the control runtime, whose thread is not blocked on its own I/O). `None` when
/// the opener thread could not start or did not finish.
fn off_runtime<T: Send>(work: impl FnOnce() -> T + Send) -> Option<T> {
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
    /// Whether the CHECK running on this thread asked a host service.
    static ASKED: Cell<bool> = const { Cell::new(false) };
}

fn asked() {
    ASKED.set(true);
}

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

/// Growing the entry's own answer block is the host's buffer, not a service (rc1's PLUG-OPEN-4K).
extern "C" fn grow(_: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
    busbar_plugin_sdk::host_side::host_vt::vt::grow(raw, need)
}

/// The deployment id is a read of process state, not a service.
extern "C" fn deployment(_: Ctx<'_>) -> DeploymentId {
    busbar_plugin_sdk::host_side::host_vt::vt::deployment()
}

extern "C" fn service(_: Ctx<'_>, _: u64, _: &Call<'_>, _: &mut RawOut) -> Status {
    asked();
    Status::REFUSED
}

/// rc1's config-only CHECK host: no clock, random, crypto, log or kind service; every attempt remembered.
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

/// `body` run against the CHECK host: its result, and whether it asked a host service.
fn checking<T>(body: impl FnOnce(&'static FfiHost) -> T) -> (T, bool) {
    ASKED.set(false);
    let result = body(&CHECK_HOST);
    (result, ASKED.replace(false))
}

/// The D_METHODS and D_FACTS masks of describe items.
fn masks(items: &[u8]) -> (u64, u64) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_from_a_runtime_runs_to_its_end_on_an_opener_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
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
