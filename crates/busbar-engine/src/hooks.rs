// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook runtime: executes `KindCode::Hook` plugins at `POINT_ROUTE`, `STAGE_SEND`, `STAGE_OUTPUT`, and `POINT_NOTIFY`.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use busbar_config::{HookChildDispatch, HookDef, HookGrant, HookOnError, HookStage, Settled};
use busbar_host::carriers::{Request, Respond, WipedRequest};
use busbar_host::egress::Accept;
use busbar_host::errors::Refusal;
use busbar_host::kinds::Hook;
use busbar_host::needs::{Answer, ChildDispatch, Opening};
use busbar_host::Image;
use busbar_plugin_sdk::fail::fact::{PJ_END_USER, PJ_STREAM, PJ_TEXT_COMPLETE, PJ_TOTAL_CHARS};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::hook as h;
use busbar_plugin_sdk::host_side::codec::hook::{self as hcodec, ViewFact as Vf};
use busbar_plugin_sdk::host_side::needs::NeedErr;
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;

use crate::pipeline::warn;

const BOOT_FATAL: u16 = 9007;
type ViewFacts<'a> = (&'a [(u32, Vf<'a>)], &'a [(&'a str, Vf<'a>)]);
/// What a request-stage view shows: `(the content, the caller, the routing word asked)`.
type Shown<'a> = (bool, bool, Option<&'a str>);
const TAP_QUEUE_CAP: usize = 4096;
/// Bytes one tap's queued views may hold together; a view past it is dropped and counted.
const TAP_BYTES: usize = 64 << 20;

/// Refusal decided by a hook gate (`VERB_REJECT` or fail-closed error).
#[derive(Clone, Debug)]
pub struct HookReject {
    pub status: u16,
    pub message: String,
    pub hook: Option<String>,
    /// Validated response headers (`RSP_HEADER*`) emitted alongside `VERB_REJECT`.
    pub headers: Vec<(String, Vec<u8>)>,
}

fn reject(hook: Option<&str>, status: u16, message: impl Into<String>) -> HookReject {
    HookReject {
        status,
        message: message.into(),
        hook: hook.map(str::to_owned),
        headers: Vec::new(),
    }
}

impl_one! {
    /// A gate's own refusal: at its status when that is in `400..=599`, else `403`, in
    /// core's words, its message appended when the operator exposes it, plus any validated `RSP_HEADER*`.
    fn verb_reject(bound: &BoundHook, out: &busbar_host::kinds::HookOutcome) -> HookReject { let status = out.reject_status.filter(|s| (400..=599).contains(s)).unwrap_or(403); let said = out.message.as_deref().filter(|_| bound.expose_message).and_then(exposed); let mut r = reject(Some(&bound.name), status, said.unwrap_or_else(|| POLICY_REFUSED_MSG.to_owned())); r.headers = out.headers.iter().map(|(n, v)| (n.to_string(), v.clone())).collect(); r }
    /// Core's sentence with a hook's `message` after it: one line, at most 300 characters, never one naming an error code.
    fn exposed(message: &str) -> Option<String> { let line: String = message.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect(); let line = line.trim(); (!line.is_empty() && !line.contains("BUSBAR-")).then(|| format!("{POLICY_REFUSED_MSG}: {line}")) }
}

const POLICY_REFUSED_MSG: &str = "the request was refused by policy";
/// What the caller is told of a gate that failed closed; why it failed is logged with the hook's name, never sent.
const GATE_FAILED_MSG: &str = "a required policy check could not be completed";

impl_one! {
    /// Plane-agnostic origin/destination metadata hints supplied by the engine via `P_FIELD`
    /// alongside optional framed `S_MESSAGE_KIND` (`MESSAGE_TEXT` / `MESSAGE_BINARY`).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct HookMeta<'a> { pub plane: &'a str, pub provider: &'a str, pub direction: &'a str, pub origin: &'a str, pub destination: &'a str, pub message_kind: Option<u64> }
    impl<'a> HookMeta<'a> {
        pub fn send(plane: &'a str, provider: &'a str, default_dest: &'a str, message_kind: Option<u64>) -> Self { Self { plane, provider, direction: "send", origin: "client", destination: if provider.is_empty() { default_dest } else { provider }, message_kind } }
        pub fn output(plane: &'a str, provider: &'a str, message_kind: Option<u64>) -> Self { Self { plane, provider, direction: "output", origin: if provider.is_empty() { plane } else { provider }, destination: "client", message_kind } }
    }
    fn meta_fields(meta: HookMeta<'_>) -> Vec<(&'static str, Vf<'_>)> { [("plane", meta.plane), ("provider", meta.provider), ("direction", meta.direction), ("origin", meta.origin), ("destination", meta.destination)].into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k, Vf::Text(v))).collect() }
    fn content_mime<'a>(wire: &'a str, ct: &'a str, is_binary: bool) -> &'a str { if ct.contains('/') { ct } else if wire.contains('/') { wire } else if is_binary { "application/octet-stream" } else { "application/json" } }
}

/// Per-unit inputs for `POINT_ROUTE` (`HookRuntime::rank_route`).
pub struct RouteView<'a> {
    pub candidates: &'a [hcodec::CandidateIn<'a>],
    pub signals: &'a [(u32, Vf<'a>)],
    pub content: Option<(&'a [u8], Option<&'a str>)>,
    pub project_facts: &'a [(u32, ProjectFact)],
    pub project_fields: &'a [(String, busbar_plugin_sdk::secure::SecureString)],
    pub child: Option<ChildContext<'a>>,
    pub group: Option<&'a str>,
    pub skip_gates: Option<&'a [&'a str]>,
    /// The caller's key id and name, shown to a gate granted `user: ro`.
    pub identity: Option<(&'a str, &'a str)>,
    /// The walked members in config order (`on_error: first`).
    pub order: &'a [usize],
}

/// The rewrite hooks one request ran across every set its walk entered, and its document as they left it.
#[derive(Debug, Default)]
pub struct Rewrites {
    pub ran: Vec<String>,
    /// `None` until a hook changed it.
    pub doc: Option<SecureVec>,
    /// Tag restrictions accumulated from `restrict` gates, enforced across all fallback sets in the walk.
    pub restrict_tags: Vec<Vec<String>>,
}
impl_one! { pub trait GateBuf: std::ops::DerefMut<Target = [u8]> { fn replace(&mut self, next: SecureVec); } impl GateBuf for SecureVec { fn replace(&mut self, next: SecureVec) { *self = next; } } impl GateBuf for Vec<u8> { fn replace(&mut self, next: SecureVec) { busbar_plugin_sdk::secure::wipe_bytes(self); *self = next.into_vec(); } } }

impl Rewrites {
    /// Returns whether a member carrying `tags` satisfies every active `restrict` gate in this walk.
    pub fn admits_tags(&self, tags: &[String]) -> bool {
        self.restrict_tags
            .iter()
            .all(|req_any| tags.iter().any(|t| req_any.iter().any(|r| r == t)))
    }
}

/// Owned projection fact emitted by a plane under `RQ_PROJECT`.
#[derive(Clone, Debug)]
pub enum ProjectFact {
    U(u64),
    Text(busbar_plugin_sdk::secure::SecureString),
}

/// Per-unit caller context enabling `op::CHILD` dispatch from a route hook.
#[derive(Clone, Copy)]
pub struct ChildContext<'a> {
    pub node: &'a crate::pipeline::Node,
    pub key: Option<&'a str>,
    pub group: Option<&'a str>,
    pub subject: Option<&'a str>,
    /// The unit's child calls: one per hook, whichever of its walks asks.
    pub slots: &'a ChildSlots,
    /// The identity provider that verified `subject` (none for a key's id): a child is its caller, not that name's.
    pub provider: Option<&'a str>,
}

/// One unit's child calls by hook name.
pub type ChildSlots = Mutex<HashMap<String, Arc<ChildSlot>>>;

/// A hook's one child call: the first ask claims and makes it, every other waits for its outcome, and an ask after the
/// claimant stopped waiting is refused, never sent again.
#[derive(Debug, Default)]
pub struct ChildSlot {
    claimed: AtomicBool,
    outcome: tokio::sync::OnceCell<ChildOutcome>,
}

/// What a hook's child call may spend, in nano-units of the cost unit, and whether it went past it.
#[derive(Debug)]
pub(crate) struct ChildCap {
    pub(crate) nanos: u128,
    pub(crate) over: std::cell::Cell<bool>,
}

#[derive(Clone, Debug)]
struct BoundHook {
    name: String,
    hook: Arc<Hook>,
    on_error: HookOnError,
    fallback: Option<String>,
    keep_on_empty: bool,
    project_signals: bool,
    timeout: Duration,
    grant: HookGrant,
    user: bool,
    output_overlap_bytes: usize,
    expose_message: bool,
    global: bool,
    groups: Vec<String>,
    child_dispatch: Option<Arc<HookChildDispatch>>,
    /// A linked hook asked by a routing word it declares, with no definition of its own.
    word: bool,
    tap: Option<TapLane>,
}

impl_one! {
    fn is_active(bound: &BoundHook, attached: &[&str]) -> bool { bound.global || attached.iter().any(|&name| name == bound.name) }
    fn in_scope(bound: &BoundHook, attached: &[&str], group: Option<&str>) -> bool { is_active(bound, attached) && (bound.groups.is_empty() || group.is_some_and(|g| bound.groups.iter().any(|x| x == g))) }
    fn serves(bound: &BoundHook, point: u32) -> bool { bound.hook.meta().points & (1 << point) != 0 }
    fn rewrites(bound: &BoundHook) -> bool { bound.grant == HookGrant::Rw && serves(bound, h::POINT_REWRITE) }
    /// The linked strategy hook `hook` as the word `word` asks it: shapes only, and its failure leaves the order as it was.
    fn strategy(word: &str, hook: &Arc<Hook>) -> BoundHook { BoundHook { name: word.to_owned(), hook: Arc::clone(hook), on_error: HookOnError::FailOpen, fallback: None, keep_on_empty: true, project_signals: false, timeout: Duration::from_secs(2), grant: HookGrant::None, user: false, output_overlap_bytes: 0, expose_message: false, global: false, groups: Vec::new(), child_dispatch: None, word: true, tap: None } }
    /// Refuses the fallback `name` (its points and grant) of a gate of `(points, grant)` bound at `stages`, unless it can
    /// decide wherever that gate does under its own grant.
    fn stands_in((points, grant): (u32, HookGrant), stages: &[HookStage], (name, (next, shown)): (&str, (u32, HookGrant))) -> Result<(), String> { let serves = |points: u32, point: u32| points & (1 << point) != 0; let rewrites = |points: u32, grant: HookGrant| grant == HookGrant::Rw && serves(points, h::POINT_REWRITE); let fits = (!serves(points, h::POINT_ROUTE) || serves(next, h::POINT_ROUTE)) && (!rewrites(points, grant) || rewrites(next, shown)) && (!stages.contains(&HookStage::Send) || shown != HookGrant::None); if fits { Ok(()) } else { Err(format!("`on_error` names `{name}`, which does not decide everywhere this gate does under its own `prompt:` grant")) } }
    /// Judges the fallback of `def` as [`HookRuntime::open`] will, from what each plugin states of itself. One that
    /// [`busbar_config::judge_fallbacks`] refuses, and a word that a definition or only an installed plugin answers, is not
    /// judged here.
    fn judge_stand_in(images: &[Image], defs: &[HookDef], def: &HookDef, points: u32, stages: &[HookStage]) -> Result<(), String> { let Some(name) = def.fallback.as_deref() else { return Ok(()); }; let stated = |img: &Image| Hook::describe_meta(img).ok(); let answers = |meta: &busbar_host::kinds::HookMeta| meta.words.iter().any(|w| **w == *name); let next = match defs.iter().find(|d| d.name == name) { Some(d) if d.tap || d.stages.contains(&HookStage::Output) => None, Some(d) => find_hook_image(images, &d.module).and_then(stated).map(|meta| (meta.points, d.grant)), None if defs.iter().any(|d| find_hook_image(images, &d.module).and_then(stated).is_some_and(|meta| answers(&meta))) => None, None => images.iter().filter(|i| i.kind == KindCode::Hook && i.bundled).filter_map(stated).find(answers).map(|meta| (meta.points, HookGrant::None)) }; next.map_or(Ok(()), |next| stands_in((points, def.grant), stages, (name, next))) }
}

struct TapJob {
    hook: Arc<Hook>,
    point: u32,
    view: SecureVec,
    timeout: Duration,
    _held: tokio::sync::OwnedSemaphorePermit,
}

/// One tap's own queue: a slow or hung tap delays no other, and a runtime a reload replaced holds none of its bytes.
#[derive(Clone, Debug)]
struct TapLane {
    tx: tokio::sync::mpsc::Sender<TapJob>,
    bytes: Arc<tokio::sync::Semaphore>,
}

/// Process-level hook runtime attached to each `Serving`.
#[derive(Debug, Default)]
pub struct HookRuntime {
    word_hooks: HashMap<Box<str>, BoundHook>,
    /// Every gate by its name, for the `on_error: {hook: ..}` chains.
    gates: HashMap<String, BoundHook>,
    route_gates: Vec<BoundHook>,
    route_taps: Vec<BoundHook>,
    send_gates: Vec<BoundHook>,
    send_taps: Vec<BoundHook>,
    output_gates: Vec<BoundHook>,
    output_taps: Vec<BoundHook>,
    notify_taps: Vec<BoundHook>,
}

impl_one! { fn find_hook_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> { images.iter().find(|img| img.kind == KindCode::Hook && img.answers_to(module)) } }

/// The queue and worker of the tap `name`; a worker that cannot start refuses the boot, so no tap is installed dead.
/// The worker ends once every sender is dropped and what they queued is delivered, or three calls in a row time out.
fn spawn_tap_worker(name: &str) -> Result<TapLane, Refusal> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<TapJob>(TAP_QUEUE_CAP);
    crate::export::spawn_rt("busbar-hook-tap".into(), async move {
        let mut late = 0_u32;
        while let Some(job) = rx.recv().await {
            let by = std::time::Instant::now() + job.timeout;
            let called = job.hook.call(job.point, &job.view, job.timeout).await;
            let hung = called.is_err() && std::time::Instant::now() >= by;
            late = if hung { late.saturating_add(1) } else { 0 };
            // A replaced lane is not held for one timeout per notification a hung tap has left.
            if late >= 3 && rx.is_closed() {
                let left = u64::try_from(rx.len()).unwrap_or(u64::MAX);
                crate::metrics::count("busbar_tap_notifications_dropped_total", &[], left);
                break;
            }
        }
    })
    .map_err(|why| Refusal::new(BOOT_FATAL, format!("hooks.{name}: the tap worker: {why}")))?;
    let bytes = Arc::new(tokio::sync::Semaphore::new(TAP_BYTES));
    Ok(TapLane { tx, bytes })
}
impl_one! {
    fn grant_u64(grant: HookGrant) -> u64 { match grant { HookGrant::Rw => h::GRANT_RW, HookGrant::Ro | HookGrant::None => h::GRANT_RO } }
    /// The stages hook `def` binds to: the ones it states, else its default. A gate shown the content screens it at the request
    /// stage and on the wire (`send`), which every plane reaches; a plugin that works on the request document alone (it answers a
    /// routing word or the request-stage rewrite) stays there. A tap shown the content gets the sent bytes beside the outcome.
    /// Refused: a stage the plugin cannot serve, and a gate its plugin is never asked for, which would pass everything unscreened.
    fn stages_of(def: &HookDef, meta: &busbar_host::kinds::HookMeta) -> Result<Vec<HookStage>, String> {
        use HookStage::{Notify, Output, Route, Send};
        let serves = |point: u32| meta.points & (1 << point) != 0;
        let (asked, rewrites) = (serves(h::POINT_ROUTE), def.grant == HookGrant::Rw && serves(h::POINT_REWRITE));
        let binds = hcodec::bind_send_output(meta.points, meta.revision, def.tap);
        let stages = match def.grant {
            _ if !def.stages.is_empty() => def.stages.clone(),
            HookGrant::None if def.tap => vec![Notify],
            _ if def.tap => if binds.is_ok() { vec![Send, Notify] } else { vec![Notify] },
            HookGrant::None => vec![Route],
            HookGrant::Ro if asked && (!meta.words.is_empty() || serves(h::POINT_REWRITE)) => vec![Route],
            HookGrant::Rw if !asked && rewrites => vec![Route],
            HookGrant::Ro | HookGrant::Rw => vec![Route, Send],
        };
        if stages.iter().any(|s| matches!(s, Send | Output)) { binds.map_err(|why| format!("cannot bind at send/output stage: {why:?}"))?; }
        if !def.tap && def.grant == HookGrant::None && stages.iter().any(|s| matches!(s, Send | Output)) { return Err("a gate at `send` or `output` needs `prompt: ro` or `prompt: rw`: without it the gate is never shown the content it screens".to_owned()); }
        if !def.tap && stages.contains(&Route) && !asked && !rewrites { return Err("its plugin answers no request-stage call under this grant, so this gate would pass every request unscreened; state the `phase:` it serves, or `kind: tap`".to_owned()); }
        Ok(stages)
    }
}

fn encode_view_bytes(hv: &hcodec::HookView<'_>, prior_tail: Option<&[u8]>) -> Option<SecureVec> {
    // Sized once for the content it carries (and the records around it): it never regrows per chunk.
    let content = [hv.conversation, hv.body, hv.identity, prior_tail];
    let mut view =
        Reply::with_capacity(content.iter().flatten().map(|b| b.len()).sum::<usize>() + 512);
    hcodec::encode_view(&mut view, hv).ok()?;
    if let Some(tail) = prior_tail {
        hcodec::encode_prior_tail(&mut view, tail).ok()?;
    }
    Some(view.into_secure())
}

impl_one! { fn apply_order(eligible: &mut Vec<usize>, orig: &[usize], order: &[u32]) { if order.is_empty() { return; } let mut reordered = Vec::with_capacity(eligible.len()); for &idx in order { let Ok(pos) = usize::try_from(idx) else { continue; }; if let Some(&member_at) = orig.get(pos) { if eligible.contains(&member_at) && !reordered.contains(&member_at) { reordered.push(member_at); } } } for &member_at in eligible.iter() { if !reordered.contains(&member_at) { reordered.push(member_at); } } *eligible = reordered; } }

impl HookRuntime {
    /// `--validate` check over configured `hooks.<name>` definitions (image admission, dry-run CHECK,
    /// and revision/points validation for `STAGE_SEND`/`STAGE_OUTPUT`).
    #[must_use]
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let defs = settled.hooks();
        let hooks = images.iter().filter(|i| i.kind == KindCode::Hook);
        let words: Vec<Box<str>> = hooks
            .filter_map(|i| Hook::describe_meta(i).ok())
            .flat_map(|meta| meta.words)
            .collect();
        let words: Vec<&str> = words.iter().map(AsRef::as_ref).collect();
        let mut refusals = busbar_config::judge_fallbacks(&defs, &words);
        for def in &defs {
            let Some(img) = find_hook_image(images, &def.module) else {
                refusals.push(format!(
                    "hooks.{}: hook module '{}' is not admitted",
                    def.name, def.module
                ));
                continue;
            };
            let check = Hook::describe_meta(img)
                .map_err(|r| r.text)
                .and_then(|meta| {
                    let stages = stages_of(def, &meta)?;
                    judge_stand_in(images, &defs, def, meta.points, &stages)?;
                    crate::secrets::SecretCustody::bind_check(img, &def.settings_json)
                        .map_err(|r| r.text)
                })
                .and_then(|bound| {
                    Hook::check(img, &def.name, bound.as_bytes(), Accept(def.accept))
                        .map_err(|r| r.text)
                });
            if let Err(why) = check {
                refusals.push(format!("hooks.{}: {why}", def.name));
            }
        }
        refusals
    }

    /// Opens linked `D_WORD` routing hooks and all configured `hooks.<name>` instances, gates in `priority` order.
    pub fn open(
        images: &[Image],
        settled: &Settled,
        opening: &Opening,
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<Self, Refusal> {
        let mut rt = Self::default();
        for img in images
            .iter()
            .filter(|i| i.kind == KindCode::Hook && i.bundled)
        {
            let Ok(meta) = Hook::describe_meta(img) else {
                continue;
            };
            if meta.words.is_empty()
                || (!settled.source.0.is_empty()
                    && !meta.words.iter().any(|w| {
                        settled.source.0.contains(w.as_ref())
                            || settled.providers_source.0.contains(w.as_ref())
                    }))
            {
                continue;
            }
            let opened = Hook::open(img, img.alias.as_ref(), b"{}", opening, Accept::default());
            let opened = match opened {
                Ok(opened) => Arc::new(opened),
                Err(why) => {
                    let words = meta.words.join("`, `");
                    warn(&format!(
                        "the routing hook of `{words}` did not open ({}): a member set that names one keeps its default order",
                        why.text
                    ));
                    continue;
                }
            };
            for w in &meta.words {
                rt.word_hooks.insert(w.clone(), strategy(w, &opened));
            }
        }

        let refused =
            |name: &str, why: &str| Refusal::new(BOOT_FATAL, format!("hooks.{name}: {why}"));
        let mut defs = settled.hooks();
        // Stable: equal priorities keep the document's order.
        defs.sort_by_key(|def| def.priority);
        let mut bound_at: Vec<(BoundHook, Vec<HookStage>)> = Vec::new();
        for def in &defs {
            let mut bound = Self::open_def(images, def, opening, custody)?;
            let stages =
                stages_of(def, bound.hook.meta()).map_err(|why| refused(&def.name, &why))?;
            if def.tap || stages.contains(&HookStage::Notify) {
                bound.tap = Some(spawn_tap_worker(&def.name)?);
            }
            rt.answers_words(&bound);
            for stage in &stages {
                let dst = match (stage, def.tap) {
                    (HookStage::Route, false) => &mut rt.route_gates,
                    (HookStage::Route, true) => &mut rt.route_taps,
                    (HookStage::Send, false) => &mut rt.send_gates,
                    (HookStage::Send, true) => &mut rt.send_taps,
                    (HookStage::Output, false) => &mut rt.output_gates,
                    (HookStage::Output, true) => &mut rt.output_taps,
                    (HookStage::Notify, _) => &mut rt.notify_taps,
                };
                dst.push(bound.clone());
            }
            bound_at.push((bound, stages));
        }
        let words: Vec<&str> = rt.word_hooks.keys().map(AsRef::as_ref).collect();
        if let Some(why) = busbar_config::judge_fallbacks(&defs, &words)
            .into_iter()
            .next()
        {
            return Err(Refusal::new(BOOT_FATAL, why));
        }
        for ((gate, _), _) in bound_at.iter().zip(&defs).filter(|(_, def)| !def.tap) {
            rt.gates.insert(gate.name.clone(), gate.clone());
        }
        let stated = |b: &BoundHook| (b.hook.meta().points, b.grant);
        for (gate, stages) in &bound_at {
            if let Some(next) = gate.fallback.as_deref().and_then(|name| rt.gate(name)) {
                stands_in(stated(gate), stages, (next.name.as_str(), stated(next)))
                    .map_err(|why| refused(&gate.name, &why))?;
            }
        }
        Ok(rt)
    }

    impl_one! {
        /// Binds the routing words `bound` answers to it. Under a word that is not its own name it brings its settings, never
        /// its scope or error policy.
        fn answers_words(&mut self, bound: &BoundHook) { for w in &bound.hook.meta().words { let next = if **w == *bound.name { bound.clone() } else { BoundHook { groups: Vec::new(), on_error: HookOnError::FailOpen, fallback: None, ..bound.clone() } }; self.word_hooks.insert(w.clone(), next); } }
        /// The gate a fallback names: a defined one, else the linked hook of that routing word.
        fn gate(&self, name: &str) -> Option<&BoundHook> { self.gates.get(name).or_else(|| self.word_hooks.get(name)) }
        /// What the failure of `bound` comes to: the gate that runs in its place, a refusal in core's words, or no say.
        fn fault(&self, bound: &BoundHook, why: &str) -> Result<Option<&BoundHook>, HookReject> { warn(&format!("hook `{}` failed: {why}", bound.name)); match bound.fallback.as_deref().and_then(|name| self.gate(name)) { Some(next) => Ok(Some(next)), None if bound.on_error == HookOnError::FailClosed => Err(reject(Some(&bound.name), 503, GATE_FAILED_MSG)), None => Ok(None) } }
    }

    fn open_def(
        images: &[Image],
        def: &HookDef,
        opening: &Opening,
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<BoundHook, Refusal> {
        let Some(img) = find_hook_image(images, &def.module) else {
            return Err(Refusal::new(
                BOOT_FATAL,
                format!(
                    "hooks.{}: hook module '{}' is not admitted",
                    def.name, def.module
                ),
            ));
        };
        let (bound_json, secrets, trust) = match custody {
            Some(c) => c
                .bind_config(img, &def.settings_json)
                .map_err(|r| Refusal::new(BOOT_FATAL, format!("hooks.{}: {}", def.name, r.text)))?,
            None => (def.settings_json.clone(), Vec::new(), HashMap::new()),
        };
        let held = opening
            .clone()
            .holding_all(secrets)
            .trusting(trust)
            .reaching(def.private_reach.clone());
        let (name, accept) = (&def.name, Accept(def.accept));
        let hook = Hook::open(img, name, bound_json.as_bytes(), &held, accept)
            .map_err(|r| Refusal::new(r.code, format!("hooks.{name}: {}", r.text)))?;
        let sink = crate::metrics::HookMetrics::of(&def.name, &hook.meta().metrics);
        let hook = Arc::new(hook.recording(sink));
        Ok(BoundHook {
            name: def.name.clone(),
            hook,
            on_error: def.on_error,
            fallback: def.fallback.clone(),
            keep_on_empty: def.keep_on_empty,
            project_signals: def.project_signals,
            timeout: Duration::from_millis(def.timeout_ms),
            grant: def.grant,
            user: def.user,
            output_overlap_bytes: def.output_overlap_bytes,
            expose_message: def.expose_message,
            global: def.global,
            groups: def.groups.clone(),
            child_dispatch: def.child_dispatch.clone().map(Arc::new),
            word: false,
            tap: None,
        })
    }

    impl_one! {
        #[must_use]
        pub fn has_route_work(&self, strategy: Option<&str>, attached: &[&str]) -> bool { self.route_gates.iter().chain(&self.route_taps).any(|b| is_active(b, attached)) || strategy.is_some_and(|w| self.word_hooks.contains_key(w)) || attached.iter().any(|&w| self.word_hooks.contains_key(w)) }
        /// Whether any route gate (global, section, or any entry/set) requests request-body projection (`RQ_PROJECT`).
        #[must_use]
        pub fn has_project_work(&self, attached: &[&str]) -> bool { self.route_gates.iter().chain(&self.route_taps).any(|b| is_active(b, attached) && (b.grant != HookGrant::None || b.project_signals)) }
        /// Whether a request-stage gate that `attached`, a fallback chain or a routing word may ask is granted `user: ro`.
        pub(crate) fn wants_user(&self, attached: &[&str]) -> bool { self.word_hooks.values().any(|b| b.user) || self.gates.values().any(|b| b.user) && self.route_gates.iter().any(|b| is_active(b, attached)) }
        #[must_use]
        pub fn has_send_work(&self, attached: &[&str]) -> bool { self.send_gates.iter().any(|b| is_active(b, attached)) || self.send_taps.iter().any(|b| is_active(b, attached)) }
        #[must_use]
        pub fn has_output_work(&self, attached: &[&str]) -> bool { self.output_gates.iter().any(|b| is_active(b, attached)) || self.output_taps.iter().any(|b| is_active(b, attached)) }
        #[must_use]
        pub fn has_rw_output_gate(&self, attached: &[&str]) -> bool { self.output_gates.iter().any(|b| is_active(b, attached) && b.grant == HookGrant::Rw) }
        #[must_use]
        pub fn has_notify_work(&self, attached: &[&str]) -> bool { self.notify_taps.iter().any(|b| is_active(b, attached)) }
        /// Refuses a request its plane cannot rewrite when a fail-closed rewrite hook is in scope for it.
        pub(crate) fn unrewritable(&self, (attached, group): (&[&str], Option<&str>)) -> Result<(), HookReject> { let required = self.route_gates.iter().find(|b| in_scope(b, attached, group) && b.on_error == HookOnError::FailClosed && b.grant == HookGrant::Rw && (b.hook.meta().points & (1 << h::POINT_REWRITE) != 0)); required.map_or(Ok(()), |b| Err(reject(Some(&b.name), 503, "plane does not support required request rewrite"))) }
        #[must_use]
        pub fn max_output_overlap(&self, attached: &[&str]) -> usize { self.output_gates.iter().filter(|b| is_active(b, attached)).map(|h| h.output_overlap_bytes).max().unwrap_or(0) }
        #[must_use]
        pub fn output_tail_cap(&self, attached: &[&str]) -> usize { self.output_gates.iter().chain(&self.output_taps).filter(|b| is_active(b, attached)).map(|h| h.output_overlap_bytes).max().unwrap_or(0) }
    }

    /// Asks the walk's strategy hook and its attached `POINT_ROUTE` gates, in priority order: a refusal ends it, a
    /// restriction narrows `eligible` and an order ranks it. A gate that fails comes to what [`Self::fault`] says.
    pub async fn rank_route(
        &self,
        scope: (Option<&str>, &[&str]),
        rv: &RouteView<'_>,
        eligible: &mut Vec<usize>,
    ) -> Result<(), HookReject> {
        self.rank_route_with(scope, rv, eligible, None).await
    }

    pub(crate) async fn rank_route_restricted(
        &self,
        scope: (Option<&str>, &[&str]),
        rv: &RouteView<'_>,
        eligible: &mut Vec<usize>,
        restrict_out: &mut Vec<Vec<String>>,
    ) -> Result<(), HookReject> {
        self.rank_route_with(scope, rv, eligible, Some(restrict_out))
            .await
    }

    async fn rank_route_with(
        &self,
        (strategy, attached): (Option<&str>, &[&str]),
        rv: &RouteView<'_>,
        eligible: &mut Vec<usize>,
        mut restrict_out: Option<&mut Vec<Vec<String>>>,
    ) -> Result<(), HookReject> {
        let orig = eligible.clone();
        let word = strategy.or_else(|| {
            attached.iter().copied().find(|&w| {
                self.word_hooks.contains_key(w) && !self.route_gates.iter().any(|b| b.name == w)
            })
        });
        let asked = |b: &BoundHook, attached: &[&str]| {
            in_scope(b, attached, rv.group)
                && !rv.skip_gates.is_some_and(|ran| is_active(b, ran))
                && serves(b, h::POINT_ROUTE)
        };
        let bound_word = word.and_then(|w| {
            self.route_gates.iter().find(|b| {
                asked(b, attached)
                    && (b.name == w || b.hook.meta().words.iter().any(|x| x.as_ref() == w))
            })
        });
        // A configured gate named as the strategy keeps its own scope, timeout and error policy.
        let ranked = word
            .filter(|_| bound_word.is_none())
            .and_then(|w| self.word_hooks.get(w))
            .filter(|b| b.word || asked(b, &[b.name.as_str()]));
        let same =
            |a: Option<&BoundHook>, b: &BoundHook| a.is_some_and(|a| Arc::ptr_eq(&a.hook, &b.hook));
        let gates = self.route_gates.iter();
        let gates = gates.filter(|b| asked(b, attached) && !same(ranked, b));
        // Gates shown the same things share one encoded view.
        let mut shared: Option<(Shown<'_>, SecureVec)> = None;
        for first in ranked.into_iter().chain(gates) {
            let mut next = Some(first);
            while let Some(bound) = next.take() {
                let policy = if bound.word {
                    Some(bound.name.as_str())
                } else {
                    word.filter(|_| same(ranked.or(bound_word), bound))
                };
                let key = (bound.grant != HookGrant::None, bound.user, policy);
                if shared.as_ref().is_none_or(|(k, _)| *k != key) {
                    shared = route_view(rv, key).map(|view| (key, view));
                }
                let runner: Option<Arc<dyn ChildDispatch>> =
                    bound.child_dispatch.as_ref().zip(rv.child).map(|(g, ctx)| {
                        Arc::new(HookChildRunner::new(&bound.name, Arc::clone(g), ctx)) as _
                    });
                let called = match &shared {
                    Some((_, view)) => {
                        let hook = &bound.hook;
                        hook.call_with_child(h::POINT_ROUTE, view, bound.timeout, runner)
                            .await
                    }
                    None => Err("its view could not be encoded".to_owned()),
                };
                match called {
                    Ok(out) => apply_route_outcome(
                        bound,
                        &out,
                        rv,
                        &orig,
                        eligible,
                        restrict_out.as_deref_mut(),
                    )?,
                    Err(why) => {
                        next = self.fault(bound, &why)?;
                        if next.is_none() && bound.on_error == HookOnError::First {
                            eligible.sort_by_key(|at| rv.order.iter().position(|o| o == at));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Runs the attached `rw` `POINT_REWRITE` hooks this request has not run yet over its document as they left it in
    /// `done` (`doc` before any ran); returns whether they changed it.
    pub async fn rewrite_request(
        &self,
        (attached, group): (&[&str], Option<&str>),
        signals: &[(u32, Vf<'_>)],
        (doc, content_type): (&[u8], Option<&str>),
        done: &mut Rewrites,
    ) -> Result<bool, HookReject> {
        let mut changed = false;
        let asked = |b: &&BoundHook| in_scope(b, attached, group) && rewrites(b);
        for first in self.route_gates.iter().filter(asked) {
            if done.ran.contains(&first.name) {
                continue;
            }
            done.ran.push(first.name.clone());
            let mut next = Some(first);
            while let Some(bound) = next.take() {
                let shown = done.doc.as_deref().unwrap_or(doc);
                let hv = hook_view(signals, &[], Some(shown), content_type);
                let called = match encode_view_bytes(&hv, None) {
                    Some(view) => {
                        let hook = &bound.hook;
                        hook.call(h::POINT_REWRITE, &view, bound.timeout).await
                    }
                    None => Err("its view could not be encoded".to_owned()),
                };
                match called {
                    Ok(out) if out.verb == h::VERB_REJECT => return Err(verb_reject(bound, &out)),
                    Ok(out) if out.verb == h::VERB_REWRITE => {
                        if let Some(next) = out.rewrite {
                            done.doc = Some(next);
                            changed = true;
                        }
                    }
                    Ok(_) => {}
                    Err(why) => next = self.fault(bound, &why)?,
                }
            }
        }
        Ok(changed)
    }
}

impl_one! {
    /// The view of a gate granted `(content, user)` and asked by the routing word `policy`, over the unit's `rv`.
    fn route_view(rv: &RouteView<'_>, (granted, user, policy): Shown<'_>) -> Option<SecureVec> {
        let content = rv.content.filter(|(b, _)| granted && !b.is_empty());
        let mut sigs = rv.signals.to_vec();
        sigs.extend(policy.map(|word| (h::S_ROUTING_POLICY, Vf::Text(word))));
        if let Some((id, name)) = rv.identity.filter(|_| user) { sigs.extend([(h::S_KEY_ID, Vf::Text(id)), (h::S_KEY_NAME, Vf::Text(name))]); }
        let mut fields: Vec<(&str, Vf<'_>)> = Vec::new();
        for (key, val) in rv.project_facts {
            let (shown, named) = match *key { PJ_END_USER => (user, None), PJ_TEXT_COMPLETE => (content.is_some(), Some("request_text_complete")), PJ_TOTAL_CHARS => (true, Some("total_chars")), PJ_STREAM => (true, Some("stream")), _ => (true, None) };
            if !shown { continue; }
            let vf = match val { ProjectFact::U(n) => Vf::U(*n), ProjectFact::Text(s) => Vf::Text(s.as_str()) };
            sigs.push((*key, vf));
            fields.extend(named.filter(|name| !rv.project_fields.iter().any(|(n, _)| n == name)).map(|name| (name, vf)));
        }
        for (name, val) in rv.project_fields {
            let shown = match name.as_str() { "end_user" => user, "request_text_complete" => content.is_some(), _ => true };
            if shown { fields.push((name.as_str(), Vf::Text(val.as_str()))); }
        }
        let (body, kind) = (content.map(|c| c.0), content.and_then(|c| c.1));
        encode_view_bytes(&hook_view_with_fields(&sigs, &fields, rv.candidates, body, kind), None)
    }
    /// Applies the answer `out` of `bound` to the candidates `eligible` holds (`orig` as the gate was shown them). A restriction
    /// names tags, never members: one named like a tag it does not carry stays out.
    fn apply_route_outcome(bound: &BoundHook, out: &busbar_host::kinds::HookOutcome, rv: &RouteView<'_>, orig: &[usize], eligible: &mut Vec<usize>, restrict_out: Option<&mut Vec<Vec<String>>>) -> Result<(), HookReject> {
        match out.verb {
            h::VERB_PREFER | h::VERB_PRIORITIZE => apply_order(eligible, orig, &out.order),
            h::VERB_RESTRICT => {
                let candidate = |at: &usize| { let shown = orig.iter().position(|o| o == at); rv.candidates.iter().find(|c| usize::try_from(c.rec.index).ok() == shown) };
                let tagged = |at: &usize| candidate(at).is_some_and(|c| c.tags.iter().any(|tag| out.restrict.iter().any(|r| r.as_ref() == *tag)));
                let kept: Vec<usize> = eligible.iter().copied().filter(tagged).collect();
                // Shown no candidates, there is nothing to restrict yet: the tags are kept for a walk that has some.
                if kept.is_empty() && !bound.keep_on_empty && !orig.is_empty() { return Err(reject(Some(&bound.name), 503, "route restriction left no eligible member")); }
                if !kept.is_empty() || (orig.is_empty() && !bound.keep_on_empty) {
                    if let Some(tags) = restrict_out { tags.push(out.restrict.iter().map(|r| r.to_string()).collect()); }
                    *eligible = kept;
                }
            }
            h::VERB_REJECT => return Err(verb_reject(bound, out)),
            _ => {}
        }
        Ok(())
    }
}

impl HookRuntime {
    impl_one! {
        /// Shows one send or output gate `body` and applies its answer; returns whether `body` changed. A gate that cannot be asked is the inner `Err`.
        async fn run_content_gate<B: GateBuf>(bound: &BoundHook, (sigs, fields): ViewFacts<'_>, mime: &str, body: &mut B, prior_tail: Option<&[u8]>, stage: &str) -> Result<Result<bool, String>, HookReject> {
            let (granted, slice): (bool, &[u8]) = (bound.grant != HookGrant::None, body);
            let hv = hook_view_with_fields(sigs, fields, &[], granted.then_some(slice), Some(mime));
            let Some(view) = encode_view_bytes(&hv, granted.then_some(prior_tail).flatten()) else { return Ok(Err(format!("its {stage} view exceeded the limit"))); };
            match bound.hook.call(h::POINT_ROUTE, &view, bound.timeout).await {
                Ok(out) if out.verb == h::VERB_REJECT => Err(verb_reject(bound, &out)),
                Ok(out) if out.verb == h::VERB_REWRITE => if bound.grant != HookGrant::Rw { Err(reject(Some(&bound.name), 500, format!("{stage} hook rewrite is not permitted"))) } else { Ok(Ok(out.rewrite.map(|next| body.replace(next)).is_some())) },
                Ok(_) => Ok(Ok(false)),
                Err(why) => Ok(Err(why)),
            }
        }
        /// Runs inline `STAGE_SEND` gates (fail-closed; `GRANT_RO` refuses rewrites) and send taps; returns whether `body` changed.
        pub async fn gate_send<B: GateBuf>(&self, scope: (&[&str], Option<&str>), line: (&str, &str, &str), body: &mut B, resend: bool, meta: HookMeta<'_>) -> Result<bool, HookReject> { self.gate_send_ct(scope, line, "", body, resend, meta).await }
        /// Like [`Self::gate_send`], stating the request's actual `content_type` when present.
        pub async fn gate_send_ct<B: GateBuf>(&self, (attached, group): (&[&str], Option<&str>), (method, path, wire_format): (&str, &str, &str), content_type: &str, body: &mut B, resend: bool, meta: HookMeta<'_>) -> Result<bool, HookReject> {
            let (mut rewritten, fields, path) = (false, meta_fields(meta), path.split('?').next().unwrap_or(path));
            let mime = content_mime(wire_format, content_type, meta.message_kind == Some(h::MESSAGE_BINARY));
            for first in self.send_gates.iter().filter(|b| in_scope(b, attached, group)) {
                let mut next = Some(first);
                while let Some(bound) = next.take() {
                    let ms = u64::try_from(bound.timeout.as_millis()).unwrap_or(5000);
                    let mut sigs = vec![(h::S_STAGE, Vf::U(h::STAGE_SEND)), (h::S_GRANT, Vf::U(grant_u64(bound.grant))), (h::S_WIRE_FORMAT, Vf::Text(wire_format)), (h::S_METHOD, Vf::Text(method)), (h::S_PATH, Vf::Text(path)), (h::S_DEADLINE_MS, Vf::U(ms)), (h::S_FINAL, Vf::U(1))];
                    if resend { sigs.push((h::S_RESEND, Vf::U(1))); }
                    if let Some(mk) = meta.message_kind { sigs.push((h::S_MESSAGE_KIND, Vf::U(mk))); }
                    match Self::run_content_gate(bound, (&sigs, &fields), mime, body, None, "send").await? { Ok(changed) => rewritten |= changed, Err(why) => next = self.fault(bound, &why)? }
                }
            }
            if !self.send_taps.is_empty() {
                let mut sigs = vec![(h::S_STAGE, Vf::U(h::STAGE_SEND)), (h::S_GRANT, Vf::U(h::GRANT_RO)), (h::S_WIRE_FORMAT, Vf::Text(wire_format)), (h::S_METHOD, Vf::Text(method)), (h::S_PATH, Vf::Text(path)), (h::S_FINAL, Vf::U(1))];
                if resend { sigs.push((h::S_RESEND, Vf::U(1))); }
                if let Some(mk) = meta.message_kind { sigs.push((h::S_MESSAGE_KIND, Vf::U(mk))); }
                let slice: &[u8] = body; emit_taps(&self.send_taps, (attached, group), (&sigs, &fields), (slice, None, mime));
            }
            Ok(rewritten)
        }
        /// Screens a `STAGE_OUTPUT` response chunk/window with optional `PRIOR_TAIL` (fail-closed); returns whether `body` changed.
        pub async fn gate_output<B: GateBuf>(&self, (attached, group): (&[&str], Option<&str>), (wire_format, content_type, path): (&str, &str, &str), prior_tail: &[u8], body: &mut B, final_window: bool, meta: HookMeta<'_>) -> Result<bool, HookReject> {
            self.gate_output_window((attached, group), (wire_format, content_type, path), prior_tail, body, (0, final_window), meta).await
        }
        /// Screens a `STAGE_OUTPUT` response window with `holdback` trailing bytes retained before release (`S_RELEASE_LEN`).
        pub async fn gate_output_window<B: GateBuf>(&self, (attached, group): (&[&str], Option<&str>), (wire_format, content_type, path): (&str, &str, &str), prior_tail: &[u8], body: &mut B, (holdback, final_window): (usize, bool), meta: HookMeta<'_>) -> Result<bool, HookReject> {
            let (mut rewritten, fields) = (false, meta_fields(meta));
            let mime = content_mime(wire_format, content_type, meta.message_kind == Some(h::MESSAGE_BINARY));
            for bound in self.output_gates.iter().filter(|b| in_scope(b, attached, group)) {
                let ms = u64::try_from(bound.timeout.as_millis()).unwrap_or(5000);
                let rel = if final_window { body.len() } else { body.len().saturating_sub(holdback) };
                let mut sigs = vec![(h::S_STAGE, Vf::U(h::STAGE_OUTPUT)), (h::S_GRANT, Vf::U(grant_u64(bound.grant))), (h::S_WIRE_FORMAT, Vf::Text(wire_format)), (h::S_PATH, Vf::Text(path)), (h::S_DEADLINE_MS, Vf::U(ms)), (h::S_RELEASE_LEN, Vf::U(u64::try_from(rel).unwrap_or(0)))];
                if final_window { sigs.push((h::S_FINAL, Vf::U(1))); }
                if let Some(mk) = meta.message_kind { sigs.push((h::S_MESSAGE_KIND, Vf::U(mk))); }
                match Self::run_content_gate(bound, (&sigs, &fields), mime, body, Some(prior_tail), "output").await? { Ok(changed) => rewritten |= changed, Err(why) => { self.fault(bound, &why)?; } }
            }
            let tap_len = if final_window { body.len() } else { body.len().saturating_sub(holdback) };
            if !self.output_taps.is_empty() && (tap_len > 0 || final_window) {
                let mut sigs = vec![(h::S_STAGE, Vf::U(h::STAGE_OUTPUT)), (h::S_GRANT, Vf::U(h::GRANT_RO)), (h::S_WIRE_FORMAT, Vf::Text(wire_format)), (h::S_PATH, Vf::Text(path))];
                if final_window { sigs.push((h::S_FINAL, Vf::U(1))); }
                if let Some(mk) = meta.message_kind { sigs.push((h::S_MESSAGE_KIND, Vf::U(mk))); }
                emit_taps(&self.output_taps, (attached, group), (&sigs, &fields), (&body[..tap_len], Some(prior_tail), mime));
            }
            Ok(rewritten)
        }
    }

    /// Shows the request-stage taps the request as it goes to its first walk: `content` (after any rewrite) to those granted it.
    pub(crate) fn notify_request(
        &self,
        (attached, group): (&[&str], Option<&str>),
        signals: &[(u32, Vf<'_>)],
        content: Option<(&[u8], Option<&str>)>,
    ) {
        for bound in self
            .route_taps
            .iter()
            .filter(|b| in_scope(b, attached, group))
        {
            let (body, kind) = content.filter(|_| bound.grant != HookGrant::None).unzip();
            send_tap(bound, &hook_view(signals, &[], body, kind.flatten()), None);
        }
    }

    /// Dispatches fire-and-forget `POINT_NOTIFY` post-exchange summary taps.
    pub fn notify_exchange(
        &self,
        (attached, group): (&[&str], Option<&str>),
        status: u16,
        member: Option<&str>,
        outcome: &str,
    ) {
        for bound in self
            .notify_taps
            .iter()
            .filter(|b| in_scope(b, attached, group))
        {
            let mut sigs = vec![
                (h::S_STAGE, Vf::U(h::STAGE_RESPONSE)),
                (h::S_STATUS, Vf::U(u64::from(status))),
                (h::S_OUTCOME, Vf::Text(outcome)),
            ];
            if let Some(m) = member {
                sigs.push((h::S_STAGE_MEMBER, Vf::Text(m)));
            }
            send_tap(bound, &hook_view(&sigs, &[], None, None), None);
        }
    }
}

impl_one! {
    fn emit_taps(taps: &[BoundHook], (attached, group): (&[&str], Option<&str>), (sigs, fields): ViewFacts<'_>, (body, prior_tail, wire_format): (&[u8], Option<&[u8]>, &str)) { for bound in taps.iter().filter(|b| in_scope(b, attached, group)) { let granted = bound.grant != HookGrant::None; send_tap(bound, &hook_view_with_fields(sigs, fields, &[], granted.then_some(body), Some(wire_format)), granted.then_some(prior_tail).flatten()); } }
    /// Queues `hv` on the tap's own lane; a view that cannot be encoded, or that its lane has no room for, is dropped and counted.
    fn send_tap(bound: &BoundHook, hv: &hcodec::HookView<'_>, prior_tail: Option<&[u8]>) { let queued = bound.tap.as_ref().is_some_and(|lane| { if lane.tx.capacity() == 0 || lane.bytes.available_permits() < hv.conversation.map_or(0, <[u8]>::len) { return false; } let Some(view) = encode_view_bytes(hv, prior_tail) else { return false; }; let room = u32::try_from(view.len()).unwrap_or(u32::MAX); let held = Arc::clone(&lane.bytes).try_acquire_many_owned(room).ok(); held.is_some_and(|_held| lane.tx.try_send(TapJob { hook: Arc::clone(&bound.hook), point: h::POINT_NOTIFY, view, timeout: bound.timeout, _held }).is_ok()) }); if !queued { crate::metrics::count("busbar_tap_notifications_dropped_total", &[], 1); } }
    const fn hook_view<'a>(signals: &'a [(u32, hcodec::ViewFact<'a>)], candidates: &'a [hcodec::CandidateIn<'a>], conversation: Option<&'a [u8]>, content_type: Option<&'a str>) -> hcodec::HookView<'a> { hook_view_with_fields(signals, &[], candidates, conversation, content_type) }
    const fn hook_view_with_fields<'a>(signals: &'a [(u32, hcodec::ViewFact<'a>)], fields: &'a [(&'a str, hcodec::ViewFact<'a>)], candidates: &'a [hcodec::CandidateIn<'a>], conversation: Option<&'a [u8]>, content_type: Option<&'a str>) -> hcodec::HookView<'a> { hcodec::HookView { signals, fields, candidates, budgets: &[], conversation, content_type, body: None, identity: None } }
}

struct ChildCapture {
    status: u16,
    body: SecureVec,
    limit: usize,
    over: bool,
    /// Set once the hook no longer waits: the exchange then sees its caller gone, meters what it used and is sealed.
    gone: Arc<AtomicBool>,
}

impl Respond for ChildCapture {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let (status, body) = crate::pipeline::emitted(pieces, parts);
        self.status = status.unwrap_or(self.status);
        if let Some(body) = body {
            if self.over || self.body.len().saturating_add(body.len()) > self.limit {
                self.over = true;
            } else {
                self.body.extend_from_slice(body);
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        let gone = self.gone.load(Ordering::Acquire);
        (!gone)
            .then_some(())
            .ok_or_else(|| "the hook stopped waiting for its child call".to_owned())
    }

    /// An answer that cannot be finished is no answer: the hook is told its call failed.
    fn cut(&mut self) {
        self.status = 0;
    }
}

/// Tells the child exchange its hook is gone when the hook's call ends first. The exchange is never aborted: the
/// provider may already bill what was sent, so it runs to its own seal.
struct GoneOnDrop(Arc<AtomicBool>);

impl Drop for GoneOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

type ChildOutcome = Result<(u16, SecureVec), NeedErr>;

struct HookChildRunner {
    hook_name: String,
    grant: Arc<HookChildDispatch>,
    servings: Arc<crate::pipeline::ServingSet>,
    ledger: Arc<crate::audit::Ledger>,
    upstream_timeout: Duration,
    child_id: u64,
    key: Option<String>,
    group: Option<String>,
    subject: Option<String>,
    provider: Option<String>,
    once: Arc<ChildSlot>,
}

impl HookChildRunner {
    impl_one! {
        fn new(hook_name: &str, grant: Arc<HookChildDispatch>, ctx: ChildContext<'_>) -> Self {
            let once = Arc::clone(crate::lock_of(ctx.slots).entry(hook_name.to_owned()).or_default());
            let own = |text: Option<&str>| text.map(str::to_owned);
            Self { hook_name: hook_name.to_owned(), grant, servings: ctx.node.servings(), ledger: ctx.node.ledger_arc(), upstream_timeout: ctx.node.upstream_timeout_duration(), child_id: ctx.node.next_request_id(), key: own(ctx.key), group: own(ctx.group), subject: own(ctx.subject), provider: own(ctx.provider), once }
        }
        /// The serving the grant names, once the call's expected cost is known to fit the grant.
        fn granted(&self, spend: u128) -> Result<usize, NeedErr> {
            let grant = &self.grant;
            let found = self.servings.iter().enumerate().find_map(|(idx, s)| { let (_, route) = s.snapshot.matched(&grant.operation, &grant.target)?; let walk = s.snapshot.walk(&grant.target_binding)?; (s.snapshot.term == grant.plane).then_some((idx, s, route, walk)) });
            let (idx, serving, route, walk) = found.filter(|_| self.key.is_some()).ok_or(NeedErr::Denied)?;
            let members = crate::exchange::expected_members(serving, walk);
            let expected = self.ledger.expected_cost(crate::audit::instance_of(&serving.snapshot.term), &members, route.charges.as_deref());
            if route.money && expected > spend { Err(NeedErr::Limit) } else { Ok(idx) }
        }
        async fn call(&self, body: SecureVec) -> ChildOutcome {
            if body.len() > self.grant.max_input_bytes { return Err(NeedErr::Limit); }
            let grant = Arc::clone(&self.grant);
            let spend = u128::from(grant.max_budget_micros).saturating_mul(1_000);
            let idx = self.granted(spend)?;
            let mut head = Reply::new();
            head.put_text(g::H_METHOD, &grant.operation).and_then(|()| head.put_text(g::H_PATH, &grant.target)).and_then(|()| head.put_pair(g::PAIR, "content-type", b"application/json")).map_err(|_| NeedErr::Unavailable)?;
            let req = WipedRequest::from(Request { head: head.into_secure().into_vec(), body: body.into_vec(), ..Request::default() });
            let (servings, ledger) = (Arc::clone(&self.servings), Arc::clone(&self.ledger));
            let (key, group, subject) = (self.key.clone(), self.group.clone(), self.subject.clone());
            let (child_id, head_timeout) = (self.child_id, self.upstream_timeout);
            let identity = self.provider.clone().zip(subject.clone());
            let principal = identity.map(|(provider, subject)| crate::authn::Principal::Identity { provider, subject, operator: false, roles: Vec::new(), replay: None, facts: busbar_host::kinds::Facts::default() });
            let (tx, rx) = tokio::sync::oneshot::channel();
            let gone = Arc::new(AtomicBool::new(false));
            let _guard = GoneOnDrop(Arc::clone(&gone));
            tokio::task::spawn_local(async move {
                let serving = &servings[idx];
                let Some((_, route)) = serving.snapshot.matched(&grant.operation, &grant.target) else { let _ = tx.send(Err(NeedErr::Denied)); return; };
                let field = format!("allowed_{}", grant.plane);
                let grants = crate::grants::Grants::stated([(field.as_str(), vec![grant.target_binding.clone()])]);
                let cap = ChildCap { nanos: spend, over: std::cell::Cell::new(false) };
                let meter = crate::exchange::Meter { ledger: &ledger, key: key.as_deref(), group: group.as_deref(), keys: None, held: None, operator: false, route_headers: false, minted_via: None, ticket_record: &[], ticketed: false, node: None, principal: principal.as_ref(), line: None, head_timeout, cap: Some(&cap) };
                let mut out = ChildCapture { status: 0, body: SecureVec::new(), limit: grant.max_output_bytes, over: false, gone: Arc::clone(&gone) };
                let caller = (&grants, subject.as_deref(), &[][..]);
                let mut run = Box::pin(crate::exchange::run(serving, route, &req, child_id, caller, meter, &mut out));
                if tokio::time::timeout(Duration::from_millis(grant.timeout_ms), &mut run).await.is_err() { gone.store(true, Ordering::Release); let _ = tx.send(Err(NeedErr::Timeout)); run.await; return; }
                drop(run);
                let _ = tx.send(match out.status { _ if out.over || cap.over.get() => Err(NeedErr::Limit), 402 | 403 | 429 => Err(NeedErr::Denied), 0 => Err(NeedErr::Unavailable), status => Ok((status, out.body)) });
            });
            rx.await.unwrap_or(Err(NeedErr::Unavailable))
        }
    }
}

impl ChildDispatch for HookChildRunner {
    fn dispatch<'a>(
        &'a self,
        cx: &'a Caller<'_>,
        payload: &'a [u8],
    ) -> Answer<'a, (u16, SecureVec)> {
        let (named, body) = (cx.name == self.hook_name, SecureVec::from(payload));
        Box::pin(async move {
            if !named {
                return Err(NeedErr::Denied);
            }
            // Asks made side by side wait for the one call.
            let made = self.once.outcome.get_or_init(|| async {
                if self.once.claimed.swap(true, Ordering::AcqRel) {
                    return Err(NeedErr::Limit);
                }
                self.call(body).await
            });
            made.await.clone()
        })
    }
}

#[cfg(test)]
#[path = "hooks_child_tests.rs"]
mod child_tests;

#[cfg(test)]
mod route_order_tests {
    use super::apply_order;

    #[test]
    fn later_route_gate_maps_order_through_original_candidate_indices() {
        let orig = vec![10, 20, 30];
        let mut eligible = orig.clone();
        apply_order(&mut eligible, &orig, &[2, 1, 0]);
        assert_eq!(eligible, vec![30, 20, 10]);
        apply_order(&mut eligible, &orig, &[1, 0]);
        assert_eq!(eligible, vec![20, 10, 30]);
        eligible.retain(|&m| m != 10);
        apply_order(&mut eligible, &orig, &[0, 2]);
        assert_eq!(eligible, vec![30, 20]);
    }
}
